//! rust_concurrent_calls: per-account concurrent call limits for OpenSIPS.
//!
//! The counting itself lives in [`state`], in shared memory, so every
//! worker and the MI process see the same counts, limits and overrides.
//! This file is the OpenSIPS glue: parameters, script functions, dialog
//! tracking, MI commands and statistics.
//!
//! In auto mode (`auto_track=1`, the default, with `dialog.so` loaded),
//! `check_concurrent*()` on an initial INVITE takes the call in the same
//! step as the limit check and releases it when the dialog ends; there is
//! nothing else to call. In manual mode the script pairs
//! `concurrent_acquire()`/`concurrent_inc()` with `concurrent_dec()`.

#![allow(clippy::not_unsafe_ptr_arg_deref)]

mod state;

use opensips_rs::command::CommandFunctionParam;
use opensips_rs::dlg;
use opensips_rs::msg::SipMessage;
use opensips_rs::param::{Integer, ModString};
use opensips_rs::shm_table::TableError;
use opensips_rs::{cstr_lit, opensips_log, sys};
use rust_common::mi_resp::{mi_error, mi_ok, MiObject};
use rust_common::stat::{StatVar, StatVarOpaque};
use state::{parse_dir, Config, Dir, State, Verdict};

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::OnceLock;

const MOD: &str = "rust_concurrent_calls";

// ── Parameters ──────────────────────────────────────────────────────

static LIMITS_FILE: ModString = ModString::new();
static DEFAULT_LIMIT: Integer = Integer::with_default(10);
static AUTO_TRACK: Integer = Integer::with_default(1);
static USE_DIALOG_PROFILES: Integer = Integer::with_default(0);
static PROFILE_NAME: ModString = ModString::new();
static DIRECTION_AWARE: Integer = Integer::with_default(0);
static COOLDOWN_SECS: Integer = Integer::with_default(0);
static BURST_THRESHOLD: Integer = Integer::with_default(0);
static BURST_WINDOW_SECS: Integer = Integer::with_default(10);
static PUBLISH_EVENTS: Integer = Integer::with_default(0);
static MAX_ACCOUNTS: Integer = Integer::with_default(4096);
static MAX_CALLS: Integer = Integer::with_default(4096);

// ── Statistics ──────────────────────────────────────────────────────

static STAT_CHECKED: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());
static STAT_ALLOWED: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());
static STAT_BLOCKED: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());
static STAT_ACTIVE: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());

fn stat(s: &AtomicPtr<StatVarOpaque>) -> Option<StatVar> {
    StatVar::from_raw(s.load(Ordering::Relaxed))
}

// ── Shared state ────────────────────────────────────────────────────

static STATE: OnceLock<State> = OnceLock::new();
/// Auto mode is on and the dialog API is loaded.
static TRACKING: AtomicBool = AtomicBool::new(false);

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn load_limits(s: &State) -> Result<usize, String> {
    let Some(file) = (unsafe { LIMITS_FILE.get_value() }) else {
        return Err("limits_file is not set".into());
    };
    let text = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let parsed = state::parse_limits(&text, DIRECTION_AWARE.get() != 0);
    if parsed.skipped > 0 {
        opensips_log!(WARN, MOD, "{file}: skipped {} invalid line(s)", parsed.skipped);
    }
    s.load_limits(&parsed.entries)
        .map_err(|e| format!("{file}: {e} (raise max_accounts)"))
}

extern "C" {
    fn call_set_dlg_profile_c(
        msg: *mut sys::sip_msg,
        profile_name: *const c_char,
        profile_len: c_int,
        account: *const c_char,
        account_len: c_int,
    ) -> c_int;
}

unsafe fn set_dlg_profile(msg: *mut sys::sip_msg, account: &[u8]) {
    let profile = unsafe { PROFILE_NAME.get_value() }.unwrap_or("concurrent_calls");
    unsafe {
        call_set_dlg_profile_c(
            msg,
            profile.as_ptr().cast(),
            profile.len() as c_int,
            account.as_ptr().cast(),
            account.len() as c_int,
        );
    }
}

unsafe extern "C" fn mod_init() -> c_int {
    let (cap, calls_cap) = (MAX_ACCOUNTS.get(), MAX_CALLS.get());
    if cap <= 0 || calls_cap <= 0 {
        opensips_log!(ERR, MOD, "max_accounts and max_calls must be positive");
        return -1;
    }
    let cfg = Config {
        default_limit: DEFAULT_LIMIT.get().max(0) as u32,
        cooldown_secs: i64::from(COOLDOWN_SECS.get().max(0)),
        burst_threshold: BURST_THRESHOLD.get().max(0) as u32,
        burst_window_secs: i64::from(BURST_WINDOW_SECS.get().max(1)),
    };
    if cfg.burst_threshold as usize > state::BURST_RING {
        opensips_log!(ERR, MOD, "burst_threshold may be at most {}", state::BURST_RING);
        return -1;
    }
    // shared memory, before the workers fork
    let Some(s) = State::new_shm(cap as usize, calls_cap as usize, cfg) else {
        opensips_log!(ERR, MOD, "out of shared memory for {cap} accounts and {calls_cap} calls");
        return -1;
    };
    if let Err(e) = load_limits(&s) {
        opensips_log!(ERR, MOD, "{e}");
        return -1;
    }
    let _ = STATE.set(s);

    if AUTO_TRACK.get() != 0 {
        match dlg::load_api() {
            Ok(()) => TRACKING.store(true, Ordering::Relaxed),
            Err(e) => opensips_log!(WARN, MOD,
                "auto_track needs dialog.so ({e}); using manual mode"),
        }
    }
    opensips_log!(INFO, MOD, "initialized: max_accounts={cap} auto_track={}",
        TRACKING.load(Ordering::Relaxed));
    0
}

unsafe extern "C" fn mod_child_init(_rank: c_int) -> c_int {
    0
}

unsafe extern "C" fn mod_destroy() {}

// ── Dialog tracking ─────────────────────────────────────────────────

/// End the call of a Call-ID: release every slot it took, once.
fn end_call(call_id: &[u8]) -> Option<state::Ended> {
    let s = STATE.get()?;
    let e = s.end_call(call_id, now_secs())?;
    if e.released {
        if let Some(st) = stat(&STAT_ACTIVE) { st.dec(); }
    }
    Some(e)
}

unsafe extern "C" fn on_dialog_end(
    dlg: *mut sys::dlg_cell,
    _cb_type: c_int,
    _params: *mut sys::dlg_cb_params,
) {
    // terminated, failed and expired can all reach one dialog, and a
    // spiralled INVITE registers once per pass: the first one ends it
    if let Some(cid) = unsafe { dlg::callid(dlg.cast()) } {
        end_call(cid.trim().as_bytes());
    }
}

/// Make sure the INVITE has a dialog, record the call under its Call-ID
/// and release it when the dialog ends.
unsafe fn track_dialog(msg: *mut sys::sip_msg, key: &[u8], dir: Dir, epoch: u32) -> Result<(), String> {
    let s = STATE.get().ok_or("not initialized")?;
    unsafe {
        if dlg::get_ctx().is_null() {
            dlg::create(msg, 0)?;
        }
        let d = dlg::get_ctx();
        if d.is_null() {
            return Err("no dialog".into());
        }
        let cid = dlg::callid(d).ok_or("the dialog has no Call-ID")?.trim();
        s.track(cid.as_bytes(), key, dir, epoch).map_err(|e| match e {
            TableError::Full => "the calls table is full (max_calls)".to_string(),
            TableError::KeyTooLong => "the Call-ID is empty or too long".to_string(),
        })?;
        let types = dlg::DLGCB_TERMINATED | dlg::DLGCB_FAILED | dlg::DLGCB_EXPIRED;
        if let Err(e) = dlg::register_dlg_cb(d, types, Some(on_dialog_end), ptr::null_mut(), None) {
            s.end_call(cid.as_bytes(), now_secs());
            return Err(e.into());
        }
    }
    Ok(())
}

/// An initial INVITE: the request that starts a call.
fn is_initial_invite(m: &SipMessage) -> bool {
    m.method() == Some("INVITE") && !m.header("To").is_some_and(|t| t.contains(";tag="))
}

// ── Script functions ────────────────────────────────────────────────

unsafe fn str_param<'a>(p: *mut c_void) -> Option<&'a str> {
    unsafe { <&str as CommandFunctionParam>::from_raw(p) }.ok()
}

fn verdict_rc(s: &State, account: &str, dir: Dir, v: Verdict) -> c_int {
    if let Some(st) = stat(&STAT_CHECKED) { st.inc(); }
    match v {
        Verdict::Allowed { .. } => {
            if let Some(st) = stat(&STAT_ALLOWED) { st.inc(); }
            1
        }
        Verdict::Blocked { count, limit } => {
            if let Some(st) = stat(&STAT_BLOCKED) { st.inc(); }
            if PUBLISH_EVENTS.get() != 0 {
                opensips_log!(WARN, MOD, "BLOCKED account={account} dir={dir:?} count={count} limit={limit}");
            }
            let _ = s;
            -1
        }
        Verdict::Cooldown => {
            if let Some(st) = stat(&STAT_BLOCKED) { st.inc(); }
            if PUBLISH_EVENTS.get() != 0 {
                opensips_log!(WARN, MOD, "BLOCKED account={account} dir={dir:?} cooldown");
            }
            -1
        }
    }
}

/// Take a call (atomically, against the limit); in auto mode on an
/// initial INVITE, also release it when the dialog ends.
unsafe fn acquire(msg: *mut sys::sip_msg, account: &str, dir: Dir, track: bool) -> c_int {
    let Some(s) = STATE.get() else { return -2 };
    let key = account.as_bytes();
    let (v, epoch) = match s.acquire_ticket(key, dir, now_secs()) {
        Ok(v) => v,
        Err(e) => {
            opensips_log!(ERR, MOD, "account {account:?}: {e}");
            return -2;
        }
    };
    if let Verdict::Allowed { .. } = v {
        if track {
            if let Err(e) = unsafe { track_dialog(msg, key, dir, epoch) } {
                // cannot release it later: give it back now
                s.release(key, dir, now_secs());
                opensips_log!(ERR, MOD, "account {account:?}: cannot track the dialog: {e}");
                return -2;
            }
        }
        if let Some(st) = stat(&STAT_ACTIVE) { st.inc(); }
        if USE_DIALOG_PROFILES.get() != 0 {
            unsafe { set_dlg_profile(msg, key) };
        }
    }
    verdict_rc(s, account, dir, v)
}

/// check_concurrent*(): in auto mode, an initial INVITE takes the call;
/// anything else only compares the count with the limit.
unsafe fn check(msg: *mut sys::sip_msg, p0: *mut c_void, dir: Dir) -> c_int {
    let Some(account) = (unsafe { str_param(p0) }) else { return -2 };
    let Some(s) = STATE.get() else { return -2 };
    let m = unsafe { SipMessage::from_raw(msg) };
    if TRACKING.load(Ordering::Relaxed) && is_initial_invite(&m) {
        return unsafe { acquire(msg, account, dir, true) };
    }
    let v = s.check(account.as_bytes(), dir, now_secs());
    verdict_rc(s, account, dir, v)
}

macro_rules! cmd_fn {
    ($name:ident, |$msg:ident, $p0:ident, $p1:ident| $body:expr) => {
        unsafe extern "C" fn $name(
            $msg: *mut sys::sip_msg,
            $p0: *mut c_void, $p1: *mut c_void, _p2: *mut c_void, _p3: *mut c_void,
            _p4: *mut c_void, _p5: *mut c_void, _p6: *mut c_void, _p7: *mut c_void,
        ) -> c_int {
            #[allow(unused_unsafe)]
            let r: c_int = unsafe { $body };
            r
        }
    };
}

cmd_fn!(w_check_concurrent, |msg, p0, _p1| check(msg, p0, Dir::Total));
cmd_fn!(w_check_concurrent_inbound, |msg, p0, _p1| check(msg, p0, Dir::Inbound));
cmd_fn!(w_check_concurrent_outbound, |msg, p0, _p1| check(msg, p0, Dir::Outbound));

/// The optional direction parameter: total when absent.
unsafe fn dir_param(p: *mut c_void, func: &str) -> Option<Dir> {
    let d = if p.is_null() { Some(Dir::Total) } else { unsafe { str_param(p) }.and_then(|s| parse_dir(Some(s.as_bytes()))) };
    if d.is_none() {
        opensips_log!(ERR, MOD, "{func}: direction must be total, inbound or outbound");
    }
    d
}

cmd_fn!(w_concurrent_acquire, |msg, p0, p1| {
    let (Some(a), Some(dir)) = (str_param(p0), dir_param(p1, "concurrent_acquire")) else { return -2 };
    acquire(msg, a, dir, TRACKING.load(Ordering::Relaxed) && is_initial_invite(&SipMessage::from_raw(msg)))
});

cmd_fn!(w_concurrent_inc, |msg, p0, p1| {
    let (Some(a), Some(s)) = (str_param(p0), STATE.get()) else { return -2 };
    let Some(dir) = dir_param(p1, "concurrent_inc") else { return -2 };
    match s.inc(a.as_bytes(), dir, now_secs()) {
        Ok(_) => {
            if let Some(st) = stat(&STAT_ACTIVE) { st.inc(); }
            if USE_DIALOG_PROFILES.get() != 0 {
                set_dlg_profile(msg, a.as_bytes());
            }
            1
        }
        Err(e) => {
            opensips_log!(ERR, MOD, "account {a:?}: {e}");
            -2
        }
    }
});

cmd_fn!(w_concurrent_dec, |msg, p0, p1| {
    let (Some(a), Some(s)) = (str_param(p0), STATE.get()) else { return -2 };
    let Some(dir) = dir_param(p1, "concurrent_dec") else { return -2 };
    // a call automatic mode took is ended as a whole, once: its dialog's
    // end then finds nothing left to release
    let m = SipMessage::from_raw(msg);
    if let Some(cid) = m.header("Call-ID") {
        if let Some(e) = end_call(cid.trim().as_bytes()) {
            if e.account != a.as_bytes() {
                opensips_log!(DBG, MOD, "concurrent_dec({a:?}): ended the call of {:?}",
                    String::from_utf8_lossy(&e.account));
            }
            return 1;
        }
    }
    // releasing an account with no call is not an error, and changes nothing
    if s.release(a.as_bytes(), dir, now_secs()).is_some() {
        if let Some(st) = stat(&STAT_ACTIVE) { st.dec(); }
    }
    1
});

cmd_fn!(w_concurrent_reload, |_msg, _p0, _p1| {
    let Some(s) = STATE.get() else { return -2 };
    match load_limits(s) {
        Ok(n) => {
            opensips_log!(INFO, MOD, "reloaded {n} limit(s)");
            1
        }
        Err(e) => {
            opensips_log!(ERR, MOD, "reload failed: {e}");
            -1
        }
    }
});

cmd_fn!(w_concurrent_stats, |_msg, _p0, _p1| {
    let Some(s) = STATE.get() else { return -2 };
    let get = |p: &AtomicPtr<StatVarOpaque>| stat(p).map_or(0, |v| v.get());
    opensips_log!(INFO, MOD, "checked={} allowed={} blocked={} active={} accounts={}",
        get(&STAT_CHECKED), get(&STAT_ALLOWED), get(&STAT_BLOCKED), get(&STAT_ACTIVE),
        s.tracked_accounts());
    1
});

cmd_fn!(w_check_burst, |_msg, p0, _p1| {
    let (Some(a), Some(s)) = (str_param(p0), STATE.get()) else { return -2 };
    if s.burst(a.as_bytes(), now_secs()) {
        if PUBLISH_EVENTS.get() != 0 {
            opensips_log!(WARN, MOD, "BURST account={a} threshold={} window={}s",
                s.config().burst_threshold, s.config().burst_window_secs);
        }
        -1
    } else {
        1
    }
});

cmd_fn!(w_concurrent_status, |msg, p0, _p1| {
    let (Some(a), Some(s)) = (str_param(p0), STATE.get()) else { return -2 };
    let k = a.as_bytes();
    let mut m = SipMessage::from_raw(msg);
    let set = |m: &mut SipMessage, n: &str, v: u32| m.set_pv_int(n, v as i32).is_ok();
    let ok = set(&mut m, "$var(concurrent_count)", s.count(k, Dir::Total))
        && set(&mut m, "$var(concurrent_limit)", s.limit(k, Dir::Total))
        && set(&mut m, "$var(concurrent_inbound)", s.count(k, Dir::Inbound))
        && set(&mut m, "$var(concurrent_outbound)", s.count(k, Dir::Outbound));
    if ok { 1 } else { -2 }
});

cmd_fn!(w_concurrent_set_limit, |_msg, p0, p1| {
    let (Some(a), Some(l), Some(s)) = (str_param(p0), str_param(p1), STATE.get()) else { return -2 };
    let Ok(limit) = l.trim().parse::<u32>() else { return -2 };
    match s.set_override(a.as_bytes(), limit) {
        Ok(()) => 1,
        Err(e) => {
            opensips_log!(ERR, MOD, "account {a:?}: {e}");
            -2
        }
    }
});

fn prometheus_text(s: &State) -> String {
    let get = |p: &AtomicPtr<StatVarOpaque>| stat(p).map_or(0, |v| v.get());
    let mut out = String::new();
    for (name, help, kind, v) in [
        ("checked", "Calls checked against their limit", "counter", get(&STAT_CHECKED)),
        ("allowed", "Calls allowed", "counter", get(&STAT_ALLOWED)),
        ("blocked", "Calls blocked by a limit or a cooldown", "counter", get(&STAT_BLOCKED)),
        ("active", "Calls in progress", "gauge", get(&STAT_ACTIVE)),
        ("accounts", "Accounts being tracked", "gauge", s.tracked_accounts() as u64),
    ] {
        out.push_str(&format!(
            "# HELP opensips_concurrent_{name} {help}\n# TYPE opensips_concurrent_{name} {kind}\nopensips_concurrent_{name} {v}\n"
        ));
    }
    out
}

cmd_fn!(w_concurrent_prometheus, |msg, _p0, _p1| {
    let Some(s) = STATE.get() else { return -2 };
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(concurrent_prom)", &prometheus_text(s)).is_ok() { 1 } else { -2 }
});

// ── MI commands ─────────────────────────────────────────────────────

unsafe fn mi_str(params: *const sys::mi_params_t, name_nul: &str) -> Option<String> {
    unsafe { rust_common::mi_resp::mi_try_get_string_param(params.cast(), name_nul) }
}

unsafe extern "C" fn mi_show(
    _params: *const sys::mi_params_t,
    _h: *mut sys::mi_handler,
) -> *mut sys::mi_response_t {
    let Some(s) = STATE.get() else { return mi_error(500, "not initialized") as *mut _ };
    let Some(resp) = MiObject::new() else { return ptr::null_mut() };
    // walk the accounts first, then look the limits up: never two tables
    // locked at once
    let mut rows = Vec::new();
    s.for_each_account(|k, a| rows.push((k.to_vec(), a)));
    if let Some(arr) = resp.add_array("accounts") {
        for (k, a) in rows {
            if let Some(e) = arr.add_object("") {
                e.add_str("account", &String::from_utf8_lossy(&k));
                e.add_num("count", f64::from(a.total));
                e.add_num("inbound", f64::from(a.inbound));
                e.add_num("outbound", f64::from(a.outbound));
                e.add_num("limit", f64::from(s.limit(&k, Dir::Total)));
                if let Some(o) = s.override_of(&k) {
                    e.add_num("override", f64::from(o));
                }
                if a.cooldown_until > 0 {
                    e.add_num("cooldown_until", a.cooldown_until as f64);
                }
            }
        }
    }
    resp.into_raw() as *mut _
}

unsafe extern "C" fn mi_override(
    params: *const sys::mi_params_t,
    _h: *mut sys::mi_handler,
) -> *mut sys::mi_response_t {
    let Some(s) = STATE.get() else { return mi_error(500, "not initialized") as *mut _ };
    let (Some(account), Some(limit)) = (unsafe { mi_str(params, "account\0") }, unsafe { mi_str(params, "limit\0") }) else {
        return mi_error(400, "missing account or limit") as *mut _;
    };
    if limit.trim() == "clear" {
        s.clear_override(account.as_bytes());
        return mi_ok() as *mut _;
    }
    let Ok(limit) = limit.trim().parse::<u32>() else {
        return mi_error(400, "limit must be a non-negative integer or \"clear\"") as *mut _;
    };
    match s.set_override(account.as_bytes(), limit) {
        Ok(()) => mi_ok() as *mut _,
        Err(TableError::Full) => mi_error(500, "override table full") as *mut _,
        Err(TableError::KeyTooLong) => mi_error(400, "account name too long") as *mut _,
    }
}

unsafe extern "C" fn mi_reset(
    _params: *const sys::mi_params_t,
    _h: *mut sys::mi_handler,
) -> *mut sys::mi_response_t {
    let Some(s) = STATE.get() else { return mi_error(500, "not initialized") as *mut _ };
    s.reset_counts();
    if let Some(st) = stat(&STAT_ACTIVE) { st.reset(); }
    mi_ok() as *mut _
}

// ── Export tables ───────────────────────────────────────────────────

struct SyncArray<T, const N: usize>([T; N]);
unsafe impl<T, const N: usize> Sync for SyncArray<T, N> {}

const NO_PARAM: sys::cmd_param = sys::cmd_param { flags: 0, fixup: None, free_fixup: None };
const EMPTY_PARAMS: [sys::cmd_param; 9] = [NO_PARAM; 9];
const ONE_STR_PARAM: [sys::cmd_param; 9] = {
    let mut p = EMPTY_PARAMS;
    p[0].flags = opensips_rs::command::CMD_PARAM_STR;
    p
};
const STR_OPT_STR_PARAMS: [sys::cmd_param; 9] = {
    let mut p = ONE_STR_PARAM;
    p[1].flags = opensips_rs::command::CMD_PARAM_STR | opensips_rs::command::CMD_PARAM_OPT;
    p
};
const TWO_STR_PARAMS: [sys::cmd_param; 9] = {
    let mut p = ONE_STR_PARAM;
    p[1].flags = opensips_rs::command::CMD_PARAM_STR;
    p
};
const RF: c_int = opensips_rs::route::REQ_FAIL_ONREPLY;

macro_rules! cmd {
    ($name:literal, $f:ident, $params:expr) => {
        sys::cmd_export_ { name: cstr_lit!($name), function: Some($f), params: $params, flags: RF }
    };
}

static CMDS: SyncArray<sys::cmd_export_, 13> = SyncArray([
    cmd!("check_concurrent", w_check_concurrent, ONE_STR_PARAM),
    cmd!("check_concurrent_inbound", w_check_concurrent_inbound, ONE_STR_PARAM),
    cmd!("check_concurrent_outbound", w_check_concurrent_outbound, ONE_STR_PARAM),
    cmd!("concurrent_acquire", w_concurrent_acquire, STR_OPT_STR_PARAMS),
    cmd!("concurrent_inc", w_concurrent_inc, STR_OPT_STR_PARAMS),
    cmd!("concurrent_dec", w_concurrent_dec, STR_OPT_STR_PARAMS),
    cmd!("concurrent_reload", w_concurrent_reload, EMPTY_PARAMS),
    cmd!("concurrent_stats", w_concurrent_stats, EMPTY_PARAMS),
    cmd!("check_burst", w_check_burst, ONE_STR_PARAM),
    cmd!("concurrent_status", w_concurrent_status, ONE_STR_PARAM),
    cmd!("concurrent_set_limit", w_concurrent_set_limit, TWO_STR_PARAMS),
    cmd!("concurrent_prometheus", w_concurrent_prometheus, EMPTY_PARAMS),
    sys::cmd_export_ { name: ptr::null(), function: None, params: EMPTY_PARAMS, flags: 0 },
]);

static ACMDS: SyncArray<sys::acmd_export_, 1> = SyncArray([
    sys::acmd_export_ { name: ptr::null(), function: None, params: EMPTY_PARAMS },
]);

macro_rules! param {
    ($name:literal, STR, $p:ident) => {
        sys::param_export_ { name: cstr_lit!($name), type_: opensips_rs::param_type::STR, param_pointer: $p.as_ptr() }
    };
    ($name:literal, INT, $p:ident) => {
        sys::param_export_ { name: cstr_lit!($name), type_: opensips_rs::param_type::INT, param_pointer: $p.as_ptr() }
    };
}

static PARAMS: SyncArray<sys::param_export_, 13> = SyncArray([
    param!("limits_file", STR, LIMITS_FILE),
    param!("default_limit", INT, DEFAULT_LIMIT),
    param!("auto_track", INT, AUTO_TRACK),
    param!("use_dialog_profiles", INT, USE_DIALOG_PROFILES),
    param!("profile_name", STR, PROFILE_NAME),
    param!("direction_aware", INT, DIRECTION_AWARE),
    param!("cooldown_secs", INT, COOLDOWN_SECS),
    param!("burst_threshold", INT, BURST_THRESHOLD),
    param!("burst_window_secs", INT, BURST_WINDOW_SECS),
    param!("publish_events", INT, PUBLISH_EVENTS),
    param!("max_accounts", INT, MAX_ACCOUNTS),
    param!("max_calls", INT, MAX_CALLS),
    sys::param_export_ { name: ptr::null(), type_: 0, param_pointer: ptr::null_mut() },
]);

const NULL_RECIPE: sys::mi_recipe_ = sys::mi_recipe_ { cmd: None, params: [ptr::null_mut(); 20] };

const fn mi_entry(
    name: *const c_char,
    help: *const c_char,
    cmd: unsafe extern "C" fn(*const sys::mi_params_t, *mut sys::mi_handler) -> *mut sys::mi_response_t,
    params: [*mut c_char; 20],
) -> sys::mi_export_ {
    let mut recipes = [NULL_RECIPE; 48];
    recipes[0].cmd = Some(cmd);
    recipes[0].params = params;
    sys::mi_export_ {
        name: name as *mut _,
        help: help as *mut _,
        flags: 0,
        init_f: None,
        recipes,
        aliases: [ptr::null(); 4],
    }
}

const NO_MI_PARAMS: [*mut c_char; 20] = [ptr::null_mut(); 20];

static MI_CMDS: SyncArray<sys::mi_export_, 4> = SyncArray([
    mi_entry(cstr_lit!("concurrent_show"), cstr_lit!("Show the accounts with calls in progress"), mi_show, NO_MI_PARAMS),
    mi_entry(cstr_lit!("concurrent_override"), cstr_lit!("Set the limit of an account"), mi_override, {
        let mut p = NO_MI_PARAMS;
        p[0] = cstr_lit!("account") as *mut _;
        p[1] = cstr_lit!("limit") as *mut _;
        p
    }),
    mi_entry(cstr_lit!("concurrent_reset"), cstr_lit!("Forget all call counts"), mi_reset, NO_MI_PARAMS),
    sys::mi_export_ {
        name: ptr::null_mut(), help: ptr::null_mut(), flags: 0, init_f: None,
        recipes: [NULL_RECIPE; 48], aliases: [ptr::null(); 4],
    },
]);

static MOD_STATS: SyncArray<sys::stat_export_, 5> = SyncArray([
    sys::stat_export_ { name: cstr_lit!("concurrent_checked") as *mut _, flags: 0, stat_pointer: &STAT_CHECKED as *const _ as *mut _ },
    sys::stat_export_ { name: cstr_lit!("concurrent_allowed") as *mut _, flags: 0, stat_pointer: &STAT_ALLOWED as *const _ as *mut _ },
    sys::stat_export_ { name: cstr_lit!("concurrent_blocked") as *mut _, flags: 0, stat_pointer: &STAT_BLOCKED as *const _ as *mut _ },
    sys::stat_export_ { name: cstr_lit!("concurrent_active") as *mut _, flags: opensips_rs::stat_flags::NO_RESET, stat_pointer: &STAT_ACTIVE as *const _ as *mut _ },
    sys::stat_export_ { name: ptr::null_mut(), flags: 0, stat_pointer: ptr::null_mut() },
]);

static DEPS: opensips_rs::ffi::DepExportConcrete<1> = opensips_rs::ffi::DepExportConcrete {
    md: unsafe { std::mem::zeroed() },
    mpd: unsafe { std::mem::zeroed() },
};

#[no_mangle]
pub static exports: sys::module_exports = sys::module_exports {
    name: cstr_lit!("rust_concurrent_calls"),
    type_: opensips_rs::module_type::DEFAULT,
    ver_info: sys::module_exports__bindgen_ty_1 {
        version: cstr_lit!(env!("OPENSIPS_FULL_VERSION")),
        compile_flags: cstr_lit!(env!("OPENSIPS_COMPILE_FLAGS")),
        scm: sys::scm_version {
            type_: cstr_lit!(env!("OPENSIPS_SCM_TYPE")),
            rev: cstr_lit!(env!("OPENSIPS_SCM_REV")),
        },
    },
    dlflags: 0,
    load_f: None,
    deps: &DEPS as *const _ as *const sys::dep_export_,
    cmds: CMDS.0.as_ptr(),
    acmds: ACMDS.0.as_ptr(),
    params: PARAMS.0.as_ptr(),
    stats: MOD_STATS.0.as_ptr() as *const _,
    mi_cmds: MI_CMDS.0.as_ptr(),
    items: ptr::null(),
    trans: ptr::null(),
    procs: ptr::null(),
    preinit_f: None,
    init_f: Some(mod_init),
    response_f: None,
    destroy_f: Some(mod_destroy),
    init_child_f: Some(mod_child_init),
    reload_ack_f: None,
};

#[cfg(test)]
#[test]
fn readme_matches_exports() {
    let d = unsafe { rust_common::docs::readme_drift(&exports, env!("CARGO_MANIFEST_DIR")) };
    assert!(d.is_empty(), "README.md is out of step with the exports:\n{}", d.join("\n"));
}
