//! rust_sst — SIP Session Timers (RFC 4028) for OpenSIPS.
//!
//! With `dialog.so` loaded, every dialog the script creates gets session
//! timers the way the `sst` module does it (see `negotiate.rs`): the
//! proxy asks for them when the UAC does not, adds Session-Expires and
//! Require: timer to a 2xx when only the UAC supports them, follows
//! refreshes, and sets the dialog lifetime to the session interval, so
//! a session nobody refreshes ends. Per-account policies and Min-SE
//! values learned from 422 replies shape the interval.
//!
//! All state is in shared memory (`shared.rs`): any worker can handle any
//! message of a dialog, and the MI process sees every session.
//!
//! # OpenSIPS config
//!
//! ```text
//! loadmodule "dialog.so"
//! loadmodule "rust_sst.so"
//! modparam("rust_sst", "default_interval", 1800)
//! modparam("rust_sst", "default_min_se", 90)
//!
//! route {
//!     if (is_method("INVITE") && !has_totag()) {
//!         if (sst_check("0", "0") == -1) {
//!             append_to_reply("Min-SE: $var(sst_min_se)\r\n");
//!             send_reply(422, "Session Interval Too Small");
//!             exit;
//!         }
//!         record_route();
//!         create_dialog();
//!     }
//!     t_relay();
//! }
//! ```

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss)]

mod negotiate;
mod shared;

use negotiate::{Edit, Local, MsgInfo, Party, Refresher, Session, Within, RFC_MIN_SE};
use shared::{dialog_key, Shared};

use opensips_rs::command::CommandFunctionParam;
use opensips_rs::dlg;
use opensips_rs::param::{Integer, ModString};
use opensips_rs::{cstr_lit, opensips_log, sys, SipMessage};
use rust_common::event;
use rust_common::mi_resp::{mi_error, MiObject};
use rust_common::stat::{StatVar, StatVarOpaque};

use std::ffi::{c_int, c_uint, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::OnceLock;

const MOD: &str = "rust_sst";

#[repr(transparent)]
struct SyncArray<T, const N: usize>([T; N]);
unsafe impl<T, const N: usize> Sync for SyncArray<T, N> {}

// ── Parameters ───────────────────────────────────────────────────

static DEFAULT_INTERVAL: Integer = Integer::with_default(1800);
static DEFAULT_MIN_SE: Integer = Integer::with_default(90);
static DEFAULT_REFRESHER: ModString = ModString::new();
static POLICIES_FILE: ModString = ModString::new();
static ADAPTIVE_MIN_SE: Integer = Integer::with_default(0);
static FORCE_REFRESHER: ModString = ModString::new();
static PUBLISH_EVENTS: Integer = Integer::with_default(0);
static MAX_DIALOGS: Integer = Integer::with_default(4096);
static MAX_POLICIES: Integer = Integer::with_default(4096);

/// Destinations whose Min-SE can be learned.
const LEARNED_HOSTS: usize = 1024;

// ── Statistics ───────────────────────────────────────────────────

macro_rules! stats {
    ($($name:ident $(: $flags:expr)?),* $(,)?) => {
        #[allow(non_upper_case_globals)]
        mod stat_ptr {
            use super::*;
            $(pub static $name: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());)*
        }
        const STAT_NAMES: &[(&str, &AtomicPtr<StatVarOpaque>)] = &[$((stringify!($name), &stat_ptr::$name)),*];
        static MOD_STATS: SyncArray<sys::stat_export_, { STAT_NAMES.len() + 1 }> = SyncArray([
            $(sys::stat_export_ {
                name: concat!(stringify!($name), "\0").as_ptr() as *mut _,
                flags: 0 $(| $flags)?,
                stat_pointer: &stat_ptr::$name as *const _ as *mut _,
            },)*
            sys::stat_export_ { name: ptr::null_mut(), flags: 0, stat_pointer: ptr::null_mut() },
        ]);
    };
}

stats!(checked, accepted, rejected, active: opensips_rs::stat_flags::NO_RESET, expired, refreshes, headers_inserted);

fn stat(s: &AtomicPtr<StatVarOpaque>) -> Option<StatVar> {
    StatVar::from_raw(s.load(Ordering::Relaxed))
}

fn inc(s: &AtomicPtr<StatVarOpaque>) {
    if let Some(v) = stat(s) {
        v.inc();
    }
}

fn stat_values() -> Vec<(&'static str, u64)> {
    STAT_NAMES.iter().map(|(n, p)| (*n, stat(p).map_or(0, |v| v.get()))).collect()
}

// ── C side ───────────────────────────────────────────────────────

extern "C" {
    fn rust_sst_dlg_ids(dlg: *mut c_void, h_entry: *mut c_uint, h_id: *mut c_uint, lifetime: *mut c_uint, start_ts: *mut c_uint) -> c_int;
    fn rust_sst_set_lifetime(dlg: *mut c_void, value: c_uint);
    fn rust_sst_now_unix() -> i64;
    fn rust_sst_dlg_default_timeout() -> c_uint;
    fn rust_sst_cseq_refreshable(msg: *mut sys::sip_msg) -> c_int;
    fn rust_sst_append_hf(msg: *mut sys::sip_msg, hdr: *const u8, len: c_int) -> c_int;
    fn rust_sst_remove_min_se(msg: *mut sys::sip_msg) -> c_int;
    fn rust_sst_require_timer(msg: *mut sys::sip_msg) -> c_int;
    fn opensips_rs_shm_malloc(size: std::ffi::c_ulong) -> *mut c_void;
}

fn now() -> i64 {
    unsafe { rust_sst_now_unix() }
}

fn key_of(dlg: *mut sys::dlg_cell) -> Option<[u8; 8]> {
    let (mut e, mut i) = (0, 0);
    let rc = unsafe { rust_sst_dlg_ids(dlg.cast(), &mut e, &mut i, ptr::null_mut(), ptr::null_mut()) };
    (rc == 0).then(|| dialog_key(e, i))
}

fn apply(msg: *mut sys::sip_msg, edits: &[Edit]) {
    for e in edits {
        let rc = unsafe {
            match e {
                Edit::RemoveMinSe => rust_sst_remove_min_se(msg),
                Edit::Append(h) => rust_sst_append_hf(msg, h.as_ptr(), h.len() as c_int),
                Edit::RequireTimer => rust_sst_require_timer(msg),
            }
        };
        if rc < 0 {
            opensips_log!(ERR, MOD, "cannot apply {e:?}");
        } else if rc > 0 && !matches!(e, Edit::RemoveMinSe) {
            // 0: Require already had timer, nothing was added
            inc(&stat_ptr::headers_inserted);
        }
    }
}

// ── Shared state and configuration ───────────────────────────────

static SHARED: OnceLock<Shared> = OnceLock::new();

fn shm_region(bytes: usize) -> Option<*mut u8> {
    let p = unsafe { opensips_rs_shm_malloc(bytes as std::ffi::c_ulong) };
    (!p.is_null()).then_some(p.cast())
}

fn refresher_param(p: &ModString) -> Option<Refresher> {
    unsafe { p.get_value() }.and_then(Refresher::parse)
}

fn default_min_se() -> u32 {
    (DEFAULT_MIN_SE.get().max(0) as u32).max(RFC_MIN_SE)
}

fn default_interval() -> u32 {
    let v = DEFAULT_INTERVAL.get();
    (if v > 0 { v as u32 } else { 1800 }).max(default_min_se())
}

fn load_policies(s: &Shared) -> Result<usize, String> {
    let Some(path) = (unsafe { POLICIES_FILE.get_value() }).filter(|p| !p.is_empty()) else {
        return Err("no policies_file is set".into());
    };
    let text = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let parsed = shared::parse_policies(&text);
    if parsed.skipped > 0 {
        opensips_log!(WARN, MOD, "{path}: skipped {} invalid line(s)", parsed.skipped);
    }
    s.load_policies(&parsed.entries).map_err(|e| format!("{path}: {e} (raise max_policies)"))
}

/// The SST headers of a message, compact forms included.
fn msg_info(m: &SipMessage) -> MsgInfo {
    let mut info = MsgInfo::default();
    for (name, value) in m.header_iter() {
        let name = name.trim();
        if name.eq_ignore_ascii_case("Session-Expires") || name.eq_ignore_ascii_case("x") {
            if let Some((se, r)) = negotiate::parse_session_expires(value) {
                info.se = se;
                info.refresher = r;
            }
        } else if name.eq_ignore_ascii_case("Min-SE") {
            info.min_se = negotiate::parse_min_se(value).unwrap_or(0);
        } else if name.eq_ignore_ascii_case("Supported") || name.eq_ignore_ascii_case("k") {
            info.supported |= negotiate::lists_timer(value);
        }
    }
    info
}

/// The host part of a SIP URI.
fn uri_host(uri: &str) -> &str {
    let rest = uri.split_once(':').map_or(uri, |(_, r)| r);
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let end = rest.find([':', ';', '>', '?']).unwrap_or(rest.len());
    rest[..end].trim()
}

// ── Module lifecycle ─────────────────────────────────────────────

unsafe extern "C" fn mod_init() -> c_int {
    if DEFAULT_MIN_SE.get() < RFC_MIN_SE as i32 {
        opensips_log!(WARN, MOD, "default_min_se below the RFC 4028 minimum, using {RFC_MIN_SE}");
    }
    for (name, p) in [("default_refresher", &DEFAULT_REFRESHER), ("force_refresher", &FORCE_REFRESHER)] {
        if let Some(v) = (unsafe { p.get_value() }).filter(|v| !v.trim().is_empty()) {
            if Refresher::parse(v).is_none() {
                opensips_log!(ERR, MOD, "{name} must be 'uac' or 'uas', not '{v}'");
                return -1;
            }
        }
    }
    let (dialogs, policies) = (MAX_DIALOGS.get(), MAX_POLICIES.get());
    if dialogs <= 0 || policies <= 0 {
        opensips_log!(ERR, MOD, "max_dialogs and max_policies must be positive");
        return -1;
    }
    let (dialogs, policies) = (dialogs as usize, policies as usize);
    let sizes = Shared::region_bytes(dialogs, policies, LEARNED_HOSTS);
    let (Some(a), Some(b), Some(c)) = (shm_region(sizes[0]), shm_region(sizes[1]), shm_region(sizes[2])) else {
        opensips_log!(ERR, MOD, "out of shared memory");
        return -1;
    };
    let s = unsafe { Shared::init_in([a, b, c], dialogs, policies, LEARNED_HOSTS) };
    if unsafe { POLICIES_FILE.get_value() }.is_some_and(|p| !p.is_empty()) {
        match load_policies(&s) {
            Ok(n) => opensips_log!(INFO, MOD, "loaded {n} account policies"),
            Err(e) => {
                opensips_log!(ERR, MOD, "{e}");
                return -1;
            }
        }
    }
    let _ = SHARED.set(s);
    if PUBLISH_EVENTS.get() != 0 {
        event::set_enabled(true);
    }

    match dlg::load_api() {
        Ok(()) => {
            if let Err(e) = unsafe { dlg::register_global_cb(dlg::DLGCB_CREATED, Some(on_created), ptr::null_mut(), None) } {
                opensips_log!(ERR, MOD, "cannot register the dialog callback: {e}");
                return -1;
            }
        }
        Err(e) => opensips_log!(WARN, MOD, "dialog module not loaded ({e}): only the script functions work"),
    }
    opensips_log!(INFO, MOD, "initialized: interval={} min_se={} max_dialogs={dialogs}", default_interval(), default_min_se());
    0
}

unsafe extern "C" fn mod_destroy() {}

// ── Dialog callbacks ─────────────────────────────────────────────

fn params_msg(params: *mut sys::dlg_cb_params) -> Option<*mut sys::sip_msg> {
    if params.is_null() {
        return None;
    }
    let m = unsafe { (*params).msg };
    (!m.is_null()).then_some(m)
}

/// A new dialog (its initial INVITE): start its session.
unsafe extern "C" fn on_created(d: *mut sys::dlg_cell, _t: c_int, params: *mut sys::dlg_cb_params) {
    let Some(msg) = params_msg(params) else { return };
    let m = unsafe { SipMessage::from_raw(msg) };
    if !m.is_request() || m.method() != Some("INVITE") {
        return;
    }
    let (Some(key), Some(s)) = (key_of(d), SHARED.get()) else { return };

    let account = m.pv("$fU").unwrap_or_default();
    let policy = s.policy(account.as_bytes());
    let dest = m.pv("$du").filter(|d| !d.is_empty()).or_else(|| m.pv("$ru")).unwrap_or_default();
    let host = uri_host(&dest).to_ascii_lowercase();
    let learned = if ADAPTIVE_MIN_SE.get() != 0 { s.learned(host.as_bytes()) } else { None };
    let local = Local {
        interval: policy.map_or(default_interval(), |p| p.interval),
        min_se: policy.map_or(default_min_se(), |p| p.min_se).max(learned.unwrap_or(0)),
        force: refresher_param(&FORCE_REFRESHER),
    };

    let (mut session, edits) = negotiate::on_invite(&msg_info(&m), &local, now());
    if session.refresher.is_none() {
        session.refresher = policy.and_then(|p| p.refresher).or_else(|| refresher_param(&DEFAULT_REFRESHER));
    }
    let callid = unsafe { dlg::callid(d.cast()) }.unwrap_or_default();
    if let Err(e) = s.start(key, callid.as_bytes(), host.as_bytes(), session) {
        opensips_log!(ERR, MOD, "dialog {callid:?} has no session timer: {e} (raise max_dialogs)");
        return;
    }
    apply(msg, &edits);
    unsafe { rust_sst_set_lifetime(d.cast(), session.interval) };
    inc(&stat_ptr::active);

    let reg = |types, cb: sys::dialog_cb| unsafe { dlg::register_dlg_cb(d.cast(), types, cb, ptr::null_mut(), None) };
    for r in [
        reg(dlg::DLGCB_RESPONSE_FWDED | dlg::DLGCB_RESPONSE_WITHIN, Some(on_response)),
        reg(dlg::DLGCB_REQ_WITHIN, Some(on_request)),
        reg(dlg::DLGCB_TERMINATED | dlg::DLGCB_FAILED | dlg::DLGCB_EXPIRED, Some(on_end)),
    ] {
        if let Err(e) = r {
            opensips_log!(ERR, MOD, "dialog {callid:?}: cannot register a callback: {e}");
        }
    }
}

/// A reply to the INVITE or within the dialog.
unsafe extern "C" fn on_response(d: *mut sys::dlg_cell, _t: c_int, params: *mut sys::dlg_cb_params) {
    let Some(msg) = params_msg(params) else { return };
    let m = unsafe { SipMessage::from_raw(msg) };
    if !m.is_reply() {
        return;
    }
    let (Some(key), Some(s)) = (key_of(d), SHARED.get()) else { return };
    let status = m.status_code().unwrap_or(0);
    let refreshable = unsafe { rust_sst_cseq_refreshable(msg) } == 1;
    let info = msg_info(&m);
    let fallback = unsafe { rust_sst_dlg_default_timeout() };
    let Some(out) = s.with_session(key, |sess| negotiate::on_reply(sess, status, refreshable, &info, fallback)) else {
        return;
    };
    apply(msg, &out.edits);
    if let Some(l) = out.lifetime {
        unsafe { rust_sst_set_lifetime(d.cast(), l) };
    }
    if let (Some(min_se), true) = (out.learned_min_se, ADAPTIVE_MIN_SE.get() != 0) {
        if let Some(e) = s.get(key) {
            s.learn(e.dest(), min_se);
            opensips_log!(INFO, MOD, "learned Min-SE {min_se} for {}", String::from_utf8_lossy(e.dest()));
        }
    }
}

/// A request within the dialog: a refresh, or an ACK/PRACK.
unsafe extern "C" fn on_request(d: *mut sys::dlg_cell, _t: c_int, params: *mut sys::dlg_cb_params) {
    let Some(msg) = params_msg(params) else { return };
    let m = unsafe { SipMessage::from_raw(msg) };
    if !m.is_request() {
        return;
    }
    let kind = match m.method() {
        Some("INVITE" | "UPDATE") => Within::Refresh,
        Some("ACK" | "PRACK") => Within::AckOrPrack,
        _ => Within::Other,
    };
    let (Some(key), Some(s)) = (key_of(d), SHARED.get()) else { return };
    let info = msg_info(&m);
    if let Some(Some(l)) = s.with_session(key, |sess| negotiate::on_request_within(sess, kind, &info, now())) {
        unsafe { rust_sst_set_lifetime(d.cast(), l) };
        if kind == Within::Refresh {
            inc(&stat_ptr::refreshes);
        }
    }
}

/// The dialog ended: terminated, failed, or expired (not refreshed).
unsafe extern "C" fn on_end(d: *mut sys::dlg_cell, t: c_int, _params: *mut sys::dlg_cb_params) {
    let (Some(key), Some(s)) = (key_of(d), SHARED.get()) else { return };
    let Some(e) = s.end(key) else { return };
    if let Some(v) = stat(&stat_ptr::active) {
        v.dec();
    }
    if t as u32 & dlg::DLGCB_EXPIRED != 0 {
        inc(&stat_ptr::expired);
        let callid = String::from_utf8_lossy(e.callid());
        opensips_log!(NOTICE, MOD, "session {callid:?} expired: not refreshed within {}s", e.session.interval);
        if event::is_enabled() {
            let payload = event::format_payload(&[
                ("call_id", &event::json_str(&callid)),
                ("interval", &e.session.interval.to_string()),
                ("since_last_refresh", &(now() - e.session.last_refresh).to_string()),
            ]);
            opensips_log!(NOTICE, MOD, "EVENT E_SST_EXPIRED {payload}");
        }
    }
}

// ── Script functions ─────────────────────────────────────────────

unsafe fn str_arg<'a>(p: *mut c_void) -> Option<&'a str> {
    unsafe { <&str as CommandFunctionParam>::from_raw(p) }.ok()
}

fn number_arg(p: *mut c_void) -> u32 {
    unsafe { str_arg(p) }.and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

macro_rules! script_fn {
    ($name:ident, |$msg:ident, $p0:ident, $p1:ident, $p2:ident| $body:block) => {
        unsafe extern "C" fn $name(
            $msg: *mut sys::sip_msg,
            $p0: *mut c_void, $p1: *mut c_void, $p2: *mut c_void, _p3: *mut c_void,
            _p4: *mut c_void, _p5: *mut c_void, _p6: *mut c_void, _p7: *mut c_void,
        ) -> c_int {
            #[allow(unused_unsafe)]
            opensips_rs::ffi::catch_unwind_ffi_mut(|| unsafe { $body })
        }
    };
}

// sst_check(interval, min_se): is the INVITE's Session-Expires acceptable?
// 0 for either uses the account policy ($fU), else the module default.
script_fn!(w_sst_check, |msg, p0, p1, _p2| {
    let mut m = SipMessage::from_raw(msg);
    inc(&stat_ptr::checked);
    let account = m.pv("$fU").unwrap_or_default();
    let policy = SHARED.get().and_then(|s| s.policy(account.as_bytes()));
    let our_min_se = match number_arg(p1) {
        0 => policy.map_or(default_min_se(), |p| p.min_se),
        v => v,
    };
    let info = msg_info(&m);
    let requested = match number_arg(p0) {
        0 => info.se,
        v => v,
    };
    let (ok, interval, min_se) = negotiate::check(requested, info.min_se, our_min_se);
    let refresher = info
        .refresher
        .or_else(|| policy.and_then(|p| p.refresher))
        .or_else(|| refresher_param(&DEFAULT_REFRESHER))
        .unwrap_or(Refresher::Uas);
    let _ = m.set_pv_int("$var(sst_interval)", interval.min(i32::MAX as u32) as i32);
    let _ = m.set_pv_int("$var(sst_min_se)", min_se.min(i32::MAX as u32) as i32);
    let _ = m.set_pv("$var(sst_refresher)", refresher.as_str());
    if ok {
        inc(&stat_ptr::accepted);
        1
    } else {
        inc(&stat_ptr::rejected);
        -1
    }
});

// sst_update(interval, min_se, refresher): the header values for a 2xx.
script_fn!(w_sst_update, |msg, p0, p1, p2| {
    let refresher = str_arg(p2)
        .and_then(Refresher::parse)
        .or_else(|| refresher_param(&DEFAULT_REFRESHER))
        .unwrap_or(Refresher::Uas);
    let (se, min_se) = negotiate::update_values(number_arg(p0), number_arg(p1), refresher, default_interval(), default_min_se());
    let mut m = SipMessage::from_raw(msg);
    let _ = m.set_pv("$var(sst_session_expires)", &se);
    let _ = m.set_pv("$var(sst_min_se)", &min_se);
    1
});

fn party(p: Party) -> &'static str {
    match p {
        Party::None => "none",
        Party::Uac => "uac",
        Party::Uas => "uas",
        Party::Proxy => "proxy",
    }
}

fn remaining(s: &Session, now: i64) -> i64 {
    (s.last_refresh + i64::from(s.interval) - now).max(0)
}

fn status_json() -> String {
    let now = now();
    let mut list = Vec::new();
    if let Some(s) = SHARED.get() {
        s.for_each(|e| {
            list.push(serde_json::json!({
                "call_id": String::from_utf8_lossy(e.callid()),
                "interval": e.session.interval,
                "refresher": e.session.refresher.map_or("", Refresher::as_str),
                "time_remaining": remaining(&e.session, now),
                "refresh_count": e.session.refreshes,
            }));
        });
    }
    serde_json::Value::Array(list).to_string()
}

script_fn!(w_sst_status, |msg, _p0, _p1, _p2| {
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(sst_status)", &status_json()).is_ok() { 1 } else { -2 }
});

script_fn!(w_sst_stats, |msg, _p0, _p1, _p2| {
    let mut o = serde_json::Map::new();
    for (n, v) in stat_values() {
        o.insert(n.into(), v.into());
    }
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(sst_stats)", &serde_json::Value::Object(o).to_string()).is_ok() { 1 } else { -2 }
});

script_fn!(w_sst_prometheus, |msg, _p0, _p1, _p2| {
    let mut out = String::new();
    for (n, v) in stat_values() {
        let kind = if n == "active" { "gauge" } else { "counter" };
        out.push_str(&format!("# TYPE opensips_sst_{n} {kind}\nopensips_sst_{n} {v}\n"));
    }
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(sst_prom)", &out).is_ok() { 1 } else { -2 }
});

// sst_reload(): reload the policies file, for every worker.
script_fn!(w_sst_reload, |msg, _p0, _p1, _p2| {
    let Some(s) = SHARED.get() else { return -1 };
    match load_policies(s) {
        Ok(n) => {
            opensips_log!(INFO, MOD, "reloaded {n} account policies");
            let mut m = SipMessage::from_raw(msg);
            let _ = m.set_pv_int("$var(sst_reload_count)", n as i32);
            1
        }
        Err(e) => {
            opensips_log!(ERR, MOD, "policies reload failed: {e}");
            -1
        }
    }
});

// ── MI ───────────────────────────────────────────────────────────

unsafe extern "C" fn mi_sst_show(_params: *const sys::mi_params_t, _h: *mut sys::mi_handler) -> *mut sys::mi_response_t {
    let Some(s) = SHARED.get() else { return mi_error(500, "not initialized") as *mut _ };
    let Some(resp) = MiObject::new() else { return ptr::null_mut() };
    let mut entries = Vec::new();
    s.for_each(|e| entries.push(*e));
    let now = now();
    if let Some(arr) = resp.add_array("dialogs") {
        for e in &entries {
            let Some(item) = arr.add_object("") else { continue };
            let x = &e.session;
            item.add_str("callid", &String::from_utf8_lossy(e.callid()));
            item.add_num("se_interval", f64::from(x.interval));
            item.add_num("min_se", f64::from(x.local.min_se));
            item.add_str("refresher", x.refresher.map_or("", Refresher::as_str));
            item.add_str("requester", party(x.requester));
            item.add_str("supported", party(x.supported));
            item.add_num("refreshes", f64::from(x.refreshes));
            item.add_num("created_unix", x.started as f64);
            item.add_num("last_refresh_unix", x.last_refresh as f64);
            item.add_num("expires_unix", (x.last_refresh + i64::from(x.interval)) as f64);
            item.add_num("remaining", remaining(x, now) as f64);
            item.add_bool("expired", remaining(x, now) == 0);
        }
    }
    resp.add_num("count", entries.len() as f64);
    resp.into_raw() as *mut _
}

const NULL_RECIPE: sys::mi_recipe_ = sys::mi_recipe_ { cmd: None, params: [ptr::null_mut(); 20] };

static MI_CMDS: SyncArray<sys::mi_export_, 2> = SyncArray([
    sys::mi_export_ {
        name: cstr_lit!("sst_show") as *mut _,
        help: cstr_lit!("Show the session timer of every dialog") as *mut _,
        flags: 0,
        init_f: None,
        recipes: {
            let mut r = [NULL_RECIPE; 48];
            r[0].cmd = Some(mi_sst_show);
            r
        },
        aliases: [ptr::null(); 4],
    },
    sys::mi_export_ {
        name: ptr::null_mut(), help: ptr::null_mut(), flags: 0, init_f: None,
        recipes: [NULL_RECIPE; 48], aliases: [ptr::null(); 4],
    },
]);

// ── Export tables ────────────────────────────────────────────────

const NO_PARAM: sys::cmd_param = sys::cmd_param { flags: 0, fixup: None, free_fixup: None };
const EMPTY_PARAMS: [sys::cmd_param; 9] = [NO_PARAM; 9];
const fn str_params(n: usize) -> [sys::cmd_param; 9] {
    let mut p = EMPTY_PARAMS;
    let mut i = 0;
    while i < n {
        p[i].flags = opensips_rs::command::CMD_PARAM_STR;
        i += 1;
    }
    p
}

const ANY_ROUTE: c_int = opensips_rs::route::REQ_FAIL_ONREPLY;

macro_rules! cmd {
    ($name:literal, $f:ident, $params:expr) => {
        sys::cmd_export_ { name: cstr_lit!($name), function: Some($f), params: $params, flags: ANY_ROUTE }
    };
}

static CMDS: SyncArray<sys::cmd_export_, 7> = SyncArray([
    cmd!("sst_check", w_sst_check, str_params(2)),
    cmd!("sst_update", w_sst_update, str_params(3)),
    cmd!("sst_status", w_sst_status, EMPTY_PARAMS),
    cmd!("sst_stats", w_sst_stats, EMPTY_PARAMS),
    cmd!("sst_reload", w_sst_reload, EMPTY_PARAMS),
    cmd!("sst_prometheus", w_sst_prometheus, EMPTY_PARAMS),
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

static PARAMS: SyncArray<sys::param_export_, 10> = SyncArray([
    param!("default_interval", INT, DEFAULT_INTERVAL),
    param!("default_min_se", INT, DEFAULT_MIN_SE),
    param!("default_refresher", STR, DEFAULT_REFRESHER),
    param!("policies_file", STR, POLICIES_FILE),
    param!("adaptive_min_se", INT, ADAPTIVE_MIN_SE),
    param!("force_refresher", STR, FORCE_REFRESHER),
    param!("publish_events", INT, PUBLISH_EVENTS),
    param!("max_dialogs", INT, MAX_DIALOGS),
    param!("max_policies", INT, MAX_POLICIES),
    sys::param_export_ { name: ptr::null(), type_: 0, param_pointer: ptr::null_mut() },
]);

static DEPS: opensips_rs::ffi::DepExportConcrete<1> = opensips_rs::ffi::DepExportConcrete {
    md: unsafe { std::mem::zeroed() },
    mpd: unsafe { std::mem::zeroed() },
};

#[no_mangle]
pub static exports: sys::module_exports = sys::module_exports {
    name: cstr_lit!("rust_sst"),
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
    init_child_f: None,
    reload_ack_f: None,
};

#[cfg(test)]
mod tests {
    use super::uri_host;

    #[test]
    fn uri_host_forms() {
        assert_eq!(uri_host("sip:alice@gw.example.org:5060;transport=udp"), "gw.example.org");
        assert_eq!(uri_host("sip:127.0.0.1:5080"), "127.0.0.1");
        assert_eq!(uri_host("sips:b@h"), "h");
        assert_eq!(uri_host("sip:a@b@h>"), "h");
        assert_eq!(uri_host("sip:h?x=y"), "h");
        assert_eq!(uri_host(""), "");
    }
}

#[cfg(test)]
#[test]
fn readme_matches_exports() {
    let d = unsafe { rust_common::docs::readme_drift(&exports, env!("CARGO_MANIFEST_DIR")) };
    assert!(d.is_empty(), "README.md is out of step with the exports:\n{}", d.join("\n"));
}
