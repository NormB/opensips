//! rust_refer_handler — REFER/NOTIFY transfer tracking (RFC 3515) for
//! OpenSIPS.
//!
//! Every transfer is tracked by the Call-ID of its REFER, from pending
//! through the NOTIFYs reporting it (trying, then success or failed), in
//! shared memory (`state.rs`): any worker can handle any message of a
//! transfer, and the MI process sees them all. A transfer with no final
//! NOTIFY within `transfer_timeout_secs` fails; transfers are forgotten
//! after `expire_secs`.
//!
//! The script calls `handle_refer()`/`handle_notify()`, or, with
//! `auto_process` and the dialog module, in-dialog REFERs and NOTIFYs are
//! tracked with no script call.
//!
//! # OpenSIPS config
//!
//! ```text
//! loadmodule "rust_refer_handler.so"
//! modparam("rust_refer_handler", "allowed_targets", "sip:*@example.com")
//!
//! route {
//!     if (is_method("REFER")) {
//!         if (!handle_refer($hdr(Refer-To))) {
//!             send_reply(403, "Transfer Not Allowed");
//!             exit;
//!         }
//!     } else if (is_method("NOTIFY") && $hdr(Event) =~ "^refer") {
//!         handle_notify($ci, $rb);
//!     }
//!     t_relay();
//! }
//! ```

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss)]

mod state;

use state::{Change, Status, Sweep, TrackError, Transfers};

use opensips_rs::command::CommandFunctionParam;
use opensips_rs::dlg;
use opensips_rs::param::{Integer, ModString};
use opensips_rs::{cstr_lit, opensips_log, sys, SipMessage};
use rust_common::event;
use rust_common::mi_resp::{mi_error, mi_ok, MiObject};
use rust_common::stat::{StatVar, StatVarOpaque};

use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::OnceLock;

const MOD: &str = "rust_refer_handler";

#[repr(transparent)]
struct SyncArray<T, const N: usize>([T; N]);
unsafe impl<T, const N: usize> Sync for SyncArray<T, N> {}

// ── Parameters ───────────────────────────────────────────────────

static MAX_PENDING: Integer = Integer::with_default(1000);
static EXPIRE_SECS: Integer = Integer::with_default(300);
static AUTO_PROCESS: Integer = Integer::with_default(0);
static ALLOWED_TARGETS: ModString = ModString::new();
static PUBLISH_EVENTS: Integer = Integer::with_default(0);
static TRANSFER_TIMEOUT_SECS: Integer = Integer::with_default(30);
static RECONNECT_ON_FAILURE: Integer = Integer::with_default(0);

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

stats!(
    handled,
    succeeded,
    failed,
    timed_out,
    expired,
    blocked,
    unknown_notify,
    events_published,
    pending: opensips_rs::stat_flags::NO_RESET,
);

fn stat(s: &AtomicPtr<StatVarOpaque>) -> Option<StatVar> {
    StatVar::from_raw(s.load(Ordering::Relaxed))
}

fn add(s: &AtomicPtr<StatVarOpaque>, n: i64) {
    if let (Some(v), true) = (stat(s), n != 0) {
        v.update(n.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32);
    }
}

fn stat_values() -> Vec<(&'static str, u64)> {
    STAT_NAMES.iter().map(|(n, p)| (*n, stat(p).map_or(0, |v| v.get()))).collect()
}

// ── Shared state ─────────────────────────────────────────────────

static TRANSFERS: OnceLock<Transfers> = OnceLock::new();
static PATTERNS: OnceLock<Vec<String>> = OnceLock::new();

extern "C" {
    fn opensips_rs_shm_malloc(size: std::ffi::c_ulong) -> *mut c_void;
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn patterns() -> &'static [String] {
    PATTERNS.get().map_or(&[], Vec::as_slice)
}

fn publish(c: &Change) {
    if !event::is_enabled() {
        return;
    }
    let payload = event::format_payload(&[
        ("call_id", &event::json_str(&String::from_utf8_lossy(&c.call_id))),
        ("refer_to", &event::json_str(&String::from_utf8_lossy(&c.refer_to))),
        ("status", &event::json_str(c.to.as_str())),
    ]);
    opensips_log!(NOTICE, MOD, "EVENT E_REFER_STATUS {payload}");
    add(&stat_ptr::events_published, 1);
}

/// Count (and publish) a status change.
fn changed(c: &Change) {
    if c.from == c.to {
        return;
    }
    match c.to {
        Status::Success => add(&stat_ptr::succeeded, 1),
        Status::Failed => add(&stat_ptr::failed, 1),
        _ => {}
    }
    if c.to.is_final() {
        add(&stat_ptr::pending, -1);
    }
    publish(c);
}

fn account(s: &Sweep) {
    for c in &s.timed_out {
        add(&stat_ptr::timed_out, 1);
        opensips_log!(INFO, MOD, "transfer {:?} timed out", String::from_utf8_lossy(&c.call_id));
        changed(c);
    }
    add(&stat_ptr::expired, s.removed as i64);
    add(&stat_ptr::pending, -(s.removed_unfinished as i64));
}

/// The transfers, swept when a second has passed since the last sweep.
fn transfers() -> Option<&'static Transfers> {
    let t = TRANSFERS.get()?;
    if let Some(s) = t.maybe_sweep(now()) {
        account(&s);
    }
    Some(t)
}

enum Refer {
    Tracked,
    Blocked,
    /// No room, even after dropping expired transfers: try later.
    Full,
    Error,
}

/// Track a REFER; `replaces` for an attended transfer.
fn refer(call_id: &str, refer_to: &str, replaces: Option<&str>) -> Refer {
    let Some(t) = transfers() else { return Refer::Error };
    if !state::target_allowed(refer_to, patterns()) {
        add(&stat_ptr::blocked, 1);
        opensips_log!(INFO, MOD, "transfer {call_id:?} to {refer_to:?} refused: not in allowed_targets");
        return Refer::Blocked;
    }
    let (id, to, rep) = (call_id.as_bytes(), refer_to.as_bytes(), replaces.map(str::as_bytes));
    let mut r = t.refer(id, to, rep, now());
    if r == Err(TrackError::Full) {
        account(&t.sweep(now()));
        r = t.refer(id, to, rep, now());
    }
    match r {
        Ok(old) => {
            add(&stat_ptr::handled, 1);
            if !old.is_some_and(|s| !s.is_final()) {
                add(&stat_ptr::pending, 1);
            }
            publish(&Change { call_id: id.to_vec(), refer_to: to.to_vec(), from: Status::Pending, to: Status::Pending });
            Refer::Tracked
        }
        Err(TrackError::Full) => {
            opensips_log!(ERR, MOD, "transfer {call_id:?} not tracked: {} transfers pending (raise max_pending)", t.len());
            Refer::Full
        }
        Err(TrackError::BadCallId) => {
            opensips_log!(ERR, MOD, "transfer not tracked: Call-ID empty or over {} bytes", state::CALLID_LEN);
            Refer::Error
        }
    }
}

/// A NOTIFY reporting `code`: true when the transfer is tracked.
fn notify(call_id: &str, code: u16) -> bool {
    let Some(t) = transfers() else { return false };
    match t.notify(call_id.as_bytes(), code, now()) {
        Some(c) => {
            changed(&c);
            true
        }
        None => {
            add(&stat_ptr::unknown_notify, 1);
            false
        }
    }
}

// ── Module lifecycle ─────────────────────────────────────────────

fn positive(p: &Integer, default: i32, name: &str) -> i64 {
    let v = p.get();
    if v > 0 {
        i64::from(v)
    } else {
        opensips_log!(WARN, MOD, "{name}={v} is not positive, using {default}");
        i64::from(default)
    }
}

unsafe extern "C" fn mod_init() -> c_int {
    let cap = positive(&MAX_PENDING, 1000, "max_pending") as usize;
    let expire = positive(&EXPIRE_SECS, 300, "expire_secs");
    let timeout = positive(&TRANSFER_TIMEOUT_SECS, 30, "transfer_timeout_secs");
    if timeout > expire {
        opensips_log!(WARN, MOD, "transfer_timeout_secs ({timeout}) is over expire_secs ({expire}): transfers are forgotten before they time out");
    }
    let sizes = Transfers::region_bytes(cap);
    let regions = sizes.map(|n| unsafe { opensips_rs_shm_malloc(n as std::ffi::c_ulong) }.cast::<u8>());
    if regions.iter().any(|p| p.is_null()) {
        opensips_log!(ERR, MOD, "out of shared memory");
        return -1;
    }
    let _ = TRANSFERS.set(unsafe { Transfers::init_in(regions, cap, expire, timeout) });
    let pats = unsafe { ALLOWED_TARGETS.get_value() }.map(state::parse_patterns).unwrap_or_default();
    let _ = PATTERNS.set(pats);
    if PUBLISH_EVENTS.get() != 0 {
        event::set_enabled(true);
    }
    if AUTO_PROCESS.get() != 0 {
        if let Err(e) = dlg::load_api() {
            opensips_log!(ERR, MOD, "auto_process needs the dialog module: {e}");
            return -1;
        }
        if let Err(e) = unsafe { dlg::register_global_cb(dlg::DLGCB_CREATED, Some(on_created), ptr::null_mut(), None) } {
            opensips_log!(ERR, MOD, "cannot register the dialog callback: {e}");
            return -1;
        }
    }
    opensips_log!(
        INFO,
        MOD,
        "initialized: max_pending={cap} transfer_timeout={timeout}s expire={expire}s allowed_targets={} auto_process={}",
        patterns().len(),
        AUTO_PROCESS.get() != 0
    );
    0
}

unsafe extern "C" fn mod_destroy() {}

// ── auto_process: dialog callbacks ───────────────────────────────

unsafe extern "C" fn on_created(d: *mut sys::dlg_cell, _t: c_int, _params: *mut sys::dlg_cb_params) {
    if let Err(e) = unsafe { dlg::register_dlg_cb(d.cast(), dlg::DLGCB_REQ_WITHIN, Some(on_request), ptr::null_mut(), None) } {
        opensips_log!(ERR, MOD, "cannot register the in-dialog callback: {e}");
    }
}

/// An in-dialog request: a REFER, or a NOTIFY of the refer event.
unsafe extern "C" fn on_request(d: *mut sys::dlg_cell, _t: c_int, params: *mut sys::dlg_cb_params) {
    if params.is_null() || unsafe { (*params).msg }.is_null() {
        return;
    }
    let m = unsafe { SipMessage::from_raw((*params).msg) };
    if !m.is_request() {
        return;
    }
    let Some(call_id) = (unsafe { dlg::callid(d.cast()) }) else { return };
    match m.method() {
        Some("REFER") => {
            let Some(refer_to) = m.header("Refer-To").or_else(|| m.header("r")) else {
                opensips_log!(DBG, MOD, "REFER without Refer-To in dialog {call_id:?}");
                return;
            };
            let replaces = state::embedded_replaces(refer_to);
            refer(call_id, refer_to, replaces.as_deref());
        }
        Some("NOTIFY") => {
            let event = m.header("Event").or_else(|| m.header("o")).unwrap_or("");
            let package = event.split(';').next().unwrap_or("").trim();
            if !package.eq_ignore_ascii_case("refer") {
                return;
            }
            match m.pv("$rb").as_deref().and_then(state::sipfrag_code) {
                Some(code) => {
                    notify(call_id, code);
                }
                None => opensips_log!(DBG, MOD, "refer NOTIFY without a sipfrag status in dialog {call_id:?}"),
            }
        }
        _ => {}
    }
}

// ── Script functions ─────────────────────────────────────────────

unsafe fn str_arg<'a>(p: *mut c_void) -> Option<&'a str> {
    unsafe { <&str as CommandFunctionParam>::from_raw(p) }.ok()
}

macro_rules! script_fn {
    ($name:ident, |$msg:ident, $p0:ident, $p1:ident| $body:block) => {
        unsafe extern "C" fn $name(
            $msg: *mut sys::sip_msg,
            $p0: *mut c_void, $p1: *mut c_void, _p2: *mut c_void, _p3: *mut c_void,
            _p4: *mut c_void, _p5: *mut c_void, _p6: *mut c_void, _p7: *mut c_void,
        ) -> c_int {
            #[allow(unused_unsafe)]
            opensips_rs::ffi::catch_unwind_ffi_mut(|| unsafe { $body })
        }
    };
}

fn call_id(m: &SipMessage) -> Option<String> {
    m.pv("$ci").filter(|c| !c.is_empty())
}

// handle_refer(refer_to): track the REFER under its Call-ID.
script_fn!(w_handle_refer, |msg, p0, _p1| {
    let m = SipMessage::from_raw(msg);
    let (Some(refer_to), Some(cid)) = (str_arg(p0), call_id(&m)) else {
        opensips_log!(ERR, MOD, "handle_refer: no Refer-To or no Call-ID");
        return -2;
    };
    match refer(&cid, refer_to, None) {
        Refer::Tracked => 1,
        Refer::Blocked => -1,
        Refer::Error => -2,
        Refer::Full => -3,
    }
});

// handle_attended_refer(refer_to, replaces): track an attended transfer.
script_fn!(w_handle_attended_refer, |msg, p0, p1| {
    let mut m = SipMessage::from_raw(msg);
    let (Some(refer_to), Some(replaces), Some(cid)) = (str_arg(p0), str_arg(p1), call_id(&m)) else {
        opensips_log!(ERR, MOD, "handle_attended_refer: no Refer-To, no Replaces or no Call-ID");
        return -2;
    };
    let parsed = state::parse_replaces(replaces);
    let _ = m.set_pv("$var(refer_replaces)", replaces);
    if let Some(r) = &parsed {
        let _ = m.set_pv("$var(refer_replaces_callid)", &r.call_id);
        let _ = m.set_pv("$var(refer_replaces_from_tag)", &r.from_tag);
        let _ = m.set_pv("$var(refer_replaces_to_tag)", &r.to_tag);
    }
    match refer(&cid, refer_to, Some(replaces)) {
        Refer::Tracked if parsed.is_some() => 1,
        Refer::Tracked => {
            opensips_log!(WARN, MOD, "transfer {cid:?}: malformed Replaces {replaces:?}");
            -1
        }
        Refer::Blocked => -1,
        Refer::Error => -2,
        Refer::Full => -3,
    }
});

// handle_notify(call_id, status): status is a code or the sipfrag body.
script_fn!(w_handle_notify, |_msg, p0, p1| {
    let (Some(cid), Some(arg)) = (str_arg(p0), str_arg(p1)) else {
        opensips_log!(ERR, MOD, "handle_notify: no Call-ID or no status");
        return -2;
    };
    let Some(code) = state::status_arg(arg) else {
        opensips_log!(ERR, MOD, "handle_notify: no status code in {arg:?}");
        return -2;
    };
    if notify(cid, code) { 1 } else { -1 }
});

// refer_status(call_id): $var(refer_status), $var(refer_to),
// $var(refer_reconnect).
script_fn!(w_refer_status, |msg, p0, _p1| {
    let Some(cid) = str_arg(p0) else { return -2 };
    let Some(t) = transfers() else { return -2 };
    let mut m = SipMessage::from_raw(msg);
    match t.get(cid.as_bytes()) {
        Some(x) => {
            let _ = m.set_pv("$var(refer_status)", x.status.as_str());
            let _ = m.set_pv("$var(refer_to)", &String::from_utf8_lossy(x.refer_to()));
            let reconnect = x.status == Status::Failed && RECONNECT_ON_FAILURE.get() != 0;
            let _ = m.set_pv_int("$var(refer_reconnect)", i32::from(reconnect));
            1
        }
        None => {
            let _ = m.set_pv("$var(refer_status)", "unknown");
            -1
        }
    }
});

// send_refer_notify(call_id, status): what a NOTIFY reporting `status`
// for this transfer carries.
script_fn!(w_send_refer_notify, |msg, p0, p1| {
    let (Some(cid), Some(arg)) = (str_arg(p0), str_arg(p1)) else { return -2 };
    let Some(code) = state::status_arg(arg).filter(|c| (100..700).contains(c)) else {
        opensips_log!(ERR, MOD, "send_refer_notify: bad status {arg:?}");
        return -2;
    };
    let Some(t) = transfers() else { return -2 };
    let Some(cseq) = t.next_cseq(cid.as_bytes()) else { return -1 };
    let mut m = SipMessage::from_raw(msg);
    let _ = m.set_pv_int("$var(refer_notify_cseq)", cseq.min(i32::MAX as u32) as i32);
    let _ = m.set_pv("$var(refer_notify_body)", &format!("SIP/2.0 {code} {}", state::reason(code)));
    let _ = m.set_pv("$var(refer_notify_status)", &code.to_string());
    let _ = m.set_pv("$var(refer_notify_state)", state::subscription_state(code));
    1
});

// check_transfer_target(refer_to): 1 when allowed_targets allows it.
script_fn!(w_check_transfer_target, |_msg, p0, _p1| {
    let Some(target) = str_arg(p0) else { return -2 };
    if state::target_allowed(target, patterns()) { 1 } else { -1 }
});

script_fn!(w_refer_stats, |msg, _p0, _p1| {
    let _ = transfers();
    let mut o = serde_json::Map::new();
    for (n, v) in stat_values() {
        o.insert(n.into(), v.into());
    }
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(refer_stats)", &serde_json::Value::Object(o).to_string()).is_ok() { 1 } else { -2 }
});

script_fn!(w_refer_prometheus, |msg, _p0, _p1| {
    let _ = transfers();
    let mut out = String::new();
    for (n, v) in stat_values() {
        let kind = if n == "pending" { "gauge" } else { "counter" };
        out.push_str(&format!("# TYPE opensips_refer_{n} {kind}\nopensips_refer_{n} {v}\n"));
    }
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(refer_prom)", &out).is_ok() { 1 } else { -2 }
});

// ── MI ───────────────────────────────────────────────────────────

unsafe extern "C" fn mi_refer_show(_params: *const sys::mi_params_t, _h: *mut sys::mi_handler) -> *mut sys::mi_response_t {
    let Some(t) = transfers() else { return mi_error(500, "not initialized") as *mut _ };
    let Some(resp) = MiObject::new() else { return ptr::null_mut() };
    for (n, v) in stat_values() {
        resp.add_num(n, v as f64);
    }
    let mut list = Vec::new();
    t.for_each(|k, x| list.push((k.to_vec(), *x)));
    if let Some(arr) = resp.add_array("transfers") {
        for (k, x) in &list {
            let Some(o) = arr.add_object("") else { continue };
            o.add_str("call_id", &String::from_utf8_lossy(k));
            o.add_str("refer_to", &String::from_utf8_lossy(x.refer_to()));
            o.add_str("replaces", &String::from_utf8_lossy(x.replaces()));
            o.add_str("status", x.status.as_str());
            o.add_num("notify_count", f64::from(x.notifies));
            o.add_num("created", x.created as f64);
            o.add_num("updated", x.updated as f64);
            o.add_bool("timed_out", x.timed_out);
        }
    }
    resp.into_raw() as *mut _
}

unsafe extern "C" fn mi_refer_clear(_params: *const sys::mi_params_t, _h: *mut sys::mi_handler) -> *mut sys::mi_response_t {
    let Some(t) = TRANSFERS.get() else { return mi_error(500, "not initialized") as *mut _ };
    add(&stat_ptr::pending, -(t.clear() as i64));
    mi_ok() as *mut _
}

const NULL_RECIPE: sys::mi_recipe_ = sys::mi_recipe_ { cmd: None, params: [ptr::null_mut(); 20] };

macro_rules! mi_entry {
    ($name:literal, $help:literal, $handler:expr) => {
        sys::mi_export_ {
            name: cstr_lit!($name) as *mut _,
            help: cstr_lit!($help) as *mut _,
            flags: 0,
            init_f: None,
            recipes: {
                let mut r = [NULL_RECIPE; 48];
                r[0].cmd = Some($handler);
                r
            },
            aliases: [ptr::null(); 4],
        }
    };
}

static MI_CMDS: SyncArray<sys::mi_export_, 3> = SyncArray([
    mi_entry!("refer_show", "List the tracked transfers", mi_refer_show),
    mi_entry!("refer_clear", "Forget every tracked transfer", mi_refer_clear),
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

static CMDS: SyncArray<sys::cmd_export_, 9> = SyncArray([
    cmd!("handle_refer", w_handle_refer, str_params(1)),
    cmd!("handle_attended_refer", w_handle_attended_refer, str_params(2)),
    cmd!("handle_notify", w_handle_notify, str_params(2)),
    cmd!("refer_status", w_refer_status, str_params(1)),
    cmd!("send_refer_notify", w_send_refer_notify, str_params(2)),
    cmd!("check_transfer_target", w_check_transfer_target, str_params(1)),
    cmd!("refer_stats", w_refer_stats, EMPTY_PARAMS),
    cmd!("refer_prometheus", w_refer_prometheus, EMPTY_PARAMS),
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

static PARAMS: SyncArray<sys::param_export_, 8> = SyncArray([
    param!("max_pending", INT, MAX_PENDING),
    param!("expire_secs", INT, EXPIRE_SECS),
    param!("auto_process", INT, AUTO_PROCESS),
    param!("allowed_targets", STR, ALLOWED_TARGETS),
    param!("publish_events", INT, PUBLISH_EVENTS),
    param!("transfer_timeout_secs", INT, TRANSFER_TIMEOUT_SECS),
    param!("reconnect_on_failure", INT, RECONNECT_ON_FAILURE),
    sys::param_export_ { name: ptr::null(), type_: 0, param_pointer: ptr::null_mut() },
]);

static DEPS: opensips_rs::ffi::DepExportConcrete<1> = opensips_rs::ffi::DepExportConcrete {
    md: unsafe { std::mem::zeroed() },
    mpd: unsafe { std::mem::zeroed() },
};

#[no_mangle]
pub static exports: sys::module_exports = sys::module_exports {
    name: cstr_lit!("rust_refer_handler"),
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
#[test]
fn readme_matches_exports() {
    let d = unsafe { rust_common::docs::readme_drift(&exports, env!("CARGO_MANIFEST_DIR")) };
    assert!(d.is_empty(), "README.md is out of step with the exports:\n{}", d.join("\n"));
}
