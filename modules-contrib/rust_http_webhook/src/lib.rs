//! rust_http_webhook — fire-and-forget HTTP webhooks for OpenSIPS.
//!
//! `webhook(payload)` hands the payload to the worker's dispatcher and
//! returns at once; a one-thread tokio runtime, started in the worker on
//! its first webhook, POSTs it to every `url` with retries (5xx, 408, 429,
//! timeouts and network errors; never other 4xx) and optional batching.
//!
//! `max_queue` bounds the payloads a worker holds, queued and in flight
//! together, retries included; past it `webhook()` drops and returns -1.
//!
//! The dispatcher thread updates the native statistics directly (they
//! are atomic, in shared memory), so the MI process, `webhook_stats()`
//! and `webhook_prometheus()` all see the totals of every worker.  It
//! never logs: OpenSIPS logging is not thread-safe.  With `log_errors`
//! it queues the lines, and the worker logs them on its next call.
//!
//! # OpenSIPS config
//!
//! ```text
//! loadmodule "rust_http_webhook.so"
//! modparam("rust_http_webhook", "url", "https://hooks.example.com/sip")
//! modparam("rust_http_webhook", "max_retries", 3)
//!
//! route {
//!     if (is_method("INVITE"))
//!         webhook("{\"method\":\"$rm\",\"call_id\":\"$ci\"}");
//! }
//! ```

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]

mod settings;

use settings::{ErrLog, Raw, Settings};

use opensips_rs::command::CommandFunctionParam;
use opensips_rs::param::{Integer, ModString};
use opensips_rs::{cstr_lit, opensips_log, sys, SipMessage};
use rust_common::async_dispatch::{
    verdict, AttemptResult, DispatchConfig, Event, FireAndForget, Observer, Verdict,
};
use rust_common::mi_resp::{mi_error, MiObject};
use rust_common::stat::{StatVar, StatVarOpaque};

use std::cell::OnceCell;
use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MOD: &str = "rust_http_webhook";

/// Error lines a worker keeps for logging, at most.
const ERRLOG_CAP: usize = 256;

#[repr(transparent)]
struct SyncArray<T, const N: usize>([T; N]);
unsafe impl<T, const N: usize> Sync for SyncArray<T, N> {}

// ── Parameters ───────────────────────────────────────────────────

static URL: ModString = ModString::new();
static MAX_QUEUE: Integer = Integer::with_default(1000);
static HTTP_TIMEOUT: Integer = Integer::with_default(5);
static CONTENT_TYPE: ModString = ModString::new();
static TLS_CA_FILE: ModString = ModString::new();
static HEADERS: ModString = ModString::new();
static MAX_RETRIES: Integer = Integer::with_default(0);
static RETRY_DELAY_MS: Integer = Integer::with_default(1000);
static BATCH_SIZE: Integer = Integer::with_default(1);
static BATCH_TIMEOUT_MS: Integer = Integer::with_default(100);
static METHOD_FILTER: ModString = ModString::new();
static LOG_ERRORS: Integer = Integer::with_default(0);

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
    sent,
    delivered,
    failed,
    dropped,
    retried,
    retry_exhausted,
    errors_4xx,
    errors_5xx,
    errors_timeout,
    filtered,
    queue_depth: opensips_rs::stat_flags::NO_RESET,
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

// ── State ────────────────────────────────────────────────────────

static SETTINGS: OnceLock<Settings> = OnceLock::new();

struct Worker {
    ff: Option<FireAndForget>,
    errors: Arc<ErrLog>,
}

thread_local! {
    /// The worker's dispatcher, started on its first webhook().
    static WORKER: OnceCell<Worker> = const { OnceCell::new() };
}

/// Runs on the dispatcher thread: statistics are atomic, logging is not.
fn observer(errors: Arc<ErrLog>, log_errors: bool) -> Observer {
    use stat_ptr as s;
    Arc::new(move |e: &Event| match e {
        Event::Accepted => {
            add(&s::sent, 1);
            add(&s::queue_depth, 1);
        }
        Event::Dropped => add(&s::dropped, 1),
        Event::Finished(n) => add(&s::queue_depth, -(*n as i64)),
        Event::Attempt { url, result } => {
            match result {
                AttemptResult::Status(400..=499) => add(&s::errors_4xx, 1),
                AttemptResult::Status(500..=599) => add(&s::errors_5xx, 1),
                AttemptResult::Status(_) => {}
                AttemptResult::Timeout | AttemptResult::Network(_) => add(&s::errors_timeout, 1),
            }
            if log_errors && verdict(result) != Verdict::Delivered {
                errors.push(match result {
                    AttemptResult::Status(c) => format!("POST to {url} returned {c}"),
                    AttemptResult::Timeout => format!("POST to {url} timed out"),
                    AttemptResult::Network(m) => format!("POST to {url} failed: {m}"),
                });
            }
        }
        Event::Retried { .. } => add(&s::retried, 1),
        Event::Delivered { .. } => add(&s::delivered, 1),
        Event::Failed { exhausted, .. } => {
            add(&s::failed, 1);
            if *exhausted {
                add(&s::retry_exhausted, 1);
            }
        }
    })
}

fn start_worker() -> Worker {
    let errors = Arc::new(ErrLog::new(ERRLOG_CAP));
    let Some(st) = SETTINGS.get() else {
        return Worker { ff: None, errors };
    };
    let ff = FireAndForget::start(DispatchConfig {
        urls: st.urls.clone(),
        max_queue: st.max_queue,
        timeout: Duration::from_secs(st.timeout_secs),
        content_type: st.content_type.clone(),
        headers: st.headers.clone(),
        retry: st.retry.clone(),
        batch: st.batch.clone(),
        ca_certs: st.ca_certs.clone(),
        observer: Some(observer(errors.clone(), st.log_errors)),
    });
    match ff {
        Ok(ff) => Worker { ff: Some(ff), errors },
        Err(e) => {
            opensips_log!(ERR, MOD, "cannot start the dispatcher: {}", e);
            Worker { ff: None, errors }
        }
    }
}

fn with_worker<R>(f: impl FnOnce(&Worker) -> R) -> R {
    WORKER.with(|w| {
        let w = w.get_or_init(start_worker);
        let (lines, lost) = w.errors.drain_with_lost();
        for l in lines {
            opensips_log!(WARN, MOD, "{}", l);
        }
        if lost > 0 {
            opensips_log!(WARN, MOD, "{} more delivery errors not logged", lost);
        }
        f(w)
    })
}

// ── Module lifecycle ─────────────────────────────────────────────

unsafe extern "C" fn mod_init() -> c_int {
    let raw = Raw {
        url: URL.get_value(),
        max_queue: MAX_QUEUE.get(),
        http_timeout: HTTP_TIMEOUT.get(),
        content_type: CONTENT_TYPE.get_value(),
        tls_ca_file: TLS_CA_FILE.get_value(),
        headers: HEADERS.get_value(),
        max_retries: MAX_RETRIES.get(),
        retry_delay_ms: RETRY_DELAY_MS.get(),
        batch_size: BATCH_SIZE.get(),
        batch_timeout_ms: BATCH_TIMEOUT_MS.get(),
        method_filter: METHOD_FILTER.get_value(),
        log_errors: LOG_ERRORS.get(),
    };
    let (st, warnings) = match Settings::build(&raw) {
        Ok(v) => v,
        Err(e) => {
            opensips_log!(ERR, MOD, "{}", e);
            return -1;
        }
    };
    for w in warnings {
        opensips_log!(WARN, MOD, "{}", w);
    }
    opensips_log!(INFO, MOD,
        "{} url(s), max_queue={}, http_timeout={}s, max_retries={}, batch_size={}{}{}",
        st.urls.len(), st.max_queue, st.timeout_secs, st.retry.max_retries,
        st.batch.batch_size,
        if st.ca_file.is_some() { ", tls_ca_file set" } else { "" },
        if st.filter.is_empty() { "" } else { ", method_filter set" });
    let _ = SETTINGS.set(st);
    0
}

unsafe extern "C" fn mod_destroy() {}

// ── Script functions ─────────────────────────────────────────────

unsafe fn str_arg<'a>(p: *mut c_void) -> Option<&'a str> {
    unsafe { <&str as CommandFunctionParam>::from_raw(p) }.ok()
}

macro_rules! script_fn {
    ($name:ident, |$msg:ident, $p0:ident| $body:block) => {
        unsafe extern "C" fn $name(
            $msg: *mut sys::sip_msg,
            $p0: *mut c_void, _p1: *mut c_void, _p2: *mut c_void, _p3: *mut c_void,
            _p4: *mut c_void, _p5: *mut c_void, _p6: *mut c_void, _p7: *mut c_void,
        ) -> c_int {
            #[allow(unused_unsafe)]
            opensips_rs::ffi::catch_unwind_ffi_mut(|| unsafe { $body })
        }
    };
}

// webhook(payload): 1 taken (or skipped by method_filter), -1 dropped
// (max_queue), -2 error.
script_fn!(w_webhook, |msg, p0| {
    let Some(payload) = str_arg(p0) else {
        opensips_log!(ERR, MOD, "webhook: missing payload");
        return -2;
    };
    let Some(st) = SETTINGS.get() else { return -2 };
    with_worker(|w| {
        let m = SipMessage::from_raw(msg);
        if !st.passes(m.method()) {
            add(&stat_ptr::filtered, 1);
            return 1;
        }
        match &w.ff {
            Some(ff) if ff.send(payload.to_string()) => 1,
            Some(_) => -1,
            None => -2,
        }
    })
});

fn stats_json() -> String {
    let fields: Vec<String> = stat_values().iter().map(|(n, v)| format!("\"{n}\":{v}")).collect();
    format!("{{{}}}", fields.join(","))
}

fn stats_prometheus() -> String {
    let mut out = String::new();
    for (n, v) in stat_values() {
        let kind = if n == "queue_depth" { "gauge" } else { "counter" };
        out.push_str(&format!("# TYPE opensips_webhook_{n} {kind}\nopensips_webhook_{n} {v}\n"));
    }
    out
}

script_fn!(w_webhook_stats, |msg, _p0| {
    with_worker(|_| ());
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(webhook_stats)", &stats_json()).is_ok() { 1 } else { -2 }
});

script_fn!(w_webhook_prometheus, |msg, _p0| {
    with_worker(|_| ());
    let mut m = SipMessage::from_raw(msg);
    if m.set_pv("$var(webhook_prom)", &stats_prometheus()).is_ok() { 1 } else { -2 }
});

// ── MI ───────────────────────────────────────────────────────────

unsafe extern "C" fn mi_webhook_status(_params: *const sys::mi_params_t, _h: *mut sys::mi_handler) -> *mut sys::mi_response_t {
    let Some(resp) = MiObject::new() else { return mi_error(500, "out of memory") as *mut _ };
    for (n, v) in stat_values() {
        resp.add_num(n, v as f64);
    }
    resp.into_raw() as *mut _
}

const NULL_RECIPE: sys::mi_recipe_ = sys::mi_recipe_ { cmd: None, params: [ptr::null_mut(); 20] };

static MI_CMDS: SyncArray<sys::mi_export_, 2> = SyncArray([
    sys::mi_export_ {
        name: cstr_lit!("webhook_status") as *mut _,
        help: cstr_lit!("Webhook delivery statistics of every worker") as *mut _,
        flags: 0,
        init_f: None,
        recipes: {
            let mut r = [NULL_RECIPE; 48];
            r[0].cmd = Some(mi_webhook_status);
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
const ONE_STR: [sys::cmd_param; 9] = {
    let mut p = EMPTY_PARAMS;
    p[0].flags = opensips_rs::command::CMD_PARAM_STR;
    p
};

const ANY_ROUTE: c_int = opensips_rs::route::REQ_FAIL_ONREPLY;

macro_rules! cmd {
    ($name:literal, $f:ident, $params:expr) => {
        sys::cmd_export_ { name: cstr_lit!($name), function: Some($f), params: $params, flags: ANY_ROUTE }
    };
}

static CMDS: SyncArray<sys::cmd_export_, 4> = SyncArray([
    cmd!("webhook", w_webhook, ONE_STR),
    cmd!("webhook_stats", w_webhook_stats, EMPTY_PARAMS),
    cmd!("webhook_prometheus", w_webhook_prometheus, EMPTY_PARAMS),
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
    param!("url", STR, URL),
    param!("max_queue", INT, MAX_QUEUE),
    param!("http_timeout", INT, HTTP_TIMEOUT),
    param!("content_type", STR, CONTENT_TYPE),
    param!("tls_ca_file", STR, TLS_CA_FILE),
    param!("headers", STR, HEADERS),
    param!("max_retries", INT, MAX_RETRIES),
    param!("retry_delay_ms", INT, RETRY_DELAY_MS),
    param!("batch_size", INT, BATCH_SIZE),
    param!("batch_timeout_ms", INT, BATCH_TIMEOUT_MS),
    param!("method_filter", STR, METHOD_FILTER),
    param!("log_errors", INT, LOG_ERRORS),
    sys::param_export_ { name: ptr::null(), type_: 0, param_pointer: ptr::null_mut() },
]);

static DEPS: opensips_rs::ffi::DepExportConcrete<1> = opensips_rs::ffi::DepExportConcrete {
    md: unsafe { std::mem::zeroed() },
    mpd: unsafe { std::mem::zeroed() },
};

#[no_mangle]
pub static exports: sys::module_exports = sys::module_exports {
    name: cstr_lit!("rust_http_webhook"),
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
