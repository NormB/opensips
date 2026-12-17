//! rust_credit_check — prepaid credit/balance checking with a shared cache.
//!
//! Queries an external billing API for account balance, caches results
//! for all workers with a configurable TTL. Computes max call duration from balance.
//!
//! The balance cache, the calls timed for debit and the failover state
//! live in shared memory (see `shared.rs`): every worker sees the same
//! balances, a call started in one worker is ended in another, and a
//! billing failover moves all workers to the backup at once.
//!
//! # Features
//! - **Debit on call end** (Task 45): POST debit to billing API via FireAndForget.
//! - **Configurable JSON field** (Task 46): Dot-notation paths for balance extraction.
//! - **Billing failover** (Task 47): Primary + backup billing URL with timed recovery.
//! - **Rate table** (Task 48): Per-prefix rate lookup from CSV file.
//! - **Mid-call recheck** (Task 49): `credit_recheck()` for on_timeout routes.
//! - **Cache-first async** (Task 50): `credit_check_async()` with cache warmup.
//!
//! # OpenSIPS config
//!
//! ```text
//! loadmodule "rust_credit_check.so"
//! modparam("rust_credit_check", "billing_url", "http://billing:8080/balance")
//! modparam("rust_credit_check", "cache_ttl", 300)
//! modparam("rust_credit_check", "http_timeout", 2)
//! modparam("rust_credit_check", "pool_size", 4)
//! modparam("rust_credit_check", "rate_per_min", 1)
//! modparam("rust_credit_check", "on_error", "deny")
//! modparam("rust_credit_check", "balance_field", "data.account.balance")
//! modparam("rust_credit_check", "debit_url", "http://billing:8080/debit")
//! modparam("rust_credit_check", "debit_on_end", 1)
//! modparam("rust_credit_check", "billing_url_backup", "http://billing-backup:8080/balance")
//! modparam("rust_credit_check", "failover_timeout_secs", 30)
//! modparam("rust_credit_check", "rate_file", "/etc/opensips/rates.csv")
//! modparam("rust_credit_check", "recheck_interval_secs", 60)
//! modparam("rust_credit_check", "cache_warmup_url", "http://billing:8080/all_accounts")
//!
//! route {
//!     if (is_method("INVITE") && !has_totag()) {
//!         if (!credit_check("$fU")) {
//!             sl_send_reply(402, "Insufficient Credit");
//!             exit;
//!         }
//!         xlog("L_INFO", "balance=$var(credit_balance) max_dur=$var(credit_max_duration)s\n");
//!     }
//! }
//! ```

#![allow(clippy::doc_markdown)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::use_self)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::ptr_as_ptr)]
#![allow(clippy::borrow_as_ptr)]
#![allow(clippy::ref_as_ptr)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::redundant_else)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::as_ptr_cast_mut)]
#![allow(clippy::option_if_let_else)]
#![allow(clippy::needless_lifetimes)]
#![allow(clippy::pub_underscore_fields)]
#![allow(clippy::elidable_lifetime_names)]
#![allow(clippy::single_match_else)]
#![allow(clippy::let_and_return)]
#![allow(clippy::significant_drop_tightening)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::bool_to_int_with_if)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::if_not_else)]
#![allow(clippy::missing_const_for_thread_local)]
#![allow(clippy::cast_lossless)]
#![allow(clippy::single_char_pattern)]
#![allow(clippy::redundant_guards)]
#![allow(clippy::or_fun_call)]

mod shared;

use opensips_rs::command::CommandFunctionParam;
use opensips_rs::param::{Integer, ModString};
use opensips_rs::sys;
use opensips_rs::{cstr_lit, opensips_log};
use rust_common::async_dispatch::{load_ca_file, DispatchConfig, Event, FireAndForget};
use rust_common::http::Pool;
use rust_common::event;
use rust_common::stat::{StatVar, StatVarOpaque};
use shared::{debit_payload, query_url, Shared, Target};

use std::cell::RefCell;
use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::OnceLock;

// ── Module parameters ────────────────────────────────────────────

/// Enable event publishing (0=off, 1=on, default 0).
static PUBLISH_EVENTS: Integer = Integer::with_default(0);

/// Billing API endpoint (required). GET {url}?account={account}
static BILLING_URL: ModString = ModString::new();

/// Cache TTL in seconds (default 300).
static CACHE_TTL: Integer = Integer::with_default(300);

/// HTTP request timeout in seconds (default 2).
static HTTP_TIMEOUT: Integer = Integer::with_default(2);

/// HTTP connection pool size per worker (default 4).
static POOL_SIZE: Integer = Integer::with_default(4);

/// Cost units per minute for max duration calculation (default 1).
static RATE_PER_MIN: Integer = Integer::with_default(1);

/// Behavior on billing API error: "deny" (default) or "allow".
static ON_ERROR: ModString = ModString::new();

/// Optional TLS CA file path for billing API.
static TLS_CA_FILE: ModString = ModString::new();

// ── Task 45: Debit parameters ────────────────────────────────────

/// URL for debit POST. If not set, no debit is sent.
static DEBIT_URL: ModString = ModString::new();

/// Enable/disable debit on call end (default 0 = disabled).
static DEBIT_ON_END: Integer = Integer::with_default(0);

// ── Task 46: Configurable JSON response parsing ──────────────────

/// JSON field path for balance extraction (default "balance").
/// Supports dot notation: "data.account.balance".
static BALANCE_FIELD: ModString = ModString::new();

// ── Task 47: Billing failover parameters ─────────────────────────

/// Backup billing URL (optional).
static BILLING_URL_BACKUP: ModString = ModString::new();

/// Seconds to use backup before retrying primary (default 30).
static FAILOVER_TIMEOUT_SECS: Integer = Integer::with_default(30);

// ── Task 48: Rate table per prefix ───────────────────────────────

/// Path to CSV rate file: prefix,rate_per_min (optional).
static RATE_FILE: ModString = ModString::new();

// ── Task 49: Mid-call recheck ────────────────────────────────────

/// Re-check interval in seconds (default 0 = disabled).
static RECHECK_INTERVAL_SECS: Integer = Integer::with_default(0);

// ── Task 50: Cache warmup ────────────────────────────────────────

/// URL to pre-load cache at startup. Returns JSON array of
/// [{"account":"alice","balance":42.5}, ...].
static CACHE_WARMUP_URL: ModString = ModString::new();

/// Accounts the shared balance cache holds.
static CACHE_SIZE: Integer = Integer::with_default(4096);

/// Calls that can be timed for debit at once.
static MAX_CALLS: Integer = Integer::with_default(4096);

// ── Pure logic (testable without FFI) ────────────────────────────

/// Compute max call duration in seconds from balance and rate.
/// rate_per_min: cost units consumed per minute of call.
/// Returns seconds (integer).
fn compute_max_duration(balance: f64, rate_per_min: f64) -> i32 {
    if rate_per_min <= 0.0 || balance <= 0.0 {
        return 0;
    }
    // gui_dCquvqE1csI3: clamp f64 result to i32 range before cast
    let secs = ((balance / rate_per_min) * 60.0).clamp(0.0, i32::MAX as f64);
    secs as i32
}

/// Compute debit cost from duration and rate.
fn compute_debit_cost(duration_secs: i32, rate_per_min: f64) -> f64 {
    if rate_per_min <= 0.0 || duration_secs <= 0 {
        return 0.0;
    }
    (duration_secs as f64) * rate_per_min / 60.0
}

/// Parse a JSON billing response body using a configurable field path.
/// field_path is dot-separated, e.g. "balance" or "data.account.balance".
fn parse_balance_with_path(body: &str, field_path: &str) -> Option<f64> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    extract_nested_field(&v, field_path)
}

/// Extract a numeric value from a serde_json::Value using dot-notation path.
fn extract_nested_field(value: &serde_json::Value, path: &str) -> Option<f64> {
    let mut current = value;
    for segment in path.split('.') {
        let segment = segment.trim();
        if segment.is_empty() {
            return None;
        }
        current = current.get(segment)?;
    }
    current.as_f64()
}

/// Legacy: parse balance from {"balance": N} (backward compat).
#[allow(dead_code)]
fn parse_balance_response(body: &str) -> Option<f64> {
    parse_balance_with_path(body, "balance")
}

/// Decide the return value when the billing API is unreachable.
/// Returns true (allow) or false (deny).
fn on_error_allows(on_error: &str) -> bool {
    on_error.eq_ignore_ascii_case("allow")
}

// ── Task 48: Rate table ──────────────────────────────────────────

/// A sorted rate table: Vec<(prefix, rate_per_min)>, sorted by prefix length desc.
struct RateTable {
    entries: Vec<(String, f64)>,
    default_rate: f64,
}

impl RateTable {
    /// Parse a CSV string into a rate table.
    /// Format: one "prefix,rate" per line. Lines starting with '#' are comments.
    fn from_csv(csv: &str, default_rate: f64) -> Self {
        let mut entries: Vec<(String, f64)> = Vec::new();
        for line in csv.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.splitn(2, ',').collect();
            if parts.len() == 2 {
                let prefix = parts[0].trim().to_string();
                if let Ok(rate) = parts[1].trim().parse::<f64>() {
                    if !prefix.is_empty() && rate > 0.0 {
                        entries.push((prefix, rate));
                    }
                }
            }
        }
        // Sort by prefix length descending (longest match first)
        entries.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
        RateTable { entries, default_rate }
    }

    /// Find the rate for a destination number using longest prefix match.
    /// Returns (matched_prefix_or_empty, rate).
    fn lookup(&self, destination: &str) -> (&str, f64) {
        for (prefix, rate) in &self.entries {
            if destination.starts_with(prefix.as_str()) {
                return (prefix, *rate);
            }
        }
        ("", self.default_rate)
    }
}

// ── Task 50: Cache warmup parsing ────────────────────────────────

/// Parse cache warmup response. Expected JSON array:
/// [{"account":"alice","balance":42.5}, ...]
/// Uses the configurable balance_field for each entry.
fn parse_warmup_response(body: &str, balance_field: &str) -> Vec<(String, f64)> {
    let mut result = Vec::new();
    if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(body) {
        for item in &arr {
            if let Some(account) = item.get("account").and_then(|a| a.as_str()) {
                if let Some(balance) = extract_nested_field(item, balance_field) {
                    result.push((account.to_string(), balance));
                }
            }
        }
    }
    result
}

// ── Shared and per-worker state ──────────────────────────────────

/// Balance cache, timed calls and failover flag: shared by all processes.
static SHARED: OnceLock<Shared> = OnceLock::new();
/// The rate table: read-only after `mod_init`, so every worker's copy agrees.
static RATES: OnceLock<RateTable> = OnceLock::new();
/// The certificates of `tls_ca_file`, read (and checked) in `mod_init`.
static CA_CERTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();

/// What each worker keeps for itself: its HTTP client and debit sender.
struct Worker {
    pool: Pool,
    debits: Option<FireAndForget>,
}

thread_local! {
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn shm_region(bytes: usize) -> Option<*mut u8> {
    let p = unsafe { opensips_rs_shm_malloc(bytes as std::ffi::c_ulong) };
    (!p.is_null()).then_some(p.cast())
}

extern "C" {
    fn opensips_rs_shm_malloc(size: std::ffi::c_ulong) -> *mut c_void;
}

// ── Statistics (OpenSIPS statistics: one value for all processes) ─

macro_rules! stats {
    ($($name:ident),* $(,)?) => {
        #[allow(non_upper_case_globals)]
        mod stat_ptr {
            use super::*;
            $(pub static $name: AtomicPtr<StatVarOpaque> = AtomicPtr::new(ptr::null_mut());)*
        }
        const STAT_NAMES: &[(&str, &AtomicPtr<StatVarOpaque>)] = &[$((stringify!($name), &stat_ptr::$name)),*];
        static MOD_STATS: SyncArray<sys::stat_export_, { STAT_NAMES.len() + 1 }> = SyncArray([
            $(sys::stat_export_ {
                name: concat!(stringify!($name), "\0").as_ptr() as *mut _,
                flags: 0,
                stat_pointer: &stat_ptr::$name as *const _ as *mut _,
            },)*
            sys::stat_export_ { name: ptr::null_mut(), flags: 0, stat_pointer: ptr::null_mut() },
        ]);
    };
}

stats!(checked, allowed, denied, errors, cache_hits, cache_misses,
       debits_sent, debits_dropped, debits_failed, failovers, rechecks);

fn inc(s: &AtomicPtr<StatVarOpaque>) {
    if let Some(v) = StatVar::from_raw(s.load(Ordering::Relaxed)) {
        v.inc();
    }
}

fn stat_values() -> Vec<(&'static str, u64)> {
    STAT_NAMES
        .iter()
        .map(|(n, p)| (*n, StatVar::from_raw(p.load(Ordering::Relaxed)).map_or(0, |v| v.get())))
        .collect()
}

// ── Billing queries ──────────────────────────────────────────────

fn failed(r: &Result<(u16, String), String>) -> bool {
    match r {
        Ok((status, _)) => *status == 0 || *status >= 500,
        Err(_) => true,
    }
}

/// GET the balance, from the backup while the module is failed over.
/// A primary that cannot be reached or answers 5xx moves every worker to
/// the backup for `failover_timeout_secs`.
fn billing_get(pool: &Pool, shared: &Shared, account: &str) -> Result<(u16, String), String> {
    let primary = unsafe { BILLING_URL.get_value() }.ok_or("no billing_url")?;
    let backup = unsafe { BILLING_URL_BACKUP.get_value() }.filter(|u| !u.is_empty());
    let now = now_secs();
    let timeout = i64::from(FAILOVER_TIMEOUT_SECS.get().max(0));

    if let (Some(b), Target::Backup) = (backup, shared.target(now, timeout)) {
        return pool.get_url(&query_url(b, account));
    }
    let r = pool.get_url(&query_url(primary, account));
    match backup {
        Some(b) if failed(&r) => {
            if shared.fail_over(now) {
                inc(&stat_ptr::failovers);
                let why = match &r {
                    Ok((s, _)) => format!("status {s}"),
                    Err(e) => e.clone(),
                };
                opensips_log!(WARN, MOD, "primary billing failed ({why}), using the backup for {timeout}s");
            }
            pool.get_url(&query_url(b, account))
        }
        _ => r,
    }
}

/// The balance of `account`: from the shared cache unless `fresh`, else
/// from the billing API. `Err` carries the script return code.
fn query_balance(account: &str, fresh: bool) -> Result<f64, i32> {
    let on_error = || if on_error_allows(unsafe { ON_ERROR.get_value() }.unwrap_or("deny")) { 1 } else { -2 };
    let shared = SHARED.get().ok_or(-2)?;
    if !fresh {
        if let Some(b) = shared.cache_get(account.as_bytes(), now_secs()) {
            inc(&stat_ptr::cache_hits);
            return Ok(b);
        }
    }
    inc(&stat_ptr::cache_misses);

    let r = WORKER.with(|w| match w.borrow().as_ref() {
        Some(w) => billing_get(&w.pool, shared, account),
        None => Err("worker not initialized".into()),
    });
    let field = get_balance_field();
    match r {
        Ok((200, body)) => match parse_balance_with_path(&body, &field) {
            Some(b) => {
                if let Err(e) = shared.cache_put(account.as_bytes(), b, now_secs()) {
                    opensips_log!(DBG, MOD, "balance of {account:?} not cached: {e}");
                }
                Ok(b)
            }
            None => {
                opensips_log!(ERR, MOD, "no number at '{field}' in the billing reply: {}",
                    body.chars().take(200).collect::<String>());
                inc(&stat_ptr::errors);
                Err(on_error())
            }
        },
        Ok((status, body)) => {
            opensips_log!(ERR, MOD, "billing API returned {status}: {}",
                body.chars().take(200).collect::<String>());
            inc(&stat_ptr::errors);
            Err(on_error())
        }
        Err(e) => {
            opensips_log!(ERR, MOD, "billing API error for {account:?}: {e}");
            inc(&stat_ptr::errors);
            Err(on_error())
        }
    }
}

fn get_balance_field() -> String {
    unsafe { BALANCE_FIELD.get_value() }
        .filter(|f| !f.is_empty())
        .unwrap_or("balance")
        .to_string()
}

// ── Module lifecycle ─────────────────────────────────────────────

const MOD: &str = "rust_credit_check";

unsafe extern "C" fn mod_init() -> c_int {
    let Some(url) = (unsafe { BILLING_URL.get_value() }).filter(|u| !u.is_empty()) else {
        opensips_log!(ERR, MOD, "modparam billing_url is required but not set");
        return -1;
    };
    let on_err = unsafe { ON_ERROR.get_value() }.unwrap_or("deny");
    if !on_err.eq_ignore_ascii_case("deny") && !on_err.eq_ignore_ascii_case("allow") {
        opensips_log!(WARN, MOD, "on_error='{on_err}' is not 'deny' or 'allow', using 'deny'");
    }
    if RATE_PER_MIN.get() <= 0 {
        opensips_log!(WARN, MOD, "rate_per_min must be positive: max durations will be 0");
    }
    let ca = match (unsafe { TLS_CA_FILE.get_value() }).filter(|f| !f.is_empty()) {
        Some(f) => match load_ca_file(f) {
            Ok(c) => c,
            Err(e) => {
                opensips_log!(ERR, MOD, "tls_ca_file: {e}");
                return -1;
            }
        },
        None => Vec::new(),
    };
    let _ = CA_CERTS.set(ca);

    let (cache_cap, calls_cap) = (CACHE_SIZE.get(), MAX_CALLS.get());
    if cache_cap <= 0 || calls_cap <= 0 {
        opensips_log!(ERR, MOD, "cache_size and max_calls must be positive");
        return -1;
    }
    let (cache_cap, calls_cap) = (cache_cap as usize, calls_cap as usize);
    let sizes = Shared::region_bytes(cache_cap, calls_cap);
    let (Some(a), Some(b), Some(c)) = (shm_region(sizes[0]), shm_region(sizes[1]), shm_region(sizes[2])) else {
        opensips_log!(ERR, MOD, "out of shared memory");
        return -1;
    };
    let ttl = i64::from(CACHE_TTL.get().max(0));
    let _ = SHARED.set(unsafe { Shared::init_in([a, b, c], cache_cap, calls_cap, ttl) });

    if let Some(rf) = (unsafe { RATE_FILE.get_value() }).filter(|f| !f.is_empty()) {
        match std::fs::read_to_string(rf) {
            Ok(csv) => {
                let t = RateTable::from_csv(&csv, f64::from(RATE_PER_MIN.get().max(1)));
                opensips_log!(INFO, MOD, "loaded {} rates from {rf}", t.entries.len());
                let _ = RATES.set(t);
            }
            Err(e) => {
                opensips_log!(ERR, MOD, "cannot read rate_file {rf}: {e}");
                return -1;
            }
        }
    }

    if PUBLISH_EVENTS.get() != 0 {
        event::set_enabled(true);
    }
    opensips_log!(INFO, MOD, "initialized: billing_url={url} cache_ttl={ttl}s cache_size={cache_cap} max_calls={calls_cap}");
    0
}

unsafe extern "C" fn mod_child_init(rank: c_int) -> c_int {
    // SIP workers, and PROC_MODULE (-2) for script routes run by timers
    if rank < 1 && rank != -2 {
        return 0;
    }
    let pool = Pool::new();
    pool.init(HTTP_TIMEOUT.get().clamp(1, 60), POOL_SIZE.get(), unsafe { TLS_CA_FILE.get_value() });

    let debits = unsafe { DEBIT_URL.get_value() }.filter(|u| !u.is_empty()).and_then(|u| {
        let cfg = DispatchConfig {
            urls: vec![u.to_string()],
            max_queue: 256,
            timeout: std::time::Duration::from_secs(HTTP_TIMEOUT.get().max(2) as u64),
            content_type: "application/json".to_string(),
            headers: Vec::new(),
            // a debit that timed out may have been booked: never resend
            retry: Default::default(),
            batch: Default::default(),
            ca_certs: CA_CERTS.get().cloned().unwrap_or_default(),
            // runs on the sender's thread: statistics only (atomic), no logging
            observer: Some(std::sync::Arc::new(|e: &Event| {
                if let Event::Failed { .. } = e {
                    inc(&stat_ptr::debits_failed);
                }
            })),
        };
        match FireAndForget::start(cfg) {
            Ok(d) => Some(d),
            Err(e) => {
                opensips_log!(ERR, MOD, "cannot start the debit sender: {e}");
                None
            }
        }
    });

    // the cache is shared: one worker warms it up for all
    if rank == 1 {
        if let (Some(url), Some(shared)) = (unsafe { CACHE_WARMUP_URL.get_value() }.filter(|u| !u.is_empty()), SHARED.get()) {
            match pool.get_url(url) {
                Ok((200, body)) => {
                    let accounts = parse_warmup_response(&body, &get_balance_field());
                    let now = now_secs();
                    let loaded = accounts.iter().filter(|(a, b)| shared.cache_put(a.as_bytes(), *b, now).is_ok()).count();
                    opensips_log!(INFO, MOD, "cache warmup: {loaded} of {} accounts", accounts.len());
                }
                Ok((status, _)) => opensips_log!(WARN, MOD, "cache warmup URL returned {status}"),
                Err(e) => opensips_log!(WARN, MOD, "cache warmup failed: {e}"),
            }
        }
    }

    WORKER.with(|w| *w.borrow_mut() = Some(Worker { pool, debits }));
    0
}

unsafe extern "C" fn mod_destroy() {}

// ── Script functions ─────────────────────────────────────────────

unsafe fn str_arg<'a>(p: *mut c_void, func: &str) -> Option<&'a str> {
    let r = unsafe { <&str as CommandFunctionParam>::from_raw(p) }.ok();
    if r.is_none() {
        opensips_log!(ERR, MOD, "{func}: missing or invalid parameter");
    }
    r
}

/// Set `$var(credit_balance)` and `$var(credit_max_duration)`, and the
/// rate when one was looked up.
fn set_result(msg: *mut sys::sip_msg, balance: f64, rate: f64, show_rate: bool) {
    let mut m = unsafe { opensips_rs::SipMessage::from_raw(msg) };
    let (shown, max_dur) = if balance > 0.0 { (balance, compute_max_duration(balance, rate)) } else { (0.0, 0) };
    let _ = m.set_pv("$var(credit_balance)", &format!("{shown:.2}"));
    let _ = m.set_pv_int("$var(credit_max_duration)", max_dur);
    if show_rate {
        let _ = m.set_pv("$var(credit_rate)", &format!("{rate:.4}"));
    }
}

/// Time the call of this INVITE for its debit at `credit_end()`.
fn start_timing(msg: *mut sys::sip_msg, account: &str, rate: f64) {
    if DEBIT_ON_END.get() == 0 {
        return;
    }
    let Some(shared) = SHARED.get() else { return };
    let m = unsafe { opensips_rs::SipMessage::from_raw(msg) };
    let Some(call_id) = m.header("Call-ID") else {
        opensips_log!(WARN, MOD, "no Call-ID: call of {account:?} not timed");
        return;
    };
    if let Err(e) = shared.call_start(call_id.trim().as_bytes(), account.as_bytes(), rate, now_secs()) {
        opensips_log!(ERR, MOD, "call of {account:?} not timed: {e:?} (raise max_calls?)");
    }
}

/// The common body of the checks: `Ok(1)` with credit, `-1` without.
fn check(msg: *mut sys::sip_msg, account: &str, rate: f64, show_rate: bool, fresh: bool, start: bool) -> c_int {
    let balance = match query_balance(account, fresh) {
        Ok(b) => b,
        Err(code) => {
            // on_error=allow lets the call through: it is still billed
            if code == 1 && start {
                start_timing(msg, account, rate);
            }
            return code;
        }
    };
    set_result(msg, balance, rate, show_rate);
    if balance > 0.0 {
        if !fresh {
            inc(&stat_ptr::allowed);
        }
        if start {
            start_timing(msg, account, rate);
        }
        1
    } else {
        if !fresh {
            inc(&stat_ptr::denied);
        }
        if event::is_enabled() {
            let payload = event::format_payload(&[("account", &event::json_str(account))]);
            opensips_log!(NOTICE, MOD, "EVENT E_CREDIT_DENIED {payload}");
        }
        -1
    }
}

fn default_rate() -> f64 {
    f64::from(RATE_PER_MIN.get())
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

script_fn!(w_rust_credit_check, |msg, p0, _p1| {
    let Some(account) = str_arg(p0, "credit_check") else { return -2 };
    inc(&stat_ptr::checked);
    check(msg, account, default_rate(), false, false, true)
});

// credit_check_async(): the shared cache answers at once; on a miss the
// balance is fetched in this worker, like credit_check()
script_fn!(w_rust_credit_check_async, |msg, p0, _p1| {
    let Some(account) = str_arg(p0, "credit_check_async") else { return -2 };
    inc(&stat_ptr::checked);
    check(msg, account, default_rate(), false, false, true)
});

script_fn!(w_rust_credit_check_dest, |msg, p0, p1| {
    let Some(account) = str_arg(p0, "credit_check_dest") else { return -2 };
    let Some(dest) = str_arg(p1, "credit_check_dest") else { return -2 };
    inc(&stat_ptr::checked);
    let rate = RATES.get().map_or(default_rate(), |t| t.lookup(dest).1);
    check(msg, account, rate, true, false, true)
});

script_fn!(w_rust_credit_recheck, |msg, p0, _p1| {
    let Some(account) = str_arg(p0, "credit_recheck") else { return -2 };
    inc(&stat_ptr::rechecks);
    check(msg, account, default_rate(), false, true, false)
});

/// Queue a debit and forget the cached balance, which it changes.
fn send_debit(account: &str, duration: i64, rate: f64) -> c_int {
    let cost = compute_debit_cost(duration.min(i64::from(i32::MAX)) as i32, rate);
    let payload = debit_payload(account, duration, cost);
    let sent = WORKER.with(|w| w.borrow().as_ref().and_then(|w| w.debits.as_ref()).map(|d| d.send(payload)));
    match sent {
        None => {
            opensips_log!(ERR, MOD, "debit for {account:?} not sent: debit_url is not set");
            -2
        }
        Some(false) => {
            inc(&stat_ptr::debits_dropped);
            opensips_log!(ERR, MOD, "debit queue full, debit for {account:?} dropped");
            -2
        }
        Some(true) => {
            inc(&stat_ptr::debits_sent);
            if let Some(s) = SHARED.get() {
                s.cache_clear(account.as_bytes());
            }
            if event::is_enabled() {
                let payload = event::format_payload(&[
                    ("account", &event::json_str(account)),
                    ("amount", &format!("{cost:.2}")),
                ]);
                opensips_log!(NOTICE, MOD, "EVENT E_CREDIT_DEBIT {payload}");
            }
            1
        }
    }
}

script_fn!(w_rust_credit_debit, |_msg, p0, p1| {
    let Some(account) = str_arg(p0, "credit_debit") else { return -2 };
    let Ok(duration) = <i32 as CommandFunctionParam>::from_raw(p1) else {
        opensips_log!(ERR, MOD, "credit_debit: missing duration");
        return -2;
    };
    send_debit(account, i64::from(duration.max(0)), default_rate())
});

// credit_end(account): the call is found by the Call-ID of the request
// (the BYE), so it works whichever worker started it and whoever hangs
// up; the debit goes to the account the call was checked for.
script_fn!(w_rust_credit_end, |msg, p0, _p1| {
    let Some(account) = str_arg(p0, "credit_end") else { return -2 };
    let Some(shared) = SHARED.get() else { return -2 };
    let m = opensips_rs::SipMessage::from_raw(msg);
    let Some(call_id) = m.header("Call-ID") else { return -1 };
    let Some(ended) = shared.call_end(call_id.trim().as_bytes(), now_secs()) else {
        opensips_log!(DBG, MOD, "credit_end: call {call_id:?} is not being timed");
        return -1;
    };
    let owner = String::from_utf8_lossy(&ended.account);
    if owner != account {
        opensips_log!(DBG, MOD, "credit_end({account:?}): debiting {owner:?}, who the call was checked for");
    }
    send_debit(&owner, ended.duration, ended.rate)
});

/// The Call-ID of this message (request or reply), trimmed.
fn call_id_of(msg: *mut sys::sip_msg) -> Option<String> {
    let m = unsafe { opensips_rs::SipMessage::from_raw(msg) };
    m.header("Call-ID").map(|c| c.trim().to_string()).filter(|c| !c.is_empty())
}

// credit_answer(): the INVITE of this Call-ID was answered; it is billed
// from now. For an onreply_route, on a 2xx.
script_fn!(w_rust_credit_answer, |msg, _p0, _p1| {
    let (Some(shared), Some(cid)) = (SHARED.get(), call_id_of(msg)) else { return -1 };
    if shared.call_answer(cid.as_bytes(), now_secs()) { 1 } else { -1 }
});

// credit_drop(): forget the call of this Call-ID without a debit (it was
// not answered). For a failure_route, or a CANCEL.
script_fn!(w_rust_credit_drop, |msg, _p0, _p1| {
    let (Some(shared), Some(cid)) = (SHARED.get(), call_id_of(msg)) else { return -1 };
    if shared.call_drop(cid.as_bytes()) { 1 } else { -1 }
});

script_fn!(w_rust_credit_clear, |_msg, p0, _p1| {
    let Some(account) = str_arg(p0, "credit_clear") else { return -2 };
    match SHARED.get() {
        Some(s) => {
            s.cache_clear(account.as_bytes());
            1
        }
        None => -2,
    }
});

fn stats_json() -> String {
    let mut o = serde_json::Map::new();
    for (n, v) in stat_values() {
        o.insert(n.into(), v.into());
    }
    if let Some(s) = SHARED.get() {
        o.insert("cached_accounts".into(), s.cache_len().into());
        o.insert("timed_calls".into(), s.active_calls().into());
    }
    serde_json::Value::Object(o).to_string()
}

fn stats_prometheus() -> String {
    let mut out = String::new();
    for (n, v) in stat_values() {
        out.push_str(&format!("# TYPE opensips_credit_{n} counter\nopensips_credit_{n} {v}\n"));
    }
    if let Some(s) = SHARED.get() {
        out.push_str(&format!(
            "# TYPE opensips_credit_cached_accounts gauge\nopensips_credit_cached_accounts {}\n\
             # TYPE opensips_credit_timed_calls gauge\nopensips_credit_timed_calls {}\n",
            s.cache_len(), s.active_calls()
        ));
    }
    out
}

script_fn!(w_rust_credit_stats, |msg, _p0, _p1| {
    let mut m = opensips_rs::SipMessage::from_raw(msg);
    if m.set_pv("$var(credit_stats)", &stats_json()).is_ok() { 1 } else { -2 }
});

script_fn!(w_rust_credit_prometheus, |msg, _p0, _p1| {
    let mut m = opensips_rs::SipMessage::from_raw(msg);
    if m.set_pv("$var(credit_prom)", &stats_prometheus()).is_ok() { 1 } else { -2 }
});

// ── Static arrays for module registration ────────────────────────

const EMPTY_PARAMS: [sys::cmd_param; 9] = unsafe { std::mem::zeroed() };

const ONE_STR_PARAM: [sys::cmd_param; 9] = {
    let mut arr: [sys::cmd_param; 9] = unsafe { std::mem::zeroed() };
    arr[0].flags = opensips_rs::command::CMD_PARAM_STR;
    arr
};

const TWO_STR_PARAM: [sys::cmd_param; 9] = {
    let mut arr: [sys::cmd_param; 9] = unsafe { std::mem::zeroed() };
    arr[0].flags = opensips_rs::command::CMD_PARAM_STR;
    arr[1].flags = opensips_rs::command::CMD_PARAM_STR;
    arr
};

const STR_INT_PARAM: [sys::cmd_param; 9] = {
    let mut arr: [sys::cmd_param; 9] = unsafe { std::mem::zeroed() };
    arr[0].flags = opensips_rs::command::CMD_PARAM_STR;
    arr[1].flags = 4; // CMD_PARAM_INT
    arr
};

#[repr(transparent)]
struct SyncArray<T, const N: usize>([T; N]);
unsafe impl<T, const N: usize> Sync for SyncArray<T, N> {}

static CMDS: SyncArray<sys::cmd_export_, 13> = SyncArray([
    sys::cmd_export_ {
        name: cstr_lit!("credit_answer"),
        function: Some(w_rust_credit_answer),
        params: EMPTY_PARAMS,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_drop"),
        function: Some(w_rust_credit_drop),
        params: EMPTY_PARAMS,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_check"),
        function: Some(w_rust_credit_check),
        params: ONE_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_check_dest"),
        function: Some(w_rust_credit_check_dest),
        params: TWO_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_check_async"),
        function: Some(w_rust_credit_check_async),
        params: ONE_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_debit"),
        function: Some(w_rust_credit_debit),
        params: STR_INT_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_end"),
        function: Some(w_rust_credit_end),
        params: ONE_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_recheck"),
        function: Some(w_rust_credit_recheck),
        params: ONE_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_clear"),
        function: Some(w_rust_credit_clear),
        params: ONE_STR_PARAM,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_stats"),
        function: Some(w_rust_credit_stats),
        params: EMPTY_PARAMS,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    sys::cmd_export_ {
        name: cstr_lit!("credit_prometheus"),
        function: Some(w_rust_credit_prometheus),
        params: EMPTY_PARAMS,
        flags: opensips_rs::route::REQ_FAIL_ONREPLY,
    },
    // Null terminator
    sys::cmd_export_ {
        name: ptr::null(),
        function: None,
        params: EMPTY_PARAMS,
        flags: 0,
    },
    // Extra null for safety (ACMDS sentinel)
    sys::cmd_export_ {
        name: ptr::null(),
        function: None,
        params: EMPTY_PARAMS,
        flags: 0,
    },
]);

static ACMDS: SyncArray<sys::acmd_export_, 1> = SyncArray([
    sys::acmd_export_ {
        name: ptr::null(),
        function: None,
        params: EMPTY_PARAMS,
    },
]);

static PARAMS: SyncArray<sys::param_export_, 19> = SyncArray([
    sys::param_export_ {
        name: cstr_lit!("cache_size"),
        type_: opensips_rs::param_type::INT,
        param_pointer: CACHE_SIZE.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("max_calls"),
        type_: opensips_rs::param_type::INT,
        param_pointer: MAX_CALLS.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("billing_url"),
        type_: opensips_rs::param_type::STR,
        param_pointer: BILLING_URL.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("cache_ttl"),
        type_: opensips_rs::param_type::INT,
        param_pointer: CACHE_TTL.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("http_timeout"),
        type_: opensips_rs::param_type::INT,
        param_pointer: HTTP_TIMEOUT.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("pool_size"),
        type_: opensips_rs::param_type::INT,
        param_pointer: POOL_SIZE.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("rate_per_min"),
        type_: opensips_rs::param_type::INT,
        param_pointer: RATE_PER_MIN.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("on_error"),
        type_: opensips_rs::param_type::STR,
        param_pointer: ON_ERROR.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("tls_ca_file"),
        type_: opensips_rs::param_type::STR,
        param_pointer: TLS_CA_FILE.as_ptr(),
    },
    // Task 45
    sys::param_export_ {
        name: cstr_lit!("debit_url"),
        type_: opensips_rs::param_type::STR,
        param_pointer: DEBIT_URL.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("debit_on_end"),
        type_: opensips_rs::param_type::INT,
        param_pointer: DEBIT_ON_END.as_ptr(),
    },
    // Task 46
    sys::param_export_ {
        name: cstr_lit!("balance_field"),
        type_: opensips_rs::param_type::STR,
        param_pointer: BALANCE_FIELD.as_ptr(),
    },
    // Task 47
    sys::param_export_ {
        name: cstr_lit!("billing_url_backup"),
        type_: opensips_rs::param_type::STR,
        param_pointer: BILLING_URL_BACKUP.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("failover_timeout_secs"),
        type_: opensips_rs::param_type::INT,
        param_pointer: FAILOVER_TIMEOUT_SECS.as_ptr(),
    },
    // Task 48
    sys::param_export_ {
        name: cstr_lit!("rate_file"),
        type_: opensips_rs::param_type::STR,
        param_pointer: RATE_FILE.as_ptr(),
    },
    // Task 49
    sys::param_export_ {
        name: cstr_lit!("recheck_interval_secs"),
        type_: opensips_rs::param_type::INT,
        param_pointer: RECHECK_INTERVAL_SECS.as_ptr(),
    },
    // Task 50
    sys::param_export_ {
        name: cstr_lit!("cache_warmup_url"),
        type_: opensips_rs::param_type::STR,
        param_pointer: CACHE_WARMUP_URL.as_ptr(),
    },
    sys::param_export_ {
        name: cstr_lit!("publish_events"),
        type_: opensips_rs::param_type::INT,
        param_pointer: PUBLISH_EVENTS.as_ptr(),
    },
    // Null terminator
    sys::param_export_ {
        name: ptr::null(),
        type_: 0,
        param_pointer: ptr::null_mut(),
    },
]);

static DEPS: opensips_rs::ffi::DepExportConcrete<1> = opensips_rs::ffi::DepExportConcrete {
    md: unsafe { std::mem::zeroed() },
    mpd: unsafe { std::mem::zeroed() },
};

/// The module_exports struct that OpenSIPS loads via dlsym("exports").
#[no_mangle]
pub static exports: sys::module_exports = sys::module_exports {
    name: cstr_lit!("rust_credit_check"),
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
    mi_cmds: ptr::null(),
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

// ── Unit tests ───────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── CreditCache tests ────────────────────────────────────────


    // ── compute_max_duration tests ───────────────────────────────

    #[test]
    fn test_compute_max_duration() {
        assert_eq!(compute_max_duration(42.50, 1.0), 2550);
    }

    #[test]
    fn test_compute_max_duration_zero() {
        assert_eq!(compute_max_duration(0.0, 1.0), 0);
    }

    #[test]
    fn test_compute_max_duration_negative_balance() {
        assert_eq!(compute_max_duration(-5.0, 1.0), 0);
    }

    #[test]
    fn test_compute_max_duration_zero_rate() {
        assert_eq!(compute_max_duration(42.50, 0.0), 0);
    }

    #[test]
    fn test_compute_max_duration_high_rate() {
        assert_eq!(compute_max_duration(10.0, 2.0), 300);
    }

    // ── Task 45: Debit tests ─────────────────────────────────────

    #[test]
    fn test_compute_debit_cost() {
        // 180 seconds at 1.0/min = 180/60 * 1.0 = 3.0
        assert!((compute_debit_cost(180, 1.0) - 3.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_compute_debit_cost_zero_duration() {
        assert!((compute_debit_cost(0, 1.0) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_compute_debit_cost_zero_rate() {
        assert!((compute_debit_cost(180, 0.0) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_compute_debit_cost_negative_duration() {
        assert!((compute_debit_cost(-10, 1.0) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_compute_debit_cost_high_rate() {
        // 120 seconds at 2.5/min = 120/60 * 2.5 = 5.0
        assert!((compute_debit_cost(120, 2.5) - 5.0).abs() < f64::EPSILON);
    }


    // ── Task 46: Configurable JSON field path tests ──────────────

    #[test]
    fn test_parse_balance_simple() {
        assert_eq!(parse_balance_with_path(r#"{"balance": 42.50}"#, "balance"), Some(42.50));
    }

    #[test]
    fn test_parse_balance_nested() {
        let body = r#"{"data":{"account":{"balance":42.5}}}"#;
        assert_eq!(parse_balance_with_path(body, "data.account.balance"), Some(42.5));
    }

    #[test]
    fn test_parse_balance_nested_deep() {
        let body = r#"{"a":{"b":{"c":{"d":99.9}}}}"#;
        assert_eq!(parse_balance_with_path(body, "a.b.c.d"), Some(99.9));
    }

    #[test]
    fn test_parse_balance_missing_field() {
        let body = r#"{"data":{"account":{"credits":42.5}}}"#;
        assert_eq!(parse_balance_with_path(body, "data.account.balance"), None);
    }

    #[test]
    fn test_parse_balance_missing_intermediate() {
        let body = r#"{"data":{"other":42.5}}"#;
        assert_eq!(parse_balance_with_path(body, "data.account.balance"), None);
    }

    #[test]
    fn test_parse_balance_non_numeric() {
        let body = r#"{"balance":"not_a_number"}"#;
        assert_eq!(parse_balance_with_path(body, "balance"), None);
    }

    #[test]
    fn test_parse_balance_integer() {
        assert_eq!(parse_balance_with_path(r#"{"balance": 100}"#, "balance"), Some(100.0));
    }

    #[test]
    fn test_parse_balance_empty_path() {
        let body = r#"{"balance": 42.50}"#;
        assert_eq!(parse_balance_with_path(body, ""), None);
    }

    #[test]
    fn test_parse_balance_invalid_json() {
        assert_eq!(parse_balance_with_path("not json", "balance"), None);
    }

    #[test]
    fn test_extract_nested_field_single() {
        let v: serde_json::Value = serde_json::from_str(r#"{"x": 5.5}"#).unwrap();
        assert_eq!(extract_nested_field(&v, "x"), Some(5.5));
    }

    #[test]
    fn test_extract_nested_field_two_levels() {
        let v: serde_json::Value = serde_json::from_str(r#"{"a":{"b": 7.7}}"#).unwrap();
        assert_eq!(extract_nested_field(&v, "a.b"), Some(7.7));
    }

    #[test]
    fn test_parse_balance_backward_compat() {
        // Legacy function still works
        assert_eq!(parse_balance_response(r#"{"balance": 42.50}"#), Some(42.50));
    }

    #[test]
    fn test_parse_balance_extra_fields() {
        let body = r#"{"balance": 42.50, "currency": "USD", "account": "alice"}"#;
        assert_eq!(parse_balance_response(body), Some(42.50));
    }

    // ── Task 47: Failover state tests ────────────────────────────


    // ── Task 48: Rate table tests ────────────────────────────────

    #[test]
    fn test_rate_table_basic() {
        let csv = "1,0.5\n44,1.0\n4420,0.8\n";
        let rt = RateTable::from_csv(csv, 1.0);
        assert_eq!(rt.entries.len(), 3);
    }

    #[test]
    fn test_rate_table_longest_match() {
        let csv = "1,0.5\n44,1.0\n4420,0.8\n";
        let rt = RateTable::from_csv(csv, 2.0);
        let (prefix, rate) = rt.lookup("44201234567");
        assert_eq!(prefix, "4420");
        assert!((rate - 0.8).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_shorter_match() {
        let csv = "1,0.5\n44,1.0\n4420,0.8\n";
        let rt = RateTable::from_csv(csv, 2.0);
        let (prefix, rate) = rt.lookup("4430123456");
        assert_eq!(prefix, "44");
        assert!((rate - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_no_match_default() {
        let csv = "44,1.0\n4420,0.8\n";
        let rt = RateTable::from_csv(csv, 2.0);
        let (prefix, rate) = rt.lookup("33123456789");
        assert_eq!(prefix, "");
        assert!((rate - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_empty() {
        let rt = RateTable::from_csv("", 1.5);
        assert_eq!(rt.entries.len(), 0);
        let (prefix, rate) = rt.lookup("anything");
        assert_eq!(prefix, "");
        assert!((rate - 1.5).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_comments() {
        let csv = "# US rates\n1,0.5\n# UK rates\n44,1.0\n";
        let rt = RateTable::from_csv(csv, 2.0);
        assert_eq!(rt.entries.len(), 2);
    }

    #[test]
    fn test_rate_table_whitespace() {
        let csv = "  1 , 0.5 \n 44 , 1.0\n";
        let rt = RateTable::from_csv(csv, 2.0);
        assert_eq!(rt.entries.len(), 2);
        let (_, rate) = rt.lookup("12345");
        assert!((rate - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_invalid_rate_skipped() {
        let csv = "1,abc\n44,1.0\n";
        let rt = RateTable::from_csv(csv, 2.0);
        assert_eq!(rt.entries.len(), 1);
    }

    #[test]
    fn test_rate_table_negative_rate_skipped() {
        let csv = "1,-0.5\n44,1.0\n";
        let rt = RateTable::from_csv(csv, 2.0);
        assert_eq!(rt.entries.len(), 1);
    }

    #[test]
    fn test_rate_table_zero_rate_skipped() {
        let csv = "1,0\n44,1.0\n";
        let rt = RateTable::from_csv(csv, 2.0);
        assert_eq!(rt.entries.len(), 1);
    }

    #[test]
    fn test_rate_table_sorted_by_prefix_length() {
        let csv = "1,0.5\n4420,0.8\n44,1.0\n442,0.9\n";
        let rt = RateTable::from_csv(csv, 2.0);
        // Should be sorted: 4420 (4), 442 (3), 44 (2), 1 (1)
        assert_eq!(rt.entries[0].0, "4420");
        assert_eq!(rt.entries[1].0, "442");
        assert_eq!(rt.entries[2].0, "44");
        assert_eq!(rt.entries[3].0, "1");
    }

    #[test]
    fn test_rate_table_exact_prefix_match() {
        let csv = "12345,0.1\n";
        let rt = RateTable::from_csv(csv, 2.0);
        let (prefix, rate) = rt.lookup("12345");
        assert_eq!(prefix, "12345");
        assert!((rate - 0.1).abs() < f64::EPSILON);
    }

    #[test]
    fn test_rate_table_prefix_longer_than_dest() {
        let csv = "12345,0.1\n";
        let rt = RateTable::from_csv(csv, 2.0);
        let (prefix, rate) = rt.lookup("1234");
        assert_eq!(prefix, "");
        assert!((rate - 2.0).abs() < f64::EPSILON);
    }

    // ── Task 50: Cache warmup parsing tests ──────────────────────

    #[test]
    fn test_parse_warmup_response_basic() {
        let body = r#"[{"account":"alice","balance":42.5},{"account":"bob","balance":10.0}]"#;
        let result = parse_warmup_response(body, "balance");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].0, "alice");
        assert!((result[0].1 - 42.5).abs() < f64::EPSILON);
        assert_eq!(result[1].0, "bob");
        assert!((result[1].1 - 10.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_parse_warmup_response_nested_field() {
        let body = r#"[{"account":"alice","data":{"balance":42.5}}]"#;
        let result = parse_warmup_response(body, "data.balance");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "alice");
        assert!((result[0].1 - 42.5).abs() < f64::EPSILON);
    }

    #[test]
    fn test_parse_warmup_response_empty() {
        let result = parse_warmup_response("[]", "balance");
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_warmup_response_invalid_json() {
        let result = parse_warmup_response("not json", "balance");
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_warmup_response_missing_account() {
        let body = r#"[{"balance":42.5}]"#;
        let result = parse_warmup_response(body, "balance");
        assert!(result.is_empty()); // no "account" field
    }

    #[test]
    fn test_parse_warmup_response_missing_balance() {
        let body = r#"[{"account":"alice","credits":42.5}]"#;
        let result = parse_warmup_response(body, "balance");
        assert!(result.is_empty()); // wrong field name
    }

    // ── on_error_allows tests ────────────────────────────────────

    #[test]
    fn test_on_error_deny() {
        assert!(!on_error_allows("deny"));
    }

    #[test]
    fn test_on_error_allow() {
        assert!(on_error_allows("allow"));
    }

    #[test]
    fn test_on_error_allow_case_insensitive() {
        assert!(on_error_allows("Allow"));
        assert!(on_error_allows("ALLOW"));
    }

    #[test]
    fn test_on_error_unknown_defaults_deny() {
        assert!(!on_error_allows(""));
        assert!(!on_error_allows("block"));
        assert!(!on_error_allows("reject"));
    }

    // ── configuration validation edge case tests ────────────────

    #[test]
    fn test_compute_max_duration_negative_rate() {
        assert_eq!(compute_max_duration(42.50, -1.0), 0);
    }

    #[test]
    fn test_on_error_empty_string_denies() {
        assert!(!on_error_allows(""));
    }

    #[test]
    fn test_on_error_whitespace_denies() {
        assert!(!on_error_allows(" "));
        assert!(!on_error_allows("  deny  "));
    }

    // ── event publishing tests ──────────────────────────────────

    #[test]
    fn test_event_payload_credit_denied() {
        let payload = event::format_payload(&[
            ("account", &event::json_str("alice")),
            ("balance", "0.50"),
        ]);
        assert!(payload.contains(r#""account":"alice""#));
        assert!(payload.contains(r#""balance":0.50"#));
    }

    #[test]
    fn test_event_payload_credit_debit() {
        let payload = event::format_payload(&[
            ("account", &event::json_str("bob")),
            ("amount", "2.50"),
        ]);
        assert!(payload.contains(r#""account":"bob""#));
        assert!(payload.contains(r#""amount":2.50"#));
    }
}

#[cfg(test)]
#[test]
fn readme_matches_exports() {
    let d = unsafe { rust_common::docs::readme_drift(&exports, env!("CARGO_MANIFEST_DIR")) };
    assert!(d.is_empty(), "README.md is out of step with the exports:\n{}", d.join("\n"));
}
