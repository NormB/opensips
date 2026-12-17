//! Routing cache: `$rU` -> `$du`, with a TTL.
//!
//! The routes live in shared memory (`crate::shared`, an SDK
//! `ShmTable`): a route one worker saves is found by every other one.
//! A per-worker cache (a `thread_local!` map) would only ever hit in the
//! worker that filled it, and OpenSIPS spreads requests over workers.
//!
//! The function is `cache_save()`, not `cache_store()`: the OpenSIPS
//! core has a `cache_store()` of its own, which a script call would
//! always resolve to.

use crate::shared::{now_ms, PutError, DST_LEN, USER_LEN};
use opensips_rs::{opensips_log, SipMessage};
use std::ffi::c_int;

fn ttl_ms(cache_ttl: c_int) -> i64 {
    if cache_ttl > 0 { cache_ttl as i64 * 1000 } else { 300_000 }
}

/// Set `$du` to the route cached for `$rU`.  1 on a hit, -1 on a miss
/// (or no `$rU`).
pub fn cache_lookup(msg: &mut SipMessage, cache_ttl: c_int) -> c_int {
    let Some(user) = msg.pv("$rU").filter(|u| !u.is_empty()) else {
        opensips_log!(DBG, "rust", "cache_lookup: no R-URI user");
        return -1;
    };
    let Some(shared) = crate::SHARED.get() else { return -1 };
    let Some(dst) = shared.route_get(user.as_bytes(), now_ms(), ttl_ms(cache_ttl)) else {
        opensips_log!(DBG, "rust", "cache miss for {}", user);
        return -1;
    };
    let dst = String::from_utf8_lossy(&dst);
    if let Err(e) = msg.set_pv("$du", &dst) {
        opensips_log!(ERR, "rust", "cache_lookup: failed to set $du: {}", e);
        return -1;
    }
    1
}

/// Cache the current `$du` for `$rU`.  1 when saved, -1 otherwise.
pub fn cache_save(msg: &mut SipMessage, cache_ttl: c_int) -> c_int {
    let Some(user) = msg.pv("$rU").filter(|u| !u.is_empty()) else {
        opensips_log!(WARN, "rust", "cache_save: no R-URI user");
        return -1;
    };
    let Some(dst) = msg.pv("$du").filter(|d| !d.is_empty()) else {
        opensips_log!(WARN, "rust", "cache_save: no destination URI ($du)");
        return -1;
    };
    let Some(shared) = crate::SHARED.get() else { return -1 };
    match shared.route_put(user.as_bytes(), dst.as_bytes(), now_ms(), ttl_ms(cache_ttl)) {
        Ok(()) => 1,
        Err(e) => {
            let why = match e {
                PutError::UserTooLong => format!("R-URI user longer than {USER_LEN} bytes"),
                PutError::DstTooLong => format!("$du longer than {DST_LEN} bytes"),
                PutError::Full => "the cache is full (cache_size)".to_string(),
            };
            opensips_log!(WARN, "rust", "cache_save: not cached: {}", why);
            -1
        }
    }
}
