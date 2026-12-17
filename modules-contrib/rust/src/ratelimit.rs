//! Per-caller rate limiter: a fixed window per source IP.
//!
//! The windows live in shared memory (`crate::shared`, an SDK
//! `ShmTable`), so `max_rate` holds for all workers together.
//!
//! Why not `thread_local!`?  OpenSIPS workers are separate processes:
//! anything in a Rust static or thread-local after the fork is private to
//! one worker. A per-worker table would let a source send `max_rate`
//! requests to *each* worker, and the limit would grow with the worker
//! count. Shared state must be allocated in shm in `mod_init`, before
//! the fork.
//!
//! `evaluate_window()` is the pure decision, tested on its own; the
//! shared table applies it under its lock.

use opensips_rs::{opensips_log, SipMessage};
use crate::shared::RateVerdict;
use std::ffi::c_int;

/// Outcome of a rate-limit check against one entry. Pure-logic helper
/// extracted so it can be unit-tested independent of FFI / IO.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WindowOutcome {
    /// Window expired — entry was reset and request counted.
    Reset,
    /// Within window, under limit — count incremented.
    Incremented,
    /// Within window, at or over limit — request rejected.
    Rejected,
}

/// Evaluate one rate-limit entry without touching global state.
/// `elapsed_within_limit` encodes whether `elapsed < window`.
///
/// Returns the outcome; caller mutates `count`/`window_start`
/// accordingly (see `WindowOutcome`).
pub(crate) fn evaluate_window(
    count: u32,
    max_rate: u32,
    elapsed_within_limit: bool,
) -> WindowOutcome {
    if !elapsed_within_limit {
        WindowOutcome::Reset
    } else if count < max_rate {
        WindowOutcome::Incremented
    } else {
        WindowOutcome::Rejected
    }
}

/// Count this request against its source IP's window.
///
/// Returns 1 when the request may go on, -1 after replying 429.  A
/// source the table has no room for (or with no source IP) is let
/// through.
pub fn check_rate(msg: &mut SipMessage, max_rate: c_int, window_seconds: c_int) -> c_int {
    let caller_ip = msg.source_ip();
    if caller_ip.is_empty() {
        opensips_log!(WARN, "rust", "check_rate: could not determine source IP");
        return 1; // allow on error
    }
    let max_rate = if max_rate > 0 { max_rate as u32 } else { 100 };
    let window_ms = if window_seconds > 0 { window_seconds as i64 * 1000 } else { 60_000 };
    let Some(shared) = crate::SHARED.get() else {
        return 1;
    };
    match shared.rate(caller_ip.as_bytes(), crate::shared::now_ms(), max_rate, window_ms) {
        RateVerdict::Allowed => 1,
        RateVerdict::Untracked => {
            opensips_log!(DBG, "rust", "check_rate: no room to track {}", caller_ip);
            1
        }
        RateVerdict::Limited => {
            opensips_log!(WARN, "rust", "rate limit exceeded for {}", caller_ip);
            use opensips_rs::CallArg::{Int, Str};
            if let Err(e) = msg.call("sl_send_reply", &[Int(429), Str("Rate Limited")]) {
                opensips_log!(ERR, "rust", "failed to send 429 reply: {}", e);
            }
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_reset_on_expiry() {
        // elapsed >= window → reset, regardless of count
        assert_eq!(evaluate_window(9999, 100, false), WindowOutcome::Reset);
        assert_eq!(evaluate_window(0, 100, false), WindowOutcome::Reset);
    }

    #[test]
    fn window_incremented_under_limit() {
        assert_eq!(evaluate_window(0, 100, true), WindowOutcome::Incremented);
        assert_eq!(evaluate_window(99, 100, true), WindowOutcome::Incremented);
    }

    #[test]
    fn window_rejected_at_or_over_limit() {
        // count == max_rate → reject. This is the boundary; the caller
        // passes count-so-far, and the limit is inclusive.
        assert_eq!(evaluate_window(100, 100, true), WindowOutcome::Rejected);
        assert_eq!(evaluate_window(999, 100, true), WindowOutcome::Rejected);
    }

    #[test]
    fn zero_limit_always_rejects_until_reset() {
        // max_rate = 0 is a degenerate config (no requests allowed within window).
        assert_eq!(evaluate_window(0, 0, true), WindowOutcome::Rejected);
        // But still allows reset when the window has elapsed.
        assert_eq!(evaluate_window(0, 0, false), WindowOutcome::Reset);
    }
}
