//! State every worker shares: the balance cache, the calls being timed
//! for debit, and the billing failover flag. All of it lives in `OpenSIPS`
//! shared memory, so a balance fetched by one worker serves the others,
//! a call started in one worker can be ended in another, and a failover
//! seen by one worker moves them all to the backup.
//!
//! Times are whole seconds (wall clock) passed in by the caller, so the
//! logic is testable without sleeping.

use opensips_rs::shm_table::{ShmTable, TableError};
use std::sync::atomic::{AtomicI64, Ordering};

/// Longest account name.
pub const ACCOUNT_LEN: usize = 128;
/// Longest Call-ID a call can be timed under.
pub const CALLID_LEN: usize = 256;
/// A timed call never ended after this long is dropped when room is needed.
pub const STALE_CALL_SECS: i64 = 86_400;

#[derive(Clone, Copy)]
struct Cached {
    balance: f64,
    fetched: i64,
}

#[derive(Clone, Copy)]
struct Call {
    started: i64,
    rate: f64,
    answered: bool,
    account_len: u16,
    account: [u8; ACCOUNT_LEN],
}

/// Why a call could not be timed.
#[derive(Debug, PartialEq, Eq)]
pub enum TrackError {
    /// The Call-ID or the account is too long, or empty.
    BadKey,
    /// No room, even after dropping stale calls.
    Full,
}

/// Which billing URL to query.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Primary,
    Backup,
}

/// A call ended: whose it was, how long it lasted, and the rate per
/// minute it was checked at.
#[derive(Debug, PartialEq)]
pub struct Ended {
    pub account: Vec<u8>,
    pub duration: i64,
    pub rate: f64,
}

pub struct Shared {
    cache: ShmTable<Cached, ACCOUNT_LEN>,
    calls: ShmTable<Call, CALLID_LEN>,
    /// When the primary failed (0: using the primary).
    failover_since: *const AtomicI64,
    cache_ttl: i64,
}

// the raw pointer is to shared memory that lives as long as the process
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    /// Bytes of the three regions [`Self::init_in`] takes.
    #[must_use]
    pub fn region_bytes(cache_cap: usize, calls_cap: usize) -> [usize; 3] {
        [
            ShmTable::<Cached, ACCOUNT_LEN>::bytes_needed(cache_cap),
            ShmTable::<Call, CALLID_LEN>::bytes_needed(calls_cap),
            std::mem::size_of::<AtomicI64>(),
        ]
    }

    /// Lay the state out in caller-provided regions.
    ///
    /// # Safety
    /// As for [`ShmTable::init_in`], with sizes from [`Self::region_bytes`].
    pub unsafe fn init_in(regions: [*mut u8; 3], cache_cap: usize, calls_cap: usize, cache_ttl: i64) -> Self {
        let failover = regions[2].cast::<AtomicI64>();
        failover.write(AtomicI64::new(0));
        Self {
            cache: ShmTable::init_in(regions[0], cache_cap),
            calls: ShmTable::init_in(regions[1], calls_cap),
            failover_since: failover,
            cache_ttl,
        }
    }

    fn failover(&self) -> &AtomicI64 {
        unsafe { &*self.failover_since }
    }

    /// A cached balance younger than the cache TTL.
    pub fn cache_get(&self, account: &[u8], now: i64) -> Option<f64> {
        let c = self.cache.get(account)?;
        (now - c.fetched < self.cache_ttl).then_some(c.balance)
    }

    /// Cache a balance; when the cache is full, expired entries make room.
    pub fn cache_put(&self, account: &[u8], balance: f64, now: i64) -> Result<(), TableError> {
        if account.is_empty() {
            return Err(TableError::KeyTooLong);
        }
        let put = || self.cache.update(account, |e| *e = Some(Cached { balance, fetched: now }));
        match put() {
            Err(TableError::Full) => {
                let ttl = self.cache_ttl;
                self.cache.retain(|_, c| now - c.fetched < ttl);
                put()
            }
            r => r,
        }
    }

    pub fn cache_clear(&self, account: &[u8]) {
        self.cache.remove(account);
    }

    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Start timing a call. A Call-ID already being timed (a retransmitted
    /// or spiralled INVITE) keeps its first start time.
    pub fn call_start(&self, call_id: &[u8], account: &[u8], rate: f64, now: i64) -> Result<(), TrackError> {
        if call_id.is_empty() || account.is_empty() || account.len() > ACCOUNT_LEN {
            return Err(TrackError::BadKey);
        }
        let mut call = Call { started: now, rate, answered: false, account_len: account.len() as u16, account: [0; ACCOUNT_LEN] };
        call.account[..account.len()].copy_from_slice(account);
        let put = || {
            self.calls.update(call_id, |e| {
                if e.is_none() {
                    *e = Some(call);
                }
            })
        };
        let r = match put() {
            Err(TableError::Full) => {
                self.calls.retain(|_, c| now - c.started < STALE_CALL_SECS);
                put()
            }
            r => r,
        };
        r.map_err(|e| match e {
            TableError::Full => TrackError::Full,
            TableError::KeyTooLong => TrackError::BadKey,
        })
    }

    /// Stop timing a call; `None` when the Call-ID was not being timed
    /// (or was already ended, by any worker).
    pub fn call_end(&self, call_id: &[u8], now: i64) -> Option<Ended> {
        let c = self.calls.remove(call_id)?;
        Some(Ended {
            account: c.account[..usize::from(c.account_len)].to_vec(),
            duration: (now - c.started).max(0),
            rate: c.rate,
        })
    }

    /// The call was answered: it is timed from `now`, so ringing time is
    /// not billed. Only the first answer counts (a retransmitted or
    /// forked 2xx changes nothing). False when the Call-ID is not being
    /// timed or was already answered.
    pub fn call_answer(&self, call_id: &[u8], now: i64) -> bool {
        if call_id.is_empty() {
            return false;
        }
        self.calls
            .update(call_id, |e| match e {
                Some(c) if !c.answered => {
                    c.started = now;
                    c.answered = true;
                    true
                }
                _ => false,
            })
            .unwrap_or(false)
    }

    /// Stop timing a call without a debit (a call that was not
    /// answered). False when the Call-ID was not being timed.
    pub fn call_drop(&self, call_id: &[u8]) -> bool {
        !call_id.is_empty() && self.calls.remove(call_id).is_some()
    }

    #[must_use]
    pub fn active_calls(&self) -> usize {
        self.calls.len()
    }

    /// The URL to use now. After `timeout_secs` on the backup, the
    /// primary is tried again.
    pub fn target(&self, now: i64, timeout_secs: i64) -> Target {
        let since = self.failover().load(Ordering::Acquire);
        if since == 0 {
            return Target::Primary;
        }
        if now - since >= timeout_secs {
            // only the failure this switch saw is undone
            let _ = self.failover().compare_exchange(since, 0, Ordering::AcqRel, Ordering::Acquire);
            return Target::Primary;
        }
        Target::Backup
    }

    /// The primary failed: use the backup from now on. Returns true for
    /// the caller that made the switch (to count and log it once).
    pub fn fail_over(&self, now: i64) -> bool {
        // 0 means "on the primary": a failure at time 0 is stored as 1
        self.failover()
            .compare_exchange(0, now.max(1), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// The balance query URL: `base` plus the account, percent-encoded.
#[must_use]
pub fn query_url(base: &str, account: &str) -> String {
    let mut url = String::with_capacity(base.len() + 9 + account.len() * 3);
    url.push_str(base);
    url.push(if base.contains('?') { '&' } else { '?' });
    url.push_str("account=");
    for &b in account.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            url.push(char::from(b));
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

/// The JSON body of a debit.
#[must_use]
pub fn debit_payload(account: &str, duration_secs: i64, cost: f64) -> String {
    let cents = (cost * 100.0).round() / 100.0;
    serde_json::json!({ "account": account, "duration_secs": duration_secs, "cost": cents }).to_string()
}

#[cfg(test)]
mod tests;
