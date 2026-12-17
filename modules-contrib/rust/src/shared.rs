//! The rate windows and the routing cache, in shared memory: every
//! worker counts against the same windows and sees the same routes.

use opensips_rs::shm_table::{ShmTable, TableError};

/// Milliseconds on the system-wide monotonic clock: the same in every
/// process, and never set back.
pub fn now_ms() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000 // both i64 on the 64-bit targets
}

pub const IP_LEN: usize = 64;
pub const USER_LEN: usize = 128;
pub const DST_LEN: usize = 256;

#[derive(Clone, Copy)]
struct Rate {
    window_start: i64,
    count: u32,
}

#[derive(Clone, Copy)]
struct Route {
    dst: [u8; DST_LEN],
    len: u16,
    inserted: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RateVerdict {

    Allowed,
    Limited,
    /// Not counted (table full, or the key is too long): let it through.
    Untracked,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PutError {
    UserTooLong,
    DstTooLong,
    Full,
}

pub struct Shared {
    rates: ShmTable<Rate, IP_LEN>,
    routes: ShmTable<Route, USER_LEN>,
}

impl Shared {
    pub fn region_bytes(rate_cap: usize, route_cap: usize) -> [usize; 2] {
        [ShmTable::<Rate, IP_LEN>::bytes_needed(rate_cap),
         ShmTable::<Route, USER_LEN>::bytes_needed(route_cap)]
    }

    /// # Safety
    /// As for `ShmTable::init_in`, with sizes from [`Self::region_bytes`].
    pub unsafe fn init_in(regions: [*mut u8; 2], rate_cap: usize, route_cap: usize) -> Self {
        unsafe {
            Shared { rates: ShmTable::init_in(regions[0], rate_cap),
                     routes: ShmTable::init_in(regions[1], route_cap) }
        }
    }

    /// Count one request from `ip` in its fixed window, shared by every
    /// process.  When the table is full, windows that are over are
    /// purged first; a source that still finds no room (or a key longer
    /// than [`IP_LEN`]) is not counted and is let through.
    pub fn rate(&self, ip: &[u8], now_ms: i64, max: u32, window_ms: i64) -> RateVerdict {
        use RateVerdict::*;
        let step = || self.rates.update(ip, |slot| {
            let r = slot.get_or_insert(Rate { window_start: now_ms, count: 0 });
            let within = now_ms < r.window_start.saturating_add(window_ms);
            match crate::ratelimit::evaluate_window(r.count, max, within) {
                crate::ratelimit::WindowOutcome::Reset => {
                    *r = Rate { window_start: now_ms, count: 1 };
                    if max == 0 { r.count = 0; Limited } else { Allowed }
                }
                crate::ratelimit::WindowOutcome::Incremented => {
                    r.count += 1;
                    Allowed
                }
                crate::ratelimit::WindowOutcome::Rejected => Limited,
            }
        });
        match step() {
            Ok(v) => v,
            Err(TableError::KeyTooLong) => Untracked,
            Err(TableError::Full) => {
                self.rates.retain(|_, r| now_ms < r.window_start.saturating_add(window_ms));
                step().unwrap_or(Untracked)
            }
        }
    }

    /// The destination cached for `user`, if younger than `ttl_ms`; an
    /// older one is removed.
    pub fn route_get(&self, user: &[u8], now_ms: i64, ttl_ms: i64) -> Option<Vec<u8>> {
        let r = self.routes.get(user)?;
        if now_ms >= r.inserted.saturating_add(ttl_ms) {
            self.routes.remove(user);
            return None;
        }
        Some(r.dst[..r.len as usize].to_vec())
    }

    /// Cache `dst` for `user`.  When the table is full, routes older than
    /// `ttl_ms` are purged first.
    pub fn route_put(&self, user: &[u8], dst: &[u8], now_ms: i64, ttl_ms: i64) -> Result<(), PutError> {
        if dst.len() > DST_LEN {
            return Err(PutError::DstTooLong);
        }
        let mut route = Route { dst: [0; DST_LEN], len: dst.len() as u16, inserted: now_ms };
        route.dst[..dst.len()].copy_from_slice(dst);
        let put = || self.routes.update(user, |slot| *slot = Some(route));
        match put() {
            Ok(()) => Ok(()),
            Err(TableError::KeyTooLong) => Err(PutError::UserTooLong),
            Err(TableError::Full) => {
                self.routes.retain(|_, r| now_ms < r.inserted.saturating_add(ttl_ms));
                put().map_err(|_| PutError::Full)
            }
        }
    }

    #[cfg(test)]
    pub fn rates_len(&self) -> usize {
        self.rates.len()
    }

    #[cfg(test)]
    pub fn routes_len(&self) -> usize {
        self.routes.len()
    }
}

#[cfg(test)]
mod tests;
