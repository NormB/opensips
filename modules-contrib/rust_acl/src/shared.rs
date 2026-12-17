//! What every process of rust_acl shares, in `OpenSIPS` shared memory:
//! the `auto_block()`/`auto_allow()` entries, the per-entry hit counters,
//! and one generation number per list, bumped by a reload so every
//! worker reloads its copy of the files before its next check.

use opensips_rs::shm_table::{ShmTable, TableError};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Longest value `auto_block()`/`auto_allow()` take, and longest entry
/// whose hits are counted.
pub const KEY_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    Block,
    Allow,
}

/// What a generation number counts reloads of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    BlockFiles = 0,
    AllowFiles = 1,
    Database = 2,
}

pub const SOURCES: [Source; 3] = [Source::BlockFiles, Source::AllowFiles, Source::Database];

/// When an entry added at `now` for `ttl` seconds expires.
#[must_use]
pub fn expiry(now: i64, ttl: u64) -> i64 {
    i64::try_from(ttl).map_or(i64::MAX, |t| now.saturating_add(t))
}

/// An `auto_block()`/`auto_allow()` TTL: seconds, digits only.
#[must_use]
pub fn parse_ttl(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[repr(C)]
struct Counters {
    generations: [AtomicU64; 3],
    last_purge: AtomicI64,
}

pub struct Shared {
    block: ShmTable<i64, KEY_LEN>,
    allow: ShmTable<i64, KEY_LEN>,
    hits: ShmTable<u64, KEY_LEN>,
    counters: *const Counters,
}

unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    #[must_use]
    pub fn region_bytes(auto_cap: usize, hits_cap: usize) -> [usize; 4] {
        let auto = ShmTable::<i64, KEY_LEN>::bytes_needed(auto_cap);
        [auto, auto, ShmTable::<u64, KEY_LEN>::bytes_needed(hits_cap), std::mem::size_of::<Counters>()]
    }

    /// # Safety
    /// As for [`ShmTable::init_in`], with sizes from [`Self::region_bytes`].
    pub unsafe fn init_in(r: [*mut u8; 4], auto_cap: usize, hits_cap: usize) -> Self {
        let c = r[3].cast::<Counters>();
        c.write(Counters {
            generations: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            last_purge: AtomicI64::new(0),
        });
        Self {
            block: ShmTable::init_in(r[0], auto_cap),
            allow: ShmTable::init_in(r[1], auto_cap),
            hits: ShmTable::init_in(r[2], hits_cap),
            counters: c,
        }
    }

    /// Add (or renew) a temporary entry. A full table is purged of
    /// expired entries before giving up; an empty value is refused as
    /// `KeyTooLong`, like one over [`KEY_LEN`].
    pub fn auto_add(&self, list: List, value: &[u8], ttl: u64, now: i64) -> Result<(), TableError> {
        if value.is_empty() {
            return Err(TableError::KeyTooLong);
        }
        let t = self.table(list);
        let until = expiry(now, ttl);
        match t.update(value, |v| *v = Some(until)) {
            Err(TableError::Full) => {
                self.auto_purge(now);
                t.update(value, |v| *v = Some(until))
            }
            r => r,
        }
    }

    /// Whether `value` is in the list and not expired.
    #[must_use]
    pub fn auto_has(&self, list: List, value: &[u8], now: i64) -> bool {
        self.table(list).get(value).is_some_and(|until| until > now)
    }

    /// Drop expired entries from both lists; how many went.
    pub fn auto_purge(&self, now: i64) -> usize {
        let mut n = 0;
        for t in [&self.block, &self.allow] {
            t.retain(|_, until| {
                let keep = *until > now;
                n += usize::from(!keep);
                keep
            });
        }
        n
    }

    /// [`Self::auto_purge`] at most once every `every` seconds across all
    /// processes.
    pub fn maybe_purge(&self, now: i64, every: i64) -> Option<usize> {
        let last = &self.counters().last_purge;
        let prev = last.load(Ordering::Acquire);
        if (prev != 0 && now - prev < every) || last.compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return None;
        }
        Some(self.auto_purge(now))
    }

    /// The live entries of a list, with their expiry.
    #[must_use]
    pub fn auto_entries(&self, list: List, now: i64) -> Vec<(Vec<u8>, i64)> {
        let mut out = Vec::new();
        self.table(list).for_each(|k, until| {
            if *until > now {
                out.push((k.to_vec(), *until));
            }
        });
        out.sort();
        out
    }

    /// Count a hit on a list entry; false when it cannot be counted
    /// (table full, entry too long).
    pub fn hit(&self, entry: &[u8]) -> bool {
        self.hits.update(entry, |v| *v = Some(v.unwrap_or(0).saturating_add(1))).is_ok()
    }

    #[must_use]
    pub fn hits(&self, entry: &[u8]) -> u64 {
        self.hits.get(entry).unwrap_or(0)
    }

    /// The `n` most hit entries, most first (ties by name).
    #[must_use]
    pub fn top(&self, n: usize) -> Vec<(Vec<u8>, u64)> {
        let mut all = Vec::new();
        self.hits.for_each(|k, n| all.push((k.to_vec(), *n)));
        all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        all.truncate(n);
        all
    }

    #[must_use]
    pub fn generation(&self, s: Source) -> u64 {
        self.counters().generations[s as usize].load(Ordering::Acquire)
    }

    /// A reload of `s` happened: returns the new generation.
    pub fn bump(&self, s: Source) -> u64 {
        self.counters().generations[s as usize].fetch_add(1, Ordering::AcqRel) + 1
    }

    fn table(&self, list: List) -> &ShmTable<i64, KEY_LEN> {
        match list {
            List::Block => &self.block,
            List::Allow => &self.allow,
        }
    }

    fn counters(&self) -> &Counters {
        unsafe { &*self.counters }
    }
}

#[cfg(test)]
mod tests;
