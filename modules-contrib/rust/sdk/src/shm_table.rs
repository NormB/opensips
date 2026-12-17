//! A fixed-capacity hash table in `OpenSIPS` shared memory.
//!
//! `OpenSIPS` workers are separate processes, so per-worker Rust state
//! (statics, `thread_local!`) is invisible to the other workers: a limit
//! counted in one worker is not seen by the next, an MI reload only
//! reaches the MI process, and so on. [`ShmTable`] keeps such state in
//! shared memory, where every worker sees the same entries.
//!
//! * Keys are byte strings of up to `K` bytes; values are any `Copy`
//!   type (no pointers into private memory!).
//! * One cross-process lock guards the table. Every operation is a short
//!   critical section, and [`ShmTable::update`] runs a whole
//!   read-check-write under it, so "check the limit, then take a slot"
//!   cannot race between workers.
//! * Linear probing with backward-shift deletion: deleting never leaves
//!   tombstones, so a table that churns keys keeps short probes and
//!   never fills up with dead slots.
//! * The capacity is fixed when the table is created (usually from a
//!   modparam in `mod_init`); [`TableError::Full`] reports a full table.
//!
//! # Lifecycle
//!
//! Create the table in `mod_init`, before the workers fork, and keep it in
//! a `static` (e.g. `OnceLock`). The table lives as long as `OpenSIPS`:
//! it is never freed, since every process holds the same memory.

use std::ffi::c_void;
use std::marker::PhantomData;
use std::mem::{align_of, size_of, MaybeUninit};
use std::sync::atomic::{AtomicU32, Ordering};

extern "C" {
    fn opensips_rs_shm_malloc(size: std::ffi::c_ulong) -> *mut c_void;
}

/// Why a table operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableError {
    /// The key is longer than the table's `K` bytes.
    KeyTooLong,
    /// The key is new and every slot is taken.
    Full,
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TableError::KeyTooLong => f.write_str("key too long"),
            TableError::Full => f.write_str("table full"),
        }
    }
}

impl std::error::Error for TableError {}

#[repr(C)]
struct Header {
    lock: AtomicU32,
    cap: usize,
    len: usize,
}

#[repr(C)]
struct Slot<V, const K: usize> {
    hash: u64,
    used: bool,
    key_len: u16,
    key: [u8; K],
    val: MaybeUninit<V>,
}

/// A hash table in shared memory; see the [module docs](self).
pub struct ShmTable<V: Copy, const K: usize> {
    hdr: *mut Header,
    slots: *mut Slot<V, K>,
    _v: PhantomData<V>,
}

// The table is shared memory guarded by its own lock.
unsafe impl<V: Copy + Send, const K: usize> Send for ShmTable<V, K> {}
unsafe impl<V: Copy + Send, const K: usize> Sync for ShmTable<V, K> {}

/// Holds the table lock; releases it when dropped (also on unwind).
struct Locked<'a>(&'a AtomicU32);

impl<'a> Locked<'a> {
    fn take(lock: &'a AtomicU32) -> Self {
        let mut spins = 0u32;
        while lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins += 1;
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                // the holder may be a descheduled process
                std::thread::yield_now();
            }
        }
        Locked(lock)
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

/// FNV-1a, 64-bit.
fn hash(key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Where a key is, or where it would go.
enum Probe {
    Found(usize),
    Vacant(usize),
    /// Absent, and no slot is free.
    Full,
}

impl<V: Copy, const K: usize> ShmTable<V, K> {
    fn slots_offset() -> usize {
        let a = align_of::<Slot<V, K>>().max(align_of::<Header>());
        size_of::<Header>().div_ceil(a) * a
    }

    /// Bytes of memory a table of `cap` entries needs.
    #[must_use]
    pub fn bytes_needed(cap: usize) -> usize {
        Self::slots_offset() + cap * size_of::<Slot<V, K>>()
    }

    /// Allocate an empty table of `cap` entries in `OpenSIPS` shared
    /// memory. Call this in `mod_init`, before the workers fork.
    /// Returns `None` when shared memory is exhausted.
    #[must_use]
    pub fn new_shm(cap: usize) -> Option<Self> {
        let bytes = Self::bytes_needed(cap);
        let p = unsafe { opensips_rs_shm_malloc(bytes as std::ffi::c_ulong) };
        if p.is_null() {
            return None;
        }
        Some(unsafe { Self::init_in(p.cast(), cap) })
    }

    /// Lay out an empty table of `cap` entries in `region`.
    ///
    /// # Safety
    /// `region` must point to at least [`Self::bytes_needed`]`(cap)`
    /// writable bytes, aligned to 8 (or to `V`, if larger), that outlive
    /// the table and are not used for anything else. Processes that
    /// should share the table must map `region` shared at the same
    /// address (as `OpenSIPS` shm is, across fork).
    pub unsafe fn init_in(region: *mut u8, cap: usize) -> Self {
        std::ptr::write_bytes(region, 0, Self::bytes_needed(cap));
        let hdr = region.cast::<Header>();
        hdr.write(Header { lock: AtomicU32::new(0), cap, len: 0 });
        Self {
            hdr,
            slots: region.add(Self::slots_offset()).cast(),
            _v: PhantomData,
        }
    }

    fn header(&self) -> &Header {
        unsafe { &*self.hdr }
    }

    /// The number of entries the table can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.header().cap
    }

    /// The number of entries in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        let _l = Locked::take(&self.header().lock);
        unsafe { (*self.hdr).len }
    }

    /// Whether the table holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // ---- under the lock ------------------------------------------------

    unsafe fn slot(&self, i: usize) -> *mut Slot<V, K> {
        self.slots.add(i)
    }

    unsafe fn probe(&self, key: &[u8], h: u64) -> Probe {
        let cap = (*self.hdr).cap;
        if cap == 0 {
            return Probe::Full;
        }
        let mut i = (h % cap as u64) as usize;
        for _ in 0..cap {
            let s = &*self.slot(i);
            if !s.used {
                return Probe::Vacant(i);
            }
            if s.hash == h && &s.key[..s.key_len as usize] == key {
                return Probe::Found(i);
            }
            i = (i + 1) % cap;
        }
        Probe::Full
    }

    /// Delete slot `i`, shifting later members of its probe run back so
    /// that no lookup ever stops early (Knuth's algorithm R).
    unsafe fn delete_at(&self, mut i: usize) {
        let cap = (*self.hdr).cap;
        (*self.slot(i)).used = false;
        let mut j = i;
        loop {
            j = (j + 1) % cap;
            let sj = self.slot(j);
            if !(*sj).used {
                break;
            }
            let home = ((*sj).hash % cap as u64) as usize;
            // may the entry at j move to the hole at i? Only if its
            // home is not cyclically within (i, j]
            let stays = if i <= j {
                i < home && home <= j
            } else {
                i < home || home <= j
            };
            if !stays {
                std::ptr::copy_nonoverlapping(sj, self.slot(i), 1);
                (*sj).used = false;
                i = j;
            }
        }
        (*self.hdr).len -= 1;
    }

    // ---- public operations ---------------------------------------------

    /// The value stored for `key`, if any.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<V> {
        if key.len() > K {
            return None;
        }
        let h = hash(key);
        let _l = Locked::take(&self.header().lock);
        unsafe {
            match self.probe(key, h) {
                Probe::Found(i) => Some((*self.slot(i)).val.assume_init()),
                _ => None,
            }
        }
    }

    /// Read, change and store the entry for `key` in one step, with the
    /// table locked: `f` gets the current value (`None` when absent) and
    /// leaves the new one (`None` to delete). Its result is returned.
    ///
    /// Keep `f` short and non-blocking: every worker waits for it.
    ///
    /// # Errors
    /// [`TableError::KeyTooLong`] before `f` runs; [`TableError::Full`]
    /// when `f` adds a new key to a full table (nothing is stored).
    pub fn update<R>(&self, key: &[u8], f: impl FnOnce(&mut Option<V>) -> R) -> Result<R, TableError> {
        if key.len() > K {
            return Err(TableError::KeyTooLong);
        }
        let h = hash(key);
        let _l = Locked::take(&self.header().lock);
        unsafe {
            let probe = self.probe(key, h);
            let mut v = match probe {
                Probe::Found(i) => Some((*self.slot(i)).val.assume_init()),
                _ => None,
            };
            let r = f(&mut v);
            match (probe, v) {
                (Probe::Found(i), Some(nv)) => {
                    (*self.slot(i)).val = MaybeUninit::new(nv);
                }
                (Probe::Found(i), None) => self.delete_at(i),
                (Probe::Vacant(i), Some(nv)) => {
                    let s = &mut *self.slot(i);
                    s.hash = h;
                    s.key_len = key.len() as u16;
                    s.key[..key.len()].copy_from_slice(key);
                    s.val = MaybeUninit::new(nv);
                    s.used = true;
                    (*self.hdr).len += 1;
                }
                (Probe::Full, Some(_)) => return Err(TableError::Full),
                (_, None) => {}
            }
            Ok(r)
        }
    }

    /// Remove `key`, returning its value.
    pub fn remove(&self, key: &[u8]) -> Option<V> {
        self.update(key, Option::take).ok().flatten()
    }

    /// Visit every entry with the table locked; `f` may change the value
    /// and returns whether to keep the entry.
    pub fn retain(&self, mut f: impl FnMut(&[u8], &mut V) -> bool) {
        let _l = Locked::take(&self.header().lock);
        unsafe {
            let cap = (*self.hdr).cap;
            // collect first: a deletion shifts entries around, which could
            // make a plain scan visit one twice or skip one
            let mut doomed = Vec::new();
            for i in 0..cap {
                let s = &mut *self.slot(i);
                if s.used {
                    let mut v = s.val.assume_init();
                    let keep = f(&s.key[..s.key_len as usize], &mut v);
                    s.val = MaybeUninit::new(v);
                    if !keep {
                        doomed.push((s.hash, s.key[..s.key_len as usize].to_vec()));
                    }
                }
            }
            for (h, k) in doomed {
                if let Probe::Found(i) = self.probe(&k, h) {
                    self.delete_at(i);
                }
            }
        }
    }

    /// Visit every entry with the table locked.
    pub fn for_each(&self, mut f: impl FnMut(&[u8], &V)) {
        let _l = Locked::take(&self.header().lock);
        unsafe {
            for i in 0..(*self.hdr).cap {
                let s = &*self.slot(i);
                if s.used {
                    f(&s.key[..s.key_len as usize], &s.val.assume_init_ref());
                }
            }
        }
    }

    /// Remove every entry.
    pub fn clear(&self) {
        let _l = Locked::take(&self.header().lock);
        unsafe {
            for i in 0..(*self.hdr).cap {
                (*self.slot(i)).used = false;
            }
            (*self.hdr).len = 0;
        }
    }
}

#[cfg(test)]
mod tests;
