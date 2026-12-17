//! Per-account call counting shared by every worker.
//!
//! All state lives in shared memory ([`ShmTable`]), allocated in
//! `mod_init`, so the SIP workers and the MI process see the same counts,
//! limits and overrides:
//!
//! * `accounts`: live counters, cooldown deadline and recent call starts
//!   per account. An account that has no active call, no running
//!   cooldown and no recent starts is removed, so the table only holds
//!   accounts that matter right now.
//! * `limits`: the limits file, replaced as a whole on reload.
//! * `overrides`: limits set at runtime over MI.
//! * `calls`: the calls automatic mode took, by Call-ID, so a call is
//!   released once whoever ends it first (its dialog, or a
//!   `concurrent_dec()` on its BYE).
//! * `epoch`: bumped by a reset. An account counted in an older epoch is
//!   treated as empty (and dropped when room is needed), and a call taken
//!   in an older epoch releases nothing, so the calls that were up at a
//!   reset cannot free the slots of calls taken after it.
//!
//! Every check-and-change happens inside one [`ShmTable::update`], so a
//! limit cannot be overshot by workers racing each other, and a release
//! can never drive a counter below zero. Limits are read before an
//! account is locked. The only nested locks are an account's table then
//! the epoch (never the reverse), so they cannot deadlock.

use opensips_rs::shm_table::{ShmTable, TableError};
use std::collections::HashSet;

/// Longest account name.
pub const KEY_LEN: usize = 128;
/// Longest Call-ID a call can be tracked under.
pub const CALLID_LEN: usize = 256;
/// How many recent call starts an account remembers for burst detection;
/// the highest burst threshold that can be detected.
pub const BURST_RING: usize = 16;

/// Which counter a call uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// All calls of the account.
    Total,
    /// Calls to the account; they also count in [`Dir::Total`].
    Inbound,
    /// Calls from the account; they also count in [`Dir::Total`].
    Outbound,
}

/// The limits of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub total: u32,
    pub inbound: u32,
    pub outbound: u32,
}

impl Limits {
    /// The same limit for every direction.
    #[must_use]
    pub fn uniform(n: u32) -> Self {
        Self { total: n, inbound: n, outbound: n }
    }

    fn get(&self, dir: Dir) -> u32 {
        match dir {
            Dir::Total => self.total,
            Dir::Inbound => self.inbound,
            Dir::Outbound => self.outbound,
        }
    }
}

/// Module settings, fixed at startup.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Limit of accounts missing from the limits file.
    pub default_limit: u32,
    /// After a blocked call, block the account for this long (0: never).
    pub cooldown_secs: i64,
    /// This many call starts within `burst_window_secs` are a burst
    /// (0: no burst detection).
    pub burst_threshold: u32,
    pub burst_window_secs: i64,
}

/// The outcome of a check or an acquire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Below the limit; for an acquire, `count` includes the new call.
    Allowed { count: u32, limit: u32 },
    /// At or over the limit.
    Blocked { count: u32, limit: u32 },
    /// The account is cooling down after a blocked call.
    Cooldown,
}

#[derive(Debug, Clone, Copy, Default)]
struct Account {
    /// The reset epoch the account was counted in.
    epoch: u32,
    total: u32,
    inbound: u32,
    outbound: u32,
    cooldown_until: i64,
    starts: [i64; BURST_RING],
    starts_head: u8,
    starts_len: u8,
}

impl Account {
    fn counter(&mut self, dir: Dir) -> &mut u32 {
        match dir {
            Dir::Total => &mut self.total,
            Dir::Inbound => &mut self.inbound,
            Dir::Outbound => &mut self.outbound,
        }
    }

    fn count(&self, dir: Dir) -> u32 {
        match dir {
            Dir::Total => self.total,
            Dir::Inbound => self.inbound,
            Dir::Outbound => self.outbound,
        }
    }

    fn add_call(&mut self, dir: Dir, now: i64) -> u32 {
        let c = self.counter(dir);
        *c = c.saturating_add(1);
        let n = *c;
        if dir != Dir::Total {
            self.total = self.total.saturating_add(1);
        }
        self.starts[self.starts_head as usize] = now;
        self.starts_head = ((self.starts_head as usize + 1) % BURST_RING) as u8;
        if (self.starts_len as usize) < BURST_RING {
            self.starts_len += 1;
        }
        n
    }

    fn recent_starts(&self, now: i64, window: i64) -> u32 {
        self.starts[..self.starts_len as usize]
            .iter()
            .filter(|&&t| now - t < window)
            .count() as u32
    }

    fn idle(&self, now: i64, cfg: &Config) -> bool {
        self.total == 0
            && self.inbound == 0
            && self.outbound == 0
            && self.cooldown_until <= now
            && (cfg.burst_threshold == 0 || self.recent_starts(now, cfg.burst_window_secs) == 0)
    }
}

/// One slot a call took: whose it is, which counter it uses, and the
/// reset epoch it was counted in.
#[derive(Debug, Clone, Copy)]
struct Leg {
    dir: Dir,
    epoch: u32,
    key_len: u16,
    key: [u8; KEY_LEN],
}

/// How many slots one Call-ID can hold (an INVITE that spirals through
/// the proxy runs the script, and takes a slot, once per pass).
pub const LEGS: usize = 4;

/// The slots a call took.
#[derive(Debug, Clone, Copy)]
struct Ticket {
    n: u8,
    legs: [Leg; LEGS],
}

/// A tracked call that ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Ended {
    pub account: Vec<u8>,
    /// False when the call was counted before a reset, which already
    /// forgot it: nothing was released.
    pub released: bool,
}

/// A direction name: total (or empty / missing), inbound or in,
/// outbound or out, any case, spaces around it ignored.
#[must_use]
pub fn parse_dir(s: Option<&[u8]>) -> Option<Dir> {
    let s = trim(s.unwrap_or_default()).to_ascii_lowercase();
    match s.as_slice() {
        b"" | b"total" => Some(Dir::Total),
        b"inbound" | b"in" => Some(Dir::Inbound),
        b"outbound" | b"out" => Some(Dir::Outbound),
        _ => None,
    }
}

/// A snapshot of one account, for MI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountView {
    pub total: u32,
    pub inbound: u32,
    pub outbound: u32,
    pub cooldown_until: i64,
}

/// What a limits file parsed to.
#[derive(Debug, Default)]
pub struct Parsed {
    pub entries: Vec<(Vec<u8>, Limits)>,
    /// Lines that are neither blank, comments nor valid entries.
    pub skipped: usize,
}

fn trim(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &b[s..e]
}

fn parse_u32(b: &[u8]) -> Option<u32> {
    let b = trim(b);
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// Parse a limits file: `account,limit` per line, or with
/// `direction_aware`, also `account,inbound,outbound` (the total limit is
/// then their sum). Blank lines and `#` comments are ignored.
#[must_use]
pub fn parse_limits(text: &[u8], direction_aware: bool) -> Parsed {
    let mut out = Parsed::default();
    for raw in text.split(|&c| c == b'\n') {
        let line = trim(raw);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let fields: Vec<&[u8]> = line.split(|&c| c == b',').collect();
        let account = trim(fields[0]);
        let limits = match fields.len() {
            2 => parse_u32(fields[1]).map(Limits::uniform),
            3 if direction_aware => match (parse_u32(fields[1]), parse_u32(fields[2])) {
                (Some(i), Some(o)) => Some(Limits { total: i.saturating_add(o), inbound: i, outbound: o }),
                _ => None,
            },
            3 => parse_u32(fields[1]).map(Limits::uniform),
            _ => None,
        };
        match limits {
            Some(l) if !account.is_empty() && account.len() <= KEY_LEN && !account.contains(&0) => {
                out.entries.push((account.to_vec(), l));
            }
            _ => out.skipped += 1,
        }
    }
    out
}

/// The shared state of the module.
pub struct State {
    accounts: ShmTable<Account, KEY_LEN>,
    limits: ShmTable<Limits, KEY_LEN>,
    overrides: ShmTable<u32, KEY_LEN>,
    /// Calls taken in automatic mode, by Call-ID.
    calls: ShmTable<Ticket, CALLID_LEN>,
    /// The reset epoch, under one key.
    epoch: ShmTable<u32, 1>,
    cfg: Config,
}

impl State {
    /// Bytes each of the three tables of `cap` entries needs.
    #[cfg(test)]
    #[must_use]
    pub fn table_bytes(cap: usize) -> usize {
        ShmTable::<Account, KEY_LEN>::bytes_needed(cap)
            .max(ShmTable::<Limits, KEY_LEN>::bytes_needed(cap))
            .max(ShmTable::<u32, KEY_LEN>::bytes_needed(cap))
            .max(ShmTable::<Ticket, CALLID_LEN>::bytes_needed(cap))
            .max(ShmTable::<u32, 1>::bytes_needed(1))
    }

    /// Allocate the state in `OpenSIPS` shared memory (in `mod_init`).
    #[must_use]
    pub fn new_shm(cap: usize, calls_cap: usize, cfg: Config) -> Option<Self> {
        Some(Self {
            accounts: ShmTable::new_shm(cap)?,
            limits: ShmTable::new_shm(cap)?,
            overrides: ShmTable::new_shm(cap)?,
            calls: ShmTable::new_shm(calls_cap)?,
            epoch: ShmTable::new_shm(1)?,
            cfg,
        })
    }

    /// Lay the state out in three caller-provided regions.
    ///
    /// # Safety
    /// As for [`ShmTable::init_in`]; each region must hold
    /// [`Self::table_bytes`]`(cap)` bytes.
    #[cfg(test)]
    pub unsafe fn init_in(regions: [*mut u8; 5], cap: usize, cfg: Config) -> Self {
        Self {
            accounts: ShmTable::init_in(regions[0], cap),
            limits: ShmTable::init_in(regions[1], cap),
            overrides: ShmTable::init_in(regions[2], cap),
            calls: ShmTable::init_in(regions[3], cap),
            epoch: ShmTable::init_in(regions[4], 1),
            cfg,
        }
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The limit that applies: an override, else the limits file, else
    /// the default.
    #[must_use]
    pub fn limit(&self, key: &[u8], dir: Dir) -> u32 {
        if let Some(o) = self.overrides.get(key) {
            return o;
        }
        self.limits.get(key).map_or(self.cfg.default_limit, |l| l.get(dir))
    }

    /// The current reset epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch.get(b"e").unwrap_or(0)
    }

    /// The account as it counts now: one from before the last reset is
    /// empty, a new one belongs to the current epoch.
    fn current(&self, v: Option<Account>) -> Account {
        let cur = self.epoch();
        v.filter(|a| a.epoch == cur).unwrap_or(Account { epoch: cur, ..Account::default() })
    }

    /// Update an account; when a new account finds the table full, drop
    /// the accounts of earlier epochs and try again.
    fn update_account<R>(&self, key: &[u8], mut f: impl FnMut(&mut Option<Account>) -> R) -> Result<R, TableError> {
        match self.accounts.update(key, &mut f) {
            Err(TableError::Full) => {
                let cur = self.epoch();
                self.accounts.retain(|_, a| a.epoch == cur);
                self.accounts.update(key, f)
            }
            r => r,
        }
    }

    /// Current number of calls.
    #[must_use]
    pub fn count(&self, key: &[u8], dir: Dir) -> u32 {
        let cur = self.epoch();
        self.accounts.get(key).filter(|a| a.epoch == cur).map_or(0, |a| a.count(dir))
    }

    /// Compare the count with the limit without taking a call. A blocked
    /// account starts its cooldown, as with [`Self::acquire`].
    pub fn check(&self, key: &[u8], dir: Dir, now: i64) -> Verdict {
        let limit = self.limit(key, dir);
        let cfg = self.cfg;
        self.update_account(key, |v| {
            let mut a = self.current(*v);
            if a.cooldown_until > now {
                return Verdict::Cooldown;
            }
            let count = a.count(dir);
            if count < limit {
                return Verdict::Allowed { count, limit };
            }
            if cfg.cooldown_secs > 0 {
                a.cooldown_until = now + cfg.cooldown_secs;
                *v = Some(a);
            }
            Verdict::Blocked { count, limit }
        })
        // a full table cannot record the cooldown: still blocked
        .unwrap_or(Verdict::Blocked { count: 0, limit })
    }

    /// Take a call if the account is below its limit: the check and the
    /// increment are one step for all workers together.
    ///
    /// # Errors
    /// The account name is too long, or a new account finds the table full.
    #[cfg(test)]
    pub fn acquire(&self, key: &[u8], dir: Dir, now: i64) -> Result<Verdict, TableError> {
        self.acquire_ticket(key, dir, now).map(|(v, _)| v)
    }

    /// [`Self::acquire`], with the epoch the call was counted in, for
    /// [`Self::track`].
    ///
    /// # Errors
    /// As for [`Self::acquire`].
    pub fn acquire_ticket(&self, key: &[u8], dir: Dir, now: i64) -> Result<(Verdict, u32), TableError> {
        let limit = self.limit(key, dir);
        let cfg = self.cfg;
        self.update_account(key, |v| {
            let mut a = self.current(*v);
            if a.cooldown_until > now {
                return (Verdict::Cooldown, a.epoch);
            }
            let count = a.count(dir);
            if count < limit {
                let n = a.add_call(dir, now);
                *v = Some(a);
                return (Verdict::Allowed { count: n, limit }, a.epoch);
            }
            if cfg.cooldown_secs > 0 {
                a.cooldown_until = now + cfg.cooldown_secs;
                *v = Some(a);
            }
            (Verdict::Blocked { count, limit }, a.epoch)
        })
    }

    /// Count a call without checking the limit.
    ///
    /// # Errors
    /// As for [`Self::acquire`].
    pub fn inc(&self, key: &[u8], dir: Dir, now: i64) -> Result<u32, TableError> {
        self.update_account(key, |v| {
            let mut a = self.current(*v);
            let n = a.add_call(dir, now);
            *v = Some(a);
            n
        })
    }

    /// End a call. Returns the new count, or `None` when the account had
    /// no call to end (nothing changes then).
    pub fn release(&self, key: &[u8], dir: Dir, now: i64) -> Option<u32> {
        self.release_in(key, dir, now, None)
    }

    /// Release one call; with `epoch`, only if the account is still
    /// counted in it.
    fn release_in(&self, key: &[u8], dir: Dir, now: i64, epoch: Option<u32>) -> Option<u32> {
        let cfg = self.cfg;
        let cur = self.epoch();
        self.accounts
            .update(key, |v| {
                let mut a = (*v).filter(|a| a.epoch == cur && epoch.is_none_or(|e| e == a.epoch))?;
                if a.count(dir) == 0 {
                    return None;
                }
                let c = a.counter(dir);
                *c -= 1;
                let n = *c;
                if dir != Dir::Total {
                    a.total = a.total.saturating_sub(1);
                }
                *v = if a.idle(now, &cfg) { None } else { Some(a) };
                Some(n)
            })
            .ok()
            .flatten()
    }

    /// Whether the account started `burst_threshold` calls within the
    /// last `burst_window_secs`.
    #[must_use]
    pub fn burst(&self, key: &[u8], now: i64) -> bool {
        let t = self.cfg.burst_threshold;
        let cur = self.epoch();
        t > 0
            && self
                .accounts
                .get(key)
                .is_some_and(|a| a.epoch == cur && a.recent_starts(now, self.cfg.burst_window_secs) >= t)
    }

    /// Replace the limits file entries. Entries are updated in place and
    /// then the dropped ones removed, so no account briefly loses its limit.
    ///
    /// # Errors
    /// The limits table cannot hold all entries.
    pub fn load_limits(&self, entries: &[(Vec<u8>, Limits)]) -> Result<usize, TableError> {
        for (k, l) in entries {
            self.limits.update(k, |v| *v = Some(*l))?;
        }
        let keep: HashSet<&[u8]> = entries.iter().map(|(k, _)| k.as_slice()).collect();
        self.limits.retain(|k, _| keep.contains(k));
        Ok(entries.len())
    }

    /// Set a runtime limit for an account, over the limits file.
    ///
    /// # Errors
    /// As for [`Self::acquire`].
    pub fn set_override(&self, key: &[u8], limit: u32) -> Result<(), TableError> {
        self.overrides.update(key, |v| *v = Some(limit))
    }

    pub fn clear_override(&self, key: &[u8]) {
        self.overrides.remove(key);
    }

    #[must_use]
    pub fn override_of(&self, key: &[u8]) -> Option<u32> {
        self.overrides.get(key)
    }

    /// Forget every call count, cooldown and call start: start a new
    /// epoch. The accounts of the old one are dropped when room is needed.
    pub fn reset_counts(&self) {
        let _ = self.epoch.update(b"e", |e| *e = Some(e.unwrap_or(0).wrapping_add(1)));
    }

    /// Record a slot `key` took (in `epoch`, from
    /// [`Self::acquire_ticket`]) under the call's Call-ID.
    ///
    /// # Errors
    /// The Call-ID is empty or too long, the account is too long, or the
    /// table (or the Call-ID's [`LEGS`] slots) is full.
    pub fn track(&self, call_id: &[u8], key: &[u8], dir: Dir, epoch: u32) -> Result<(), TableError> {
        if call_id.is_empty() || key.is_empty() || key.len() > KEY_LEN {
            return Err(TableError::KeyTooLong);
        }
        let mut leg = Leg { dir, epoch, key_len: key.len() as u16, key: [0; KEY_LEN] };
        leg.key[..key.len()].copy_from_slice(key);
        self.calls.update(call_id, |v| {
            let mut t = v.unwrap_or(Ticket { n: 0, legs: [leg; LEGS] });
            if usize::from(t.n) == LEGS {
                return Err(TableError::Full);
            }
            t.legs[usize::from(t.n)] = leg;
            t.n += 1;
            *v = Some(t);
            Ok(())
        })?
    }

    /// End the call tracked under `call_id`: release every slot it took.
    /// `None` when no call is tracked under it (never tracked, or already
    /// ended, by any process).
    pub fn end_call(&self, call_id: &[u8], now: i64) -> Option<Ended> {
        if call_id.is_empty() {
            return None;
        }
        let t = self.calls.remove(call_id)?;
        let mut released = false;
        for l in &t.legs[..usize::from(t.n)] {
            let key = &l.key[..usize::from(l.key_len)];
            released |= self.release_in(key, l.dir, now, Some(l.epoch)).is_some();
        }
        Some(Ended { account: t.legs[0].key[..usize::from(t.legs[0].key_len)].to_vec(), released })
    }

    /// Calls tracked by Call-ID.
    #[cfg(test)]
    #[must_use]
    pub fn tracked_calls(&self) -> usize {
        self.calls.len()
    }

    /// Accounts counted since the last reset.
    #[must_use]
    pub fn tracked_accounts(&self) -> usize {
        let mut n = 0;
        self.for_each_account(|_, _| n += 1);
        n
    }

    /// Visit every account counted since the last reset.
    pub fn for_each_account(&self, mut f: impl FnMut(&[u8], AccountView)) {
        let cur = self.epoch();
        self.accounts.for_each(|k, a| {
            if a.epoch == cur {
                f(k, AccountView {
                    total: a.total,
                    inbound: a.inbound,
                    outbound: a.outbound,
                    cooldown_until: a.cooldown_until,
                });
            }
        });
    }
}

#[cfg(test)]
mod tests;
