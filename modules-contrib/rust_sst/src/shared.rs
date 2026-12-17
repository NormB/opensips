//! What every process shares: the session of each dialog, the account
//! policies, and the Min-SE learned per destination. All in `OpenSIPS`
//! shared memory, so a refresh handled by any worker updates the one
//! session, `sst_show` (MI) and `sst_status()` see every dialog, and a
//! policy reload or a learned Min-SE applies everywhere at once.

use crate::negotiate::{Refresher, Session, RFC_MIN_SE};
use opensips_rs::shm_table::{ShmTable, TableError};

/// Bytes of a Call-ID kept for display.
pub const CALLID_SHOWN: usize = 128;
/// Longest account name in the policies file.
pub const ACCOUNT_LEN: usize = 128;
/// Longest destination host.
pub const HOST_LEN: usize = 128;

/// A dialog's identity: its hash entry and id.
#[must_use]
pub fn dialog_key(h_entry: u32, h_id: u32) -> [u8; 8] {
    ((u64::from(h_entry) << 32) | u64::from(h_id)).to_be_bytes()
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub session: Session,
    callid_len: u8,
    callid: [u8; CALLID_SHOWN],
    dest_len: u8,
    dest: [u8; HOST_LEN],
}

impl Entry {
    #[must_use]
    pub fn callid(&self) -> &[u8] {
        &self.callid[..usize::from(self.callid_len)]
    }

    #[must_use]
    pub fn dest(&self) -> &[u8] {
        &self.dest[..usize::from(self.dest_len)]
    }
}

/// An account's timer policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub interval: u32,
    pub min_se: u32,
    pub refresher: Option<Refresher>,
}

#[derive(Debug, Default)]
pub struct ParsedPolicies {
    pub entries: Vec<(Vec<u8>, Policy)>,
    pub skipped: usize,
}

/// `account,interval,min_se,refresher` lines; `#` comments and blank
/// lines are ignored. Interval and Min-SE are raised to 90.
#[must_use]
pub fn parse_policies(text: &[u8]) -> ParsedPolicies {
    let mut out = ParsedPolicies::default();
    for raw in text.split(|&c| c == b'\n') {
        let line = trim(raw);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let f: Vec<&[u8]> = line.split(|&c| c == b',').map(trim).collect();
        match policy_line(&f) {
            Some(e) => out.entries.push(e),
            None => out.skipped += 1,
        }
    }
    out
}

pub struct Shared {
    sessions: ShmTable<Entry, 8>,
    policies: ShmTable<Policy, ACCOUNT_LEN>,
    learned: ShmTable<u32, HOST_LEN>,
}

impl Shared {
    #[must_use]
    pub fn region_bytes(dialogs: usize, policies: usize, hosts: usize) -> [usize; 3] {
        [
            ShmTable::<Entry, 8>::bytes_needed(dialogs),
            ShmTable::<Policy, ACCOUNT_LEN>::bytes_needed(policies),
            ShmTable::<u32, HOST_LEN>::bytes_needed(hosts),
        ]
    }

    /// # Safety
    /// As for [`ShmTable::init_in`], with sizes from [`Self::region_bytes`].
    pub unsafe fn init_in(regions: [*mut u8; 3], dialogs: usize, policies: usize, hosts: usize) -> Self {
        Self {
            sessions: ShmTable::init_in(regions[0], dialogs),
            policies: ShmTable::init_in(regions[1], policies),
            learned: ShmTable::init_in(regions[2], hosts),
        }
    }

    /// Track a new dialog. The Call-ID is kept (truncated) for display.
    pub fn start(&self, key: [u8; 8], callid: &[u8], dest: &[u8], session: Session) -> Result<(), TableError> {
        let mut e = Entry { session, callid_len: 0, callid: [0; CALLID_SHOWN], dest_len: 0, dest: [0; HOST_LEN] };
        let n = callid.len().min(CALLID_SHOWN);
        e.callid[..n].copy_from_slice(&callid[..n]);
        e.callid_len = n as u8;
        let n = dest.len().min(HOST_LEN);
        e.dest[..n].copy_from_slice(&dest[..n]);
        e.dest_len = n as u8;
        self.sessions.update(&key, |slot| *slot = Some(e))
    }

    /// Run `f` on a dialog's session, under the table lock.
    pub fn with_session<R>(&self, key: [u8; 8], f: impl FnOnce(&mut Session) -> R) -> Option<R> {
        self.sessions
            .update(&key, |slot| slot.as_mut().map(|e| f(&mut e.session)))
            .ok()
            .flatten()
    }

    pub fn get(&self, key: [u8; 8]) -> Option<Entry> {
        self.sessions.get(&key)
    }

    /// Stop tracking a dialog; `None` if it was not tracked (or already ended).
    pub fn end(&self, key: [u8; 8]) -> Option<Entry> {
        self.sessions.remove(&key)
    }

    #[cfg(test)]
    #[must_use]
    pub fn active(&self) -> usize {
        self.sessions.len()
    }

    pub fn for_each(&self, f: impl FnMut(&Entry)) {
        let mut f = f;
        self.sessions.for_each(|_, e| f(e));
    }

    /// Replace the policies with `entries`; on failure the old ones stay
    /// in place for the accounts not yet written.
    pub fn load_policies(&self, entries: &[(Vec<u8>, Policy)]) -> Result<usize, TableError> {
        for (account, policy) in entries {
            self.policies.update(account, |slot| *slot = Some(*policy))?;
        }
        self.policies.retain(|k, _| entries.iter().any(|(a, _)| a.as_slice() == k));
        Ok(entries.len())
    }

    #[must_use]
    pub fn policy(&self, account: &[u8]) -> Option<Policy> {
        self.policies.get(account)
    }

    /// A 422 from `host` asked for `min_se`: remember the highest.
    pub fn learn(&self, host: &[u8], min_se: u32) {
        if host.is_empty() || min_se == 0 {
            return;
        }
        let _ = self.learned.update(host, |slot| {
            if slot.is_none_or(|v| min_se > v) {
                *slot = Some(min_se);
            }
        });
    }

    #[must_use]
    pub fn learned(&self, host: &[u8]) -> Option<u32> {
        self.learned.get(host)
    }
}

fn policy_line(f: &[&[u8]]) -> Option<(Vec<u8>, Policy)> {
    let [account, interval, min_se, refresher] = f else { return None };
    if account.is_empty() || account.len() > ACCOUNT_LEN || account.contains(&0) {
        return None;
    }
    let interval = number(interval).filter(|&n| n > 0)?;
    let min_se = number(min_se)?;
    let refresher = match *refresher {
        b"" => None,
        r => Some(Refresher::parse(std::str::from_utf8(r).ok()?)?),
    };
    Some((account.to_vec(), Policy {
        interval: interval.max(RFC_MIN_SE),
        min_se: min_se.max(RFC_MIN_SE),
        refresher,
    }))
}

fn trim(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\r');
    let start = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !ws(c)).map_or(start, |e| e + 1);
    &b[start..end]
}

fn number(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

#[cfg(test)]
mod tests;
