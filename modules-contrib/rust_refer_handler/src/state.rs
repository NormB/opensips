//! The transfers being tracked, in `OpenSIPS` shared memory: a REFER
//! recorded by one worker is updated by a NOTIFY in any other, and the
//! MI process lists them all. Pure apart from the table, and times are
//! passed in, so all of it is unit-tested.

use opensips_rs::shm_table::{ShmTable, TableError};
use std::sync::atomic::{AtomicI64, Ordering};

/// Longest Call-ID a transfer can be tracked under.
pub const CALLID_LEN: usize = 256;
/// Bytes of Refer-To and Replaces kept.
pub const URI_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pending,
    Trying,
    Success,
    Failed,
}

impl Status {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Trying => "trying",
            Self::Success => "success",
            Self::Failed => "failed",
        }
    }

    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(self, Self::Success | Self::Failed)
    }
}

#[derive(Clone, Copy)]
pub struct Transfer {
    pub status: Status,
    pub created: i64,
    pub updated: i64,
    pub notifies: u32,
    pub notify_cseq: u32,
    /// Failed because no final NOTIFY came within the transfer timeout.
    pub timed_out: bool,
    refer_to_len: u16,
    refer_to: [u8; URI_LEN],
    replaces_len: u16,
    replaces: [u8; URI_LEN],
}

impl Transfer {
    #[must_use]
    pub fn refer_to(&self) -> &[u8] {
        &self.refer_to[..usize::from(self.refer_to_len)]
    }

    /// The Replaces of an attended transfer (empty for a blind one).
    #[must_use]
    pub fn replaces(&self) -> &[u8] {
        &self.replaces[..usize::from(self.replaces_len)]
    }
}

/// A status change, to count and publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub call_id: Vec<u8>,
    pub refer_to: Vec<u8>,
    pub from: Status,
    pub to: Status,
}

/// What a sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    /// Transfers failed for want of a final NOTIFY in time.
    pub timed_out: Vec<Change>,
    /// Transfers forgotten after `expire_secs`; how many were not final.
    pub removed: usize,
    pub removed_unfinished: usize,
}

/// The status a NOTIFY's sipfrag status code means.
#[must_use]
pub fn status_for(code: u16) -> Option<Status> {
    match code {
        100..=199 => Some(Status::Trying),
        200..=299 => Some(Status::Success),
        300..=699 => Some(Status::Failed),
        _ => None,
    }
}

/// The status code of a message/sipfrag body (`SIP/2.0 200 OK`).
#[must_use]
pub fn sipfrag_code(body: &str) -> Option<u16> {
    let line = body.trim_start().lines().next()?;
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next()?;
    let code = parts.next()?;
    if !version.eq_ignore_ascii_case("SIP/2.0") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// The reason phrase used in a sipfrag we build.
#[must_use]
pub fn reason(code: u16) -> &'static str {
    match code {
        100 => "Trying",
        180 => "Ringing",
        181 => "Call Is Being Forwarded",
        182 => "Queued",
        183 => "Session Progress",
        200 => "OK",
        202 => "Accepted",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        480 => "Temporarily Unavailable",
        486 => "Busy Here",
        487 => "Request Terminated",
        500 => "Server Internal Error",
        503 => "Service Unavailable",
        603 => "Decline",
        _ => match code / 100 {
            1 => "Trying",
            2 => "OK",
            3 => "Redirection",
            4 => "Request Failure",
            5 => "Server Failure",
            _ => "Global Failure",
        },
    }
}

/// A parsed Replaces header (RFC 3891): Call-ID, to-tag and from-tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaces {
    pub call_id: String,
    pub from_tag: String,
    pub to_tag: String,
}

/// Parse a Replaces value; `None` unless it has a Call-ID and both tags.
#[must_use]
pub fn parse_replaces(value: &str) -> Option<Replaces> {
    let decoded = percent_decode(value);
    let mut parts = decoded.split(';');
    let call_id = parts.next()?.trim();
    let (mut from_tag, mut to_tag) = (None, None);
    for p in parts {
        let Some((name, v)) = p.split_once('=') else { continue };
        let (name, v) = (name.trim(), v.trim());
        if v.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("from-tag") {
            from_tag = Some(v.to_string());
        } else if name.eq_ignore_ascii_case("to-tag") {
            to_tag = Some(v.to_string());
        }
    }
    if call_id.is_empty() {
        return None;
    }
    Some(Replaces { call_id: call_id.to_string(), from_tag: from_tag?, to_tag: to_tag? })
}

/// The URI of a Refer-To value, as patterns match it: inside `<>` when
/// present, without URI parameters or headers.
#[must_use]
pub fn target_uri(refer_to: &str) -> &str {
    let s = refer_to.trim();
    let s = match s.find('<') {
        Some(i) => {
            let inner = &s[i + 1..];
            &inner[..inner.find('>').unwrap_or(inner.len())]
        }
        None => s,
    };
    s[..s.find([';', '?']).unwrap_or(s.len())].trim()
}

/// `allowed_targets`: comma-separated glob patterns.
#[must_use]
pub fn parse_patterns(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
}

/// Whether a transfer to `refer_to` is allowed (no patterns: all are).
#[must_use]
pub fn target_allowed(refer_to: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let uri = target_uri(refer_to);
    !uri.is_empty() && patterns.iter().any(|p| rust_common::glob::glob_match(p, uri))
}

/// The Replaces carried in a Refer-To URI (`?Replaces=...`, the
/// attended-transfer form), percent-decoded.
#[must_use]
pub fn embedded_replaces(refer_to: &str) -> Option<String> {
    let s = refer_to.trim();
    let uri = match s.find('<') {
        Some(i) => {
            let inner = &s[i + 1..];
            &inner[..inner.find('>').unwrap_or(inner.len())]
        }
        None => s,
    };
    let (_, headers) = uri.split_once('?')?;
    headers.split('&').find_map(|h| {
        let (name, value) = h.split_once('=')?;
        (name.trim().eq_ignore_ascii_case("replaces") && !value.is_empty()).then(|| percent_decode(value))
    })
}

/// A status argument: a code (`"200"`) or a sipfrag (`"SIP/2.0 200 OK"`).
#[must_use]
pub fn status_arg(arg: &str) -> Option<u16> {
    let a = arg.trim();
    if !a.is_empty() && a.len() <= 3 && a.bytes().all(|b| b.is_ascii_digit()) {
        return a.parse().ok();
    }
    sipfrag_code(a)
}

/// The Subscription-State of a NOTIFY reporting `code` (RFC 3515).
#[must_use]
pub fn subscription_state(code: u16) -> &'static str {
    if code >= 200 { "terminated;reason=noresource" } else { "active" }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TrackError {
    BadCallId,
    Full,
}

pub struct Transfers {
    table: ShmTable<Transfer, CALLID_LEN>,
    last_sweep: *const AtomicI64,
    pub expire_secs: i64,
    pub timeout_secs: i64,
}

unsafe impl Send for Transfers {}
unsafe impl Sync for Transfers {}

impl Transfers {
    #[must_use]
    pub fn region_bytes(cap: usize) -> [usize; 2] {
        [ShmTable::<Transfer, CALLID_LEN>::bytes_needed(cap), std::mem::size_of::<AtomicI64>()]
    }

    /// # Safety
    /// As for [`ShmTable::init_in`], with sizes from [`Self::region_bytes`].
    pub unsafe fn init_in(regions: [*mut u8; 2], cap: usize, expire_secs: i64, timeout_secs: i64) -> Self {
        let last = regions[1].cast::<AtomicI64>();
        last.write(AtomicI64::new(0));
        Self { table: ShmTable::init_in(regions[0], cap), last_sweep: last, expire_secs, timeout_secs }
    }

    /// Record a REFER (attended when `replaces` is given). A Call-ID
    /// already tracked starts over. Returns the status it replaced.
    pub fn refer(&self, call_id: &[u8], refer_to: &[u8], replaces: Option<&[u8]>, now: i64) -> Result<Option<Status>, TrackError> {
        if call_id.is_empty() || call_id.len() > CALLID_LEN {
            return Err(TrackError::BadCallId);
        }
        let mut t = Transfer {
            status: Status::Pending,
            created: now,
            updated: now,
            notifies: 0,
            notify_cseq: 0,
            timed_out: false,
            refer_to_len: 0,
            refer_to: [0; URI_LEN],
            replaces_len: 0,
            replaces: [0; URI_LEN],
        };
        let n = refer_to.len().min(URI_LEN);
        t.refer_to[..n].copy_from_slice(&refer_to[..n]);
        t.refer_to_len = n as u16;
        if let Some(r) = replaces {
            let n = r.len().min(URI_LEN);
            t.replaces[..n].copy_from_slice(&r[..n]);
            t.replaces_len = n as u16;
        }
        self.table
            .update(call_id, |slot| slot.replace(t).map(|old| old.status))
            .map_err(|e| match e {
                TableError::Full => TrackError::Full,
                TableError::KeyTooLong => TrackError::BadCallId,
            })
    }

    /// A NOTIFY with sipfrag `code`: `None` for an untracked Call-ID,
    /// else the change (`from == to` when nothing changed: final states
    /// stay final).
    pub fn notify(&self, call_id: &[u8], code: u16, now: i64) -> Option<Change> {
        self.table
            .update(call_id, |slot| {
                let t = slot.as_mut()?;
                t.notifies = t.notifies.saturating_add(1);
                t.updated = now;
                let from = t.status;
                if !from.is_final() {
                    if let Some(s) = status_for(code) {
                        t.status = s;
                    }
                }
                Some(Change { call_id: call_id.to_vec(), refer_to: t.refer_to().to_vec(), from, to: t.status })
            })
            .ok()
            .flatten()
    }

    #[must_use]
    pub fn get(&self, call_id: &[u8]) -> Option<Transfer> {
        self.table.get(call_id)
    }

    /// The CSeq for the next NOTIFY we send for this transfer.
    pub fn next_cseq(&self, call_id: &[u8]) -> Option<u32> {
        self.table
            .update(call_id, |slot| {
                slot.as_mut().map(|t| {
                    t.notify_cseq = t.notify_cseq.wrapping_add(1).max(1);
                    t.notify_cseq
                })
            })
            .ok()
            .flatten()
    }

    /// Fail transfers past the timeout and forget those past
    /// `expire_secs`.
    pub fn sweep(&self, now: i64) -> Sweep {
        let mut out = Sweep::default();
        let (timeout, expire) = (self.timeout_secs, self.expire_secs);
        self.table.retain(|call_id, t| {
            if !t.status.is_final() && now - t.created >= timeout {
                out.timed_out.push(Change {
                    call_id: call_id.to_vec(),
                    refer_to: t.refer_to().to_vec(),
                    from: t.status,
                    to: Status::Failed,
                });
                t.status = Status::Failed;
                t.timed_out = true;
                t.updated = now;
            }
            if now - t.created >= expire {
                out.removed += 1;
                out.removed_unfinished += usize::from(!t.status.is_final());
                return false;
            }
            true
        });
        out
    }

    /// [`Self::sweep`], at most once a second across all processes.
    pub fn maybe_sweep(&self, now: i64) -> Option<Sweep> {
        let last = unsafe { &*self.last_sweep };
        let prev = last.load(Ordering::Acquire);
        if now <= prev || last.compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return None;
        }
        Some(self.sweep(now))
    }

    pub fn for_each(&self, f: impl FnMut(&[u8], &Transfer)) {
        let mut f = f;
        self.table.for_each(|k, t| f(k, t));
    }

    /// Forget every transfer; returns how many were not final.
    pub fn clear(&self) -> usize {
        let mut unfinished = 0;
        self.table.retain(|_, t| {
            unfinished += usize::from(!t.status.is_final());
            false
        });
        unfinished
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.table.len()
    }
}

/// `%XX` escapes decoded (a Replaces inside a Refer-To URI is escaped).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests;
