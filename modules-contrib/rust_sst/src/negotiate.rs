//! RFC 4028 session timer negotiation, as a proxy does it: what to do to
//! a message, and what the session's interval becomes. Ported from the
//! `sst` module's handlers (modules/sst/sst_handlers.c), so both modules
//! behave the same way; pure, so every branch is unit-tested.

/// RFC 4028 lowest Min-SE.
pub const RFC_MIN_SE: u32 = 90;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresher {
    Uac,
    Uas,
}

impl Refresher {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uac => "uac",
            Self::Uas => "uas",
        }
    }

    /// `uac` or `uas`, any case, surrounding blanks ignored.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("uac") {
            Some(Self::Uac)
        } else if s.eq_ignore_ascii_case("uas") {
            Some(Self::Uas)
        } else {
            None
        }
    }
}

/// Who asked for, or supports, session timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    None,
    Uac,
    Uas,
    Proxy,
}

/// The session timer headers of one message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgInfo {
    /// Session-Expires delta-seconds (0: absent or invalid).
    pub se: u32,
    pub refresher: Option<Refresher>,
    /// Min-SE (0: absent or invalid).
    pub min_se: u32,
    /// `timer` in Supported.
    pub supported: bool,
}

/// The local policy for one dialog: module defaults, or the account's
/// policy, raised by a learned Min-SE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Local {
    pub interval: u32,
    pub min_se: u32,
    /// `force_refresher`: written into every Session-Expires we add.
    pub force: Option<Refresher>,
}

/// One dialog's session timer state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub requester: Party,
    pub supported: Party,
    pub interval: u32,
    pub refresher: Option<Refresher>,
    pub local: Local,
    pub refreshes: u32,
    pub started: i64,
    pub last_refresh: i64,
}

/// A change to the message being handled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// Remove every Min-SE header.
    RemoveMinSe,
    /// Append this header line (with CRLF).
    Append(String),
    /// Make sure `timer` is in Require.
    RequireTimer,
}

/// What a reply does to the session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplyOutcome {
    /// New dialog lifetime.
    pub lifetime: Option<u32>,
    pub edits: Vec<Edit>,
    /// A 422's Min-SE, for adaptive learning.
    pub learned_min_se: Option<u32>,
}

/// An in-dialog request, by method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Within {
    /// re-INVITE or UPDATE: a refresh.
    Refresh,
    /// ACK or PRACK: the dialog module resets the lifetime; set it again.
    AckOrPrack,
    Other,
}

/// Session-Expires value: `delta-seconds *(;param)`. Returns `None` when
/// the delta is not a positive number.
#[must_use]
pub fn parse_session_expires(value: &str) -> Option<(u32, Option<Refresher>)> {
    let mut parts = value.split(';');
    let delta = parse_delta(parts.next()?)?;
    let refresher = parts
        .filter_map(|p| p.split_once('='))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("refresher"))
        .and_then(|(_, v)| Refresher::parse(v));
    Some((delta, refresher))
}

/// Min-SE value: `delta-seconds *(;param)`.
#[must_use]
pub fn parse_min_se(value: &str) -> Option<u32> {
    parse_delta(value.split(';').next()?)
}

/// Whether a Supported (or Require) header value lists `timer`.
#[must_use]
pub fn lists_timer(value: &str) -> bool {
    value.split(',').any(|t| t.trim().eq_ignore_ascii_case("timer"))
}

/// An initial INVITE: the session it starts and the changes to the
/// INVITE. Too small an interval from a UAC that supports timers is left
/// to the script (`sst_check()` and a 422).
#[must_use]
pub fn on_invite(m: &MsgInfo, local: &Local, now: i64) -> (Session, Vec<Edit>) {
    let our_min = local.min_se.max(RFC_MIN_SE);
    let our_interval = local.interval.max(our_min);
    let mut s = Session {
        requester: if m.se > 0 { Party::Uac } else { Party::None },
        supported: if m.supported { Party::Uac } else { Party::None },
        interval: our_interval,
        refresher: local.force.or(m.refresher),
        local: Local { interval: our_interval, min_se: our_min, force: local.force },
        refreshes: 0,
        started: now,
        last_refresh: now,
    };
    let mut edits = Vec::new();
    if m.se > 0 {
        if m.se >= our_min {
            s.interval = m.se;
        } else if !m.supported {
            // the UAC cannot handle a 422: raise Min-SE on its behalf
            if m.min_se > 0 {
                edits.push(Edit::RemoveMinSe);
            }
            s.interval = our_min.max(m.min_se);
            edits.push(Edit::Append(format!("Min-SE: {}\r\n", s.interval)));
        }
    } else {
        // nobody asked for timers: the proxy does
        s.interval = m.min_se.max(our_min);
        if m.min_se > 0 && m.min_se < our_min {
            edits.push(Edit::RemoveMinSe);
            edits.push(Edit::Append(format!("Min-SE: {}\r\n", s.interval)));
        }
        s.interval = s.interval.max(our_interval);
        s.requester = Party::Proxy;
        edits.push(Edit::Append(match local.force {
            Some(r) => format!("Session-Expires: {};refresher={}\r\n", s.interval, r.as_str()),
            None => format!("Session-Expires: {}\r\n", s.interval),
        }));
    }
    (s, edits)
}

/// A reply in the dialog (to the INVITE, or within it). `refreshable`:
/// the CSeq method is INVITE or UPDATE. `no_timer_lifetime`: the dialog
/// lifetime when neither side supports timers.
#[must_use]
pub fn on_reply(s: &mut Session, status: u32, refreshable: bool, m: &MsgInfo, no_timer_lifetime: u32) -> ReplyOutcome {
    let mut out = ReplyOutcome::default();
    if status == 422 {
        if m.min_se > 0 {
            s.interval = s.interval.max(m.min_se);
            out.learned_min_se = Some(m.min_se);
        }
        return out;
    }
    if !(200..300).contains(&status) || !refreshable {
        return out;
    }
    if s.supported != Party::Uac {
        s.supported = if m.supported { Party::Uas } else { Party::None };
    }
    if m.se > 0 {
        s.interval = negotiated(s, m);
        if m.refresher.is_some() {
            s.refresher = s.local.force.or(m.refresher);
        }
    } else if s.supported == Party::Uac {
        // the UAS ignored timers but the UAC handles them: it refreshes
        s.interval = negotiated(s, m);
        let r = s.local.force.unwrap_or(Refresher::Uac);
        s.refresher = Some(r);
        out.edits.push(Edit::Append(format!("Session-Expires: {};refresher={}\r\n", s.interval, r.as_str())));
        out.edits.push(Edit::RequireTimer);
    } else {
        s.interval = no_timer_lifetime;
    }
    out.lifetime = Some(s.interval);
    out
}

/// An in-dialog request: returns the dialog lifetime to set.
pub fn on_request_within(s: &mut Session, kind: Within, m: &MsgInfo, now: i64) -> Option<u32> {
    match kind {
        Within::Refresh => {
            if m.se > 0 {
                s.interval = negotiated(s, m);
            }
            s.supported = if m.supported { Party::Uac } else { Party::None };
            s.refreshes = s.refreshes.saturating_add(1);
            s.last_refresh = now;
            Some(s.interval)
        }
        Within::AckOrPrack => Some(s.interval),
        Within::Other => None,
    }
}

/// `sst_check()`: whether the INVITE's interval is acceptable, and the
/// (interval, Min-SE) to use. Ported from the previous `rust_sst`.
#[must_use]
pub fn check(requested: u32, requested_min_se: u32, our_min_se: u32) -> (bool, u32, u32) {
    // RFC 4028: never below 90 s, whatever the script asks
    let our_min_se = our_min_se.max(RFC_MIN_SE);
    let effective_min_se = requested_min_se.max(our_min_se);
    if requested > 0 && requested < effective_min_se {
        (false, 0, effective_min_se)
    } else if requested > 0 {
        (true, requested, effective_min_se)
    } else {
        (true, our_min_se.saturating_mul(2).max(effective_min_se), effective_min_se)
    }
}

/// `sst_update()`: the Session-Expires and Min-SE values for a 2xx.
#[must_use]
pub fn update_values(interval: u32, min_se: u32, refresher: Refresher, default_interval: u32, default_min_se: u32) -> (String, String) {
    let min_se = if min_se > 0 { min_se } else { default_min_se }.max(RFC_MIN_SE);
    let interval = if interval > 0 { interval } else { default_interval }.max(min_se);
    (format!("{interval};refresher={}", refresher.as_str()), min_se.to_string())
}

/// The interval after a Session-Expires from the other side, as the
/// `sst` module computes it.
fn negotiated(s: &Session, m: &MsgInfo) -> u32 {
    if s.local.interval > m.min_se {
        s.local.interval
    } else {
        m.se.max(s.local.min_se)
    }
}

/// A positive delta-seconds: ASCII digits only, no overflow.
fn parse_delta(v: &str) -> Option<u32> {
    let v = v.trim();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok().filter(|&n| n > 0)
}

#[cfg(test)]
mod tests;
