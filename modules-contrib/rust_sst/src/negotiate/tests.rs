use super::*;

const LOCAL: Local = Local { interval: 1800, min_se: 90, force: None };

fn msg(se: u32, min_se: u32, supported: bool) -> MsgInfo {
    MsgInfo { se, refresher: None, min_se, supported }
}

fn hdr(s: &str) -> Edit {
    Edit::Append(s.to_string())
}

// ---- header parsing ---------------------------------------------------

#[test]
fn session_expires_values() {
    assert_eq!(parse_session_expires("1800"), Some((1800, None)));
    assert_eq!(parse_session_expires("1800;refresher=uac"), Some((1800, Some(Refresher::Uac))));
    assert_eq!(parse_session_expires(" 1800 ; refresher = UAS "), Some((1800, Some(Refresher::Uas))));
    assert_eq!(parse_session_expires("1800;x=1;refresher=uas"), Some((1800, Some(Refresher::Uas))));
    assert_eq!(parse_session_expires("1800;refresher=proxy"), Some((1800, None)), "unknown refresher ignored");
    assert_eq!(parse_session_expires("1800;refresherx=uac"), Some((1800, None)), "only the refresher param");
    assert_eq!(parse_session_expires("1800;refresher"), Some((1800, None)));
}

#[test]
fn session_expires_rejects_garbage() {
    for v in ["", " ", "0", "-5", "abc", "18 00", "1800abc", "99999999999", "\\1800", "18\u{0}00", ";refresher=uac", "+1800"] {
        assert_eq!(parse_session_expires(v), None, "{v:?}");
    }
}

#[test]
fn min_se_values() {
    assert_eq!(parse_min_se("90"), Some(90));
    assert_eq!(parse_min_se(" 120 ;x=y"), Some(120));
    for v in ["", "0", "x", "9\u{0}0", "4294967296", "-1"] {
        assert_eq!(parse_min_se(v), None, "{v:?}");
    }
}

#[test]
fn timer_in_supported() {
    assert!(lists_timer("timer"));
    assert!(lists_timer("100rel, Timer ,replaces"));
    assert!(lists_timer("replaces,timer"));
    assert!(!lists_timer("timers"));
    assert!(!lists_timer("x-timer"));
    assert!(!lists_timer(""));
    assert!(!lists_timer("time r"));
    assert!(!lists_timer("timer\u{0}"));
}

#[test]
fn refresher_parse() {
    assert_eq!(Refresher::parse(" UAC "), Some(Refresher::Uac));
    assert_eq!(Refresher::parse("uas"), Some(Refresher::Uas));
    assert_eq!(Refresher::parse(""), None);
    assert_eq!(Refresher::parse("uacx"), None);
}

// ---- initial INVITE ---------------------------------------------------

#[test]
fn invite_without_timers_gets_session_expires() {
    let (s, edits) = on_invite(&msg(0, 0, false), &LOCAL, 100);
    assert_eq!(s.requester, Party::Proxy);
    assert_eq!(s.supported, Party::None);
    assert_eq!(s.interval, 1800);
    assert_eq!(edits, vec![hdr("Session-Expires: 1800\r\n")]);
    assert_eq!((s.started, s.last_refresh, s.refreshes), (100, 100, 0));
}

#[test]
fn invite_with_small_min_se_gets_ours() {
    let (s, edits) = on_invite(&msg(0, 60, false), &LOCAL, 0);
    assert_eq!(s.interval, 1800);
    assert_eq!(edits, vec![Edit::RemoveMinSe, hdr("Min-SE: 90\r\n"), hdr("Session-Expires: 1800\r\n")]);
}

#[test]
fn invite_with_large_min_se_raises_the_interval() {
    let (s, edits) = on_invite(&msg(0, 3600, false), &LOCAL, 0);
    assert_eq!(s.interval, 3600);
    assert_eq!(edits, vec![hdr("Session-Expires: 3600\r\n")]);
}

#[test]
fn invite_with_acceptable_session_expires_is_untouched() {
    let (s, edits) = on_invite(&MsgInfo { se: 1200, refresher: Some(Refresher::Uac), min_se: 90, supported: true }, &LOCAL, 0);
    assert_eq!(s.requester, Party::Uac);
    assert_eq!(s.supported, Party::Uac);
    assert_eq!(s.interval, 1200);
    assert_eq!(s.refresher, Some(Refresher::Uac));
    assert!(edits.is_empty());
}

#[test]
fn small_session_expires_from_a_uac_without_timers_raises_min_se() {
    let local = Local { interval: 1800, min_se: 600, force: None };
    let (s, edits) = on_invite(&msg(300, 120, false), &local, 0);
    assert_eq!(s.interval, 600);
    assert_eq!(edits, vec![Edit::RemoveMinSe, hdr("Min-SE: 600\r\n")]);
    // without a Min-SE header there is nothing to remove
    let (_, edits) = on_invite(&msg(300, 0, false), &local, 0);
    assert_eq!(edits, vec![hdr("Min-SE: 600\r\n")]);
}

#[test]
fn small_session_expires_from_a_uac_with_timers_is_left_to_the_script() {
    let local = Local { interval: 1800, min_se: 600, force: None };
    let (s, edits) = on_invite(&msg(300, 0, true), &local, 0);
    assert!(edits.is_empty());
    assert_eq!(s.interval, 1800);
}

#[test]
fn forced_refresher_goes_into_the_added_session_expires() {
    let local = Local { interval: 1800, min_se: 90, force: Some(Refresher::Uas) };
    let (s, edits) = on_invite(&msg(0, 0, false), &local, 0);
    assert_eq!(edits, vec![hdr("Session-Expires: 1800;refresher=uas\r\n")]);
    assert_eq!(s.refresher, Some(Refresher::Uas));
}

#[test]
fn local_interval_never_below_rfc_minimum() {
    let local = Local { interval: 30, min_se: 10, force: None };
    let (s, edits) = on_invite(&msg(0, 0, false), &local, 0);
    assert_eq!(s.interval, 90);
    assert_eq!(edits, vec![hdr("Session-Expires: 90\r\n")]);
}

// ---- replies ----------------------------------------------------------

fn session(m: &MsgInfo) -> Session {
    on_invite(m, &LOCAL, 0).0
}

#[test]
fn ok_with_session_expires_sets_the_lifetime() {
    let mut s = session(&msg(0, 0, false));
    let r = on_reply(&mut s, 200, true, &msg(1800, 0, true), 43200);
    assert_eq!(r.lifetime, Some(1800));
    assert!(r.edits.is_empty());
    assert_eq!(s.supported, Party::Uas);
}

#[test]
fn ok_with_larger_session_expires_than_ours() {
    let mut s = session(&msg(0, 0, false));
    // the UAS's Min-SE is above our interval: its SE wins
    let r = on_reply(&mut s, 200, true, &msg(7200, 3600, true), 43200);
    assert_eq!(r.lifetime, Some(7200));
    assert_eq!(s.interval, 7200);
}

#[test]
fn ok_without_session_expires_to_a_timer_uac_gets_one() {
    let mut s = session(&msg(1200, 0, true));
    let r = on_reply(&mut s, 200, true, &msg(0, 0, false), 43200);
    assert_eq!(r.edits, vec![hdr("Session-Expires: 1800;refresher=uac\r\n"), Edit::RequireTimer]);
    assert_eq!(r.lifetime, Some(1800));
    assert_eq!(s.refresher, Some(Refresher::Uac));
    assert_eq!(s.supported, Party::Uac, "the UAC's support is kept");
}

#[test]
fn ok_without_timers_anywhere_falls_back_to_the_long_lifetime() {
    let mut s = session(&msg(0, 0, false));
    let r = on_reply(&mut s, 200, true, &msg(0, 0, false), 43200);
    assert_eq!(r.lifetime, Some(43200));
    assert!(r.edits.is_empty());
    assert_eq!(s.interval, 43200);
}

#[test]
fn forced_refresher_in_the_added_reply_header() {
    let local = Local { interval: 1800, min_se: 90, force: Some(Refresher::Uas) };
    let (mut s, _) = on_invite(&msg(1200, 0, true), &local, 0);
    let r = on_reply(&mut s, 200, true, &msg(0, 0, false), 43200);
    assert_eq!(r.edits[0], hdr("Session-Expires: 1800;refresher=uas\r\n"));
}

#[test]
fn reply_422_raises_the_interval_and_is_learned() {
    let mut s = session(&msg(0, 0, false));
    let r = on_reply(&mut s, 422, true, &msg(0, 3600, false), 43200);
    assert_eq!(r.learned_min_se, Some(3600));
    assert_eq!(r.lifetime, None);
    assert_eq!(s.interval, 3600);
    // a 422 without a Min-SE teaches nothing
    let r = on_reply(&mut s, 422, true, &msg(0, 0, false), 43200);
    assert_eq!(r.learned_min_se, None);
}

#[test]
fn other_replies_change_nothing() {
    let mut s = session(&msg(0, 0, false));
    let before = s;
    for (status, refreshable) in [(180, true), (183, true), (486, true), (200, false), (100, true)] {
        assert_eq!(on_reply(&mut s, status, refreshable, &msg(600, 0, true), 43200), ReplyOutcome::default());
    }
    assert_eq!(s, before);
}

// ---- in-dialog requests -----------------------------------------------

#[test]
fn refresh_counts_and_resets_the_lifetime() {
    let mut s = session(&msg(1800, 0, true));
    let l = on_request_within(&mut s, Within::Refresh, &msg(1800, 0, true), 500);
    assert_eq!(l, Some(1800));
    assert_eq!((s.refreshes, s.last_refresh), (1, 500));
    on_request_within(&mut s, Within::Refresh, &msg(1800, 0, true), 900);
    assert_eq!((s.refreshes, s.last_refresh), (2, 900));
}

#[test]
fn refresh_without_session_expires_keeps_the_interval() {
    let mut s = session(&msg(1200, 0, true));
    assert_eq!(on_request_within(&mut s, Within::Refresh, &msg(0, 0, false), 10), Some(1200));
    assert_eq!(s.supported, Party::None);
}

#[test]
fn ack_resets_the_lifetime_other_requests_do_not() {
    let mut s = session(&msg(1200, 0, true));
    assert_eq!(on_request_within(&mut s, Within::AckOrPrack, &MsgInfo::default(), 10), Some(1200));
    assert_eq!(on_request_within(&mut s, Within::Other, &MsgInfo::default(), 10), None);
    assert_eq!(s.refreshes, 0);
}

// ---- script helpers ---------------------------------------------------

#[test]
fn check_accepts_rejects_and_defaults() {
    assert_eq!(check(1800, 90, 90), (true, 1800, 90));
    assert_eq!(check(60, 0, 90), (false, 0, 90));
    assert_eq!(check(100, 120, 90), (false, 0, 120));
    assert_eq!(check(0, 0, 90), (true, 180, 90));
    assert_eq!(check(0, 400, 90), (true, 400, 400));
    assert_eq!(check(0, 0, u32::MAX), (true, u32::MAX, u32::MAX), "no overflow");
}

#[test]
fn update_values_apply_defaults_and_minimums() {
    assert_eq!(update_values(0, 0, Refresher::Uas, 1800, 90), ("1800;refresher=uas".into(), "90".into()));
    assert_eq!(update_values(60, 120, Refresher::Uac, 1800, 90), ("120;refresher=uac".into(), "120".into()));
    assert_eq!(update_values(3600, 0, Refresher::Uac, 1800, 90), ("3600;refresher=uac".into(), "90".into()));
}

#[test]
fn check_never_goes_below_the_rfc_floor() {
    // an explicit Min-SE below 90 is raised to 90
    for ours in [0, 1, 50, 89] {
        assert_eq!(check(100, 0, ours), (true, 100, 90), "ours={ours}");
        assert_eq!(check(60, 0, ours), (false, 0, 90), "60 < 90, ours={ours}");
        assert_eq!(check(89, 0, ours), (false, 0, 90));
        assert_eq!(check(90, 0, ours), (true, 90, 90));
    }
    assert_eq!(check(0, 0, 50), (true, 180, 90), "no request: twice the floor");
    assert_eq!(check(100, 0, 91), (true, 100, 91));
    assert_eq!(check(u32::MAX, 0, 50), (true, u32::MAX, 90));
    assert_eq!(check(0, 0, u32::MAX), (true, u32::MAX, u32::MAX));
}

#[test]
fn update_values_never_go_below_the_rfc_floor() {
    assert_eq!(update_values(0, 50, Refresher::Uac, 1800, 90), ("1800;refresher=uac".into(), "90".into()));
    assert_eq!(update_values(60, 50, Refresher::Uas, 1800, 90), ("90;refresher=uas".into(), "90".into()));
    assert_eq!(update_values(0, 0, Refresher::Uac, 1800, 90), ("1800;refresher=uac".into(), "90".into()));
    assert_eq!(update_values(0, 120, Refresher::Uac, 1800, 90), ("1800;refresher=uac".into(), "120".into()));
}
