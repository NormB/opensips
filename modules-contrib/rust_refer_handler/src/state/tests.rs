use super::*;

fn transfers(cap: usize, expire: i64, timeout: i64) -> Transfers {
    let sizes = Transfers::region_bytes(cap);
    let region = |n: usize| unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            n,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        p.cast::<u8>()
    };
    unsafe { Transfers::init_in([region(sizes[0]), region(sizes[1])], cap, expire, timeout) }
}

fn in_children(n: usize, f: impl Fn(usize)) {
    let mut pids = Vec::new();
    for i in 0..n {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // after fork() only this thread exists: a lock another test
            // thread held may never be released, so print nothing and
            // die on a hang
            unsafe { libc::alarm(10) };
            std::panic::set_hook(Box::new(|_| {}));
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(i))).is_ok();
            unsafe { libc::_exit(i32::from(!ok)) };
        }
        pids.push(pid);
    }
    for pid in pids {
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "child failed");
    }
}

// ---- parsing ------------------------------------------------------------

#[test]
fn status_codes() {
    assert_eq!(status_for(100), Some(Status::Trying));
    assert_eq!(status_for(180), Some(Status::Trying));
    assert_eq!(status_for(200), Some(Status::Success));
    assert_eq!(status_for(299), Some(Status::Success));
    assert_eq!(status_for(300), Some(Status::Failed));
    assert_eq!(status_for(486), Some(Status::Failed));
    assert_eq!(status_for(699), Some(Status::Failed));
    for c in [0, 99, 700, 1000, u16::MAX] {
        assert_eq!(status_for(c), None, "{c}");
    }
}

#[test]
fn sipfrag_bodies() {
    assert_eq!(sipfrag_code("SIP/2.0 200 OK"), Some(200));
    assert_eq!(sipfrag_code("SIP/2.0 100 Trying\r\n"), Some(100));
    assert_eq!(sipfrag_code("  SIP/2.0 503 Service Unavailable\r\nVia: x\r\n"), Some(503));
    assert_eq!(sipfrag_code("sip/2.0 180 Ringing"), Some(180));
    for b in ["", "SIP/2.0", "SIP/2.0 2000 OK", "SIP/2.0 abc", "HTTP/1.1 200 OK", "INVITE sip:a SIP/2.0", "SIP/2.0 20\u{0}0"] {
        assert_eq!(sipfrag_code(b), None, "{b:?}");
    }
}

#[test]
fn reason_phrases() {
    assert_eq!(reason(100), "Trying");
    assert_eq!(reason(180), "Ringing");
    assert_eq!(reason(200), "OK");
    assert_eq!(reason(486), "Busy Here");
    assert_eq!(reason(503), "Service Unavailable");
    assert_eq!(reason(487), "Request Terminated");
    assert_eq!(reason(299), "OK");
    assert_eq!(reason(477), "Request Failure");
    assert_eq!(reason(599), "Server Failure");
    assert_eq!(reason(699), "Global Failure");
}

#[test]
fn replaces_parsing() {
    assert_eq!(
        parse_replaces("12345@host;to-tag=abc;from-tag=def"),
        Some(Replaces { call_id: "12345@host".into(), from_tag: "def".into(), to_tag: "abc".into() })
    );
    assert_eq!(
        parse_replaces(" c ; From-Tag = f ; early-only ; TO-TAG=t "),
        Some(Replaces { call_id: "c".into(), from_tag: "f".into(), to_tag: "t".into() })
    );
    // RFC 3891: both tags are mandatory
    for v in ["", ";to-tag=a;from-tag=b", "c;to-tag=a", "c;from-tag=b", "c;to-tag=;from-tag=b", "c"] {
        assert_eq!(parse_replaces(v), None, "{v:?}");
    }
    // percent-escaped form, as it appears inside a Refer-To URI
    assert_eq!(parse_replaces("c%40h%3Bto-tag%3Da%3Bfrom-tag%3Db").map(|r| r.call_id), Some("c@h".into()));
}

#[test]
fn target_uris() {
    assert_eq!(target_uri("<sip:bob@example.com>"), "sip:bob@example.com");
    assert_eq!(target_uri("\"Bob\" <sip:bob@example.com;transport=tcp>;x=y"), "sip:bob@example.com");
    assert_eq!(target_uri("<sip:bob@example.com?Replaces=c%3Bto-tag%3Da>"), "sip:bob@example.com");
    assert_eq!(target_uri("sip:bob@example.com"), "sip:bob@example.com");
    assert_eq!(target_uri(" sip:bob@example.com;user=phone "), "sip:bob@example.com");
    assert_eq!(target_uri(""), "");
    assert_eq!(target_uri("<"), "");
}

#[test]
fn allowed_targets() {
    let p = parse_patterns(" sip:*@example.com , sip:+1???@pbx.local,, ");
    assert_eq!(p, vec!["sip:*@example.com".to_string(), "sip:+1???@pbx.local".to_string()]);
    assert!(target_allowed("<sip:bob@example.com>", &p));
    assert!(target_allowed("<sip:BOB@EXAMPLE.COM;transport=tcp>", &p), "case-insensitive, params ignored");
    assert!(target_allowed("sip:+1555@pbx.local", &p));
    assert!(!target_allowed("sip:+15555@pbx.local", &p));
    assert!(!target_allowed("<sip:bob@example.com.evil.net>", &p));
    assert!(!target_allowed("<sip:bob@evil.net?x=@example.com>", &p), "headers are not part of the host");
    assert!(target_allowed("anything", &[]), "no patterns: all allowed");
    assert!(!target_allowed("", &p));
}

#[test]
fn replaces_in_refer_to() {
    assert_eq!(
        embedded_replaces("<sip:bob@x?Replaces=c%40h%3Bto-tag%3Da%3Bfrom-tag%3Db>").as_deref(),
        Some("c@h;to-tag=a;from-tag=b")
    );
    assert_eq!(
        embedded_replaces("<sip:bob@x;transport=tcp?Require=replaces&replaces=c%3Bto-tag%3Da%3Bfrom-tag%3Db&X=1>").as_deref(),
        Some("c;to-tag=a;from-tag=b")
    );
    for r in ["<sip:bob@x>", "<sip:bob@x?Replaces=>", "<sip:bob@x?Require=replaces>", "", "sip:bob@x;Replaces=c"] {
        assert_eq!(embedded_replaces(r), None, "{r:?}");
    }
}

#[test]
fn status_args() {
    assert_eq!(status_arg("200"), Some(200));
    assert_eq!(status_arg(" 486 "), Some(486));
    assert_eq!(status_arg("SIP/2.0 503 Service Unavailable"), Some(503));
    for a in ["", "abc", "70000", "-1", "2 00", "SIP/2.0"] {
        assert_eq!(status_arg(a), None, "{a:?}");
    }
}

#[test]
fn subscription_states() {
    assert_eq!(subscription_state(100), "active");
    assert_eq!(subscription_state(183), "active");
    assert_eq!(subscription_state(200), "terminated;reason=noresource");
    assert_eq!(subscription_state(603), "terminated;reason=noresource");
}

// ---- transfers ------------------------------------------------------------

#[test]
fn blind_transfer_lifecycle() {
    let t = transfers(8, 300, 30);
    assert_eq!(t.refer(b"cid", b"<sip:bob@x>", None, 100), Ok(None));
    let x = t.get(b"cid").unwrap();
    assert_eq!((x.status, x.refer_to(), x.replaces()), (Status::Pending, &b"<sip:bob@x>"[..], &b""[..]));
    let c = t.notify(b"cid", 100, 101).unwrap();
    assert_eq!((c.from, c.to), (Status::Pending, Status::Trying));
    let c = t.notify(b"cid", 200, 102).unwrap();
    assert_eq!((c.from, c.to, c.refer_to.as_slice()), (Status::Trying, Status::Success, &b"<sip:bob@x>"[..]));
    assert_eq!(t.get(b"cid").unwrap().notifies, 2);
    assert_eq!(t.get(b"cid").unwrap().updated, 102);
}

#[test]
fn final_states_stay_final() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", b"u", None, 0).unwrap();
    t.notify(b"cid", 486, 1);
    let c = t.notify(b"cid", 200, 2).unwrap();
    assert_eq!((c.from, c.to), (Status::Failed, Status::Failed));
    assert_eq!(t.get(b"cid").unwrap().status, Status::Failed);
}

#[test]
fn odd_codes_change_nothing() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", b"u", None, 0).unwrap();
    let c = t.notify(b"cid", 999, 1).unwrap();
    assert_eq!((c.from, c.to), (Status::Pending, Status::Pending));
    assert_eq!(t.notify(b"unknown", 200, 1), None);
}

#[test]
fn attended_transfer_keeps_replaces() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", b"u", Some(b"c2;to-tag=a;from-tag=b"), 0).unwrap();
    assert_eq!(t.get(b"cid").unwrap().replaces(), b"c2;to-tag=a;from-tag=b");
}

#[test]
fn a_new_refer_starts_over() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", b"u1", None, 0).unwrap();
    t.notify(b"cid", 200, 1);
    t.next_cseq(b"cid");
    assert_eq!(t.refer(b"cid", b"u2", None, 5), Ok(Some(Status::Success)));
    let x = t.get(b"cid").unwrap();
    assert_eq!((x.status, x.refer_to(), x.notifies, x.notify_cseq, x.created), (Status::Pending, &b"u2"[..], 0, 0, 5));
}

#[test]
fn notify_cseq_increments_per_transfer() {
    let t = transfers(8, 300, 30);
    t.refer(b"a", b"u", None, 0).unwrap();
    t.refer(b"b", b"u", None, 0).unwrap();
    assert_eq!(t.next_cseq(b"a"), Some(1));
    assert_eq!(t.next_cseq(b"a"), Some(2));
    assert_eq!(t.next_cseq(b"b"), Some(1));
    assert_eq!(t.next_cseq(b"zzz"), None);
}

#[test]
fn long_values_are_truncated_long_callids_refused() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", &[b'u'; 1000], Some(&[b'r'; 1000]), 0).unwrap();
    let x = t.get(b"cid").unwrap();
    assert_eq!((x.refer_to().len(), x.replaces().len()), (URI_LEN, URI_LEN));
    assert_eq!(t.refer(&[b'c'; CALLID_LEN + 1], b"u", None, 0), Err(TrackError::BadCallId));
    assert_eq!(t.refer(b"", b"u", None, 0), Err(TrackError::BadCallId));
    t.refer(&[b'c'; CALLID_LEN], b"u", None, 0).unwrap();
    t.refer(b"c\0\\\"id", b"u", None, 0).unwrap();
    assert!(t.get(b"c").is_none());
    assert!(t.get(b"c\0\\\"id").is_some());
}

#[test]
fn timeout_fails_unfinished_transfers() {
    let t = transfers(8, 300, 30);
    t.refer(b"slow", b"u", None, 0).unwrap();
    t.refer(b"trying", b"u", None, 0).unwrap();
    t.notify(b"trying", 100, 10);
    t.refer(b"done", b"u", None, 0).unwrap();
    t.notify(b"done", 200, 5);
    assert_eq!(t.sweep(29), Sweep::default());
    let s = t.sweep(30);
    let mut ids: Vec<_> = s.timed_out.iter().map(|c| (c.call_id.clone(), c.from, c.to)).collect();
    ids.sort();
    assert_eq!(ids, vec![(b"slow".to_vec(), Status::Pending, Status::Failed), (b"trying".to_vec(), Status::Trying, Status::Failed)]);
    assert!(t.get(b"slow").unwrap().timed_out);
    assert!(!t.get(b"done").unwrap().timed_out);
    assert_eq!(t.sweep(31).timed_out, vec![], "once");
}

#[test]
fn expiry_forgets_old_transfers() {
    let t = transfers(8, 300, 30);
    t.refer(b"old", b"u", None, 0).unwrap();
    t.refer(b"final", b"u", None, 0).unwrap();
    t.notify(b"final", 200, 1);
    t.refer(b"new", b"u", None, 200).unwrap();
    let s = t.sweep(300);
    assert_eq!((s.removed, s.removed_unfinished), (2, 0), "old timed out first, so it was final");
    assert!(t.get(b"new").is_some());
    assert_eq!(t.len(), 1);
}

#[test]
fn expiry_counts_unfinished_when_timeout_is_longer() {
    let t = transfers(8, 60, 600);
    t.refer(b"a", b"u", None, 0).unwrap();
    let s = t.sweep(60);
    assert_eq!((s.removed, s.removed_unfinished), (1, 1));
}

#[test]
fn full_table_refuses_until_swept() {
    let t = transfers(2, 300, 30);
    t.refer(b"a", b"u", None, 0).unwrap();
    t.refer(b"b", b"u", None, 0).unwrap();
    assert_eq!(t.refer(b"c", b"u", None, 10), Err(TrackError::Full));
    // the caller sweeps (and counts what the sweep did), then retries
    assert_eq!(t.sweep(300).removed, 2);
    t.refer(b"c", b"u", None, 300).unwrap();
    assert_eq!(t.len(), 1);
}

#[test]
fn maybe_sweep_runs_once_a_second() {
    let t = transfers(8, 300, 30);
    t.refer(b"a", b"u", None, 0).unwrap();
    assert!(t.maybe_sweep(100).is_some());
    assert!(t.maybe_sweep(100).is_none());
    assert!(t.maybe_sweep(101).is_some());
}

#[test]
fn clear_reports_unfinished() {
    let t = transfers(8, 300, 30);
    t.refer(b"a", b"u", None, 0).unwrap();
    t.refer(b"b", b"u", None, 0).unwrap();
    t.notify(b"b", 200, 1);
    assert_eq!(t.clear(), 1);
    assert_eq!(t.len(), 0);
}

#[test]
fn refer_in_one_process_notify_in_another() {
    let t = transfers(64, 300, 30);
    in_children(1, |_| {
        for i in 0..20 {
            t.refer(format!("cid{i}").as_bytes(), b"<sip:bob@x>", None, 0).unwrap();
        }
    });
    in_children(4, |w| {
        for i in (w..20).step_by(4) {
            assert_eq!(t.notify(format!("cid{i}").as_bytes(), 200, 1).unwrap().to, Status::Success);
        }
    });
    let mut n = 0;
    t.for_each(|_, x| {
        assert_eq!(x.status, Status::Success);
        n += 1;
    });
    assert_eq!(n, 20);
}

#[test]
fn notify_cseqs_are_unique_across_processes() {
    let t = transfers(8, 300, 30);
    t.refer(b"cid", b"u", None, 0).unwrap();
    in_children(8, |_| {
        for _ in 0..25 {
            t.next_cseq(b"cid").unwrap();
        }
    });
    assert_eq!(t.next_cseq(b"cid"), Some(201));
}
