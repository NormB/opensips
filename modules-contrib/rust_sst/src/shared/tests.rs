use super::*;
use crate::negotiate::{on_invite, Local, MsgInfo};

fn shared(dialogs: usize, policies: usize, hosts: usize) -> Shared {
    let sizes = Shared::region_bytes(dialogs, policies, hosts);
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
    unsafe { Shared::init_in([region(sizes[0]), region(sizes[1]), region(sizes[2])], dialogs, policies, hosts) }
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

fn session() -> Session {
    on_invite(&MsgInfo::default(), &Local { interval: 1800, min_se: 90, force: None }, 100).0
}

// ---- policies file ------------------------------------------------------

#[test]
fn policies_parse_and_clamp() {
    let p = parse_policies(b"# account,interval,min_se,refresher\nalice,1800,90,uac\n\n bob , 3600 , 120 , UAS \ncarol,60,30,uac\ndave,600,90,\n");
    assert_eq!(p.skipped, 0);
    assert_eq!(p.entries, vec![
        (b"alice".to_vec(), Policy { interval: 1800, min_se: 90, refresher: Some(Refresher::Uac) }),
        (b"bob".to_vec(), Policy { interval: 3600, min_se: 120, refresher: Some(Refresher::Uas) }),
        (b"carol".to_vec(), Policy { interval: 90, min_se: 90, refresher: Some(Refresher::Uac) }),
        (b"dave".to_vec(), Policy { interval: 600, min_se: 90, refresher: None }),
    ]);
}

#[test]
fn policies_skip_bad_lines() {
    let long = format!("{},1800,90,uac\n", "a".repeat(ACCOUNT_LEN + 1));
    let text = format!(
        "x,1800\n,1800,90,uac\ny,abc,90,uac\nz,1800,-1,uac\nw,0,90,uac\nn\0ul,1800,90,uac\nq,1800,90,proxy\n{long}ok\\\"x,1800,90,uas\r\n"
    );
    let p = parse_policies(text.as_bytes());
    assert_eq!(p.skipped, 8);
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].0, b"ok\\\"x".to_vec(), "backslash and quote are plain bytes; CRLF trimmed");
}

#[test]
fn policies_load_and_reload() {
    let s = shared(8, 8, 8);
    let first = parse_policies(b"alice,1800,90,uac\nbob,3600,90,uas\n");
    assert_eq!(s.load_policies(&first.entries), Ok(2));
    assert_eq!(s.policy(b"alice").unwrap().interval, 1800);
    let second = parse_policies(b"alice,900,90,uac\ncarol,600,90,uac\n");
    assert_eq!(s.load_policies(&second.entries), Ok(2));
    assert_eq!(s.policy(b"alice").unwrap().interval, 900);
    assert_eq!(s.policy(b"bob"), None, "removed from the file");
    assert!(s.policy(b"carol").is_some());
    assert_eq!(s.load_policies(&[]), Ok(0));
    assert_eq!(s.policy(b"alice"), None);
}

#[test]
fn policies_full_table_is_an_error() {
    let s = shared(8, 2, 8);
    let p = parse_policies(b"a,900,90,uac\nb,900,90,uac\nc,900,90,uac\n");
    assert_eq!(s.load_policies(&p.entries), Err(TableError::Full));
}

#[test]
fn policy_reload_is_seen_by_every_process() {
    let s = shared(8, 8, 8);
    in_children(1, |_| {
        s.load_policies(&parse_policies(b"alice,700,90,uas\n").entries).unwrap();
    });
    assert_eq!(s.policy(b"alice").unwrap().interval, 700);
}

// ---- sessions ---------------------------------------------------------

#[test]
fn dialog_keys_are_distinct() {
    assert_ne!(dialog_key(1, 2), dialog_key(2, 1));
    assert_ne!(dialog_key(0, 1), dialog_key(1, 0));
    assert_eq!(dialog_key(u32::MAX, u32::MAX), [0xff; 8]);
}

#[test]
fn session_start_update_end() {
    let s = shared(8, 8, 8);
    let k = dialog_key(3, 7);
    s.start(k, b"cid@host", b"example.org", session()).unwrap();
    assert_eq!(s.active(), 1);
    assert_eq!(s.with_session(k, |x| { x.refreshes += 1; x.refreshes }), Some(1));
    let e = s.get(k).unwrap();
    assert_eq!((e.callid(), e.dest(), e.session.refreshes), (&b"cid@host"[..], &b"example.org"[..], 1));
    assert_eq!(s.end(k).unwrap().session.refreshes, 1);
    assert!(s.end(k).is_none(), "ends once");
    assert_eq!(s.with_session(k, |_| ()), None);
    assert_eq!(s.active(), 0);
}

#[test]
fn long_callid_and_host_are_truncated_for_display() {
    let s = shared(8, 8, 8);
    let k = dialog_key(1, 1);
    s.start(k, &[b'c'; 300], &[b'h'; 300], session()).unwrap();
    let e = s.get(k).unwrap();
    assert_eq!(e.callid().len(), CALLID_SHOWN);
    assert_eq!(e.dest().len(), HOST_LEN);
}

#[test]
fn full_session_table() {
    let s = shared(2, 8, 8);
    s.start(dialog_key(0, 1), b"a", b"", session()).unwrap();
    s.start(dialog_key(0, 2), b"b", b"", session()).unwrap();
    assert_eq!(s.start(dialog_key(0, 3), b"c", b"", session()), Err(TableError::Full));
}

#[test]
fn a_session_started_in_one_process_is_refreshed_and_ended_in_others() {
    let s = shared(64, 8, 8);
    in_children(1, |_| {
        for i in 0..16 {
            s.start(dialog_key(i, i), format!("cid{i}").as_bytes(), b"h", session()).unwrap();
        }
    });
    // 4 processes refresh every session 10 times each: no update is lost
    in_children(4, |_| {
        for _ in 0..10 {
            for i in 0..16 {
                s.with_session(dialog_key(i, i), |x| x.refreshes += 1).unwrap();
            }
        }
    });
    let mut seen = 0;
    s.for_each(|e| {
        assert_eq!(e.session.refreshes, 40);
        seen += 1;
    });
    assert_eq!(seen, 16);
    in_children(1, |_| {
        for i in 0..16 {
            assert!(s.end(dialog_key(i, i)).is_some());
        }
    });
    assert_eq!(s.active(), 0);
}

// ---- learned Min-SE ---------------------------------------------------

#[test]
fn learned_min_se_keeps_the_highest() {
    let s = shared(8, 8, 8);
    assert_eq!(s.learned(b"gw.example.org"), None);
    s.learn(b"gw.example.org", 600);
    s.learn(b"gw.example.org", 300);
    assert_eq!(s.learned(b"gw.example.org"), Some(600));
    s.learn(b"gw.example.org", 1200);
    assert_eq!(s.learned(b"gw.example.org"), Some(1200));
    assert_eq!(s.learned(b"other"), None);
}

#[test]
fn learning_ignores_empty_hosts_and_zero() {
    let s = shared(8, 8, 8);
    s.learn(b"", 600);
    s.learn(b"h", 0);
    s.learn(&[b'h'; HOST_LEN + 1], 600);
    assert_eq!(s.learned(b""), None);
    assert_eq!(s.learned(b"h"), None);
}

#[test]
fn learning_is_shared() {
    let s = shared(8, 8, 8);
    in_children(4, |i| s.learn(b"gw", 100 * (i as u32 + 1)));
    assert_eq!(s.learned(b"gw"), Some(400));
}

#[test]
fn rfc_minimum_is_90() {
    assert_eq!(RFC_MIN_SE, 90);
}
