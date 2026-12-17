use super::*;

const CFG: Config = Config {
    default_limit: 2,
    cooldown_secs: 0,
    burst_threshold: 0,
    burst_window_secs: 10,
};

/// State on the process heap (single-process tests).
fn heap_state(cap: usize, cfg: Config) -> (State, Vec<Vec<u64>>) {
    let mut bufs = Vec::new();
    let mut table = || {
        let words = State::table_bytes(cap).div_ceil(8);
        let mut b = vec![0u64; words];
        let p = b.as_mut_ptr().cast::<u8>();
        bufs.push(b);
        p
    };
    let regions = [table(), table(), table(), table(), table()];
    let s = unsafe { State::init_in(regions, cap, cfg) };
    (s, bufs)
}

/// State in MAP_SHARED memory, inherited across fork().
fn shared_state(cap: usize, cfg: Config) -> State {
    let region = || unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            State::table_bytes(cap),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        p.cast::<u8>()
    };
    unsafe { State::init_in([region(), region(), region(), region(), region()], cap, cfg) }
}

fn in_children(n: usize, f: impl Fn(usize)) {
    let mut pids = Vec::new();
    for i in 0..n {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // after fork() only this thread exists: a lock another test
            // thread held (the panic message's output) may never be
            // released, so print nothing and die on a hang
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

// ---- limits file parsing ----------------------------------------------

#[test]
fn parse_plain_and_directional_lines() {
    let text = b"# comment\n\nalice,5\nbob, 3 \r\ncarol,2,7\n";
    let p = parse_limits(text, true);
    assert_eq!(p.skipped, 0);
    assert_eq!(p.entries.len(), 3);
    assert_eq!(p.entries[0], (b"alice".to_vec(), Limits { total: 5, inbound: 5, outbound: 5 }));
    assert_eq!(p.entries[1], (b"bob".to_vec(), Limits { total: 3, inbound: 3, outbound: 3 }));
    // directional: total is the sum unless given separately
    assert_eq!(p.entries[2], (b"carol".to_vec(), Limits { total: 9, inbound: 2, outbound: 7 }));
}

#[test]
fn directional_columns_ignored_when_not_direction_aware() {
    let p = parse_limits(b"carol,2,7\n", false);
    assert_eq!(p.entries, vec![(b"carol".to_vec(), Limits { total: 2, inbound: 2, outbound: 2 })]);
}

#[test]
fn parse_rejects_bad_lines_and_counts_them() {
    let long = format!("{},1\n", "x".repeat(KEY_LEN + 1));
    let text = format!(
        ",5\nnolimit\nneg,-1\nbig,99999999999\nword,abc\nnul\0,1\n{long}ok,1\n"
    );
    let p = parse_limits(text.as_bytes(), true);
    assert_eq!(p.entries, vec![(b"ok".to_vec(), Limits { total: 1, inbound: 1, outbound: 1 })]);
    assert_eq!(p.skipped, 7);
}

#[test]
fn parse_keeps_backslashes_and_utf8_in_account() {
    let p = parse_limits("a\\b,1\nzoë,2\n".as_bytes(), false);
    assert_eq!(p.entries[0].0, b"a\\b".to_vec());
    assert_eq!(p.entries[1].0, "zoë".as_bytes().to_vec());
}

#[test]
fn parse_empty_input() {
    let p = parse_limits(b"", true);
    assert!(p.entries.is_empty());
    assert_eq!(p.skipped, 0);
}

// ---- limits and overrides ---------------------------------------------

#[test]
fn limit_precedence_override_then_file_then_default() {
    let (s, _b) = heap_state(16, CFG);
    assert_eq!(s.limit(b"alice", Dir::Total), 2);
    s.load_limits(&[(b"alice".to_vec(), Limits { total: 5, inbound: 1, outbound: 4 })]).unwrap();
    assert_eq!(s.limit(b"alice", Dir::Total), 5);
    assert_eq!(s.limit(b"alice", Dir::Inbound), 1);
    assert_eq!(s.limit(b"alice", Dir::Outbound), 4);
    s.set_override(b"alice", 9).unwrap();
    assert_eq!(s.limit(b"alice", Dir::Total), 9);
    assert_eq!(s.limit(b"alice", Dir::Inbound), 9);
    s.clear_override(b"alice");
    assert_eq!(s.limit(b"alice", Dir::Total), 5);
}

#[test]
fn reload_replaces_the_whole_limit_set() {
    let (s, _b) = heap_state(16, CFG);
    s.load_limits(&[(b"a".to_vec(), Limits::uniform(5)), (b"b".to_vec(), Limits::uniform(6))]).unwrap();
    s.load_limits(&[(b"a".to_vec(), Limits::uniform(7))]).unwrap();
    assert_eq!(s.limit(b"a", Dir::Total), 7);
    assert_eq!(s.limit(b"b", Dir::Total), 2, "dropped entries fall back to the default");
}

// ---- acquire / release -------------------------------------------------

#[test]
fn acquire_up_to_the_limit_then_block() {
    let (s, _b) = heap_state(16, CFG);
    assert_eq!(s.acquire(b"a", Dir::Total, 0), Ok(Verdict::Allowed { count: 1, limit: 2 }));
    assert_eq!(s.acquire(b"a", Dir::Total, 0), Ok(Verdict::Allowed { count: 2, limit: 2 }));
    assert_eq!(s.acquire(b"a", Dir::Total, 0), Ok(Verdict::Blocked { count: 2, limit: 2 }));
    assert_eq!(s.count(b"a", Dir::Total), 2);
}

#[test]
fn zero_limit_blocks_everything() {
    let (s, _b) = heap_state(16, CFG);
    s.set_override(b"a", 0).unwrap();
    assert_eq!(s.acquire(b"a", Dir::Total, 0), Ok(Verdict::Blocked { count: 0, limit: 0 }));
}

#[test]
fn directional_acquire_counts_direction_and_total() {
    let (s, _b) = heap_state(16, CFG);
    s.load_limits(&[(b"a".to_vec(), Limits { total: 10, inbound: 1, outbound: 5 })]).unwrap();
    assert!(matches!(s.acquire(b"a", Dir::Inbound, 0), Ok(Verdict::Allowed { .. })));
    assert!(matches!(s.acquire(b"a", Dir::Inbound, 0), Ok(Verdict::Blocked { .. })));
    assert!(matches!(s.acquire(b"a", Dir::Outbound, 0), Ok(Verdict::Allowed { .. })));
    assert_eq!(s.count(b"a", Dir::Inbound), 1);
    assert_eq!(s.count(b"a", Dir::Outbound), 1);
    assert_eq!(s.count(b"a", Dir::Total), 2);
    assert_eq!(s.release(b"a", Dir::Inbound, 0), Some(0));
    assert_eq!(s.count(b"a", Dir::Total), 1);
}

#[test]
fn release_saturates_and_reports_no_active_call() {
    let (s, _b) = heap_state(16, CFG);
    assert_eq!(s.release(b"ghost", Dir::Total, 0), None, "nothing to release");
    s.acquire(b"a", Dir::Total, 0).unwrap();
    assert_eq!(s.release(b"a", Dir::Total, 0), Some(0));
    assert_eq!(s.release(b"a", Dir::Total, 0), None, "a second release must not underflow");
    assert_eq!(s.count(b"a", Dir::Total), 0);
}

#[test]
fn idle_accounts_free_their_slot() {
    // a table of 2 slots serves any number of accounts over time
    let (s, _b) = heap_state(2, CFG);
    for i in 0..100 {
        let k = format!("acct{i}");
        assert!(matches!(s.acquire(k.as_bytes(), Dir::Total, 0), Ok(Verdict::Allowed { .. })));
        assert_eq!(s.release(k.as_bytes(), Dir::Total, 0), Some(0));
    }
    assert_eq!(s.tracked_accounts(), 0);
}

#[test]
fn full_table_is_an_error_not_a_silent_pass() {
    let (s, _b) = heap_state(1, CFG);
    s.acquire(b"a", Dir::Total, 0).unwrap();
    assert_eq!(s.acquire(b"b", Dir::Total, 0), Err(TableError::Full));
}

#[test]
fn manual_inc_ignores_the_limit() {
    let (s, _b) = heap_state(16, CFG);
    for _ in 0..5 {
        s.inc(b"a", Dir::Total, 0).unwrap();
    }
    assert_eq!(s.count(b"a", Dir::Total), 5);
    assert_eq!(s.check(b"a", Dir::Total, 0), Verdict::Blocked { count: 5, limit: 2 });
}

#[test]
fn check_is_read_only() {
    let (s, _b) = heap_state(16, CFG);
    assert_eq!(s.check(b"a", Dir::Total, 0), Verdict::Allowed { count: 0, limit: 2 });
    assert_eq!(s.count(b"a", Dir::Total), 0);
    assert_eq!(s.tracked_accounts(), 0);
}

#[test]
fn reset_clears_counts_but_keeps_limits() {
    let (s, _b) = heap_state(16, CFG);
    s.load_limits(&[(b"a".to_vec(), Limits::uniform(5))]).unwrap();
    s.acquire(b"a", Dir::Total, 0).unwrap();
    s.reset_counts();
    assert_eq!(s.count(b"a", Dir::Total), 0);
    assert_eq!(s.limit(b"a", Dir::Total), 5);
}

// ---- cooldown and burst ------------------------------------------------

#[test]
fn cooldown_after_a_block() {
    let cfg = Config { cooldown_secs: 30, ..CFG };
    let (s, _b) = heap_state(16, cfg);
    s.acquire(b"a", Dir::Total, 100).unwrap();
    s.acquire(b"a", Dir::Total, 100).unwrap();
    assert!(matches!(s.acquire(b"a", Dir::Total, 100), Ok(Verdict::Blocked { .. })));
    // a call ends, but the account is still cooling down
    s.release(b"a", Dir::Total, 110);
    assert_eq!(s.acquire(b"a", Dir::Total, 120), Ok(Verdict::Cooldown));
    assert_eq!(s.check(b"a", Dir::Total, 120), Verdict::Cooldown);
    assert!(matches!(s.acquire(b"a", Dir::Total, 131), Ok(Verdict::Allowed { .. })));
}

#[test]
fn cooldown_keeps_an_idle_account_until_it_expires() {
    let cfg = Config { cooldown_secs: 30, ..CFG };
    let (s, _b) = heap_state(16, cfg);
    s.set_override(b"a", 0).unwrap();
    s.acquire(b"a", Dir::Total, 100).unwrap();
    assert_eq!(s.tracked_accounts(), 1);
    assert_eq!(s.check(b"a", Dir::Total, 129), Verdict::Cooldown);
}

#[test]
fn burst_detected_within_window_only() {
    let cfg = Config { burst_threshold: 3, burst_window_secs: 10, default_limit: 100, ..CFG };
    let (s, _b) = heap_state(16, cfg);
    for t in 0..3 {
        s.acquire(b"a", Dir::Total, 100 + t).unwrap();
    }
    // 3 new calls within 10 s
    assert!(s.burst(b"a", 103));
    let (s2, _b2) = heap_state(16, cfg);
    for t in [0, 20, 40] {
        s2.acquire(b"a", Dir::Total, 100 + t).unwrap();
    }
    assert!(!s2.burst(b"a", 141));
}

#[test]
fn burst_disabled_with_zero_threshold() {
    let (s, _b) = heap_state(16, CFG);
    for _ in 0..50 {
        s.inc(b"a", Dir::Total, 0).unwrap();
    }
    assert!(!s.burst(b"a", 0));
}

// ---- keys ----------------------------------------------------------------

#[test]
fn adversarial_accounts() {
    let (s, _b) = heap_state(16, CFG);
    for k in [&b""[..], b"\0", b"a\\b", b"\xff", b"a b"] {
        assert!(matches!(s.acquire(k, Dir::Total, 0), Ok(Verdict::Allowed { count: 1, .. })), "{k:?}");
    }
    let long = vec![b'x'; KEY_LEN + 1];
    assert_eq!(s.acquire(&long, Dir::Total, 0), Err(TableError::KeyTooLong));
}

// ---- across worker processes ------------------------------------------

#[test]
fn workers_share_one_limit() {
    let s = shared_state(64, Config { default_limit: 20, ..CFG });
    let granted = shared_state(4, CFG);
    in_children(8, |_| {
        for _ in 0..200 {
            if let Ok(Verdict::Allowed { .. }) = s.acquire(b"alice", Dir::Total, 0) {
                granted.inc(b"n", Dir::Total, 0).unwrap();
            }
        }
    });
    assert_eq!(s.count(b"alice", Dir::Total), 20);
    assert_eq!(granted.count(b"n", Dir::Total), 20);
}

#[test]
fn release_in_other_workers_never_underflows() {
    let s = shared_state(64, CFG);
    for _ in 0..2 {
        s.acquire(b"a", Dir::Total, 0).unwrap();
    }
    let released = shared_state(4, CFG);
    in_children(6, |_| {
        for _ in 0..10 {
            if s.release(b"a", Dir::Total, 0).is_some() {
                released.inc(b"n", Dir::Total, 0).unwrap();
            }
        }
    });
    assert_eq!(released.count(b"n", Dir::Total), 2);
    assert_eq!(s.count(b"a", Dir::Total), 0);
}

#[test]
fn override_from_one_process_applies_in_all() {
    let s = shared_state(16, CFG);
    in_children(1, |_| s.set_override(b"a", 7).unwrap());
    assert_eq!(s.limit(b"a", Dir::Total), 7);
}

// ---- calls tracked by Call-ID, and resets -----------------------------

/// Take a call for `key` and record it under `cid`, as automatic mode does.
fn take(s: &State, cid: &[u8], key: &[u8], dir: Dir) -> Verdict {
    let (v, epoch) = s.acquire_ticket(key, dir, 0).unwrap();
    if let Verdict::Allowed { .. } = v {
        s.track(cid, key, dir, epoch).unwrap();
    }
    v
}

#[test]
fn a_tracked_call_ends_once_whoever_ends_it() {
    let (s, _b) = heap_state(16, CFG);
    take(&s, b"cid-1", b"a", Dir::Total);
    take(&s, b"cid-2", b"a", Dir::Total);
    // concurrent_dec() on the BYE, then the dialog's own end
    assert_eq!(s.end_call(b"cid-1", 0), Some(Ended { account: b"a".to_vec(), released: true }));
    assert_eq!(s.end_call(b"cid-1", 0), None, "already ended");
    assert_eq!(s.count(b"a", Dir::Total), 1, "the other call keeps its slot");
    assert_eq!(s.end_call(b"cid-2", 0).map(|e| e.released), Some(true));
    assert_eq!(s.count(b"a", Dir::Total), 0);
    assert_eq!(s.tracked_calls(), 0);
}

#[test]
fn a_tracked_call_releases_its_own_direction() {
    let (s, _b) = heap_state(16, CFG);
    s.load_limits(&[(b"a".to_vec(), Limits { total: 10, inbound: 1, outbound: 5 })]).unwrap();
    take(&s, b"in", b"a", Dir::Inbound);
    take(&s, b"out", b"a", Dir::Outbound);
    s.end_call(b"in", 0).unwrap();
    assert_eq!(s.count(b"a", Dir::Inbound), 0);
    assert_eq!(s.count(b"a", Dir::Outbound), 1);
    assert_eq!(s.count(b"a", Dir::Total), 1);
}

#[test]
fn calls_up_at_a_reset_do_not_free_slots_of_later_calls() {
    let (s, _b) = heap_state(16, CFG); // limit 2
    take(&s, b"old-1", b"a", Dir::Total);
    take(&s, b"old-2", b"a", Dir::Total);
    s.reset_counts();
    assert_eq!(s.count(b"a", Dir::Total), 0);
    take(&s, b"new-1", b"a", Dir::Total);
    take(&s, b"new-2", b"a", Dir::Total);
    // the calls from before the reset end
    assert_eq!(s.end_call(b"old-1", 0).map(|e| e.released), Some(false));
    assert_eq!(s.end_call(b"old-2", 0).map(|e| e.released), Some(false));
    assert_eq!(s.count(b"a", Dir::Total), 2, "the new calls keep their slots");
    assert!(matches!(s.acquire(b"a", Dir::Total, 0), Ok(Verdict::Blocked { .. })), "the limit holds");
}

#[test]
fn a_ticket_taken_before_a_reset_releases_nothing_after_it() {
    let (s, _b) = heap_state(16, CFG);
    let (_, epoch) = s.acquire_ticket(b"a", Dir::Total, 0).unwrap();
    s.reset_counts();
    s.acquire(b"a", Dir::Total, 0).unwrap();
    s.track(b"late", b"a", Dir::Total, epoch).unwrap();
    assert_eq!(s.end_call(b"late", 0).map(|e| e.released), Some(false));
    assert_eq!(s.count(b"a", Dir::Total), 1);
}

#[test]
fn reset_hides_old_accounts_and_frees_their_slots() {
    let (s, _b) = heap_state(2, CFG);
    s.acquire(b"a", Dir::Total, 0).unwrap();
    s.acquire(b"b", Dir::Total, 0).unwrap();
    s.reset_counts();
    assert_eq!(s.tracked_accounts(), 0);
    let mut seen = 0;
    s.for_each_account(|_, _| seen += 1);
    assert_eq!(seen, 0);
    assert_eq!(s.check(b"a", Dir::Total, 0), Verdict::Allowed { count: 0, limit: 2 });
    assert!(matches!(s.acquire(b"c", Dir::Total, 0), Ok(Verdict::Allowed { count: 1, .. })));
    assert!(matches!(s.acquire(b"d", Dir::Total, 0), Ok(Verdict::Allowed { count: 1, .. })));
    assert_eq!(s.release(b"a", Dir::Total, 0), None, "nothing of a counts after the reset");
}

#[test]
fn call_ids_bounds_and_adversarial() {
    let (s, _b) = heap_state(16, CFG);
    let (_, e) = s.acquire_ticket(b"a", Dir::Total, 0).unwrap();
    assert_eq!(s.track(b"", b"a", Dir::Total, e), Err(TableError::KeyTooLong));
    assert_eq!(s.track(&[b'c'; CALLID_LEN + 1], b"a", Dir::Total, e), Err(TableError::KeyTooLong));
    s.track(&[b'c'; CALLID_LEN], b"a", Dir::Total, e).unwrap();
    s.track(b"c\0id\\x", b"a", Dir::Total, e).unwrap();
    assert_eq!(s.end_call(b"c", 0), None);
    assert_eq!(s.end_call(b"", 0), None);
    assert!(s.end_call(b"c\0id\\x", 0).is_some());
    assert!(s.end_call(&[b'c'; CALLID_LEN], 0).is_some());
}

#[test]
fn a_call_ends_once_across_processes() {
    let s = shared_state(64, CFG);
    for i in 0..8 {
        s.inc(b"a", Dir::Total, 0).unwrap();
        s.track(format!("cid-{i}").as_bytes(), b"a", Dir::Total, s.epoch()).unwrap();
    }
    // 4 processes race to end every call (dialog end vs concurrent_dec)
    in_children(4, |_| {
        for i in 0..8 {
            let _ = s.end_call(format!("cid-{i}").as_bytes(), 0);
        }
    });
    assert_eq!(s.count(b"a", Dir::Total), 0, "8 calls, 8 releases");
    assert_eq!(s.tracked_calls(), 0);
}

#[test]
fn parse_direction() {
    assert_eq!(parse_dir(None), Some(Dir::Total));
    assert_eq!(parse_dir(Some(b"")), Some(Dir::Total));
    assert_eq!(parse_dir(Some(b"total")), Some(Dir::Total));
    assert_eq!(parse_dir(Some(b"Inbound")), Some(Dir::Inbound));
    assert_eq!(parse_dir(Some(b" OUTBOUND ")), Some(Dir::Outbound));
    assert_eq!(parse_dir(Some(b"in")), Some(Dir::Inbound));
    assert_eq!(parse_dir(Some(b"out")), Some(Dir::Outbound));
    for bad in [&b"sideways"[..], b"in\0", b"\\in", b"inbound,outbound", b"1"] {
        assert_eq!(parse_dir(Some(bad)), None, "{:?}", String::from_utf8_lossy(bad));
    }
}

