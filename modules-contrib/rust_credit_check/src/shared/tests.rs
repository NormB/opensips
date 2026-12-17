use super::*;

/// Shared state in MAP_SHARED memory, inherited across fork().
fn shared(cache_cap: usize, calls_cap: usize, ttl: i64) -> Shared {
    let sizes = Shared::region_bytes(cache_cap, calls_cap);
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
    unsafe { Shared::init_in([region(sizes[0]), region(sizes[1]), region(sizes[2])], cache_cap, calls_cap, ttl) }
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

// ---- balance cache ----------------------------------------------------

#[test]
fn cache_hit_within_ttl_miss_after() {
    let s = shared(8, 8, 60);
    s.cache_put(b"alice", 12.5, 1000).unwrap();
    assert_eq!(s.cache_get(b"alice", 1000), Some(12.5));
    assert_eq!(s.cache_get(b"alice", 1059), Some(12.5));
    assert_eq!(s.cache_get(b"alice", 1060), None, "expires at the TTL");
    assert_eq!(s.cache_get(b"bob", 1000), None);
}

#[test]
fn cache_ttl_zero_never_hits() {
    let s = shared(8, 8, 0);
    let _ = s.cache_put(b"alice", 1.0, 1000);
    assert_eq!(s.cache_get(b"alice", 1000), None);
}

#[test]
fn cache_put_overwrites_and_refreshes() {
    let s = shared(8, 8, 60);
    s.cache_put(b"alice", 1.0, 1000).unwrap();
    s.cache_put(b"alice", 2.0, 1050).unwrap();
    assert_eq!(s.cache_get(b"alice", 1100), Some(2.0));
    assert_eq!(s.cache_len(), 1);
}

#[test]
fn cache_clear_one_and_all() {
    let s = shared(8, 8, 60);
    s.cache_put(b"alice", 1.0, 1000).unwrap();
    s.cache_put(b"bob", 2.0, 1000).unwrap();
    s.cache_clear(b"alice");
    assert_eq!(s.cache_get(b"alice", 1000), None);
    assert_eq!(s.cache_get(b"bob", 1000), Some(2.0));
    s.cache_clear(b"nobody");
    assert_eq!(s.cache_len(), 1);
}

#[test]
fn cache_full_evicts_expired_entries() {
    let s = shared(4, 4, 60);
    for (i, k) in [b"a", b"b", b"c", b"d"].iter().enumerate() {
        s.cache_put(*k, i as f64, 1000).unwrap();
    }
    // all live: no room
    assert_eq!(s.cache_put(b"e", 9.0, 1010), Err(TableError::Full));
    // all expired: room again
    s.cache_put(b"e", 9.0, 1100).unwrap();
    assert_eq!(s.cache_get(b"e", 1100), Some(9.0));
    assert!(s.cache_len() <= 4);
}

#[test]
fn cache_adversarial_keys() {
    let s = shared(16, 8, 60);
    for k in [&b"a\\b"[..], b"a\0b", b"a\"b", "\u{00e9}t\u{00e9}".as_bytes(), b" "] {
        s.cache_put(k, 3.0, 1000).unwrap();
        assert_eq!(s.cache_get(k, 1000), Some(3.0), "{k:?}");
    }
    assert_eq!(s.cache_get(b"a", 1000), None, "a\\0b is not a");
    assert_eq!(s.cache_put(&[b'x'; ACCOUNT_LEN + 1], 1.0, 1000), Err(TableError::KeyTooLong));
    s.cache_put(&[b'x'; ACCOUNT_LEN], 1.0, 1000).unwrap();
    assert_eq!(s.cache_put(b"", 1.0, 1000), Err(TableError::KeyTooLong));
}

#[test]
fn cache_is_shared_between_processes() {
    let s = shared(64, 8, 60);
    in_children(4, |i| s.cache_put(format!("acct{i}").as_bytes(), i as f64, 1000).unwrap());
    for i in 0..4 {
        assert_eq!(s.cache_get(format!("acct{i}").as_bytes(), 1000), Some(i as f64));
    }
    // a clear in one process is seen by all
    in_children(1, |_| s.cache_clear(b"acct2"));
    assert_eq!(s.cache_get(b"acct2", 1000), None);
}

// ---- timed calls ------------------------------------------------------

#[test]
fn call_start_end_gives_duration_and_account() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid-1@host", b"alice", 1.0, 1000).unwrap();
    assert_eq!(s.active_calls(), 1);
    assert_eq!(
        s.call_end(b"cid-1@host", 1180),
        Some(Ended { account: b"alice".to_vec(), duration: 180, rate: 1.0 })
    );
    assert_eq!(s.active_calls(), 0);
    assert_eq!(s.call_end(b"cid-1@host", 1200), None, "ends once");
}

#[test]
fn debit_rate_is_the_rate_the_call_was_checked_at() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid-d", b"alice", 2.5, 1000).unwrap();
    s.call_start(b"cid-p", b"alice", 1.0, 1000).unwrap();
    assert_eq!(s.call_end(b"cid-d", 1060).unwrap().rate, 2.5);
    assert_eq!(s.call_end(b"cid-p", 1060).unwrap().rate, 1.0);
}

#[test]
fn answer_restarts_the_clock_once() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid", b"alice", 1.0, 1000).unwrap();
    assert!(s.call_answer(b"cid", 1030), "ringing time is not billed");
    assert!(!s.call_answer(b"cid", 1050), "a retransmitted or forked 2xx keeps the first answer");
    assert_eq!(s.call_end(b"cid", 1090).unwrap().duration, 60);
    assert!(!s.call_answer(b"cid", 1100), "ended");
    assert!(!s.call_answer(b"other", 1100), "never timed");
    assert!(!s.call_answer(b"", 1100));
}

#[test]
fn drop_forgets_a_call_without_a_debit() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid", b"alice", 1.0, 1000).unwrap();
    s.call_start(b"cid\0x", b"bob", 1.0, 1000).unwrap();
    assert!(s.call_drop(b"cid"));
    assert_eq!(s.call_end(b"cid", 1060), None);
    assert!(!s.call_drop(b"cid"), "dropped once");
    assert!(!s.call_drop(b""));
    assert_eq!(s.active_calls(), 1, "only that Call-ID");
}

#[test]
fn answer_in_one_process_is_seen_in_another() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid", b"alice", 1.0, 1000).unwrap();
    in_children(1, |_| assert!(s.call_answer(b"cid", 1040)));
    assert_eq!(s.call_end(b"cid", 1100).unwrap().duration, 60);
}

#[test]
fn concurrent_calls_of_one_account_are_timed_separately() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid-1", b"alice", 1.0, 1000).unwrap();
    s.call_start(b"cid-2", b"alice", 1.0, 1100).unwrap();
    assert_eq!(s.call_end(b"cid-1", 1300).unwrap().duration, 300);
    assert_eq!(s.call_end(b"cid-2", 1300).unwrap().duration, 200);
}

#[test]
fn retransmitted_invite_keeps_first_start() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid", b"alice", 1.0, 1000).unwrap();
    s.call_start(b"cid", b"alice", 1.0, 1005).unwrap();
    assert_eq!(s.call_end(b"cid", 1060).unwrap().duration, 60);
}

#[test]
fn clock_going_back_never_gives_negative_duration() {
    let s = shared(8, 8, 60);
    s.call_start(b"cid", b"alice", 1.0, 1000).unwrap();
    assert_eq!(s.call_end(b"cid", 990).unwrap().duration, 0);
}

#[test]
fn call_keys_bounds_and_adversarial() {
    let s = shared(8, 16, 60);
    assert_eq!(s.call_start(b"", b"alice", 1.0, 1), Err(TrackError::BadKey));
    assert_eq!(s.call_start(b"cid", b"", 1.0, 1), Err(TrackError::BadKey));
    assert_eq!(s.call_start(&[b'c'; CALLID_LEN + 1], b"alice", 1.0, 1), Err(TrackError::BadKey));
    assert_eq!(s.call_start(b"cid", &[b'a'; ACCOUNT_LEN + 1], 1.0, 1), Err(TrackError::BadKey));
    s.call_start(&[b'c'; CALLID_LEN], &[b'a'; ACCOUNT_LEN], 1.0, 1).unwrap();
    assert_eq!(s.call_end(&[b'c'; CALLID_LEN], 2).unwrap().account, vec![b'a'; ACCOUNT_LEN]);
    s.call_start(b"c\0id", b"a\\\"\0", 1.0, 1).unwrap();
    assert_eq!(s.call_end(b"c", 2), None);
    assert_eq!(s.call_end(b"c\0id", 2).unwrap().account, b"a\\\"\0".to_vec());
}

#[test]
fn full_call_table_drops_only_stale_calls() {
    let s = shared(8, 2, 60);
    s.call_start(b"old", b"alice", 1.0, 1000).unwrap();
    s.call_start(b"live", b"bob", 1.0, 1000 + STALE_CALL_SECS).unwrap();
    assert_eq!(s.call_start(b"new", b"carol", 1.0, 1000 + STALE_CALL_SECS - 1), Err(TrackError::Full));
    s.call_start(b"new", b"carol", 1.0, 1000 + STALE_CALL_SECS).unwrap();
    assert_eq!(s.call_end(b"old", 0), None, "stale call dropped");
    assert!(s.call_end(b"live", 0).is_some());
    assert!(s.call_end(b"new", 0).is_some());
}

#[test]
fn call_started_in_one_process_ends_in_another_exactly_once() {
    let s = shared(8, 64, 60);
    in_children(1, |_| {
        for i in 0..32 {
            s.call_start(format!("cid-{i}").as_bytes(), b"alice", 1.0, 1000).unwrap();
        }
    });
    assert_eq!(s.active_calls(), 32);
    // 8 processes race to end every call: each is ended exactly once
    let ended = shared_counter();
    in_children(8, |_| {
        for i in 0..32 {
            if s.call_end(format!("cid-{i}").as_bytes(), 1060).is_some() {
                unsafe { &*ended }.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    assert_eq!(unsafe { &*ended }.load(Ordering::SeqCst), 32);
    assert_eq!(s.active_calls(), 0);
}

fn shared_counter() -> *const AtomicI64 {
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            8,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        let a = p.cast::<AtomicI64>();
        a.write(AtomicI64::new(0));
        a
    }
}

// ---- failover ---------------------------------------------------------

#[test]
fn failover_then_recovery_after_timeout() {
    let s = shared(8, 8, 60);
    assert_eq!(s.target(1000, 30), Target::Primary);
    assert!(s.fail_over(1000));
    assert_eq!(s.target(1001, 30), Target::Backup);
    assert_eq!(s.target(1029, 30), Target::Backup);
    assert_eq!(s.target(1030, 30), Target::Primary, "primary retried after the timeout");
    assert_eq!(s.target(1031, 30), Target::Primary);
}

#[test]
fn failover_switch_is_reported_once() {
    let s = shared(8, 8, 60);
    assert!(s.fail_over(1000));
    assert!(!s.fail_over(1001), "already on the backup");
    assert_eq!(s.target(1030, 30), Target::Primary, "the timeout counts from the first failure");
}

#[test]
fn failover_is_seen_by_every_process() {
    let s = shared(8, 8, 60);
    let switched = shared_counter();
    in_children(8, |_| {
        if s.fail_over(1000) {
            unsafe { &*switched }.fetch_add(1, Ordering::SeqCst);
        }
    });
    assert_eq!(unsafe { &*switched }.load(Ordering::SeqCst), 1);
    assert_eq!(s.target(1001, 30), Target::Backup);
}

// ---- request building -------------------------------------------------

#[test]
fn query_url_encodes_the_account() {
    assert_eq!(query_url("http://b/balance", "alice"), "http://b/balance?account=alice");
    assert_eq!(query_url("http://b/balance?key=1", "alice"), "http://b/balance?key=1&account=alice");
    assert_eq!(
        query_url("http://b/x", "a&admin=1 #?/\\%\u{00e9}"),
        "http://b/x?account=a%26admin%3D1%20%23%3F%2F%5C%25%C3%A9"
    );
    assert_eq!(query_url("http://b/x", "A-z_0.9~"), "http://b/x?account=A-z_0.9~");
    assert_eq!(query_url("http://b/x", ""), "http://b/x?account=");
    assert_eq!(query_url("http://b/x", "a\0b"), "http://b/x?account=a%00b");
}

#[test]
fn debit_payload_is_valid_json_for_any_account() {
    for account in ["alice", "a\"b", "a\\b", "a\0b", "line\nbreak", "\u{00e9}", "", "</script>"] {
        let p = debit_payload(account, 180, 3.0);
        let v: serde_json::Value = serde_json::from_str(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert_eq!(v["account"], account);
        assert_eq!(v["duration_secs"], 180);
        assert_eq!(v["cost"].as_f64(), Some(3.0));
    }
}

#[test]
fn debit_payload_rounds_cost_to_cents() {
    let v: serde_json::Value = serde_json::from_str(&debit_payload("a", 7, 0.116_666)).unwrap();
    assert_eq!(v["cost"].as_f64(), Some(0.12));
}
