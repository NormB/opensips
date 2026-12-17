use super::*;

fn shared(auto_cap: usize, hits_cap: usize) -> Shared {
    let sizes = Shared::region_bytes(auto_cap, hits_cap);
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
    unsafe { Shared::init_in(sizes.map(region), auto_cap, hits_cap) }
}

fn in_children(n: usize, f: impl Fn(usize)) {
    let mut pids = Vec::new();
    for i in 0..n {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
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

#[test]
fn expiry_saturates() {
    assert_eq!(expiry(1000, 300), 1300);
    assert_eq!(expiry(1000, 0), 1000);
    assert_eq!(expiry(1000, u64::MAX), i64::MAX);
    assert_eq!(expiry(i64::MAX - 1, 5), i64::MAX);
}

#[test]
fn ttls() {
    assert_eq!(parse_ttl("300"), Some(300));
    assert_eq!(parse_ttl(" 60 "), Some(60));
    assert_eq!(parse_ttl("0"), Some(0));
    assert_eq!(parse_ttl("18446744073709551615"), Some(u64::MAX));
    for s in ["", "-1", "1.5", "5m", "18446744073709551616", "1\0", " "] {
        assert_eq!(parse_ttl(s), None, "{s:?}");
    }
}

#[test]
fn auto_entries_expire() {
    let s = shared(8, 8);
    s.auto_add(List::Block, b"1.2.3.4", 300, 1000).unwrap();
    assert!(s.auto_has(List::Block, b"1.2.3.4", 1299));
    assert!(!s.auto_has(List::Block, b"1.2.3.4", 1300));
    assert!(!s.auto_has(List::Allow, b"1.2.3.4", 1000), "lists are separate");
    assert!(!s.auto_has(List::Block, b"1.2.3.5", 1000));
}

#[test]
fn auto_add_renews() {
    let s = shared(8, 8);
    s.auto_add(List::Allow, b"x", 10, 0).unwrap();
    s.auto_add(List::Allow, b"x", 100, 5).unwrap();
    assert!(s.auto_has(List::Allow, b"x", 50));
    // the latest call sets the expiry, even a shorter one
    s.auto_add(List::Allow, b"x", 1, 60).unwrap();
    assert!(!s.auto_has(List::Allow, b"x", 61));
}

#[test]
fn huge_ttl_never_expires() {
    let s = shared(8, 8);
    s.auto_add(List::Block, b"forever", u64::MAX, 1000).unwrap();
    assert!(s.auto_has(List::Block, b"forever", i64::MAX - 1));
}

#[test]
fn odd_values() {
    let s = shared(8, 8);
    for v in [&b"a\\b"[..], b"\"q\"", b"nul\0byte", b"\xff\xfe", &[b'u'; KEY_LEN]] {
        s.auto_add(List::Block, v, 60, 0).unwrap();
        assert!(s.auto_has(List::Block, v, 1), "{v:?}");
    }
    assert!(!s.auto_has(List::Block, b"nul", 1));
    assert_eq!(s.auto_add(List::Block, &[b'u'; KEY_LEN + 1], 60, 0), Err(TableError::KeyTooLong));
    assert_eq!(s.auto_add(List::Block, b"", 60, 0), Err(TableError::KeyTooLong));
}

#[test]
fn full_table_makes_room_from_expired() {
    let s = shared(2, 8);
    s.auto_add(List::Block, b"a", 10, 0).unwrap();
    s.auto_add(List::Block, b"b", 100, 0).unwrap();
    assert_eq!(s.auto_add(List::Block, b"c", 10, 5), Err(TableError::Full));
    s.auto_add(List::Block, b"c", 10, 10).unwrap();
    assert!(s.auto_has(List::Block, b"b", 10));
    assert!(s.auto_has(List::Block, b"c", 10));
}

#[test]
fn purge() {
    let s = shared(8, 8);
    s.auto_add(List::Block, b"old", 10, 0).unwrap();
    s.auto_add(List::Allow, b"old", 10, 0).unwrap();
    s.auto_add(List::Block, b"new", 100, 0).unwrap();
    assert_eq!(s.auto_purge(10), 2);
    assert_eq!(s.auto_entries(List::Block, 10), vec![(b"new".to_vec(), 100)]);
    assert_eq!(s.auto_entries(List::Allow, 10), vec![]);
}

#[test]
fn maybe_purge_is_rate_limited() {
    let s = shared(8, 8);
    s.auto_add(List::Block, b"a", 1, 0).unwrap();
    assert_eq!(s.maybe_purge(100, 60), Some(1));
    assert_eq!(s.maybe_purge(159, 60), None);
    assert_eq!(s.maybe_purge(160, 60), Some(0));
}

#[test]
fn auto_entries_skip_expired() {
    let s = shared(8, 8);
    s.auto_add(List::Block, b"a", 5, 0).unwrap();
    s.auto_add(List::Block, b"b", 50, 0).unwrap();
    assert_eq!(s.auto_entries(List::Block, 10), vec![(b"b".to_vec(), 50)]);
}

#[test]
fn hit_counters() {
    let s = shared(8, 3);
    assert!(s.hit(b"10.0.0.0/8"));
    assert!(s.hit(b"10.0.0.0/8"));
    assert!(s.hit(b"sipvicious*"));
    assert_eq!(s.hits(b"10.0.0.0/8"), 2);
    assert_eq!(s.hits(b"never"), 0);
    assert!(s.hit(b"third"));
    assert!(!s.hit(b"fourth"), "table full");
    assert!(s.hit(b"third"), "known entries still count");
    assert!(!s.hit(&[b'x'; KEY_LEN + 1]));
}

#[test]
fn top_entries() {
    let s = shared(8, 16);
    for (e, n) in [(&b"low"[..], 1), (b"high", 100), (b"mid", 50), (b"mid2", 50)] {
        for _ in 0..n {
            s.hit(e);
        }
    }
    let top: Vec<_> = s.top(3).into_iter().map(|(k, v)| (String::from_utf8(k).unwrap(), v)).collect();
    assert_eq!(top, vec![("high".into(), 100), ("mid".into(), 50), ("mid2".into(), 50)]);
    assert_eq!(s.top(100).len(), 4);
    assert_eq!(s.top(0), vec![]);
}

#[test]
fn generations() {
    let s = shared(8, 8);
    assert_eq!(s.generation(Source::BlockFiles), 0);
    assert_eq!(s.bump(Source::BlockFiles), 1);
    assert_eq!(s.bump(Source::BlockFiles), 2);
    assert_eq!(s.generation(Source::BlockFiles), 2);
    assert_eq!(s.generation(Source::AllowFiles), 0);
    assert_eq!(s.generation(Source::Database), 0);
}

#[test]
fn auto_block_in_one_worker_is_seen_by_all() {
    let s = shared(64, 64);
    in_children(1, |_| s.auto_add(List::Block, b"203.0.113.9", 300, 0).unwrap());
    in_children(4, |_| assert!(s.auto_has(List::Block, b"203.0.113.9", 1)));
}

#[test]
fn hits_and_bumps_add_up_across_processes() {
    let s = shared(8, 8);
    in_children(8, |_| {
        for _ in 0..100 {
            s.hit(b"entry");
        }
        s.bump(Source::AllowFiles);
    });
    assert_eq!(s.hits(b"entry"), 800);
    assert_eq!(s.generation(Source::AllowFiles), 8);
}
