use super::*;
use std::collections::HashMap;

/// A table on the process heap (single-process tests).
fn heap_table<V: Copy, const K: usize>(cap: usize) -> (ShmTable<V, K>, Vec<u64>) {
    let words = ShmTable::<V, K>::bytes_needed(cap).div_ceil(8);
    let mut buf = vec![0u64; words];
    let t = unsafe { ShmTable::<V, K>::init_in(buf.as_mut_ptr().cast(), cap) };
    (t, buf)
}

/// A table in an anonymous MAP_SHARED mapping, inherited across fork().
fn shared_table<V: Copy, const K: usize>(cap: usize) -> ShmTable<V, K> {
    let len = ShmTable::<V, K>::bytes_needed(cap);
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED);
    unsafe { ShmTable::<V, K>::init_in(p.cast(), cap) }
}

/// Run `f` in `n` forked children; the parent waits for all of them and
/// fails if any child did not exit 0.
fn in_children(n: usize, f: impl Fn(usize)) {
    let mut pids = Vec::new();
    for i in 0..n {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(i))).is_ok();
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        pids.push(pid);
    }
    for pid in pids {
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed");
    }
}

#[test]
fn insert_get_update_remove() {
    let (t, _b) = heap_table::<u32, 16>(8);
    assert_eq!(t.get(b"a"), None);
    t.update(b"a", |v| *v = Some(1)).unwrap();
    assert_eq!(t.get(b"a"), Some(1));
    t.update(b"a", |v| *v = v.map(|x| x + 41)).unwrap();
    assert_eq!(t.get(b"a"), Some(42));
    assert_eq!(t.len(), 1);
    assert_eq!(t.remove(b"a"), Some(42));
    assert_eq!(t.get(b"a"), None);
    assert_eq!(t.len(), 0);
    assert_eq!(t.remove(b"a"), None);
}

#[test]
fn update_returns_closure_result() {
    let (t, _b) = heap_table::<u32, 16>(4);
    let r = t.update(b"k", |v| {
        *v = Some(7);
        "done"
    });
    assert_eq!(r, Ok("done"));
}

#[test]
fn update_to_none_deletes_and_absent_none_uses_no_slot() {
    let (t, _b) = heap_table::<u32, 16>(1);
    // looking at an absent key without inserting must not take the slot
    t.update(b"x", |v| assert!(v.is_none())).unwrap();
    assert_eq!(t.len(), 0);
    t.update(b"y", |v| *v = Some(1)).unwrap();
    t.update(b"y", |v| *v = None).unwrap();
    assert_eq!(t.len(), 0);
    t.update(b"z", |v| *v = Some(2)).unwrap();
    assert_eq!(t.get(b"z"), Some(2));
}

#[test]
fn key_length_limits() {
    let (t, _b) = heap_table::<u8, 4>(4);
    assert_eq!(t.update(b"abcd", |v| *v = Some(1)), Ok(()));
    assert_eq!(t.update(b"abcde", |v| *v = Some(1)), Err(TableError::KeyTooLong));
    assert_eq!(t.get(b"abcde"), None);
    assert_eq!(t.remove(b"abcde"), None);
}

#[test]
fn adversarial_keys_are_distinct() {
    let (t, _b) = heap_table::<u32, 32>(16);
    let keys: [&[u8]; 7] = [b"", b"\0", b"\0\0", b"a\0b", b"a\\b", b"\xff\xfe", b"a"];
    for (i, k) in keys.iter().enumerate() {
        t.update(k, |v| *v = Some(i as u32)).unwrap();
    }
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(t.get(k), Some(i as u32), "key {k:?}");
    }
    assert_eq!(t.len(), keys.len());
}

#[test]
fn full_table_and_reclaim() {
    let (t, _b) = heap_table::<u32, 8>(3);
    for k in [b"a", b"b", b"c"] {
        t.update(k, |v| *v = Some(1)).unwrap();
    }
    assert_eq!(t.update(b"d", |v| *v = Some(1)), Err(TableError::Full));
    // a full table still updates and reads existing keys
    t.update(b"b", |v| *v = Some(5)).unwrap();
    assert_eq!(t.get(b"b"), Some(5));
    // freeing a slot makes room again
    t.remove(b"a");
    t.update(b"d", |v| *v = Some(9)).unwrap();
    assert_eq!(t.get(b"d"), Some(9));
    assert_eq!(t.get(b"c"), Some(1));
}

#[test]
fn full_table_leaves_closure_value_unstored() {
    let (t, _b) = heap_table::<u32, 8>(1);
    t.update(b"a", |v| *v = Some(1)).unwrap();
    let mut ran = false;
    assert_eq!(
        t.update(b"b", |v| {
            ran = true;
            *v = Some(2)
        }),
        Err(TableError::Full)
    );
    assert!(ran);
    assert_eq!(t.get(b"b"), None);
    assert_eq!(t.len(), 1);
}

#[test]
fn zero_capacity_is_always_full() {
    let (t, _b) = heap_table::<u32, 8>(0);
    assert_eq!(t.get(b"a"), None);
    assert_eq!(t.update(b"a", |v| *v = Some(1)), Err(TableError::Full));
}

/// Randomized operations against a HashMap model, on a small table so
/// probes collide and wrap around; deletions must never lose a key.
#[test]
fn matches_hashmap_model_under_churn() {
    let cap = 13;
    let (t, _b) = heap_table::<u64, 8>(cap);
    let mut model: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut removed_live = 0u64;
    for step in 0..200_000u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        // key and operation from independent bits, so every key sees
        // inserts, removes and lookups
        let key = format!("k{}", x % 40).into_bytes();
        match (x >> 32) % 4 {
            0 | 1 => {
                let r = t.update(&key, |v| *v = Some(step));
                if model.contains_key(&key) || model.len() < cap {
                    assert_eq!(r, Ok(()));
                    model.insert(key, step);
                } else {
                    assert_eq!(r, Err(TableError::Full));
                }
            }
            2 => {
                let m = model.remove(&key);
                removed_live += u64::from(m.is_some());
                assert_eq!(t.remove(&key), m);
            }
            _ => assert_eq!(t.get(&key), model.get(&key).copied()),
        }
        assert_eq!(t.len(), model.len());
    }
    for (k, v) in &model {
        assert_eq!(t.get(k), Some(*v));
    }
    assert!(removed_live > 1000, "churn never removed live keys");
}

#[test]
fn retain_and_for_each() {
    let (t, _b) = heap_table::<u32, 8>(16);
    for i in 0..10u32 {
        t.update(format!("k{i}").as_bytes(), |v| *v = Some(i)).unwrap();
    }
    t.retain(|_, v| {
        *v *= 10;
        *v % 20 == 0
    });
    let mut seen = Vec::new();
    t.for_each(|k, v| seen.push((String::from_utf8(k.to_vec()).unwrap(), *v)));
    seen.sort();
    assert_eq!(seen.len(), 5);
    assert!(seen.iter().all(|(_, v)| v % 20 == 0));
    for i in (0..10u32).filter(|i| i % 2 == 1) {
        assert_eq!(t.get(format!("k{i}").as_bytes()), None);
    }
    t.clear();
    assert_eq!(t.len(), 0);
}

#[test]
fn panic_in_closure_releases_the_lock() {
    let (t, _b) = heap_table::<u32, 8>(4);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = t.update(b"a", |_| panic!("boom"));
    }));
    assert!(r.is_err());
    // would spin forever if the lock were still held
    t.update(b"a", |v| *v = Some(1)).unwrap();
    assert_eq!(t.get(b"a"), Some(1));
}

/// Many processes increment shared counters: no update may be lost.
#[test]
fn cross_process_counts_are_exact() {
    let t = shared_table::<u64, 16>(32);
    in_children(6, |_| {
        for i in 0..5_000u64 {
            let key = format!("acct{}", i % 8);
            t.update(key.as_bytes(), |v| *v = Some(v.unwrap_or(0) + 1)).unwrap();
        }
    });
    for i in 0..8 {
        assert_eq!(t.get(format!("acct{i}").as_bytes()), Some(6 * 5_000 / 8));
    }
}

/// Check-and-acquire in one update(): concurrent callers can never push
/// a counter past its limit (the TOCTOU the modules had).
#[test]
fn cross_process_limit_is_never_exceeded() {
    let t = shared_table::<u32, 16>(8);
    let granted = shared_table::<u32, 16>(8);
    let limit = 50u32;
    in_children(8, |_| {
        for _ in 0..400 {
            let ok = t
                .update(b"alice", |v| {
                    let n = v.unwrap_or(0);
                    if n < limit {
                        *v = Some(n + 1);
                        true
                    } else {
                        false
                    }
                })
                .unwrap();
            if ok {
                granted.update(b"n", |v| *v = Some(v.unwrap_or(0) + 1)).unwrap();
            }
        }
    });
    assert_eq!(t.get(b"alice"), Some(limit));
    assert_eq!(granted.get(b"n"), Some(limit));
}
