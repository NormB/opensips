use super::*;

fn shared(rate_cap: usize, route_cap: usize) -> Shared {
    let sizes = Shared::region_bytes(rate_cap, route_cap);
    let region = |n: usize| unsafe {
        let p = libc::mmap(std::ptr::null_mut(), n, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0);
        assert_ne!(p, libc::MAP_FAILED);
        p.cast::<u8>()
    };
    unsafe { Shared::init_in([region(sizes[0]), region(sizes[1])], rate_cap, route_cap) }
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

use RateVerdict::*;

// ── rate ─────────────────────────────────────────────────────────

#[test]
fn rate_allows_max_then_limits() {
    let s = shared(16, 4);
    for _ in 0..3 {
        assert_eq!(s.rate(b"192.0.2.1", 1000, 3, 10_000), Allowed);
    }
    assert_eq!(s.rate(b"192.0.2.1", 1001, 3, 10_000), Limited);
    assert_eq!(s.rate(b"192.0.2.1", 5000, 3, 10_000), Limited);
    assert_eq!(s.rate(b"192.0.2.2", 5000, 3, 10_000), Allowed, "another source has its own window");
}

#[test]
fn rate_window_starts_again() {
    let s = shared(16, 4);
    assert_eq!(s.rate(b"192.0.2.1", 0, 1, 1000), Allowed);
    assert_eq!(s.rate(b"192.0.2.1", 999, 1, 1000), Limited);
    assert_eq!(s.rate(b"192.0.2.1", 1000, 1, 1000), Allowed, "window over");
    assert_eq!(s.rate(b"192.0.2.1", 1500, 1, 1000), Limited);
    // a clock that went back does not unlock early
    assert_eq!(s.rate(b"192.0.2.1", 10, 1, 1000), Limited);
}

#[test]
fn rate_zero_max_limits_everything() {
    let s = shared(16, 4);
    assert_eq!(s.rate(b"192.0.2.1", 0, 0, 1000), Limited);
}

#[test]
fn rate_is_shared_by_every_process() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let s = shared(64, 4);
    let passed: &AtomicU64 = unsafe {
        let p = libc::mmap(std::ptr::null_mut(), 8, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0);
        assert_ne!(p, libc::MAP_FAILED);
        &*p.cast::<AtomicU64>()
    };
    // 4 processes x 50 requests from one source, limit 100: exactly 100 pass
    in_children(4, |_| {
        for _ in 0..50 {
            if s.rate(b"198.51.100.7", 0, 100, 60_000) == Allowed {
                passed.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    assert_eq!(passed.load(Ordering::SeqCst), 100);
    assert_eq!(s.rate(b"198.51.100.7", 0, 100, 60_000), Limited);
    assert_eq!(s.rates_len(), 1);
}

#[test]
fn rate_full_table_purges_old_windows_then_untracks() {
    let s = shared(2, 4);
    assert_eq!(s.rate(b"a", 0, 5, 1000), Allowed);
    assert_eq!(s.rate(b"b", 0, 5, 1000), Allowed);
    assert_eq!(s.rate(b"c", 10, 5, 1000), Untracked, "full, nothing expired");
    assert_eq!(s.rate(b"c", 2000, 5, 1000), Allowed, "expired windows make room");
    assert!(s.rates_len() <= 2);
}

#[test]
fn rate_odd_keys() {
    let s = shared(16, 4);
    assert_eq!(s.rate(&[b'x'; IP_LEN + 1], 0, 1, 1000), Untracked, "too long");
    assert_eq!(s.rate(&[b'x'; IP_LEN], 0, 1, 1000), Allowed, "at the limit");
    assert_eq!(s.rate(b"2001:db8::1\0\\", 0, 1, 1000), Allowed);
    assert_eq!(s.rate(b"2001:db8::1\0\\", 0, 1, 1000), Limited);
    assert_eq!(s.rate(b"2001:db8::1", 0, 1, 1000), Allowed, "a different key");
}

// ── routes ───────────────────────────────────────────────────────

#[test]
fn route_put_get_expire() {
    let s = shared(4, 16);
    assert_eq!(s.route_get(b"alice", 0, 1000), None);
    s.route_put(b"alice", b"sip:192.0.2.10:5060", 0, 1000).unwrap();
    assert_eq!(s.route_get(b"alice", 999, 1000).as_deref(), Some(&b"sip:192.0.2.10:5060"[..]));
    assert_eq!(s.route_get(b"alice", 1000, 1000), None, "expired");
    assert_eq!(s.routes_len(), 0, "an expired route is removed");
    s.route_put(b"alice", b"sip:a", 0, 1000).unwrap();
    s.route_put(b"alice", b"sip:b", 500, 1000).unwrap();
    assert_eq!(s.route_get(b"alice", 1400, 1000).as_deref(), Some(&b"sip:b"[..]), "overwritten, TTL restarted");
}

#[test]
fn route_sizes_and_bytes() {
    let s = shared(4, 16);
    let max = vec![b'd'; DST_LEN];
    s.route_put(b"u", &max, 0, 1000).unwrap();
    assert_eq!(s.route_get(b"u", 1, 1000).unwrap().len(), DST_LEN);
    assert_eq!(s.route_put(b"u", &[b'd'; DST_LEN + 1], 0, 1000), Err(PutError::DstTooLong));
    assert_eq!(s.route_put(&[b'u'; USER_LEN + 1], b"sip:x", 0, 1000), Err(PutError::UserTooLong));
    let odd = "sip:ü\\x@198.51.100.1;p=\"\0\"".as_bytes();
    s.route_put(b"we\\ird\0", odd, 0, 1000).unwrap();
    assert_eq!(s.route_get(b"we\\ird\0", 1, 1000).as_deref(), Some(odd));
    assert_eq!(s.route_get(b"we\\ird", 1, 1000), None);
}

#[test]
fn route_full_table() {
    let s = shared(4, 2);
    s.route_put(b"a", b"sip:a", 0, 1000).unwrap();
    s.route_put(b"b", b"sip:b", 0, 1000).unwrap();
    assert_eq!(s.route_put(b"c", b"sip:c", 10, 1000), Err(PutError::Full));
    s.route_put(b"a", b"sip:a2", 10, 1000).unwrap();
    s.route_put(b"c", b"sip:c", 1005, 1000).unwrap_or_else(|e| panic!("b expired, room for c: {e:?}"));
    assert_eq!(s.route_get(b"c", 1006, 1000).as_deref(), Some(&b"sip:c"[..]));
    assert_eq!(s.route_get(b"a", 1006, 1000).as_deref(), Some(&b"sip:a2"[..]));
}

#[test]
fn route_is_shared_by_every_process() {
    let s = shared(4, 64);
    in_children(4, |i| {
        s.route_put(format!("user{i}").as_bytes(), format!("sip:10{i}").as_bytes(), 0, 60_000).unwrap();
    });
    for i in 0..4 {
        assert_eq!(s.route_get(format!("user{i}").as_bytes(), 1, 60_000),
            Some(format!("sip:10{i}").into_bytes()));
    }
}
