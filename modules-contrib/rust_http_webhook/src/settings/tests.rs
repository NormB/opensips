use super::*;

fn raw() -> Raw<'static> {
    Raw {
        url: Some("http://127.0.0.1:8080/hook"),
        max_queue: 1000,
        http_timeout: 5,
        content_type: None,
        tls_ca_file: None,
        headers: None,
        max_retries: 0,
        retry_delay_ms: 1000,
        batch_size: 1,
        batch_timeout_ms: 100,
        method_filter: None,
        log_errors: 0,
    }
}

// ── url ──────────────────────────────────────────────────────────

#[test]
fn defaults() {
    let (s, warn) = Settings::build(&raw()).unwrap();
    assert!(warn.is_empty(), "{warn:?}");
    assert_eq!(s.urls, vec!["http://127.0.0.1:8080/hook"]);
    assert_eq!(s.content_type, "application/json");
    assert_eq!((s.max_queue, s.timeout_secs), (1000, 5));
    assert_eq!((s.retry.max_retries, s.retry.retry_delay_ms), (0, 1000));
    assert_eq!((s.batch.batch_size, s.batch.batch_timeout_ms), (1, 100));
    assert!(s.headers.is_empty() && s.filter.is_empty() && !s.log_errors);
    assert!(s.ca_file.is_none());
}

#[test]
fn several_urls() {
    let mut r = raw();
    r.url = Some(" http://a/x , https://b:8443/y?q=1&r=2 ,");
    let (s, _) = Settings::build(&r).unwrap();
    assert_eq!(s.urls, vec!["http://a/x", "https://b:8443/y?q=1&r=2"]);
}

#[test]
fn url_required_and_must_be_http() {
    for u in [None, Some(""), Some(" , ,")] {
        let mut r = raw();
        r.url = u;
        assert!(Settings::build(&r).unwrap_err().contains("url"), "{u:?}");
    }
    for u in ["ftp://a/x", "a/x", "http//a", "HTTP:/a", "http://", "http://a\\b", "http://a\0b",
              "http://a b/"] {
        let mut r = raw();
        r.url = Some(u);
        let e = Settings::build(&r).unwrap_err();
        assert!(e.contains("url"), "{u:?}: {e}");
    }
    let mut r = raw();
    r.url = Some("HTTPS://Example.com/x");
    assert!(Settings::build(&r).is_ok(), "the scheme is case-insensitive");
}

// ── numbers ──────────────────────────────────────────────────────

#[test]
fn out_of_range_numbers_are_clamped_with_a_warning() {
    let mut r = raw();
    r.max_queue = 0;
    r.http_timeout = 301;
    r.max_retries = -1;
    r.retry_delay_ms = 5;
    r.batch_size = -3;
    r.batch_timeout_ms = 0;
    let (s, warn) = Settings::build(&r).unwrap();
    assert_eq!(s.max_queue, 1000);
    assert_eq!(s.timeout_secs, 300);
    assert_eq!(s.retry.max_retries, 0);
    assert_eq!(s.retry.retry_delay_ms, 100);
    assert_eq!(s.batch.batch_size, 1);
    assert_eq!(s.batch.batch_timeout_ms, 1);
    assert_eq!(warn.len(), 6, "{warn:?}");
    r = raw();
    r.http_timeout = -7;
    assert_eq!(Settings::build(&r).unwrap().0.timeout_secs, 5);
}

#[test]
fn numbers_at_the_edges() {
    let mut r = raw();
    r.max_queue = 1;
    r.http_timeout = 300;
    r.max_retries = i32::MAX;
    r.retry_delay_ms = 100;
    r.batch_size = 1;
    let (s, warn) = Settings::build(&r).unwrap();
    assert!(warn.is_empty(), "{warn:?}");
    assert_eq!((s.max_queue, s.timeout_secs, s.retry.max_retries), (1, 300, i32::MAX as u32));
}

// ── headers ──────────────────────────────────────────────────────

#[test]
fn headers_parsed() {
    let mut r = raw();
    r.headers = Some("Authorization: Bearer a:b | X-Path: C:\\x\\y |");
    let (s, _) = Settings::build(&r).unwrap();
    assert_eq!(s.headers, vec![
        ("Authorization".to_string(), "Bearer a:b".to_string()),
        ("X-Path".to_string(), "C:\\x\\y".to_string()),
    ]);
}

#[test]
fn malformed_headers_refused() {
    for h in ["no-colon", ": novalue-name", "Bad Name: v", "X-A: a\rb", "X-A: a\0b", "X\\Y: v"] {
        let mut r = raw();
        r.headers = Some(h);
        let e = Settings::build(&r).unwrap_err();
        assert!(e.contains("header"), "{h:?}: {e}");
    }
}

// ── tls_ca_file, content_type, filter ────────────────────────────

#[test]
fn ca_file_must_load() {
    let mut r = raw();
    r.tls_ca_file = Some("/nonexistent/ca.pem");
    let e = Settings::build(&r).unwrap_err();
    assert!(e.contains("tls_ca_file") && e.contains("/nonexistent/ca.pem"), "{e}");
    r.tls_ca_file = Some("");
    assert!(Settings::build(&r).unwrap().0.ca_file.is_none(), "empty = unset");
    let pem = concat!(env!("CARGO_MANIFEST_DIR"), "/../rust/common/tests/fixtures/ca_a.pem");
    r.tls_ca_file = Some(pem);
    let (s, _) = Settings::build(&r).unwrap();
    assert_eq!(s.ca_file.as_deref(), Some(pem));
    assert_eq!(s.ca_certs.len(), 1);
}

#[test]
fn content_type_and_flags() {
    let mut r = raw();
    r.content_type = Some("text/plain; charset=\"utf-8\"");
    r.log_errors = 1;
    r.method_filter = Some(" invite, Bye ,,");
    let (s, _) = Settings::build(&r).unwrap();
    assert_eq!(s.content_type, "text/plain; charset=\"utf-8\"");
    assert!(s.log_errors);
    assert!(s.filter.contains("INVITE") && s.filter.contains("BYE") && s.filter.len() == 2);
    r.content_type = Some("text/plain\r\nX-Evil: 1");
    assert!(Settings::build(&r).unwrap_err().contains("content_type"));
    r.content_type = Some("");
    assert_eq!(Settings::build(&r).unwrap().0.content_type, "application/json");
}

#[test]
fn method_filter_matching() {
    let mut r = raw();
    let (s, _) = Settings::build(&r).unwrap();
    assert!(s.passes(Some("OPTIONS")) && s.passes(None), "no filter: everything passes");
    r.method_filter = Some("INVITE,bye");
    let (s, _) = Settings::build(&r).unwrap();
    assert!(s.passes(Some("INVITE")) && s.passes(Some("invite")) && s.passes(Some("BYE")));
    assert!(!s.passes(Some("OPTIONS")) && !s.passes(Some("")) && !s.passes(None));
    assert!(!s.passes(Some("INVITE\0")) && !s.passes(Some("INV")));
}

// ── ErrLog ───────────────────────────────────────────────────────

#[test]
fn errlog_keeps_order_and_bounds() {
    let l = ErrLog::new(3);
    assert!(l.drain().is_empty());
    for i in 0..5 {
        l.push(format!("e{i}"));
    }
    let (lines, lost) = l.drain_with_lost();
    assert_eq!(lines, vec!["e0", "e1", "e2"]);
    assert_eq!(lost, 2);
    assert_eq!(l.drain_with_lost(), (vec![], 0), "drain empties it and resets the loss");
    l.push("a\\b\0c".into());
    assert_eq!(l.drain(), vec!["a\\b\0c"]);
}

#[test]
fn errlog_across_threads() {
    let l = std::sync::Arc::new(ErrLog::new(1000));
    let hs: Vec<_> = (0..4).map(|t| {
        let l = l.clone();
        std::thread::spawn(move || for i in 0..100 { l.push(format!("{t}:{i}")) })
    }).collect();
    for h in hs { h.join().unwrap(); }
    assert_eq!(l.drain().len(), 400);
}
