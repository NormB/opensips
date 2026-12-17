//! Delivery tests: a real dispatcher against a scripted local HTTP sink.

use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CA_A: &[u8] = include_bytes!("../tests/fixtures/ca_a.pem");
const CA_B: &[u8] = include_bytes!("../tests/fixtures/ca_b.pem");

// ── Scripted HTTP sink ───────────────────────────────────────────

#[derive(Clone, Debug)]
struct Req {
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Replies with `script[i]` (status, delay) to the i-th request; the last
/// entry repeats.
struct Sink {
    url: String,
    reqs: Arc<Mutex<Vec<Req>>>,
}

fn sink(script: &[(u16, u64)]) -> Sink {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    let reqs = Arc::new(Mutex::new(Vec::new()));
    let script = script.to_vec();
    let seen = reqs.clone();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { continue };
            let (seen, script, n) = (seen.clone(), script.clone(), n.clone());
            std::thread::spawn(move || {
                let Some(req) = read_req(&mut c) else { return };
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (status, delay) = script[i.min(script.len() - 1)];
                seen.lock().unwrap().push(req);
                std::thread::sleep(Duration::from_millis(delay));
                let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            });
        }
    });
    Sink { url, reqs }
}

fn read_req(c: &mut std::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let head_end = loop {
        let n = c.read(&mut b).ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&b[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break p; }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let path = lines.next()?.split(' ').nth(1)?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    let len: usize = headers.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = c.read(&mut b).ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&b[..n]);
    }
    Some(Req { path, headers, body: String::from_utf8_lossy(&body).to_string() })
}

/// A port with nothing listening on it.
fn closed_url() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    format!("http://{a}/hook")
}

// ── Event recorder ───────────────────────────────────────────────

#[derive(Default)]
struct Seen(Mutex<Vec<String>>);

impl Seen {
    fn observer(self: &Arc<Self>) -> Observer {
        let me = self.clone();
        Arc::new(move |e: &Event| {
            let tag = match e {
                Event::Accepted => "accepted".to_string(),
                Event::Dropped => "dropped".to_string(),
                Event::Finished(n) => format!("finished:{n}"),
                Event::Attempt { result: AttemptResult::Status(s), .. } => format!("status:{s}"),
                Event::Attempt { result: AttemptResult::Timeout, .. } => "timeout".to_string(),
                Event::Attempt { result: AttemptResult::Network(_), .. } => "network".to_string(),
                Event::Retried { .. } => "retried".to_string(),
                Event::Delivered { url } => format!("delivered:{url}"),
                Event::Failed { exhausted, .. } => format!("failed:{exhausted}"),
            };
            me.0.lock().unwrap().push(tag);
        })
    }
    fn count(&self, prefix: &str) -> usize {
        self.0.lock().unwrap().iter().filter(|t| t.starts_with(prefix)).count()
    }
    fn finished(&self) -> u64 {
        self.0.lock().unwrap().iter()
            .filter_map(|t| t.strip_prefix("finished:"))
            .map(|n| n.parse::<u64>().unwrap())
            .sum()
    }
    /// Wait until `n` payloads have left the queue (or give up).
    fn wait_finished(&self, n: u64) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(10) {
            if self.finished() >= n { return true; }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
    fn tags(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

fn cfg(urls: Vec<String>, seen: &Arc<Seen>) -> DispatchConfig {
    DispatchConfig {
        urls,
        max_queue: 16,
        timeout: Duration::from_millis(2000),
        content_type: "application/json".to_string(),
        headers: Vec::new(),
        retry: RetryConfig { max_retries: 0, retry_delay_ms: 10 },
        batch: BatchConfig::default(),
        ca_certs: Vec::new(),
        observer: Some(seen.observer()),
    }
}

// ── verdict / backoff ────────────────────────────────────────────

#[test]
fn verdict_by_status() {
    use AttemptResult::*;
    for s in [200, 201, 202, 204, 299] {
        assert_eq!(verdict(&Status(s)), Verdict::Delivered, "{s}");
    }
    // the server may recover: retry
    for s in [500, 502, 503, 504, 599, 408, 429] {
        assert_eq!(verdict(&Status(s)), Verdict::Retry, "{s}");
    }
    // the request itself is wrong: retrying cannot help
    for s in [400, 401, 403, 404, 405, 413, 422, 499] {
        assert_eq!(verdict(&Status(s)), Verdict::GiveUp, "{s}");
    }
    // unfollowed redirects and odd codes are not deliveries
    for s in [0, 100, 199, 300, 301, 302, 304, 399, 600, 999] {
        assert_eq!(verdict(&Status(s)), Verdict::GiveUp, "{s}");
    }
    assert_eq!(verdict(&Timeout), Verdict::Retry);
    assert_eq!(verdict(&Network("refused".into())), Verdict::Retry);
}

#[test]
fn backoff_doubles_and_is_capped() {
    assert_eq!(backoff_ms(100, 1), 100);
    assert_eq!(backoff_ms(100, 2), 200);
    assert_eq!(backoff_ms(100, 5), 1600);
    assert_eq!(backoff_ms(100, 30), MAX_BACKOFF_MS);
    assert_eq!(backoff_ms(100, u32::MAX), MAX_BACKOFF_MS);
    assert_eq!(backoff_ms(u64::MAX, 3), MAX_BACKOFF_MS);
    assert_eq!(backoff_ms(0, 7), 0);
    // attempt 0 is treated as the first retry
    assert_eq!(backoff_ms(100, 0), 100);
}

// ── tls_ca_file ──────────────────────────────────────────────────

fn tmp_file(name: &str, data: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("ff-ca-{}-{name}", std::process::id()));
    std::fs::write(&dir, data).unwrap();
    dir.to_string_lossy().to_string()
}

#[test]
fn ca_file_single_and_bundle() {
    let one = tmp_file("one", CA_A);
    assert_eq!(load_ca_file(&one).unwrap().len(), 1);
    let mut both = CA_A.to_vec();
    both.extend_from_slice(b"\n# comment between certificates\n");
    both.extend_from_slice(CA_B);
    let two = tmp_file("two", &both);
    assert_eq!(load_ca_file(&two).unwrap().len(), 2);
    let _ = std::fs::remove_file(one);
    let _ = std::fs::remove_file(two);
}

#[test]
fn ca_file_rejects_bad_input() {
    let missing = "/nonexistent/dir/ca.pem";
    let e = load_ca_file(missing).unwrap_err();
    assert!(e.contains(missing), "error names the file: {e}");
    assert!(load_ca_file("").is_err(), "empty path");
    assert!(load_ca_file("/tmp/ca\0.pem").is_err(), "embedded NUL");
    assert!(load_ca_file(&std::env::temp_dir().to_string_lossy()).is_err(), "a directory");
    let empty = tmp_file("empty", b"");
    assert!(load_ca_file(&empty).is_err(), "no certificate in an empty file");
    let junk = tmp_file("junk", b"not a certificate \\ \0 \xff\n");
    assert!(load_ca_file(&junk).is_err(), "no certificate in junk");
    let broken = tmp_file("broken",
        b"-----BEGIN CERTIFICATE-----\nAAAA\\\\????\n-----END CERTIFICATE-----\n");
    assert!(load_ca_file(&broken).is_err(), "corrupt certificate");
    for f in [empty, junk, broken] { let _ = std::fs::remove_file(f); }
}

// ── delivery ─────────────────────────────────────────────────────

#[test]
fn delivers_payload_with_headers() {
    let s = sink(&[(200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.content_type = "text/plain; charset=utf-8".into();
    c.headers = vec![("X-Token".into(), "a\\b \"c\"".into())];
    let ff = FireAndForget::start(c).unwrap();
    let body = "line1\\n \"quoted\" ünïcode";
    assert!(ff.send(body.to_string()));
    assert!(seen.wait_finished(1), "{:?}", seen.tags());
    let r = s.reqs.lock().unwrap()[0].clone();
    assert_eq!(r.path, "/hook");
    assert_eq!(r.body, body);
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(r.header("x-token"), Some("a\\b \"c\""));
    assert_eq!(seen.count("accepted"), 1);
    assert_eq!(seen.count("status:200"), 1);
    assert_eq!(seen.count("delivered:"), 1);
    assert_eq!(seen.count("failed"), 0);
    assert_eq!(ff.delivered.get(), 1);
}

#[test]
fn retries_until_success() {
    let s = sink(&[(503, 0), (500, 0), (200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.retry.max_retries = 3;
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1), "{:?}", seen.tags());
    assert_eq!(s.reqs.lock().unwrap().len(), 3);
    assert_eq!(seen.count("retried"), 2);
    assert_eq!(seen.count("delivered:"), 1);
    assert_eq!(seen.count("failed"), 0);
    assert_eq!((ff.retried.get(), ff.errors_5xx.get(), ff.delivered.get()), (2, 2, 1));
}

#[test]
fn exhausts_retries() {
    let s = sink(&[(500, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.retry.max_retries = 2;
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1), "{:?}", seen.tags());
    assert_eq!(s.reqs.lock().unwrap().len(), 3, "1 try + 2 retries");
    assert_eq!(seen.count("failed:true"), 1);
    assert_eq!((ff.failed.get(), ff.retry_exhausted.get(), ff.retried.get()), (1, 1, 2));
}

#[test]
fn no_retries_configured_fails_once_not_exhausted() {
    let s = sink(&[(500, 0)]);
    let seen = Arc::new(Seen::default());
    let ff = FireAndForget::start(cfg(vec![s.url.clone()], &seen)).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(seen.count("failed:false"), 1);
    assert_eq!((ff.failed.get(), ff.retry_exhausted.get()), (1, 0));
}

#[test]
fn client_error_is_not_retried() {
    let s = sink(&[(404, 0), (200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.retry.max_retries = 3;
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(s.reqs.lock().unwrap().len(), 1);
    assert_eq!(seen.count("failed:false"), 1);
    assert_eq!((ff.errors_4xx.get(), ff.retried.get()), (1, 0));
}

#[test]
fn too_many_requests_is_retried() {
    let s = sink(&[(429, 0), (200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.retry.max_retries = 1;
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(seen.count("delivered:"), 1);
    assert_eq!((ff.errors_4xx.get(), ff.retried.get()), (1, 1));
}

#[test]
fn connection_refused_counts_as_network_error() {
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![closed_url()], &seen);
    c.retry.max_retries = 1;
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(seen.count("network"), 2);
    assert_eq!(seen.count("failed:true"), 1);
    assert_eq!(ff.errors_timeout.get(), 2);
}

#[test]
fn slow_server_times_out() {
    let s = sink(&[(200, 1500)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.timeout = Duration::from_millis(200);
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(seen.count("timeout"), 1);
    assert_eq!(seen.count("failed:false"), 1);
    assert_eq!(ff.errors_timeout.get(), 1);
}

#[test]
fn fan_out_reports_each_url_and_finishes_once() {
    let ok = sink(&[(200, 0)]);
    let bad = sink(&[(500, 0)]);
    let seen = Arc::new(Seen::default());
    let ff = FireAndForget::start(cfg(vec![ok.url.clone(), bad.url.clone()], &seen)).unwrap();
    assert!(ff.send("{\"x\":1}".into()));
    assert!(seen.wait_finished(1));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(seen.finished(), 1, "a payload leaves the queue once: {:?}", seen.tags());
    assert_eq!(seen.count(&format!("delivered:{}", ok.url)), 1);
    assert_eq!(seen.count("failed:false"), 1);
    assert_eq!(bad.reqs.lock().unwrap()[0].body, "{\"x\":1}");
}

// ── the queue bound ──────────────────────────────────────────────

#[test]
fn max_queue_bounds_outstanding_payloads() {
    // the sink holds every request for a while: nothing completes
    let s = sink(&[(200, 800)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.max_queue = 3;
    let ff = FireAndForget::start(c).unwrap();
    let accepted: usize = (0..10).map(|i| ff.send(format!("{i}")) as usize).sum();
    assert_eq!(accepted, 3, "queued plus in flight never exceeds max_queue");
    assert_eq!((ff.sent.get(), ff.dropped.get()), (3, 7));
    assert_eq!(ff.outstanding(), 3);
    assert_eq!(seen.count("dropped"), 7);
    // once delivered, the room is given back
    assert!(seen.wait_finished(3), "{:?}", seen.tags());
    assert_eq!(ff.outstanding(), 0);
    assert!(ff.send("again".into()));
    assert!(seen.wait_finished(4));
    assert_eq!(s.reqs.lock().unwrap().len(), 4);
}

#[test]
fn retrying_payload_keeps_its_place() {
    let s = sink(&[(500, 0), (500, 0), (200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.max_queue = 1;
    c.retry = RetryConfig { max_retries: 2, retry_delay_ms: 150 };
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("a".into()));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!ff.send("b".into()), "still retrying: no room");
    assert!(seen.wait_finished(1));
    assert!(ff.send("c".into()));
}

#[test]
fn batch_is_one_request_and_finishes_every_payload() {
    let s = sink(&[(200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.batch = BatchConfig { batch_size: 3, batch_timeout_ms: 5000 };
    let ff = FireAndForget::start(c).unwrap();
    for p in ["{\"a\":1}", "plain \\ text", "[1,2]"] {
        assert!(ff.send(p.to_string()));
    }
    assert!(seen.wait_finished(3), "{:?}", seen.tags());
    let reqs = s.reqs.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].body, "[{\"a\":1},\"plain \\\\ text\",[1,2]]");
    assert_eq!(ff.outstanding(), 0);
}

#[test]
fn partial_batch_flushes_on_timeout() {
    let s = sink(&[(200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.clone()], &seen);
    c.batch = BatchConfig { batch_size: 50, batch_timeout_ms: 100 };
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("1".into()));
    assert!(ff.send("2".into()));
    assert!(seen.wait_finished(2), "{:?}", seen.tags());
    assert_eq!(s.reqs.lock().unwrap()[0].body, "[1,2]");
}

#[test]
fn bad_url_is_a_failure_not_a_panic() {
    let seen = Arc::new(Seen::default());
    let ff = FireAndForget::start(cfg(vec!["not a url \\ \0".into()], &seen)).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1), "{:?}", seen.tags());
    assert_eq!(seen.count("failed"), 1);
}

#[test]
fn https_with_unknown_ca_is_rejected_before_sending() {
    // a plain-HTTP sink spoken to over https: the handshake fails
    let s = sink(&[(200, 0)]);
    let seen = Arc::new(Seen::default());
    let mut c = cfg(vec![s.url.replace("http://", "https://")], &seen);
    c.ca_certs = load_ca_file(&tmp_file("https", CA_A)).unwrap();
    let ff = FireAndForget::start(c).unwrap();
    assert!(ff.send("{}".into()));
    assert!(seen.wait_finished(1));
    assert_eq!(seen.count("failed"), 1);
    assert_eq!(seen.count("delivered"), 0);
}

// ── header validation ────────────────────────────────────────────

fn hdr(n: &str, v: &str) -> Vec<(String, String)> {
    vec![(n.to_string(), v.to_string())]
}

#[test]
fn headers_accepted() {
    assert!(check_headers(&[]).is_ok());
    assert!(check_headers(&hdr("Authorization", "Bearer abc.def")).is_ok());
    assert!(check_headers(&hdr("X-Path", "C:\\dir\\file \"q\" ;,=")).is_ok());
    assert!(check_headers(&hdr("X-Empty", "")).is_ok());
}

#[test]
fn headers_rejected() {
    assert!(check_headers(&hdr("Bad Name", "v")).is_err(), "space in name");
    assert!(check_headers(&hdr("X-A\0", "v")).is_err(), "NUL in name");
    assert!(check_headers(&hdr("X-Bad\\", "v")).is_err(), "backslash in name");
    assert!(check_headers(&hdr("", "v")).is_err(), "empty name");
    let e = check_headers(&hdr("X-Inject", "a\r\nX-Evil: 1")).unwrap_err();
    assert!(e.contains("X-Inject"), "{e}");
    assert!(check_headers(&hdr("X-Nul", "a\0b")).is_err(), "NUL in value");
}
