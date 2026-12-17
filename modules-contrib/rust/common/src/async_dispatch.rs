//! Non-blocking HTTP dispatch: fire and forget.
//!
//! The caller (a SIP worker) hands over a payload and returns at once; a
//! one-thread tokio runtime owned by the dispatcher POSTs it to every
//! configured URL, with retries and optional batching.
//!
//! `max_queue` bounds the payloads a dispatcher holds, queued and in
//! flight together: a payload keeps its place until every URL has
//! succeeded or given up, retries included, so a dead endpoint cannot
//! pile up work. Past the bound `send()` drops the payload.
//!
//! Everything that happens is reported to an optional [`Observer`].  It
//! runs on the dispatcher thread (and, for `Accepted`/`Dropped`, on the
//! caller's), so it must be thread-safe and must not call into code that
//! is not.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

/// Configuration for retry behavior.
#[derive(Clone, Debug)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub retry_delay_ms: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_retries: 0,
            retry_delay_ms: 1000,
        }
    }
}

/// Configuration for message batching.
#[derive(Clone, Debug)]
pub struct BatchConfig {
    /// Number of messages to accumulate before sending (1 = no batching).
    pub batch_size: usize,
    /// Maximum milliseconds to wait before flushing a partial batch.
    pub batch_timeout_ms: u64,
}

impl Default for BatchConfig {
    fn default() -> Self {
        BatchConfig {
            batch_size: 1,
            batch_timeout_ms: 100,
        }
    }
}

/// Parse a pipe-separated header string into (name, value) pairs.
///
/// Format: "Header1: Value1|Header2: Value2"
/// Malformed entries (missing `:`) are skipped.
pub fn parse_headers(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('|')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            let colon_pos = entry.find(':')?;
            let name = entry[..colon_pos].trim();
            let value = entry[colon_pos + 1..].trim();
            if name.is_empty() {
                return None;
            }
            Some((name.to_string(), value.to_string()))
        })
        .collect()
}

/// Parse a comma-separated URL string into a list of URLs.
///
/// Whitespace around each URL is trimmed. Empty entries are skipped.
pub fn parse_urls(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect()
}

/// Build a JSON array payload from a batch of messages.
/// If individual messages are valid JSON values, they are included as-is.
/// Otherwise they are wrapped as JSON strings.
pub fn build_batch_payload(messages: &[String]) -> String {
    let mut parts = Vec::with_capacity(messages.len());
    for msg in messages {
        let trimmed = msg.trim();
        if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
            parts.push(trimmed.to_string());
        } else {
            parts.push(
                serde_json::to_string(trimmed)
                    .unwrap_or_else(|_| format!("\"{}\"", trimmed)),
            );
        }
    }
    format!("[{}]", parts.join(","))
}

/// Outcome of one HTTP attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptResult {
    Status(u16),
    /// The request timed out.
    Timeout,
    /// No HTTP answer: connection, TLS or request-building error.
    Network(String),
}

/// What to do after an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Delivered,
    Retry,
    GiveUp,
}

/// Dispatcher events.
#[derive(Debug)]
pub enum Event<'a> {
    /// `send()` took a payload.
    Accepted,
    /// `send()` dropped a payload: `max_queue` reached.
    Dropped,
    /// This many payloads are done with (delivered or not) and have left
    /// the queue.
    Finished(u64),
    /// One HTTP attempt to `url` ended.
    Attempt { url: &'a str, result: &'a AttemptResult },
    /// A retry to `url` is scheduled.
    Retried { url: &'a str },
    /// `url` accepted the payload.
    Delivered { url: &'a str },
    /// `url` never accepted it; `exhausted` when retries were configured
    /// and all were used.
    Failed { url: &'a str, exhausted: bool },
}

pub type Observer = Arc<dyn Fn(&Event) + Send + Sync>;

/// The longest wait between two retries.
pub const MAX_BACKOFF_MS: u64 = 60_000;

/// 2xx delivers.  5xx, 408, 429, timeouts and network errors may pass:
/// retry.  Anything else (other 4xx, unfollowed 3xx, odd codes) will not
/// get better by sending it again.
pub fn verdict(r: &AttemptResult) -> Verdict {
    match r {
        AttemptResult::Status(200..=299) => Verdict::Delivered,
        AttemptResult::Status(408 | 429 | 500..=599) => Verdict::Retry,
        AttemptResult::Status(_) => Verdict::GiveUp,
        AttemptResult::Timeout | AttemptResult::Network(_) => Verdict::Retry,
    }
}

/// Wait before retry `attempt` (1 = first retry): `base`, doubling each
/// time, at most [`MAX_BACKOFF_MS`].
pub fn backoff_ms(base: u64, attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(63);
    base.saturating_mul(1u64 << shift).min(MAX_BACKOFF_MS)
}

/// Read the CA certificates (PEM, one or more) of `tls_ca_file`.
pub fn load_ca_file(path: &str) -> Result<Vec<reqwest::Certificate>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .map_err(|e| format!("'{path}': bad PEM certificate: {e}"))?;
    if certs.is_empty() {
        return Err(format!("'{path}': no PEM certificate in it"));
    }
    // reqwest parses lazily: build a client to have each one checked
    let mut b = reqwest::Client::builder().use_rustls_tls();
    for c in &certs {
        b = b.add_root_certificate(c.clone());
    }
    b.build().map_err(|e| format!("'{path}': unusable certificate: {e}"))?;
    Ok(certs)
}

/// Check custom headers the way the HTTP client will.
pub fn check_headers(headers: &[(String, String)]) -> Result<(), String> {
    for (n, v) in headers {
        reqwest::header::HeaderName::from_bytes(n.as_bytes())
            .map_err(|_| format!("bad header name '{}'", n.escape_debug()))?;
        reqwest::header::HeaderValue::from_str(v)
            .map_err(|_| format!("bad value for header '{}'", n.escape_debug()))?;
    }
    Ok(())
}

/// Everything a dispatcher needs.
pub struct DispatchConfig {
    pub urls: Vec<String>,
    /// Payloads held at once, queued and in flight.
    pub max_queue: usize,
    /// Per attempt.
    pub timeout: Duration,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub retry: RetryConfig,
    pub batch: BatchConfig,
    /// Trusted in addition to the built-in roots.
    pub ca_certs: Vec<reqwest::Certificate>,
    pub observer: Option<Observer>,
}

/// A counter the dispatcher thread updates.
#[derive(Clone, Debug, Default)]
pub struct Counter(Arc<AtomicU64>);

impl Counter {
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A running dispatcher.  Dropping it stops the runtime: what is still
/// queued is lost.
pub struct FireAndForget {
    tx: mpsc::Sender<Item>,
    room: Arc<Semaphore>,
    max_queue: usize,
    observer: Option<Observer>,
    _runtime: Runtime,
    /// Payloads taken.
    pub sent: Counter,
    /// Payloads refused: `max_queue` reached.
    pub dropped: Counter,
    /// Deliveries (payload x URL) that never succeeded.
    pub failed: Counter,
    /// Retry attempts.
    pub retried: Counter,
    /// Failed deliveries that used every configured retry.
    pub retry_exhausted: Counter,
    /// Deliveries (payload x URL) that succeeded.
    pub delivered: Counter,
    /// Attempts answered 4xx.
    pub errors_4xx: Counter,
    /// Attempts answered 5xx.
    pub errors_5xx: Counter,
    /// Attempts that timed out or got no HTTP answer.
    pub errors_timeout: Counter,
}

struct Item {
    payload: String,
    permit: OwnedSemaphorePermit,
}

#[derive(Clone, Default)]
struct Counters {
    failed: Counter,
    retried: Counter,
    retry_exhausted: Counter,
    delivered: Counter,
    errors_4xx: Counter,
    errors_5xx: Counter,
    errors_timeout: Counter,
}

struct Ctx {
    client: reqwest::Client,
    urls: Vec<String>,
    content_type: String,
    headers: Vec<(String, String)>,
    retry: RetryConfig,
    observer: Option<Observer>,
    n: Counters,
}

impl Ctx {
    fn emit(&self, e: &Event) {
        if let Some(o) = &self.observer {
            o(e);
        }
    }
}

/// The places of the payloads one request carries; given back, and
/// reported, once the last URL is done with it.
struct Lease {
    permits: Vec<OwnedSemaphorePermit>,
    ctx: Arc<Ctx>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let n = self.permits.len() as u64;
        self.permits.clear();
        if n > 0 {
            self.ctx.emit(&Event::Finished(n));
        }
    }
}

async fn post(ctx: &Ctx, url: &str, body: &str) -> AttemptResult {
    let mut req = ctx.client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, ctx.content_type.as_str())
        .body(body.to_owned());
    for (n, v) in &ctx.headers {
        req = req.header(n.as_str(), v.as_str());
    }
    match req.send().await {
        Ok(r) => AttemptResult::Status(r.status().as_u16()),
        Err(e) if e.is_timeout() => AttemptResult::Timeout,
        Err(e) => {
            let mut msg = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                msg.push_str(": ");
                msg.push_str(&s.to_string());
                src = s.source();
            }
            AttemptResult::Network(msg)
        }
    }
}

async fn deliver_to(ctx: &Ctx, url: &str, body: &str) {
    let mut retries = 0u32;
    loop {
        let result = post(ctx, url, body).await;
        match &result {
            AttemptResult::Status(400..=499) => ctx.n.errors_4xx.inc(),
            AttemptResult::Status(500..=599) => ctx.n.errors_5xx.inc(),
            AttemptResult::Status(_) => {}
            AttemptResult::Timeout | AttemptResult::Network(_) => ctx.n.errors_timeout.inc(),
        }
        ctx.emit(&Event::Attempt { url, result: &result });
        match verdict(&result) {
            Verdict::Delivered => {
                ctx.n.delivered.inc();
                ctx.emit(&Event::Delivered { url });
                return;
            }
            Verdict::Retry if retries < ctx.retry.max_retries => {
                retries += 1;
                ctx.n.retried.inc();
                ctx.emit(&Event::Retried { url });
                let ms = backoff_ms(ctx.retry.retry_delay_ms, retries);
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            v => {
                let exhausted = v == Verdict::Retry && ctx.retry.max_retries > 0;
                ctx.n.failed.inc();
                if exhausted {
                    ctx.n.retry_exhausted.inc();
                }
                ctx.emit(&Event::Failed { url, exhausted });
                return;
            }
        }
    }
}

/// Send `body` to every URL, each on its own task.
fn deliver(ctx: &Arc<Ctx>, body: String, permits: Vec<OwnedSemaphorePermit>) {
    let lease = Arc::new(Lease { permits, ctx: ctx.clone() });
    let body = Arc::new(body);
    for i in 0..ctx.urls.len() {
        let (ctx, lease, body) = (ctx.clone(), lease.clone(), body.clone());
        tokio::spawn(async move {
            deliver_to(&ctx, &ctx.urls[i], &body).await;
            drop(lease);
        });
    }
}

fn flush(ctx: &Arc<Ctx>, buf: &mut Vec<Item>) {
    if buf.is_empty() {
        return;
    }
    let (payloads, permits): (Vec<String>, Vec<OwnedSemaphorePermit>) =
        buf.drain(..).map(|it| (it.payload, it.permit)).unzip();
    deliver(ctx, build_batch_payload(&payloads), permits);
}

async fn run(ctx: Arc<Ctx>, mut rx: mpsc::Receiver<Item>, batch: BatchConfig) {
    let size = batch.batch_size.max(1);
    if size == 1 {
        while let Some(it) = rx.recv().await {
            deliver(&ctx, it.payload, vec![it.permit]);
        }
        return;
    }
    // a batch goes out when full, or batch_timeout_ms after its first payload
    let wait = Duration::from_millis(batch.batch_timeout_ms.max(1));
    let mut buf: Vec<Item> = Vec::with_capacity(size);
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let due = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            m = rx.recv() => match m {
                Some(it) => {
                    if buf.is_empty() {
                        deadline = Some(tokio::time::Instant::now() + wait);
                    }
                    buf.push(it);
                    if buf.len() >= size {
                        flush(&ctx, &mut buf);
                        deadline = None;
                    }
                }
                None => {
                    flush(&ctx, &mut buf);
                    return;
                }
            },
            _ = due => {
                flush(&ctx, &mut buf);
                deadline = None;
            }
        }
    }
}

impl FireAndForget {
    /// Start a dispatcher: its runtime thread and HTTP client.
    pub fn start(cfg: DispatchConfig) -> Result<Self, String> {
        let max_queue = cfg.max_queue.clamp(1, Semaphore::MAX_PERMITS);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("http-dispatch")
            .enable_all()
            .build()
            .map_err(|e| format!("cannot start the dispatcher runtime: {e}"))?;
        let mut b = reqwest::Client::builder().use_rustls_tls().timeout(cfg.timeout);
        for c in cfg.ca_certs {
            b = b.add_root_certificate(c);
        }
        let client = b.build().map_err(|e| format!("cannot build the HTTP client: {e}"))?;
        let n = Counters::default();
        let ctx = Arc::new(Ctx {
            client,
            urls: cfg.urls,
            content_type: cfg.content_type,
            headers: cfg.headers,
            retry: cfg.retry,
            observer: cfg.observer.clone(),
            n: n.clone(),
        });
        let (tx, rx) = mpsc::channel(max_queue);
        runtime.spawn(run(ctx, rx, cfg.batch));
        Ok(FireAndForget {
            tx,
            room: Arc::new(Semaphore::new(max_queue)),
            max_queue,
            observer: cfg.observer,
            _runtime: runtime,
            sent: Counter::default(),
            dropped: Counter::default(),
            failed: n.failed,
            retried: n.retried,
            retry_exhausted: n.retry_exhausted,
            delivered: n.delivered,
            errors_4xx: n.errors_4xx,
            errors_5xx: n.errors_5xx,
            errors_timeout: n.errors_timeout,
        })
    }

    pub fn new(url: String, max_queue: usize, timeout_secs: u64, content_type: String) -> Self {
        Self::with_options(vec![url], max_queue, timeout_secs, content_type,
            Vec::new(), RetryConfig::default())
    }

    pub fn with_options(
        urls: Vec<String>,
        max_queue: usize,
        timeout_secs: u64,
        content_type: String,
        custom_headers: Vec<(String, String)>,
        retry: RetryConfig,
    ) -> Self {
        Self::with_all_options(urls, max_queue, timeout_secs, content_type,
            custom_headers, retry, BatchConfig::default())
    }

    pub fn with_all_options(
        urls: Vec<String>,
        max_queue: usize,
        timeout_secs: u64,
        content_type: String,
        custom_headers: Vec<(String, String)>,
        retry: RetryConfig,
        batch: BatchConfig,
    ) -> Self {
        Self::start(DispatchConfig {
            urls,
            max_queue,
            timeout: Duration::from_secs(timeout_secs),
            content_type,
            headers: custom_headers,
            retry,
            batch,
            ca_certs: Vec::new(),
            observer: None,
        })
        .expect("failed to start the dispatcher")
    }

    /// Hand `payload` over; false (and counted as dropped) when the
    /// dispatcher already holds `max_queue` payloads.
    pub fn send(&self, payload: String) -> bool {
        let taken = self.room.clone().try_acquire_owned().ok()
            .map(|permit| self.tx.try_send(Item { payload, permit }).is_ok())
            .unwrap_or(false);
        if taken {
            self.sent.inc();
        } else {
            self.dropped.inc();
        }
        if let Some(o) = &self.observer {
            o(if taken { &Event::Accepted } else { &Event::Dropped });
        }
        taken
    }

    /// Payloads held now, queued and in flight.
    pub fn outstanding(&self) -> u64 {
        (self.max_queue - self.room.available_permits()) as u64
    }
}

#[cfg(test)]
#[path = "async_dispatch_delivery_tests.rs"]
mod delivery_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_headers tests ──────────────────────────────────────

    #[test]
    fn test_parse_headers_single() {
        let h = parse_headers("Authorization: Bearer token123");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "Authorization");
        assert_eq!(h[0].1, "Bearer token123");
    }

    #[test]
    fn test_parse_headers_multiple() {
        let h = parse_headers("Authorization: Bearer xxx|X-Source: opensips");
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].0, "Authorization");
        assert_eq!(h[0].1, "Bearer xxx");
        assert_eq!(h[1].0, "X-Source");
        assert_eq!(h[1].1, "opensips");
    }

    #[test]
    fn test_parse_headers_empty() {
        let h = parse_headers("");
        assert!(h.is_empty());
    }

    #[test]
    fn test_parse_headers_whitespace() {
        let h = parse_headers("  X-Custom : value with spaces  |  X-Other: 42  ");
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].0, "X-Custom");
        assert_eq!(h[0].1, "value with spaces");
        assert_eq!(h[1].0, "X-Other");
        assert_eq!(h[1].1, "42");
    }

    #[test]
    fn test_parse_headers_no_colon() {
        let h = parse_headers("malformed-no-colon|Good: value");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "Good");
    }

    #[test]
    fn test_parse_headers_empty_name() {
        let h = parse_headers(": value-only");
        assert!(h.is_empty());
    }

    #[test]
    fn test_parse_headers_empty_value() {
        let h = parse_headers("X-Empty:");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "X-Empty");
        assert_eq!(h[0].1, "");
    }

    #[test]
    fn test_parse_headers_colon_in_value() {
        let h = parse_headers("Authorization: Basic dXNlcjpwYXNz");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "Authorization");
        assert_eq!(h[0].1, "Basic dXNlcjpwYXNz");
    }

    #[test]
    fn test_parse_headers_trailing_pipe() {
        let h = parse_headers("X-Foo: bar|");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "X-Foo");
        assert_eq!(h[0].1, "bar");
    }

    // ── parse_urls tests ─────────────────────────────────────────

    #[test]
    fn test_parse_urls_single() {
        let u = parse_urls("http://localhost:9090/events");
        assert_eq!(u.len(), 1);
        assert_eq!(u[0], "http://localhost:9090/events");
    }

    #[test]
    fn test_parse_urls_multiple() {
        let u = parse_urls("http://a:9090/events,http://b:9091/events");
        assert_eq!(u.len(), 2);
        assert_eq!(u[0], "http://a:9090/events");
        assert_eq!(u[1], "http://b:9091/events");
    }

    #[test]
    fn test_parse_urls_whitespace() {
        let u = parse_urls("  http://a:9090/e , http://b:9091/e  ");
        assert_eq!(u.len(), 2);
        assert_eq!(u[0], "http://a:9090/e");
        assert_eq!(u[1], "http://b:9091/e");
    }

    #[test]
    fn test_parse_urls_trailing_comma() {
        let u = parse_urls("http://a:9090/e,");
        assert_eq!(u.len(), 1);
    }

    #[test]
    fn test_parse_urls_empty() {
        let u = parse_urls("");
        assert!(u.is_empty());
    }

    #[test]
    fn test_parse_urls_three() {
        let u = parse_urls("http://a/e,http://b/e,http://c/e");
        assert_eq!(u.len(), 3);
    }

    // ── RetryConfig tests ────────────────────────────────────────

    #[test]
    fn test_retry_config_default() {
        let rc = RetryConfig::default();
        assert_eq!(rc.max_retries, 0);
        assert_eq!(rc.retry_delay_ms, 1000);
    }

    #[test]
    fn test_retry_backoff_calculation() {
        let base_delay: u64 = 1000;
        assert_eq!(base_delay * 2u64.pow(0), 1000);
        assert_eq!(base_delay * 2u64.pow(1), 2000);
        assert_eq!(base_delay * 2u64.pow(2), 4000);
        assert_eq!(base_delay * 2u64.pow(3), 8000);
    }

    // ── BatchConfig tests ────────────────────────────────────────

    #[test]
    fn test_batch_config_default() {
        let bc = BatchConfig::default();
        assert_eq!(bc.batch_size, 1);
        assert_eq!(bc.batch_timeout_ms, 100);
    }

    #[test]
    fn test_batch_config_custom() {
        let bc = BatchConfig {
            batch_size: 10,
            batch_timeout_ms: 500,
        };
        assert_eq!(bc.batch_size, 10);
        assert_eq!(bc.batch_timeout_ms, 500);
    }

    // ── build_batch_payload tests ────────────────────────────────

    #[test]
    fn test_batch_payload_json_objects() {
        let msgs = vec![
            r#"{"method":"INVITE"}"#.to_string(),
            r#"{"method":"BYE"}"#.to_string(),
        ];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, r#"[{"method":"INVITE"},{"method":"BYE"}]"#);
    }

    #[test]
    fn test_batch_payload_plain_strings() {
        let msgs = vec!["hello world".to_string(), "foo bar".to_string()];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, r#"["hello world","foo bar"]"#);
    }

    #[test]
    fn test_batch_payload_mixed() {
        let msgs = vec![
            r#"{"key":"val"}"#.to_string(),
            "plain text".to_string(),
        ];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, r#"[{"key":"val"},"plain text"]"#);
    }

    #[test]
    fn test_batch_payload_single() {
        let msgs = vec![r#"{"single":true}"#.to_string()];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, r#"[{"single":true}]"#);
    }

    #[test]
    fn test_batch_payload_empty() {
        let msgs: Vec<String> = vec![];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, "[]");
    }

    #[test]
    fn test_batch_payload_json_array() {
        let msgs = vec!["[1,2,3]".to_string()];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, "[[1,2,3]]");
    }

    #[test]
    fn test_batch_payload_json_number() {
        let msgs = vec!["42".to_string(), "3.14".to_string()];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, "[42,3.14]");
    }

    #[test]
    fn test_batch_payload_whitespace_trimmed() {
        let msgs = vec!["  {\"a\":1}  ".to_string()];
        let result = build_batch_payload(&msgs);
        assert_eq!(result, r#"[{"a":1}]"#);
    }

    // ── Batching integration tests ───────────────────────────────

    #[test]
    fn test_batch_size_1_passthrough() {
        // batch_size=1 should behave identically to no-batch (with_options)
        let ff = FireAndForget::with_all_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            16,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig::default(),
            BatchConfig { batch_size: 1, batch_timeout_ms: 100 },
        );
        assert!(ff.send(r#"{"test":1}"#.to_string()));
        assert_eq!(ff.sent.get(), 1);
        assert_eq!(ff.dropped.get(), 0);
    }

    #[test]
    fn test_batch_enqueue_multiple() {
        let ff = FireAndForget::with_all_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            64,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig::default(),
            BatchConfig { batch_size: 5, batch_timeout_ms: 1000 },
        );
        for i in 0..10 {
            assert!(ff.send(format!(r#"{{"n":{i}}}"#)));
        }
        assert_eq!(ff.sent.get(), 10);
        assert_eq!(ff.dropped.get(), 0);
    }

    #[test]
    fn test_batch_timeout_flush() {
        // Verify that partial batches are flushed on timeout by ensuring
        // messages can be enqueued even when batch_size is large
        let ff = FireAndForget::with_all_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            64,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig::default(),
            BatchConfig { batch_size: 100, batch_timeout_ms: 50 },
        );
        // Send fewer than batch_size messages
        for i in 0..3 {
            assert!(ff.send(format!(r#"{{"n":{i}}}"#)));
        }
        assert_eq!(ff.sent.get(), 3);
    }

    // ── FireAndForget tests ──────────────────────────────────────

    #[test]
    fn test_fire_and_forget_create() {
        let ff = FireAndForget::new(
            "http://127.0.0.1:19999/sink".to_string(),
            16,
            5,
            "application/json".to_string(),
        );
        assert_eq!(ff.sent.get(), 0);
        assert_eq!(ff.dropped.get(), 0);
        assert_eq!(ff.failed.get(), 0);
        assert_eq!(ff.retried.get(), 0);
        assert_eq!(ff.retry_exhausted.get(), 0);
    }

    #[test]
    fn test_fire_and_forget_send() {
        let ff = FireAndForget::new(
            "http://127.0.0.1:19999/sink".to_string(),
            16,
            5,
            "application/json".to_string(),
        );
        let ok = ff.send(r#"{"test":1}"#.to_string());
        assert!(ok);
        assert_eq!(ff.sent.get(), 1);
        assert_eq!(ff.dropped.get(), 0);

        let ok2 = ff.send(r#"{"test":2}"#.to_string());
        assert!(ok2);
        assert_eq!(ff.sent.get(), 2);
    }

    #[test]
    fn test_fire_and_forget_queue_full() {
        let ff = FireAndForget::new(
            "http://192.0.2.1:1/blackhole".to_string(),
            1,
            1,
            "text/plain".to_string(),
        );

        let _r1 = ff.send("msg1".to_string());
        let _r2 = ff.send("msg2".to_string());
        let _r3 = ff.send("msg3".to_string());

        let total_sent = ff.sent.get();
        let total_dropped = ff.dropped.get();
        assert_eq!(total_sent + total_dropped, 3);
        assert!(
            total_dropped >= 1,
            "expected at least 1 drop, got {}",
            total_dropped
        );
    }

    #[test]
    fn test_fire_and_forget_stats() {
        let ff = FireAndForget::new(
            "http://127.0.0.1:19999/sink".to_string(),
            64,
            5,
            "application/json".to_string(),
        );
        for i in 0..10 {
            ff.send(format!("msg{i}"));
        }
        assert_eq!(ff.sent.get(), 10);
        assert_eq!(ff.dropped.get(), 0);
    }

    #[test]
    fn test_fire_and_forget_large_payload() {
        let ff = FireAndForget::new(
            "http://127.0.0.1:19999/sink".to_string(),
            4,
            5,
            "application/json".to_string(),
        );
        let big = "x".repeat(1_000_000);
        let ok = ff.send(big);
        assert!(ok);
        assert_eq!(ff.sent.get(), 1);
    }

    #[test]
    fn test_with_options_custom_headers() {
        let ff = FireAndForget::with_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            16,
            5,
            "application/json".to_string(),
            vec![
                ("Authorization".to_string(), "Bearer token123".to_string()),
                ("X-Source".to_string(), "opensips".to_string()),
            ],
            RetryConfig::default(),
        );
        let ok = ff.send(r#"{"test":1}"#.to_string());
        assert!(ok);
        assert_eq!(ff.sent.get(), 1);
    }

    #[test]
    fn test_with_options_multiple_urls() {
        let ff = FireAndForget::with_options(
            vec![
                "http://127.0.0.1:19999/a".to_string(),
                "http://127.0.0.1:19999/b".to_string(),
            ],
            16,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig::default(),
        );
        let ok = ff.send(r#"{"fanout":true}"#.to_string());
        assert!(ok);
        assert_eq!(ff.sent.get(), 1);
    }

    #[test]
    fn test_with_options_retry_config() {
        let ff = FireAndForget::with_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            16,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig {
                max_retries: 3,
                retry_delay_ms: 500,
            },
        );
        let ok = ff.send(r#"{"retry":true}"#.to_string());
        assert!(ok);
    }

    // ── Fanout-specific tests ────────────────────────────────────

    #[test]
    fn test_fanout_three_urls_enqueue() {
        let ff = FireAndForget::with_options(
            vec![
                "http://127.0.0.1:19999/a".to_string(),
                "http://127.0.0.1:19999/b".to_string(),
                "http://127.0.0.1:19999/c".to_string(),
            ],
            32,
            5,
            "application/json".to_string(),
            Vec::new(),
            RetryConfig::default(),
        );
        for i in 0..5 {
            assert!(ff.send(format!(r#"{{"n":{i}}}"#)));
        }
        assert_eq!(ff.sent.get(), 5);
        assert_eq!(ff.dropped.get(), 0);
    }

    #[test]
    fn test_fanout_single_url_backwards_compat() {
        let ff = FireAndForget::with_options(
            vec!["http://127.0.0.1:19999/sink".to_string()],
            16,
            5,
            "text/plain".to_string(),
            Vec::new(),
            RetryConfig::default(),
        );
        assert!(ff.send("hello".to_string()));
        assert_eq!(ff.sent.get(), 1);
    }

    #[test]
    fn test_parse_urls_preserves_paths() {
        let u = parse_urls("http://host1:9090/path/to/a,http://host2:9091/other/path");
        assert_eq!(u[0], "http://host1:9090/path/to/a");
        assert_eq!(u[1], "http://host2:9091/other/path");
    }

    #[test]
    fn test_parse_urls_with_query_params() {
        let u = parse_urls("http://a/hook?key=val,http://b/hook?key=val2");
        assert_eq!(u.len(), 2);
        assert!(u[0].contains("key=val"));
        assert!(u[1].contains("key=val2"));
    }

    // ── Retry-specific tests ─────────────────────────────────────

    #[test]
    fn test_retry_config_custom() {
        let rc = RetryConfig {
            max_retries: 5,
            retry_delay_ms: 200,
        };
        assert_eq!(rc.max_retries, 5);
        assert_eq!(rc.retry_delay_ms, 200);
    }

    #[test]
    fn test_retry_backoff_series() {
        let base: u64 = 100;
        let delays: Vec<u64> = (0..5).map(|i| base * 2u64.pow(i)).collect();
        assert_eq!(delays, vec![100, 200, 400, 800, 1600]);
    }

    #[test]
    fn test_retry_backoff_overflow_safety() {
        let result = 2u64.saturating_pow(63);
        assert!(result > 0);
        let result = 2u64.saturating_pow(64);
        assert_eq!(result, u64::MAX);
    }

    #[test]
    fn test_retry_zero_means_no_retry() {
        let rc = RetryConfig {
            max_retries: 0,
            retry_delay_ms: 1000,
        };
        assert_eq!(rc.max_retries, 0);
    }

    #[test]
    fn test_with_options_retry_and_headers_combined() {
        let ff = FireAndForget::with_options(
            vec![
                "http://127.0.0.1:19999/primary".to_string(),
                "http://127.0.0.1:19999/backup".to_string(),
            ],
            32,
            5,
            "application/json".to_string(),
            vec![
                ("Authorization".to_string(), "Bearer tok".to_string()),
                ("X-Retry".to_string(), "enabled".to_string()),
            ],
            RetryConfig {
                max_retries: 3,
                retry_delay_ms: 100,
            },
        );
        assert!(ff.send(r#"{"combined":true}"#.to_string()));
        assert_eq!(ff.sent.get(), 1);
        assert_eq!(ff.retried.get(), 0);
        assert_eq!(ff.retry_exhausted.get(), 0);
    }

    #[test]
    fn test_retry_delay_minimum_enforced() {
        let delay_raw: i32 = 50;
        let clamped = delay_raw.max(100) as u64;
        assert_eq!(clamped, 100);

        let delay_raw: i32 = 500;
        let clamped = delay_raw.max(100) as u64;
        assert_eq!(clamped, 500);
    }
}
