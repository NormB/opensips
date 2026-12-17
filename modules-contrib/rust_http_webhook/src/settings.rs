//! Module parameters, checked once in mod_init, and the queue that
//! carries delivery errors from the dispatcher thread to the worker.

use rust_common::async_dispatch::{check_headers, load_ca_file, BatchConfig, RetryConfig};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub struct Raw<'a> {
    pub url: Option<&'a str>,
    pub max_queue: i32,
    pub http_timeout: i32,
    pub content_type: Option<&'a str>,
    pub tls_ca_file: Option<&'a str>,
    pub headers: Option<&'a str>,
    pub max_retries: i32,
    pub retry_delay_ms: i32,
    pub batch_size: i32,
    pub batch_timeout_ms: i32,
    pub method_filter: Option<&'a str>,
    pub log_errors: i32,
}

pub struct Settings {
    pub urls: Vec<String>,
    pub max_queue: usize,
    pub timeout_secs: u64,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub retry: RetryConfig,
    pub batch: BatchConfig,
    pub ca_file: Option<String>,
    pub ca_certs: Vec<reqwest::Certificate>,
    pub filter: HashSet<String>,
    pub log_errors: bool,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("urls", &self.urls)
            .field("ca_file", &self.ca_file)
            .field("ca_certs", &self.ca_certs.len())
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Check and normalise the parameters.  Out-of-range numbers are
    /// clamped and reported in the returned warnings; anything that
    /// would make every delivery fail is an error.
    pub fn build(r: &Raw) -> Result<(Settings, Vec<String>), String> {
        let mut warn = Vec::new();
        let urls = parse_urls(r.url.unwrap_or(""))?;
        let mut num = |name: &str, v: i32, lo: i32, hi: i32, bad: i32| -> i32 {
            if v < lo || v > hi {
                let to = if v > hi { hi } else { bad };
                warn.push(format!("{name}={v} is out of range, using {to}"));
                to
            } else {
                v
            }
        };
        let max_queue = num("max_queue", r.max_queue, 1, i32::MAX, 1000) as usize;
        let timeout_secs = num("http_timeout", r.http_timeout, 1, 300, 5) as u64;
        let max_retries = num("max_retries", r.max_retries, 0, i32::MAX, 0) as u32;
        let retry_delay_ms = num("retry_delay_ms", r.retry_delay_ms, 100, i32::MAX, 100) as u64;
        let batch_size = num("batch_size", r.batch_size, 1, i32::MAX, 1) as usize;
        let batch_timeout_ms = num("batch_timeout_ms", r.batch_timeout_ms, 1, i32::MAX, 1) as u64;

        let content_type = match r.content_type {
            Some(c) if !c.is_empty() => c.to_string(),
            _ => "application/json".to_string(),
        };
        reqwest::header::HeaderValue::from_str(&content_type)
            .map_err(|_| format!("content_type '{}' is not a valid header value",
                content_type.escape_debug()))?;
        let headers = parse_headers(r.headers.unwrap_or(""))?;
        let (ca_file, ca_certs) = match r.tls_ca_file {
            Some(f) if !f.is_empty() => {
                let certs = load_ca_file(f).map_err(|e| format!("tls_ca_file: {e}"))?;
                (Some(f.to_string()), certs)
            }
            _ => (None, Vec::new()),
        };
        let filter = r.method_filter.unwrap_or("")
            .split(',')
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();
        Ok((Settings {
            urls,
            max_queue,
            timeout_secs,
            content_type,
            headers,
            retry: RetryConfig { max_retries, retry_delay_ms },
            batch: BatchConfig { batch_size, batch_timeout_ms },
            ca_file,
            ca_certs,
            filter,
            log_errors: r.log_errors > 0,
        }, warn))
    }

    /// Whether a request with this method gets a webhook.
    pub fn passes(&self, method: Option<&str>) -> bool {
        self.filter.is_empty()
            || method.is_some_and(|m| self.filter.contains(&m.to_ascii_uppercase()))
    }
}

/// `url`: comma-separated http(s) URLs, at least one.
fn parse_urls(raw: &str) -> Result<Vec<String>, String> {
    let urls: Vec<String> = raw.split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(String::from)
        .collect();
    if urls.is_empty() {
        return Err("modparam 'url' is required".into());
    }
    for u in &urls {
        let lower = u.to_ascii_lowercase();
        let ok = (lower.starts_with("http://") || lower.starts_with("https://"))
            && !u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            && reqwest::Url::parse(u).is_ok_and(|p| p.host_str().is_some_and(|h| !h.is_empty()));
        if !ok {
            return Err(format!("url '{}' is not an http:// or https:// URL", u.escape_debug()));
        }
    }
    Ok(urls)
}

/// `headers`: `Name: value` entries separated by `|`.
fn parse_headers(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for e in raw.split('|').map(str::trim).filter(|e| !e.is_empty()) {
        let (n, v) = e.split_once(':')
            .ok_or_else(|| format!("header '{}' has no ':'", e.escape_debug()))?;
        out.push((n.trim().to_string(), v.trim().to_string()));
    }
    check_headers(&out)?;
    Ok(out)
}

/// Delivery errors waiting for the worker to log them: OpenSIPS logging
/// is not thread-safe, so the dispatcher thread only queues the lines.
pub struct ErrLog {
    q: Mutex<VecDeque<String>>,
    cap: usize,
    lost: AtomicU64,
}

impl ErrLog {
    pub fn new(cap: usize) -> Self {
        ErrLog { q: Mutex::new(VecDeque::new()), cap, lost: AtomicU64::new(0) }
    }

    /// Queue a line; past `cap` it is counted as lost instead.
    pub fn push(&self, line: String) {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() < self.cap {
            q.push_back(line);
        } else {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub fn drain(&self) -> Vec<String> {
        self.drain_with_lost().0
    }

    /// The queued lines, oldest first, and how many did not fit.
    pub fn drain_with_lost(&self) -> (Vec<String>, u64) {
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        let lines = q.drain(..).collect();
        (lines, self.lost.swap(0, Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests;
