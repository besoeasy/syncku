use anyhow::{bail, Result};
use log::debug;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

pub const COLLECTION: &str = "syncku/v1";
const ATTEMPTS: u32 = 3;
/// Used when the relay does not report a blob limit.
pub const FALLBACK_BLOB_MAX: u64 = 1024 * 1024;

/// Write limits the relay reports.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Largest single blob the relay accepts, in bytes.
    pub blob_max: u64,
}

/// The relay refused a blob as too large. The caller should re-read the
/// relay's limits and re-chunk instead of retrying the same bytes.
#[derive(Debug)]
pub struct BlobTooLarge {
    pub detail: String,
}

impl std::fmt::Display for BlobTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relay refused the blob as too large: {}", self.detail)
    }
}

impl std::error::Error for BlobTooLarge {}

/// The relay no longer has a blob: it expired or was evicted. The caller
/// should ask a peer to publish it again instead of treating this as fatal.
#[derive(Debug)]
pub struct BlobGone {
    pub hash: String,
}

impl std::fmt::Display for BlobGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relay no longer has blob {}", self.hash)
    }
}

impl std::error::Error for BlobGone {}

/// Read the blob limit out of a `/api/v1/node` response. The relay documents a
/// blob as at most 0.1% of `STORAGE`, so fall back to that when the explicit
/// field is missing.
pub fn parse_limits(node: &Value) -> Limits {
    let blob_max = node
        .pointer("/blobs/max_single_bytes")
        .and_then(Value::as_u64)
        .or_else(|| {
            node.pointer("/storage/store_bytes")
                .and_then(Value::as_u64)
                .map(|bytes| bytes / 1000)
        })
        .filter(|bytes| *bytes > 0)
        .unwrap_or(FALLBACK_BLOB_MAX);
    Limits { blob_max }
}

pub struct Rabta {
    agent: ureq::Agent,
    /// Blobs can be tens of megabytes, so they get a longer deadline and a
    /// read-stall timeout instead of the short whole-call one used for events.
    blob_agent: ureq::Agent,
    base: String,
    owner: String,
}

impl Rabta {
    pub fn new(base: &str, owner: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let blob_agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(30))
            .timeout(Duration::from_secs(600))
            .build();
        Self {
            agent,
            blob_agent,
            base: base.trim_end_matches('/').to_string(),
            owner: owner.to_string(),
        }
    }

    pub fn publish(&self, envelope: &Value) -> Result<()> {
        let url = format!("{}/api/v1/events", self.base);
        let body = serde_json::to_string(envelope)?;
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let result = self
                .agent
                .post(&url)
                .set("content-type", "application/json")
                .send_string(&body);
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    if status == 200 || status == 201 {
                        return Ok(());
                    }
                    let body = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", status, body);
                    if !retryable_status(status) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let body = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", code, body);
                    if !retryable_status(code) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(e) => {
                    last = e.to_string();
                    if attempt == ATTEMPTS {
                        break;
                    }
                }
            }
            debug!(
                "publish attempt {}/{} failed: {}; retrying",
                attempt, ATTEMPTS, last
            );
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("relay rejected event: {}", last)
    }

    pub fn health(&self) -> Result<Value> {
        self.get_json(&format!("{}/api/v1/health", self.base))
    }

    pub fn node(&self) -> Result<Value> {
        self.get_json(&format!("{}/api/v1/node", self.base))
    }

    /// Upload one blob and return its hash. Blobs are content addressed, so
    /// retrying after a timeout cannot store anything twice.
    pub fn put_blob(&self, body: &[u8]) -> Result<String> {
        let url = format!("{}/api/v1/blobs", self.base);
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let result = self
                .blob_agent
                .put(&url)
                .set("content-type", "application/octet-stream")
                .send_bytes(body);
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    if status == 200 || status == 201 {
                        let raw = resp.into_string()?;
                        let value: Value = serde_json::from_str(&raw)?;
                        let hash = value
                            .get("hash")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if hash.is_empty() {
                            bail!("relay returned no blob hash");
                        }
                        return Ok(hash.to_string());
                    }
                    let text = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", status, text);
                    if status == 413 {
                        return Err(anyhow::Error::new(BlobTooLarge { detail: last }));
                    }
                    if !retryable_status(status) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let text = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", code, text);
                    if code == 413 {
                        return Err(anyhow::Error::new(BlobTooLarge { detail: last }));
                    }
                    if !retryable_status(code) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(e) => {
                    last = e.to_string();
                    if attempt == ATTEMPTS {
                        break;
                    }
                }
            }
            debug!(
                "blob upload attempt {}/{} failed: {}; retrying",
                attempt, ATTEMPTS, last
            );
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("relay rejected blob ({} bytes): {}", body.len(), last)
    }

    /// Whether the relay still has a blob. Any error counts as "no", because
    /// the caller's fallback is simply to upload it again.
    pub fn blob_exists(&self, hash: &str) -> bool {
        let url = format!("{}/api/v1/blobs/{}", self.base, hash);
        match self.blob_agent.head(&url).call() {
            Ok(resp) => resp.status() == 200,
            Err(_) => false,
        }
    }

    /// Download one blob into `path`, continuing from whatever is already
    /// there. The relay supports `Range`, so an interrupted transfer keeps
    /// its bytes instead of starting over.
    pub fn get_blob_to(&self, hash: &str, path: &Path) -> Result<()> {
        let url = format!("{}/api/v1/blobs/{}", self.base, hash);
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            match self.fetch_blob_into(&url, path) {
                Ok(()) => return Ok(()),
                Err(FetchError::Gone) => {
                    return Err(anyhow::Error::new(BlobGone {
                        hash: hash.to_string(),
                    }))
                }
                Err(FetchError::Fatal(detail)) => {
                    bail!("relay blob {} unavailable: {}", hash, detail)
                }
                Err(FetchError::Retry(detail)) => {
                    last = detail;
                    debug!(
                        "blob download attempt {}/{} failed: {}; retrying",
                        attempt, ATTEMPTS, last
                    );
                    if attempt < ATTEMPTS {
                        std::thread::sleep(Duration::from_secs(attempt as u64));
                    }
                }
            }
        }
        bail!("relay blob {} unavailable: {}", hash, last)
    }

    /// One fetch attempt, appending to `path` from its current length.
    fn fetch_blob_into(&self, url: &str, path: &Path) -> std::result::Result<(), FetchError> {
        let existing = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut request = self.blob_agent.get(url);
        if existing > 0 {
            request = request.set("range", &format!("bytes={}-", existing));
        }
        match request.call() {
            Ok(resp) => {
                let status = resp.status();
                if status != 200 && status != 206 {
                    return Err(FetchError::Retry(format!("HTTP {}", status)));
                }
                let start = if status == 200 { 0 } else { existing };
                let expected = resp
                    .header("content-length")
                    .and_then(|value| value.parse::<u64>().ok());
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| FetchError::Retry(e.to_string()))?;
                if start == 0 {
                    file.set_len(0).map_err(|e| FetchError::Retry(e.to_string()))?;
                }
                let mut reader = resp.into_reader();
                std::io::copy(&mut reader, &mut file).map_err(|e| FetchError::Retry(e.to_string()))?;
                file.flush().map_err(|e| FetchError::Retry(e.to_string()))?;
                if let Some(expected) = expected {
                    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                    if size != start + expected {
                        // The connection closed early; the next attempt
                        // resumes from what did arrive.
                        return Err(FetchError::Retry(format!(
                            "short body: {} of {} bytes",
                            size - start,
                            expected
                        )));
                    }
                }
                Ok(())
            }
            Err(ureq::Error::Status(code, resp)) => {
                let text = resp.into_string().unwrap_or_default();
                // The file already holds the whole blob.
                if code == 416 {
                    return Ok(());
                }
                if code == 404 {
                    return Err(FetchError::Gone);
                }
                let detail = format!("HTTP {} {}", code, text);
                if retryable_status(code) {
                    Err(FetchError::Retry(detail))
                } else {
                    Err(FetchError::Fatal(detail))
                }
            }
            Err(e) => Err(FetchError::Retry(e.to_string())),
        }
    }

    pub fn list(
        &self,
        since: i64,
        limit: u32,
        labels: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let mut url = format!(
            "{}/api/v1/events?collection={}&owner={}&since={}&limit={}",
            self.base,
            COLLECTION,
            urlencoding::encode(&self.owner),
            since,
            limit
        );
        if let Some(labels) = labels {
            url.push_str("&labels=");
            url.push_str(&urlencoding::encode(labels));
        }
        if let Some(cursor) = cursor {
            url.push_str("&cursor=");
            url.push_str(&urlencoding::encode(cursor));
        }
        self.get_json(&url)
    }

    /// Fetch a single page of events. Returns the events and the cursor for
    /// the next page, if any. Callers page through results instead of loading
    /// every event into memory, which keeps RAM use flat for huge folders.
    pub fn list_page(
        &self,
        since: i64,
        limit: u32,
        labels: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<(Vec<Value>, Option<String>)> {
        let page = self.list(since, limit, labels, cursor)?;
        let events = page
            .get("events")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let next = page
            .get("next_cursor")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok((events, next))
    }

    fn get_json(&self, url: &str) -> Result<Value> {
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let result = self.agent.get(url).call();
            match result {
                Ok(resp) => {
                    let status = resp.status();
                    if status == 200 {
                        let body = resp.into_string()?;
                        return Ok(serde_json::from_str(&body)?);
                    }
                    let body = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", status, body);
                    if !retryable_status(status) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let body = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", code, body);
                    if !retryable_status(code) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(e) => {
                    last = e.to_string();
                    if attempt == ATTEMPTS {
                        break;
                    }
                }
            }
            debug!(
                "GET {} attempt {}/{} failed: {}; retrying",
                url, attempt, ATTEMPTS, last
            );
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("relay request failed for {}: {}", url, last)
    }
}

fn retryable_status(status: u16) -> bool {
    status == 429 || status >= 500
}

/// Why one blob fetch attempt failed.
enum FetchError {
    /// Worth another attempt: network trouble, a short body, 429 or 5xx.
    Retry(String),
    /// The relay said no; retrying cannot help.
    Fatal(String),
    /// The relay no longer has the blob.
    Gone,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn blob_download_resumes_after_a_short_body() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let body: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let served = body.clone();
        let server = std::thread::spawn(move || {
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let start = request
                    .lines()
                    .find_map(|line| line.strip_prefix("range: bytes="))
                    .and_then(|value| value.trim_end_matches('-').parse::<usize>().ok())
                    .unwrap_or(0);
                let rest = &served[start..];
                let status = if start > 0 {
                    "206 Partial Content"
                } else {
                    "200 OK"
                };
                let head = format!(
                    "HTTP/1.1 {}\r\ncontent-length: {}\r\naccept-ranges: bytes\r\n\r\n",
                    status,
                    rest.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                if attempt == 0 {
                    // Send half and drop the connection.
                    stream.write_all(&rest[..rest.len() / 2]).unwrap();
                    stream.flush().unwrap();
                } else {
                    stream.write_all(rest).unwrap();
                }
            }
        });

        let rabta = Rabta::new(&format!("http://{}", addr), "ed25519:aa");
        let path = std::env::temp_dir().join(format!("syncku-blob-{}", rand::random::<u64>()));
        // The first half arrived before the interruption.
        std::fs::write(&path, &body[..body.len() / 2]).unwrap();
        rabta.get_blob_to("hash", &path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();
    }

    #[test]
    fn limits_prefer_the_reported_blob_max() {
        let node = json!({
            "blobs": {"max_single_bytes": 23_383_166u64},
            "storage": {"store_bytes": 23_383_166_976u64},
        });
        assert_eq!(parse_limits(&node).blob_max, 23_383_166);
    }

    #[test]
    fn limits_fall_back_to_one_thousandth_of_storage() {
        let node = json!({"storage": {"store_bytes": 20_000_000_000u64}});
        assert_eq!(parse_limits(&node).blob_max, 20_000_000);
    }

    #[test]
    fn limits_fall_back_when_the_relay_says_nothing() {
        assert_eq!(parse_limits(&json!({})).blob_max, FALLBACK_BLOB_MAX);
        let zero = json!({"blobs": {"max_single_bytes": 0}});
        assert_eq!(parse_limits(&zero).blob_max, FALLBACK_BLOB_MAX);
    }
}
