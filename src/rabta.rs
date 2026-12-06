use anyhow::{bail, Result};
use log::debug;
use serde_json::Value;
use std::io::Read;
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

    pub fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let url = format!("{}/api/v1/blobs/{}", self.base, hash);
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            match self.blob_agent.get(&url).call() {
                Ok(resp) => {
                    let mut body = Vec::new();
                    resp.into_reader().read_to_end(&mut body)?;
                    return Ok(body);
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let text = resp.into_string().unwrap_or_default();
                    last = format!("HTTP {} {}", code, text);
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
                "blob download attempt {}/{} failed: {}; retrying",
                attempt, ATTEMPTS, last
            );
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("relay blob {} unavailable: {}", hash, last)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
