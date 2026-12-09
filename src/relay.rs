use anyhow::{bail, Result};
use log::debug;
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Transport to the Rabta relay. The sync engine only talks to this trait, so
/// tests can substitute an in-memory fake relay.
pub trait Relay: Send + Sync {
    fn publish(&self, envelope: &Value) -> Result<()>;
    fn list_page(
        &self,
        since: i64,
        limit: u32,
        label: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<(Vec<Value>, Option<String>)>;
    /// Total 429 responses seen; used for adaptive worker tuning.
    fn rate_limited(&self) -> u32 {
        0
    }
}

const ATTEMPTS: u32 = 3;

struct HttpInner {
    agent: ureq::Agent,
    base: String,
    owner: String,
    rate_limited: AtomicU32,
}

/// HTTP(S) Rabta relay client. Clones share the 429 counter.
#[derive(Clone)]
pub struct HttpRelay {
    inner: Arc<HttpInner>,
}

impl HttpRelay {
    pub fn new(base: &str, owner: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        Self {
            inner: Arc::new(HttpInner {
                agent,
                base: base.trim_end_matches('/').to_string(),
                owner: owner.to_string(),
                rate_limited: AtomicU32::new(0),
            }),
        }
    }

    fn note_status(&self, status: u16) {
        if status == 429 {
            self.inner.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn backoff(&self, attempt: u32, last: &str) {
        debug!("relay attempt {attempt}/{ATTEMPTS} failed: {last}");
        std::thread::sleep(Duration::from_secs(attempt as u64));
    }
}

fn retryable(status: u16) -> bool {
    status == 429 || status >= 500
}

impl Relay for HttpRelay {
    fn rate_limited(&self) -> u32 {
        self.inner.rate_limited.load(Ordering::Relaxed)
    }

    fn publish(&self, envelope: &Value) -> Result<()> {
        let url = format!("{}/api/v1/events", self.inner.base);
        let body = serde_json::to_string(envelope)?;
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            match self
                .inner
                .agent
                .post(&url)
                .set("content-type", "application/json")
                .send_string(&body)
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status == 200 || status == 201 {
                        return Ok(());
                    }
                    self.note_status(status);
                    last = format!("HTTP {} {}", status, resp.into_string().unwrap_or_default());
                    if !retryable(status) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(ureq::Error::Status(code, resp)) => {
                    self.note_status(code);
                    last = format!("HTTP {} {}", code, resp.into_string().unwrap_or_default());
                    if !retryable(code) || attempt == ATTEMPTS {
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
            self.backoff(attempt, &last);
        }
        bail!("publish failed: {last}")
    }

    fn list_page(
        &self,
        since: i64,
        limit: u32,
        label: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<(Vec<Value>, Option<String>)> {
        let mut url = format!(
            "{}/api/v1/events?collection={}&owner={}&since={}&limit={}",
            self.inner.base,
            crate::event::COLLECTION,
            urlencoding::encode(&self.inner.owner),
            since,
            limit
        );
        if let Some(label) = label {
            url.push_str("&labels=");
            url.push_str(&urlencoding::encode(label));
        }
        if let Some(cursor) = cursor {
            url.push_str("&cursor=");
            url.push_str(&urlencoding::encode(cursor));
        }
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            match self.inner.agent.get(&url).call() {
                Ok(resp) => {
                    let status = resp.status();
                    if status == 200 {
                        let body = resp.into_string()?;
                        let page: Value = serde_json::from_str(&body)?;
                        let events = page
                            .get("events")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let next = page
                            .get("next_cursor")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        return Ok((events, next));
                    }
                    self.note_status(status);
                    last = format!("HTTP {} {}", status, resp.into_string().unwrap_or_default());
                    if !retryable(status) || attempt == ATTEMPTS {
                        break;
                    }
                }
                Err(ureq::Error::Status(code, resp)) => {
                    self.note_status(code);
                    last = format!("HTTP {} {}", code, resp.into_string().unwrap_or_default());
                    if !retryable(code) || attempt == ATTEMPTS {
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
            self.backoff(attempt, &last);
        }
        bail!("list failed: {last}")
    }
}
