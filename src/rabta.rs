use anyhow::{bail, Result};
use log::debug;
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const COLLECTION: &str = "syncku/v1";
const ATTEMPTS: u32 = 3;

/// Cloneable handle to the relay. Clones share the rate-limit counter, so
/// worker threads see the same 429 pressure.
#[derive(Clone)]
pub struct Rabta {
    agent: ureq::Agent,
    base: String,
    owner: String,
    rate_limited: Arc<AtomicU32>,
}

impl Rabta {
    pub fn new(base: &str, owner: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).build();
        Self {
            agent,
            base: base.trim_end_matches('/').to_string(),
            owner: owner.to_string(),
            rate_limited: Arc::new(AtomicU32::new(0)),
        }
    }

    /// How many 429 responses this process has seen, across all clones.
    pub fn rate_limited(&self) -> u32 {
        self.rate_limited.load(Ordering::Relaxed)
    }

    fn note_status(&self, status: u16) {
        if status == 429 {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn publish(&self, envelope: &Value) -> Result<()> {
        let url = format!("{}/api/v1/events", self.base);
        let body = serde_json::to_string(envelope)?;
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let result = self.agent.post(&url).set("content-type", "application/json").send_string(&body);
            match result {
                Ok(resp) => { let status=resp.status(); if status==200||status==201 { return Ok(());} self.note_status(status); let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", status, text); if !retryable(status)||attempt==ATTEMPTS { break; } }
                Err(ureq::Error::Status(code, resp)) => { self.note_status(code); let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", code, text); if !retryable(code)||attempt==ATTEMPTS { break; } }
                Err(e) => { last=e.to_string(); if attempt==ATTEMPTS { break; } }
            }
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("publish failed: {}", last)
    }

    pub fn list_page(&self, since: i64, limit: u32, labels: Option<&str>, cursor: Option<&str>) -> Result<(Vec<Value>, Option<String>)> {
        let mut url = format!("{}/api/v1/events?collection={}&owner={}&since={}&limit={}", self.base, COLLECTION, urlencoding::encode(&self.owner), since, limit);
        if let Some(labels) = labels { url.push_str("&labels="); url.push_str(&urlencoding::encode(labels)); }
        if let Some(cursor) = cursor { url.push_str("&cursor="); url.push_str(&urlencoding::encode(cursor)); }
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            match self.agent.get(&url).call() {
                Ok(resp) => {
                    let status=resp.status();
                    if status==200 { let body=resp.into_string()?; let page: Value=serde_json::from_str(&body)?; let events=page.get("events").and_then(|v|v.as_array()).cloned().unwrap_or_default(); let next=page.get("next_cursor").and_then(|v|v.as_str()).map(|s|s.to_string()); return Ok((events,next)); }
                    self.note_status(status);
                    let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", status, text); if !retryable(status)||attempt==ATTEMPTS { break; }
                }
                Err(ureq::Error::Status(code, resp)) => { self.note_status(code); let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", code, text); if !retryable(code)||attempt==ATTEMPTS { break; } }
                Err(e) => { last=e.to_string(); if attempt==ATTEMPTS { break; } }
            }
            debug!("list attempt {}/{} failed: {}", attempt, ATTEMPTS, last);
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("list failed: {}", last)
    }
}

fn retryable(status: u16) -> bool { status==429 || status>=500 }
