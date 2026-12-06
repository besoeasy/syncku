use anyhow::{bail, Result};
use log::debug;
use serde_json::Value;
use std::time::Duration;

pub const COLLECTION: &str = "syncku/v1";
const ATTEMPTS: u32 = 3;

pub struct Rabta {
    agent: ureq::Agent,
    base: String,
    owner: String,
}

impl Rabta {
    pub fn new(base: &str, owner: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).build();
        Self { agent, base: base.trim_end_matches('/').to_string(), owner: owner.to_string() }
    }

    pub fn publish(&self, envelope: &Value) -> Result<()> {
        let url = format!("{}/api/v1/events", self.base);
        let body = serde_json::to_string(envelope)?;
        let mut last = String::new();
        for attempt in 1..=ATTEMPTS {
            let result = self.agent.post(&url).set("content-type", "application/json").send_string(&body);
            match result {
                Ok(resp) => { let status=resp.status(); if status==200||status==201 { return Ok(());} let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", status, text); if !retryable(status)||attempt==ATTEMPTS { break; } }
                Err(ureq::Error::Status(code, resp)) => { let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", code, text); if !retryable(code)||attempt==ATTEMPTS { break; } }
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
                    let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", status, text); if !retryable(status)||attempt==ATTEMPTS { break; }
                }
                Err(ureq::Error::Status(code, resp)) => { let text=resp.into_string().unwrap_or_default(); last=format!("HTTP {} {}", code, text); if !retryable(code)||attempt==ATTEMPTS { break; } }
                Err(e) => { last=e.to_string(); if attempt==ATTEMPTS { break; } }
            }
            debug!("list attempt {}/{} failed: {}", attempt, ATTEMPTS, last);
            std::thread::sleep(Duration::from_secs(attempt as u64));
        }
        bail!("list failed: {}", last)
    }
}

fn retryable(status: u16) -> bool { status==429 || status>=500 }
