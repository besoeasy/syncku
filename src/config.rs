use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::write_atomic;

pub const CONFIG_NAME: &str = "syncku.json";
pub const DEFAULT_RELAY: &str = "https://rabta.space";
pub const DEFAULT_IDLE_SECS: u64 = 3600;

fn default_idle() -> u64 {
    DEFAULT_IDLE_SECS
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_trash_ttl() -> String {
    crate::trash::DEFAULT_TTL.to_string()
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub version: u32,
    pub privatekey: String,
    pub publickey: String,
    pub relay: String,
    #[serde(default = "default_idle")]
    pub idle_timeout_secs: u64,
    /// Log verbosity: error, warn, info, debug or trace.
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// How long trashed files are kept, e.g. "30m", "48h" or "2d".
    #[serde(default = "default_trash_ttl")]
    pub trash_ttl: String,
}

impl Config {
    pub fn path(folder: &Path) -> PathBuf {
        folder.join(CONFIG_NAME)
    }

    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?;
        let config: Config = serde_json::from_str(&raw)
            .with_context(|| format!("parse {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn load_optional(folder: &Path) -> Result<Option<Self>> {
        let path = Self::path(folder);
        if !path.exists() {
            return Ok(None);
        }
        Self::load(folder).map(Some)
    }

    pub fn create(folder: &Path) -> Result<Self> {
        let signing = SigningKey::generate(&mut OsRng);
        let config = Config {
            version: 1,
            privatekey: hex::encode(signing.to_bytes()),
            publickey: hex::encode(signing.verifying_key().to_bytes()),
            relay: DEFAULT_RELAY.to_string(),
            idle_timeout_secs: DEFAULT_IDLE_SECS,
            log_level: default_log_level(),
            trash_ttl: default_trash_ttl(),
        };
        config.validate()?;
        config.save(folder)?;
        Ok(config)
    }

    pub fn save(&self, folder: &Path) -> Result<()> {
        let path = Self::path(folder);
        let raw = serde_json::to_string_pretty(self)?;
        write_atomic(&path, raw.as_bytes(), Some(0o600))
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported syncku.json version {}", self.version);
        }
        let private = hex::decode(&self.privatekey).context("privatekey is not hex")?;
        if private.len() != 32 {
            bail!("privatekey must be 32 bytes (64 hex chars)");
        }
        let public = hex::decode(&self.publickey).context("publickey is not hex")?;
        if public.len() != 32 {
            bail!("publickey must be 32 bytes (64 hex chars)");
        }
        let signing = self.signing_key()?;
        if signing.verifying_key().to_bytes().as_slice() != public.as_slice() {
            bail!("publickey does not match privatekey");
        }
        if !self.relay.starts_with("http://") && !self.relay.starts_with("https://") {
            bail!("relay must start with http:// or https://");
        }
        self.trash_ttl_secs()?;
        Ok(())
    }

    pub fn signing_key(&self) -> Result<SigningKey> {
        let bytes = hex::decode(&self.privatekey).context("privatekey is not hex")?;
        if bytes.len() != 32 {
            bail!("privatekey must be 32 bytes (64 hex chars)");
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(SigningKey::from_bytes(&seed))
    }

    pub fn public_key(&self) -> Result<ed25519_dalek::VerifyingKey> {
        Ok(self.signing_key()?.verifying_key())
    }

    pub fn owner(&self) -> String {
        format!("ed25519:{}", self.publickey.to_lowercase())
    }

    pub fn relay_base(&self) -> String {
        self.relay.trim_end_matches('/').to_string()
    }

    pub fn trash_ttl_secs(&self) -> Result<i64> {
        crate::trash::parse_ttl(&self.trash_ttl)
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Machine {
    pub tag: String,
}

impl Machine {
    pub fn dir(folder: &Path) -> PathBuf {
        folder.join(".syncku")
    }

    pub fn path(folder: &Path) -> PathBuf {
        Self::dir(folder).join("machine.json")
    }

    pub fn load_or_create(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            let machine: Machine = serde_json::from_str(&raw)
                .with_context(|| format!("parse {}", path.display()))?;
            if machine.tag.len() != 32 || !machine.tag.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("invalid machine tag in {}", path.display());
            }
            return Ok(machine);
        }
        let machine = Machine {
            tag: new_tag(),
        };
        machine.save(folder)?;
        Ok(machine)
    }

    pub fn save(&self, folder: &Path) -> Result<()> {
        let path = Self::path(folder);
        let raw = serde_json::to_string_pretty(self)?;
        write_atomic(&path, raw.as_bytes(), Some(0o600))
    }

    pub fn rotate(folder: &Path) -> Result<Self> {
        let machine = Machine { tag: new_tag() };
        machine.save(folder)?;
        Ok(machine)
    }
}

pub fn new_tag() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
