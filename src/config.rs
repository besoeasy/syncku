use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::write_atomic;

const CONFIG_FILE: &str = "syncku.json";
const MACHINE_FILE: &str = "machine.json";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    pub version: u32,
    pub privatekey: String,
    pub publickey: String,
    pub relay: String,
    #[serde(default = "default_idle")]
    pub idle_timeout_secs: u64,
}

fn default_idle() -> u64 { 0 }

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Machine {
    pub tag: String,
}

impl Config {
    pub fn path(folder: &Path) -> PathBuf { folder.join(CONFIG_FILE) }
    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        let raw = serde_json::to_string_pretty(self)? + "\n";
        write_atomic(&Self::path(folder), raw.as_bytes(), Some(0o600))
    }
    pub fn relay_base(&self) -> String { self.relay.trim_end_matches('/').to_string() }
    pub fn owner(&self) -> String { format!("ed25519:{}", self.publickey) }
    pub fn signing_key(&self) -> Result<SigningKey> {
        let bytes = hex::decode(&self.privatekey)?;
        if bytes.len() != 32 { bail!("privatekey must be 32 bytes"); }
        let mut arr = [0u8; 32]; arr.copy_from_slice(&bytes);
        Ok(SigningKey::from_bytes(&arr))
    }
    pub fn public_key(&self) -> Result<VerifyingKey> {
        let bytes = hex::decode(&self.publickey)?;
        if bytes.len() != 32 { bail!("publickey must be 32 bytes"); }
        let mut arr = [0u8; 32]; arr.copy_from_slice(&bytes);
        Ok(VerifyingKey::from_bytes(&arr)?)
    }
}

impl Machine {
    pub fn path(folder: &Path) -> PathBuf { folder.join(".syncku").join(MACHINE_FILE) }
    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        let path = Self::path(folder);
        if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
        let raw = serde_json::to_string_pretty(self)? + "\n";
        write_atomic(&path, raw.as_bytes(), Some(0o600))
    }
}

pub fn ensure_config(folder: &Path) -> Result<(Config, Machine)> {
    let config = if Config::path(folder).exists() {
        Config::load(folder)?
    } else {
        let signing = SigningKey::generate(&mut OsRng);
        let config = Config {
            version: 1,
            privatekey: hex::encode(signing.to_bytes()),
            publickey: hex::encode(signing.verifying_key().to_bytes()),
            relay: "https://rabta.space".to_string(),
            idle_timeout_secs: 0,
        };
        config.save(folder)?;
        println!("created {}", Config::path(folder).display());
        println!("copy syncku.json to the same folder on other machines to join");
        config
    };
    let machine = if Machine::path(folder).exists() {
        Machine::load(folder)?
    } else {
        let mut bytes = [0u8; 16];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let machine = Machine { tag: hex::encode(bytes) };
        machine.save(folder)?;
        machine
    };
    Ok((config, machine))
}
