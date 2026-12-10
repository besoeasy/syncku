use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::write_atomic;

const CONFIG_FILE: &str = "syncku.json";
const MACHINE_FILE: &str = "machine.json";

fn default_relay() -> String {
    "https://rabta.space".to_string()
}
fn default_listen() -> String {
    "0.0.0.0:22000".to_string()
}
fn default_peers() -> Vec<String> {
    Vec::new()
}
fn default_stun() -> Vec<String> {
    vec![
        "stun.l.google.com:19302".to_string(),
        "stun1.l.google.com:19302".to_string(),
    ]
}
fn default_true() -> bool {
    true
}
fn default_idle() -> u64 {
    3600
}
fn default_log() -> String {
    "info".to_string()
}
fn default_trash_ttl() -> String {
    "48h".to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    pub version: u32,
    pub privatekey: String,
    pub publickey: String,
    #[serde(default = "default_relay")]
    pub relay: String,
    /// Direct-listen socket for peer connections, e.g. "0.0.0.0:0" (any free
    /// port, announced to peers) or "off" to disable direct connections and
    /// use the relay for everything.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Manual direct endpoints (`ip:port` or `host:port`) tried for every
    /// peer before giving up on direct connections.
    #[serde(default = "default_peers")]
    pub peers: Vec<String>,
    /// STUN servers used to learn our public (reflexive) address.
    #[serde(default = "default_stun")]
    pub stun_servers: Vec<String>,
    /// Try NAT-PMP port mapping on the router for the listen port.
    #[serde(default = "default_true")]
    pub port_mapping: bool,
    /// Run the direct TCP listener at all (UDP hole punching can still work
    /// when this is false).
    #[serde(default = "default_true")]
    pub direct_tcp: bool,
    #[serde(default = "default_idle")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_log")]
    pub log_level: String,
    #[serde(default = "default_trash_ttl")]
    pub trash_ttl: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Machine {
    pub tag: String,
}

pub fn generate_tag() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl Config {
    pub fn path(folder: &Path) -> PathBuf {
        folder.join(CONFIG_FILE)
    }
    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let cfg: Config = serde_json::from_str(&raw).with_context(|| {
            format!(
                "parse {} (run `syncku <folder> init` to create it)",
                path.display()
            )
        })?;
        if cfg.privatekey.is_empty() || cfg.publickey.is_empty() {
            bail!("{} is missing keys", path.display());
        }
        Ok(cfg)
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        let raw = serde_json::to_string_pretty(self)? + "\n";
        write_atomic(&Self::path(folder), raw.as_bytes(), Some(0o600))
    }
    pub fn relay_base(&self) -> String {
        self.relay.trim_end_matches('/').to_string()
    }
    pub fn owner(&self) -> String {
        format!("ed25519:{}", self.publickey)
    }
    pub fn direct_enabled(&self) -> bool {
        let l = self.listen.trim();
        !l.is_empty() && l != "off"
    }
    pub fn signing_key(&self) -> Result<SigningKey> {
        let bytes = hex::decode(&self.privatekey).context("privatekey is not hex")?;
        if bytes.len() != 32 {
            bail!("privatekey must be 32 bytes");
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(SigningKey::from_bytes(&arr))
    }
    pub fn public_key(&self) -> Result<VerifyingKey> {
        let bytes = hex::decode(&self.publickey).context("publickey is not hex")?;
        if bytes.len() != 32 {
            bail!("publickey must be 32 bytes");
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(VerifyingKey::from_bytes(&arr)?)
    }
    /// Fail loudly when the stored publickey doesn't match the privatekey,
    /// instead of silently dropping every event.
    pub fn check_keypair(&self) -> Result<()> {
        let signing = self.signing_key()?;
        let derived = signing.verifying_key().to_bytes();
        let stored = hex::decode(&self.publickey).context("publickey is not hex")?;
        if derived.as_slice() != stored.as_slice() {
            bail!("publickey in syncku.json does not match privatekey; fix or regenerate the folder identity");
        }
        Ok(())
    }
}

impl Machine {
    pub fn path(folder: &Path) -> PathBuf {
        folder.join(".syncku").join(MACHINE_FILE)
    }
    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        if let Some(parent) = Machine::path(folder).parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(self)? + "\n";
        write_atomic(&Machine::path(folder), raw.as_bytes(), Some(0o600))
    }
}

/// Load the folder identity, creating `syncku.json` and a machine tag if they
/// don't exist yet.
pub fn ensure_config(folder: &Path) -> Result<(Config, Machine)> {
    let config = if Config::path(folder).exists() {
        let c = Config::load(folder)?;
        c.check_keypair()?;
        c
    } else {
        let signing = SigningKey::generate(&mut OsRng);
        let config = Config {
            version: 1,
            privatekey: hex::encode(signing.to_bytes()),
            publickey: hex::encode(signing.verifying_key().to_bytes()),
            relay: default_relay(),
            listen: default_listen(),
            peers: Vec::new(),
            stun_servers: default_stun(),
            port_mapping: true,
            direct_tcp: true,
            idle_timeout_secs: default_idle(),
            log_level: default_log(),
            trash_ttl: default_trash_ttl(),
        };
        config.save(folder)?;
        println!("created {}", Config::path(folder).display());
        println!("copy syncku.json to the same folder on other machines to join");
        config
    };
    let machine = if Machine::path(folder).exists() {
        Machine::load(folder)?
    } else {
        let machine = Machine {
            tag: generate_tag(),
        };
        machine.save(folder)?;
        machine
    };
    Ok((config, machine))
}

/// Rotate this machine's tag. Running sync processes keep the old tag until
/// restarted.
pub fn rotate_tag(folder: &Path) -> Result<(String, String)> {
    let old = Machine::load(folder).map(|m| m.tag).unwrap_or_default();
    let machine = Machine {
        tag: generate_tag(),
    };
    machine.save(folder)?;
    Ok((old, machine.tag))
}
