use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::write_atomic;

/// Persisted state. Three different things live here and must not be conflated:
/// `synced` (last version we installed or published per path — used for
/// attribution and delete detection), `cache` (size+mtime_ns → hash, purely a
/// scan accelerator, updated by every scan), and `pending` (in-flight
/// downloads).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct State {
    #[serde(default)]
    pub last_seen: i64,
    #[serde(default)]
    pub synced: HashMap<String, FileMeta>,
    /// Directory path → writer tag that created it.
    #[serde(default)]
    pub synced_dirs: HashMap<String, String>,
    #[serde(default)]
    pub tombs: HashMap<String, Tombstone>,
    #[serde(default)]
    pub pending: HashMap<String, Pending>,
    #[serde(default)]
    pub cache: HashMap<String, CacheEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileMeta {
    pub size: u64,
    pub mtime: i64,
    pub hash: String,
    pub total: u32,
    pub chunk_size: u32,
    /// Machine tag that wrote this version (last-writer-wins tiebreak).
    #[serde(default)]
    pub writer: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Tombstone {
    pub deleted_at: i64,
    pub writer: String,
    #[serde(default)]
    pub is_dir: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Pending {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub hash: String,
    pub total: u32,
    pub chunk_size: u32,
    #[serde(default)]
    pub writer: String,
    #[serde(default)]
    pub have: Vec<u32>,
    #[serde(default)]
    pub next_retry_at: i64,
    /// Newest piece-event timestamp already examined (relay fetch shortcut).
    #[serde(default)]
    pub last_piece_at: i64,
    /// Consecutive no-progress rounds, for exponential backoff.
    #[serde(default)]
    pub repair_attempts: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CacheEntry {
    pub size: u64,
    pub mtime_ns: u64,
    pub hash: String,
}

impl State {
    pub fn dir(folder: &Path) -> PathBuf {
        folder.join(".syncku")
    }
    pub fn path(folder: &Path) -> PathBuf {
        Self::dir(folder).join("state.json")
    }
    pub fn partial_dir(folder: &Path) -> PathBuf {
        Self::dir(folder).join("partial")
    }
    pub fn load(folder: &Path) -> Result<Self> {
        let p = Self::path(folder);
        if !p.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn retain_tombs(&mut self, cutoff: i64) {
        self.tombs.retain(|_, t| t.deleted_at >= cutoff);
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        fs::create_dir_all(Self::dir(folder))?;
        let raw = serde_json::to_vec(self)?;
        write_atomic(&Self::path(folder), &raw, Some(0o600))
    }
}
