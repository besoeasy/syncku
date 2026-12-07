use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use crate::util::write_atomic;

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct State {
    #[serde(default)] pub last_seen: i64,
    #[serde(default)] pub files: HashMap<String, FileMeta>,
    #[serde(default)] pub pending: HashMap<String, Pending>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileMeta {
    pub size: u64,
    pub mtime: i64,
    pub hash: String,
    pub total: u32,
    pub chunk_size: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Pending {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub hash: String,
    pub total: u32,
    pub chunk_size: u32,
    #[serde(default)] pub have: Vec<u32>,
    #[serde(default)] pub next_retry_at: i64,
    /// Newest piece-event timestamp already examined, so each fetch only
    /// reads events newer than the last one instead of rescanning history.
    #[serde(default)] pub last_piece_at: i64,
    /// Repair requests sent without progress, for exponential backoff.
    #[serde(default)] pub repair_attempts: u32,
}

impl State {
    pub fn dir(folder: &Path) -> PathBuf { folder.join(".syncku") }
    pub fn path(folder: &Path) -> PathBuf { Self::dir(folder).join("state.json") }
    pub fn partial_dir(folder: &Path) -> PathBuf { Self::dir(folder).join("partial") }
    pub fn load(folder: &Path) -> Result<Self> {
        let p = Self::path(folder);
        if !p.exists() { return Ok(Self::default()); }
        let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn save(&self, folder: &Path) -> Result<()> {
        fs::create_dir_all(Self::dir(folder))?;
        let raw = serde_json::to_vec(self)?;
        write_atomic(&Self::path(folder), &raw, Some(0o600))
    }
}
