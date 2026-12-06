use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::write_atomic;

#[derive(Serialize, Deserialize, Default)]
pub struct State {
    #[serde(default)]
    pub last_created_at: i64,
    /// Chunk size the stored hashes were computed with (0 = the default).
    #[serde(default)]
    pub chunk_size: u64,
    #[serde(default)]
    pub files: HashMap<String, FileState>,
    #[serde(default)]
    pub tombstones: HashMap<String, Tombstone>,
    #[serde(default)]
    pub dirs: HashSet<String>,
    #[serde(default)]
    pub pending: HashMap<String, PendingFile>,
    #[serde(default)]
    pub pending_dir_deletes: HashSet<String>,
    /// Remote deletes whose local file could not be removed yet.
    #[serde(default)]
    pub pending_file_deletes: HashMap<String, PendingDelete>,
    /// Files whose pieces are still being seeded in batches.
    #[serde(default)]
    pub pending_seeds: HashMap<String, PendingSeed>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FileState {
    pub size: u64,
    pub mtime: i64,
    #[serde(default)]
    pub mtime_ns: i64,
    pub hash: String,
    /// Machine tag of the version's author, used for conflict ordering.
    #[serde(default)]
    pub tag: String,
    /// Chunk size this hash was computed with (0 = the old fixed 64 KB).
    #[serde(default)]
    pub chunk_size: u64,
    /// Manifest blob hash for v3 piece transfer.
    #[serde(default)]
    pub manifest_blob: String,
    /// Manifest plaintext length for container unwrap.
    #[serde(default)]
    pub manifest_len: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Tombstone {
    pub mtime: i64,
    pub tag: String,
}

/// A file whose file event arrived but whose pieces are not all available yet.
#[derive(Serialize, Deserialize, Clone)]
pub struct PendingFile {
    pub hash: String,
    pub size: u64,
    pub mtime: i64,
    pub total: u32,
    #[serde(default)]
    pub have: Vec<u32>,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub last_repair_at: i64,
    /// Machine the repair request should be addressed to, if known.
    #[serde(default)]
    pub target: Option<String>,
    /// Chunk size of the version being downloaded (0 = the old fixed 64 KB).
    #[serde(default)]
    pub chunk_size: u64,
    /// Newest chunk announcement already looked at for this file.
    #[serde(default)]
    pub last_seen_at: i64,
    /// Repair requests sent without new chunks arriving, for backoff.
    #[serde(default)]
    pub repair_attempts: u32,
    /// Manifest blob hash for the piece map (v3 torrent-like transfer).
    #[serde(default)]
    pub manifest_blob: String,
    /// Manifest plaintext length for container unwrap.
    #[serde(default)]
    pub manifest_len: u32,
    /// Per-piece retry backoff: index -> (attempts, next_retry_at_unix).
    #[serde(default)]
    pub piece_backoff: HashMap<String, (u32, i64)>,
}

/// A file whose delete event arrived but that could not be removed locally.
/// The size and mtime identify the exact version the delete applied to, so a
/// later local edit is never deleted.
#[derive(Serialize, Deserialize, Clone)]
pub struct PendingDelete {
    pub size: u64,
    pub mtime_ns: i64,
}

/// A local file whose pieces are being uploaded in batches.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct PendingSeed {
    pub hash: String,
    pub size: u64,
    pub mtime: i64,
    pub total: u32,
    pub chunk_size: u64,
    pub next_index: u32,
    pub manifest_blob: String,
    pub manifest_len: u32,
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

    pub fn lock_path(folder: &Path) -> PathBuf {
        Self::dir(folder).join("lock")
    }

    pub fn load(folder: &Path) -> Result<Self> {
        let path = Self::path(folder);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?;
        let state: State = serde_json::from_str(&raw)
            .with_context(|| format!("parse {}", path.display()))?;
        Ok(state)
    }

    pub fn save(&self, folder: &Path) -> Result<()> {
        let path = Self::path(folder);
        let raw = serde_json::to_string(self)?;
        write_atomic(&path, raw.as_bytes(), Some(0o600))
    }

    pub fn prepare_dirs(folder: &Path) -> Result<()> {
        fs::create_dir_all(Self::dir(folder))?;
        fs::create_dir_all(Self::partial_dir(folder))?;
        Ok(())
    }

    /// Drop tombstones older than `retention` seconds, except paths whose
    /// delete is still waiting to be applied. Returns how many were removed.
    pub fn prune_tombstones(&mut self, now: i64, retention: i64) -> usize {
        let State {
            tombstones,
            pending_file_deletes,
            pending_dir_deletes,
            ..
        } = self;
        let before = tombstones.len();
        tombstones.retain(|path, tomb| {
            now.saturating_sub(tomb.mtime) < retention
                || pending_file_deletes.contains_key(path)
                || pending_dir_deletes.contains(path)
        });
        before - tombstones.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_recent_and_pending_tombstones() {
        let mut state = State {
            tombstones: HashMap::from([
                ("old.txt".to_string(), Tombstone { mtime: 1, tag: "a".to_string() }),
                ("recent.txt".to_string(), Tombstone { mtime: 900, tag: "a".to_string() }),
                ("pending.txt".to_string(), Tombstone { mtime: 1, tag: "a".to_string() }),
            ]),
            pending_dir_deletes: HashSet::from(["pending.txt".to_string()]),
            ..Default::default()
        };
        assert_eq!(state.prune_tombstones(1_000, 500), 1);
        assert!(state.tombstones.contains_key("recent.txt"));
        assert!(state.tombstones.contains_key("pending.txt"));
        assert!(!state.tombstones.contains_key("old.txt"));
    }
}
