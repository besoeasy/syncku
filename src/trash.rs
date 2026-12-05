use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::state::State;
use crate::util;

/// Trash retention used when `trash_ttl` is not configured.
pub const DEFAULT_TTL: &str = "48h";

#[derive(Serialize, Deserialize)]
struct Record {
    /// Encoded path relative to the sync root.
    path: String,
    at: i64,
}

pub struct Entry {
    pub at: i64,
    /// Encoded path relative to the sync root.
    pub path: String,
    pub size: u64,
    dir: PathBuf,
}

fn trash_dir(folder: &Path) -> PathBuf {
    State::dir(folder).join("trash")
}

/// Parse a retention such as `30m`, `48h` or `2d` into seconds.
pub fn parse_ttl(raw: &str) -> Result<i64> {
    let text = raw.trim().to_ascii_lowercase();
    let (value, unit) = text.split_at(text.len().saturating_sub(1));
    let value: i64 = value
        .trim()
        .parse()
        .with_context(|| format!("invalid duration {:?}", raw))?;
    let multiplier = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => bail!("duration {:?} must end in m, h or d", raw),
    };
    let secs = value
        .checked_mul(multiplier)
        .with_context(|| format!("duration {:?} is too large", raw))?;
    if secs <= 0 {
        bail!("duration {:?} must be positive", raw);
    }
    Ok(secs)
}

fn read_record(dir: &Path) -> Option<Record> {
    let raw = fs::read(dir.join("entry.json")).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Move a file out of the way into the trash. Returns false when the source
/// is not a file.
pub fn trash_file(folder: &Path, rel: &str, local: &Path) -> Result<bool> {
    if !local.is_file() {
        return Ok(false);
    }
    let at = util::now_secs();
    let root = trash_dir(folder);
    fs::create_dir_all(&root).with_context(|| format!("create {}", root.display()))?;
    let dir = loop {
        let candidate = root.join(format!("{}-{:08x}", at, rand::random::<u32>()));
        match fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("create {}", candidate.display()))
            }
        }
    };
    let record = Record {
        path: rel.to_string(),
        at,
    };
    fs::write(dir.join("entry.json"), serde_json::to_vec(&record)?)?;
    fs::rename(local, dir.join("data"))
        .with_context(|| format!("move {} to trash", local.display()))?;
    Ok(true)
}

/// Entries still in the trash, newest first.
pub fn list(folder: &Path) -> Result<Vec<Entry>> {
    let root = trash_dir(folder);
    let mut entries = Vec::new();
    if !root.exists() {
        return Ok(entries);
    }
    for item in fs::read_dir(&root)? {
        let item = item?;
        if !item.file_type()?.is_dir() {
            continue;
        }
        let dir = item.path();
        let Some(record) = read_record(&dir) else {
            continue;
        };
        let data = dir.join("data");
        let Ok(meta) = fs::metadata(&data) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        entries.push(Entry {
            at: record.at,
            path: record.path,
            size: meta.len(),
            dir,
        });
    }
    entries.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| b.path.cmp(&a.path)));
    Ok(entries)
}

/// Drop entries older than `ttl` seconds. Returns how many were removed.
pub fn prune(folder: &Path, now: i64, ttl: i64) -> Result<usize> {
    let root = trash_dir(folder);
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0;
    for item in fs::read_dir(&root)? {
        let item = item?;
        if !item.file_type()?.is_dir() {
            continue;
        }
        let name = item.file_name().to_string_lossy().into_owned();
        let Some(at) = name
            .split('-')
            .next()
            .and_then(|stamp| stamp.parse::<i64>().ok())
        else {
            continue;
        };
        if now.saturating_sub(at) >= ttl {
            fs::remove_dir_all(item.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Restore the newest trashed copy of `rel` (an encoded relative path).
pub fn restore(folder: &Path, rel: &str, now: i64, ttl: i64) -> Result<PathBuf> {
    prune(folder, now, ttl)?;
    let entries = list(folder)?;
    let entry = entries
        .into_iter()
        .find(|entry| entry.path == rel)
        .with_context(|| format!("no trashed copy of {}", util::decode_rel_path(rel).display()))?;
    let dest = folder.join(util::decode_rel_path(&entry.path));
    if dest.exists() {
        bail!("{} already exists; move it first", dest.display());
    }
    util::ensure_parent(&dest)?;
    fs::rename(entry.dir.join("data"), &dest)
        .with_context(|| format!("restore {}", dest.display()))?;
    let _ = fs::remove_dir_all(&entry.dir);
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: i64 = 48 * 3600;

    fn temp_folder() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("syncku-trash-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ttl_accepts_minutes_hours_days() {
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl("48h").unwrap(), 172_800);
        assert_eq!(parse_ttl("2d").unwrap(), 172_800);
        assert_eq!(parse_ttl(" 1H ").unwrap(), 3600);
        assert!(parse_ttl("5x").is_err());
        assert!(parse_ttl("").is_err());
        assert!(parse_ttl("h").is_err());
        assert!(parse_ttl("0h").is_err());
    }

    #[test]
    fn trash_list_restore_roundtrip() {
        let folder = temp_folder();
        let file = folder.join("notes.txt");
        fs::write(&file, b"hello").unwrap();
        assert!(trash_file(&folder, "notes.txt", &file).unwrap());
        assert!(!file.exists());
        let entries = list(&folder).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "notes.txt");
        let restored = restore(&folder, "notes.txt", util::now_secs(), TTL).unwrap();
        assert_eq!(fs::read(&restored).unwrap(), b"hello");
        assert!(list(&folder).unwrap().is_empty());
        let _ = fs::remove_dir_all(&folder);
    }

    #[test]
    fn prune_drops_entries_after_ttl() {
        let folder = temp_folder();
        let file = folder.join("a.bin");
        fs::write(&file, b"x").unwrap();
        trash_file(&folder, "a.bin", &file).unwrap();
        let now = util::now_secs();
        assert_eq!(prune(&folder, now + TTL - 1, TTL).unwrap(), 0);
        assert_eq!(list(&folder).unwrap().len(), 1);
        assert_eq!(prune(&folder, now + TTL, TTL).unwrap(), 1);
        assert!(list(&folder).unwrap().is_empty());
        let _ = fs::remove_dir_all(&folder);
    }

    #[test]
    fn restore_never_overwrites() {
        let folder = temp_folder();
        let keep = folder.join("keep.txt");
        fs::write(&keep, b"new").unwrap();
        let old = folder.join("keep-old.txt");
        fs::write(&old, b"old").unwrap();
        trash_file(&folder, "keep.txt", &old).unwrap();
        assert!(restore(&folder, "keep.txt", util::now_secs(), TTL).is_err());
        assert_eq!(fs::read(&keep).unwrap(), b"new");
        let _ = fs::remove_dir_all(&folder);
    }
}
