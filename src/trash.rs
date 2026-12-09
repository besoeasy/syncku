use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::util;

pub fn trash_dir(folder: &Path) -> PathBuf {
    folder.join(".syncku").join("trash")
}

fn unique_path(mut p: PathBuf, now: i64) -> PathBuf {
    if !p.exists() {
        return p;
    }
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = p
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let parent = p.parent().map(|x| x.to_path_buf()).unwrap_or_default();
    for i in 0u32.. {
        let suffix = if i == 0 {
            format!(".{now}")
        } else {
            format!(".{now}-{i}")
        };
        let cand = parent.join(format!("{stem}{suffix}{ext}"));
        if !cand.exists() {
            p = cand;
            break;
        }
    }
    p
}

/// Move a file out of the synced tree into `.syncku/trash/<rel>`.
pub fn move_to_trash(folder: &Path, dest: &Path, rel: &str) -> Result<PathBuf> {
    let target = unique_path(trash_dir(folder).join(rel), util::now_secs());
    util::ensure_parent(&target)?;
    fs::rename(dest, &target)
        .with_context(|| format!("trash {} -> {}", dest.display(), target.display()))?;
    Ok(target)
}

/// Preserve an unsynced local edit next to the file it was protecting, as
/// `<name>.sync-conflict-<tag>-<time>.<ext>` (an ordinary file; it syncs).
pub fn copy_to_conflict(dest: &Path, tag: &str, now: i64) -> Result<PathBuf> {
    let target = util::conflict_path(dest, tag, now);
    fs::copy(dest, &target)
        .with_context(|| format!("conflict copy {} -> {}", dest.display(), target.display()))?;
    Ok(target)
}

pub fn move_to_conflict(dest: &Path, tag: &str, now: i64) -> Result<PathBuf> {
    let target = util::conflict_path(dest, tag, now);
    fs::rename(dest, &target)
        .with_context(|| format!("conflict move {} -> {}", dest.display(), target.display()))?;
    Ok(target)
}

#[derive(Clone, Debug)]
pub struct TrashEntry {
    /// Path relative to the trash dir (mirrors the original synced path,
    /// possibly with a `.​<timestamp>` uniqueness suffix).
    pub rel: String,
    pub path: PathBuf,
    pub size: u64,
    pub mtime: i64,
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<TrashEntry>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            walk(&path, base, out);
        } else if ft.is_file() {
            if let Ok(m) = entry.metadata() {
                out.push(TrashEntry {
                    rel: util::rel_path(path.strip_prefix(base).unwrap_or(&path)),
                    path: path.clone(),
                    size: m.len(),
                    mtime: m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                });
            }
        }
    }
}

pub fn list_trash(folder: &Path) -> Vec<TrashEntry> {
    let base = trash_dir(folder);
    let mut out = Vec::new();
    if base.exists() {
        walk(&base, &base, &mut out);
    }
    out.sort_by(|a, b| b.mtime.cmp(&a.mtime).then(a.rel.cmp(&b.rel)));
    out
}

/// Remove trash entries older than `ttl_secs`. Returns how many were removed.
pub fn prune_trash(folder: &Path, ttl_secs: i64, now: i64) -> usize {
    if ttl_secs <= 0 {
        return 0;
    }
    let cutoff = now - ttl_secs;
    let mut removed = 0;
    for e in list_trash(folder) {
        if e.mtime < cutoff && fs::remove_file(&e.path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Restore the newest trash entry whose mirrored path matches `rel` (or any
/// uniquified variant of it). Never overwrites an existing destination.
pub fn restore_trash(folder: &Path, rel: &str) -> Result<PathBuf> {
    if !util::is_safe_rel(rel) {
        bail!("unsafe path {rel:?}");
    }
    let dest = folder.join(rel);
    if dest.exists() {
        bail!("{} already exists; move it away first", dest.display());
    }
    let entries = list_trash(folder);
    // Exact mirror first, then `<rel>` variants like `a.md.123456` (unique
    // suffixes were appended after the full file name by move_to_trash).
    let exact: Vec<&TrashEntry> = entries.iter().filter(|e| e.rel == rel).collect();
    let chosen = exact.first().copied().or_else(|| {
        entries
            .iter()
            .filter(|e| e.rel.starts_with(&format!("{rel}.")))
            .next()
    });
    let Some(entry) = chosen else {
        bail!("no trashed copy of {rel}");
    };
    util::ensure_parent(&dest)?;
    fs::rename(&entry.path, &dest)
        .with_context(|| format!("restore {} -> {}", entry.path.display(), dest.display()))?;
    Ok(dest)
}
