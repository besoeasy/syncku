use anyhow::{Context, Result};
use log::warn;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ignore::Ignore;
use crate::state::{CacheEntry, FileMeta, State};
use crate::transfer;
use crate::util::{self, CHUNK_SIZE};

#[derive(Clone, Debug)]
pub struct LocalFile {
    pub meta: FileMeta,
    pub stable: bool,
}

#[derive(Default, Clone)]
pub struct Scan {
    pub files: BTreeMap<String, LocalFile>,
    pub dirs: BTreeMap<String, i64>,
}

#[derive(Default, Debug)]
pub struct VerifyReport {
    pub changed: Vec<String>,
    pub missing: Vec<String>,
    pub new: Vec<String>,
}

/// Scan the folder once. Updates `cache` with entries for files that were
/// stable across their hash, so unchanged files are not re-read next tick.
/// Ignored paths, `.syncku/`, `syncku.json`, nested sync roots (subdirs
/// containing their own `syncku.json`), and symlinks are excluded. Empty
/// directories are reported (and synced).
pub fn scan_folder(
    folder: &Path,
    cache: &mut HashMap<String, CacheEntry>,
    ignore: &Ignore,
) -> Result<Scan> {
    let mut scan = Scan::default();
    let mut stack: Vec<(PathBuf, String)> = vec![(folder.to_path_buf(), String::new())];
    while let Some((dir, dir_rel)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                if dir_rel.is_empty() {
                    return Err(e).with_context(|| format!("read {}", dir.display()));
                }
                warn!("cannot read dir {}: {e}", dir.display());
                continue;
            }
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();
        for entry in entries {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().replace('\\', "/");
            let rel = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            if util::is_internal(&rel) {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if ignore.is_ignored(&rel, true) {
                    continue;
                }
                // A subdirectory with its own syncku.json is a nested sync
                // root: never swallowed by this folder.
                if path.join("syncku.json").exists() {
                    continue;
                }
                if let Ok(m) = entry.metadata() {
                    scan.dirs.insert(
                        rel.clone(),
                        m.modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0),
                    );
                }
                subdirs.push((path, rel));
            } else if ft.is_file() {
                if ignore.is_ignored(&rel, false) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else { continue };
                let size = meta.len();
                let mtime_ns = util::mtime_ns(&meta);
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let total = if size == 0 {
                    0
                } else {
                    size.div_ceil(CHUNK_SIZE as u64) as u32
                };
                let (hash, stable) = if let Some(c) = cache
                    .get(&rel)
                    .filter(|c| c.size == size && c.mtime_ns == mtime_ns)
                {
                    (c.hash.clone(), true)
                } else {
                    match transfer::hash_file(&path, CHUNK_SIZE) {
                        Ok((h, read_size, _)) => {
                            let stable = match entry.metadata() {
                                Ok(after) => {
                                    after.len() == size
                                        && util::mtime_ns(&after) == mtime_ns
                                        && read_size == size
                                }
                                Err(_) => false,
                            };
                            let hash = hex::encode(h);
                            if stable {
                                cache.insert(
                                    rel.clone(),
                                    CacheEntry {
                                        size,
                                        mtime_ns,
                                        hash: hash.clone(),
                                    },
                                );
                            }
                            (hash, stable)
                        }
                        Err(e) => {
                            warn!("cannot hash {}: {e}", path.display());
                            continue;
                        }
                    }
                };
                scan.files.insert(
                    rel,
                    LocalFile {
                        meta: FileMeta {
                            size,
                            mtime,
                            hash,
                            total,
                            chunk_size: CHUNK_SIZE as u32,
                            writer: String::new(),
                        },
                        stable,
                    },
                );
            }
        }
        for d in subdirs.into_iter().rev() {
            stack.push(d);
        }
    }
    cache.retain(|k, _| scan.files.contains_key(k));
    Ok(scan)
}

pub fn verify_folder(folder: &Path) -> Result<VerifyReport> {
    let state = State::load(folder)?;
    let ignore = Ignore::load(folder);
    let mut cache = state.cache.clone();
    let scan = scan_folder(folder, &mut cache, &ignore)?;
    let mut report = VerifyReport::default();
    for (path, meta) in &state.synced {
        match scan.files.get(path) {
            None => report.missing.push(path.clone()),
            Some(local) if local.meta.hash != meta.hash => report.changed.push(path.clone()),
            _ => {}
        }
    }
    for path in scan.files.keys() {
        if !state.synced.contains_key(path) {
            report.new.push(path.clone());
        }
    }
    Ok(report)
}

pub(crate) fn local_writer(
    path: &str,
    meta: &FileMeta,
    synced_before: &HashMap<String, FileMeta>,
    self_tag: &str,
) -> String {
    match synced_before.get(path) {
        Some(s) if s.hash == meta.hash && !s.writer.is_empty() => s.writer.clone(),
        _ => self_tag.to_string(),
    }
}

pub(crate) fn local_version_key(
    path: &str,
    meta: &FileMeta,
    synced_before: &HashMap<String, FileMeta>,
    self_tag: &str,
) -> (i64, String) {
    (
        meta.mtime,
        local_writer(path, meta, synced_before, self_tag),
    )
}
