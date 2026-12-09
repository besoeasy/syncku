use anyhow::Result;
use log::{debug, info, warn};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};

use crate::ignore::Ignore;
use crate::manifest::{self, Candidate, FileEntry, Tomb};
use crate::scan::{local_version_key, local_writer, Scan};
use crate::state::{FileMeta, Pending, Tombstone};
use crate::sync::SyncCtx;
use crate::trash;
use crate::util;

impl SyncCtx {
    pub(crate) fn reconcile_local_deletes(
        &mut self,
        scan: &Scan,
        ignore: &Ignore,
        synced_before: &HashMap<String, FileMeta>,
        synced_dirs_before: &HashMap<String, String>,
    ) -> bool {
        let now = util::now_secs();
        let proposed = (now, self.machine.tag.clone());
        let winners = manifest::merge_winners(
            self.peer_manifests
                .iter()
                .filter(|(t, _)| *t != &self.machine.tag)
                .map(|(_, m)| m),
        );
        let mut file_candidates: Vec<String> = Vec::new();
        for path in synced_before.keys() {
            if scan.files.contains_key(path) || ignore.is_ignored(path, false) {
                continue;
            }
            if self.state.tombs.contains_key(path) {
                continue;
            }
            // A peer version strictly newer than our tombstone wins; the
            // file will be downloaded by plan_apply instead.
            if let Some(c) = winners.get(path) {
                if c.entry.is_some() && c.version_key() > proposed {
                    continue;
                }
            }
            file_candidates.push(path.clone());
        }
        let mut dir_candidates: Vec<String> = Vec::new();
        for path in synced_dirs_before.keys() {
            if scan.dirs.contains_key(path) || ignore.is_ignored(path, true) {
                continue;
            }
            if self
                .state
                .tombs
                .get(path)
                .map(|t| t.is_dir)
                .unwrap_or(false)
            {
                continue;
            }
            dir_candidates.push(path.clone());
        }
        // Catastrophe guard: a scan that "lost" most of the folder (unmounted
        // drive, wrong directory…) must not tombstone the world.
        let total = synced_before.len() + synced_dirs_before.len();
        let cand = file_candidates.len() + dir_candidates.len();
        if total >= 10 && cand * 2 > total && !self.force_deletes {
            warn!(
                "scan lost {cand}/{total} synced paths; refusing to tombstone them (use --force-deletes if intentional)"
            );
            return false;
        }
        let changed = !(file_candidates.is_empty() && dir_candidates.is_empty());
        for path in file_candidates {
            self.state.tombs.insert(
                path.clone(),
                Tombstone {
                    deleted_at: now,
                    writer: self.machine.tag.clone(),
                    is_dir: false,
                },
            );
            self.state.synced.remove(&path);
            self.remove_pending_file(&path);
        }
        for path in dir_candidates {
            self.state.tombs.insert(
                path.clone(),
                Tombstone {
                    deleted_at: now,
                    writer: self.machine.tag.clone(),
                    is_dir: true,
                },
            );
            self.state.synced_dirs.remove(&path);
        }
        changed
    }

    pub(crate) fn adopt_local(
        &mut self,
        scan: &Scan,
        winners: &BTreeMap<String, Candidate>,
        synced_before: &HashMap<String, FileMeta>,
        synced_dirs_before: &HashMap<String, String>,
    ) {
        for (path, local) in scan.files.iter().filter(|(_, l)| l.stable) {
            if self.state.pending.contains_key(path) {
                continue;
            }
            let lk = local_version_key(path, &local.meta, synced_before, &self.machine.tag);
            if let Some(c) = winners.get(path) {
                if c.version_key() > lk {
                    if let Some(e) = &c.entry {
                        if e.hash == local.meta.hash {
                            // will be adopted with winner writer below
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            }
            let mut meta = local.meta.clone();
            // If we hold exactly the winning version, keep its writer.
            if let Some(c) = winners.get(path) {
                if let Some(e) = &c.entry {
                    if e.hash == meta.hash {
                        meta.writer = e.writer.clone();
                        meta.mtime = e.mtime;
                    }
                }
            }
            if meta.writer.is_empty() {
                meta.writer = local_writer(path, &meta, synced_before, &self.machine.tag);
            }
            // A recreated file that beats our tombstone clears it.
            if let Some(t) = self.state.tombs.get(path).cloned() {
                if !t.is_dir && lk > (t.deleted_at, t.writer.clone()) && meta.hash != String::new()
                {
                    // Only clear when this local content is what we publish;
                    // handled by winner comparison above in practice.
                    if winners.get(path).and_then(|c| c.tomb.as_ref()).is_none() {
                        self.state.tombs.remove(path);
                    }
                }
            }
            self.state.synced.insert(path.clone(), meta);
        }
        for path in scan.dirs.keys() {
            if self.state.pending.contains_key(path) {
                continue;
            }
            // A present directory beats a directory tombstone (recreated).
            if self
                .state
                .tombs
                .get(path)
                .map(|t| t.is_dir)
                .unwrap_or(false)
            {
                if winners.get(path).and_then(|c| c.tomb.as_ref()).is_none() {
                    self.state.tombs.remove(path);
                }
            }
            let writer = synced_dirs_before
                .get(path)
                .cloned()
                .unwrap_or_else(|| self.machine.tag.clone());
            self.state.synced_dirs.insert(path.clone(), writer);
        }
    }

    // ------------------------------------------------------------ plan / apply

    pub(crate) fn plan_apply(
        &mut self,
        winners: &BTreeMap<String, Candidate>,
        scan: &Scan,
        ignore: &Ignore,
        synced_before: &HashMap<String, FileMeta>,
        _synced_dirs_before: &HashMap<String, String>,
    ) -> Result<bool> {
        let mut activity = false;
        let mut deferred_dirs: Vec<(String, Candidate)> = Vec::new();
        for (path, cand) in winners {
            if !util::is_safe_rel(path) || util::is_internal(path) {
                continue;
            }
            if ignore.is_ignored(path, cand.is_dir()) {
                continue;
            }
            if cand.is_dir() {
                deferred_dirs.push((path.clone(), cand.clone()));
                continue;
            }
            if let Some(e) = &cand.entry {
                // Our own newer tombstone for this path beats the entry.
                if let Some(t) = self.state.tombs.get(path) {
                    if !t.is_dir && (t.deleted_at, t.writer.clone()) > e.version_key() {
                        continue;
                    }
                }
                if let Some(local) = scan.files.get(path) {
                    let lk = local_version_key(path, &local.meta, synced_before, &self.machine.tag);
                    if local.meta.hash != e.hash && lk > e.version_key() {
                        continue; // newer unsynced local edit wins
                    }
                    if local.meta.hash == e.hash {
                        self.state.synced.insert(path.clone(), e.to_meta());
                        self.state.pending.remove(path);
                        continue;
                    }
                }
                if let Some(p) = self.state.pending.get(path) {
                    if p.hash == e.hash {
                        if let Some(pm) = self.state.pending.get_mut(path) {
                            pm.writer = e.writer.clone();
                        }
                        continue;
                    }
                    self.remove_pending_file(path);
                }
                if e.total == 0 {
                    if self.apply_zero_byte(e, synced_before) {
                        activity = true;
                    }
                    continue;
                }
                self.state.pending.insert(
                    path.clone(),
                    Pending {
                        path: path.clone(),
                        size: e.size,
                        mtime: e.mtime,
                        hash: e.hash.clone(),
                        total: e.total,
                        chunk_size: e.chunk_size,
                        writer: e.writer.clone(),
                        have: Vec::new(),
                        next_retry_at: 0,
                        last_piece_at: 0,
                        repair_attempts: 0,
                    },
                );
                info!("queued {path} ({} bytes)", e.size);
                activity = true;
            } else if let Some(t) = &cand.tomb {
                if self.apply_tombstone_file(path, t, scan, synced_before) {
                    activity = true;
                }
            }
        }
        for (path, cand) in deferred_dirs {
            if let Some(e) = &cand.entry {
                if scan.dirs.contains_key(&path) {
                    self.state
                        .synced_dirs
                        .insert(path.clone(), e.writer.clone());
                    continue;
                }
                let dest = self.folder.join(&path);
                if dest.is_file() {
                    warn!("remote dir {path} conflicts with a local file; skipping");
                    continue;
                }
                if fs::create_dir_all(&dest).is_ok() {
                    self.state
                        .synced_dirs
                        .insert(path.clone(), e.writer.clone());
                    if self
                        .state
                        .tombs
                        .get(&path)
                        .map(|t| t.is_dir)
                        .unwrap_or(false)
                    {
                        self.state.tombs.remove(&path);
                    }
                    activity = true;
                }
            } else if let Some(t) = &cand.tomb {
                if scan.dirs.contains_key(&path) {
                    continue; // present dir wins (was recreated)
                }
                let dest = self.folder.join(&path);
                match fs::remove_dir(&dest) {
                    Ok(()) => {
                        self.state.tombs.insert(
                            path.clone(),
                            Tombstone {
                                deleted_at: t.deleted_at,
                                writer: t.writer.clone(),
                                is_dir: true,
                            },
                        );
                        self.state.synced_dirs.remove(&path);
                        activity = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        self.state.tombs.insert(
                            path.clone(),
                            Tombstone {
                                deleted_at: t.deleted_at,
                                writer: t.writer.clone(),
                                is_dir: true,
                            },
                        );
                        self.state.synced_dirs.remove(&path);
                    }
                    Err(_) => debug!("directory {path} not empty yet; will retry removal"),
                }
            }
        }
        Ok(activity)
    }

    pub(crate) fn apply_tombstone_file(
        &mut self,
        path: &str,
        t: &Tomb,
        scan: &Scan,
        synced_before: &HashMap<String, FileMeta>,
    ) -> bool {
        if let Some(local) = scan.files.get(path) {
            let lk = local_version_key(path, &local.meta, synced_before, &self.machine.tag);
            if lk > t.version_key() {
                return false; // local version is newer than the deletion
            }
            let dest = self.folder.join(path);
            let unsynced = synced_before
                .get(path)
                .map(|s| s.hash != local.meta.hash)
                .unwrap_or(true);
            let now = util::now_secs();
            let moved = if unsynced {
                trash::move_to_conflict(&dest, &self.machine.tag, now)
            } else {
                trash::move_to_trash(&self.folder, &dest, path)
            };
            match moved {
                Ok(p) => info!("removed {path} (preserved at {})", p.display()),
                Err(e) => {
                    warn!("cannot remove {path}: {e:#}");
                    return false;
                }
            }
        }
        self.state.synced.remove(path);
        self.remove_pending_file(path);
        self.state.tombs.insert(
            path.to_string(),
            Tombstone {
                deleted_at: t.deleted_at,
                writer: t.writer.clone(),
                is_dir: false,
            },
        );
        true
    }

    pub(crate) fn apply_zero_byte(
        &mut self,
        e: &FileEntry,
        synced_before: &HashMap<String, FileMeta>,
    ) -> bool {
        let dest = self.folder.join(&e.path);
        if dest.is_dir() {
            warn!("remote empty file {} conflicts with a local dir", e.path);
            return false;
        }
        if dest.is_file() {
            if let Ok(m) = fs::metadata(&dest) {
                if m.len() > 0 {
                    let now = util::now_secs();
                    if let Err(err) = trash::copy_to_conflict(&dest, &self.machine.tag, now) {
                        warn!("conflict copy for {} failed: {err:#}", e.path);
                        return false;
                    }
                    let _ = synced_before;
                }
            }
        }
        if let Err(err) = util::ensure_parent(&dest) {
            warn!("zero-byte {}: {err:#}", e.path);
            return false;
        }
        match File::create(&dest) {
            Ok(_) => {}
            Err(err) => {
                warn!("zero-byte {}: {err}", e.path);
                return false;
            }
        }
        if let Err(err) = util::set_mtime(&dest, e.mtime) {
            debug!("set mtime {}: {err:#}", e.path);
        }
        self.state.synced.insert(e.path.clone(), e.to_meta());
        self.state.pending.remove(&e.path);
        if self
            .state
            .tombs
            .get(&e.path)
            .map(|t| !t.is_dir)
            .unwrap_or(false)
        {
            self.state.tombs.remove(&e.path);
        }
        if let Err(err) = self.publish_done(&e.hash) {
            debug!("done publish failed: {err:#}");
        }
        info!("pulled {} (0 bytes)", e.path);
        true
    }
}
