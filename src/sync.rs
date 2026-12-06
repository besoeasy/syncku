use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, info, warn};
use rand::seq::SliceRandom;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::config::{Config, Machine};
use crate::crypto;
use crate::event;
use crate::manifest;
use crate::rabta::{self, Rabta};
use crate::state::{FileState, PendingDelete, PendingFile, State, Tombstone};
use crate::trash;
use crate::util::{self, DEFAULT_CHUNK_SIZE};

const PULL_PAGE: u32 = 100;
// Chunk events only carry metadata now, so a full page is cheap.
const CHUNK_PAGE: u32 = 100;
// Chunk size is 80% of what the relay accepts per blob, leaving room for the
// container header and for the relay to clamp STORAGE between runs.
const CHUNK_PERCENT: u64 = 80;
const MIN_CHUNK: usize = 64 * 1024;
const MAX_CHUNK: usize = 64 * 1024 * 1024;
const MAX_PAGES: u32 = 100_000;
// Ask online peers to re-publish missing chunks with exponential backoff,
// starting short (the relay and the peer each need a round trip) and capped.
const REPAIR_BASE: i64 = 30;
const REPAIR_MAX: i64 = 600;
// While a download has chunks in hand, re-ask this often so a stalled peer
// gets nudged and fresh announcements stay visible.
const REPAIR_ACTIVE: i64 = 30;
// Chunk announcements and repair requests live long enough for a large
// transfer to complete. The relay is lossy transport and anything gone is
// asked for again, but a too-short TTL makes big files impossible because
// early chunks expire before later ones are even published.
const DATA_TTL: i64 = 3600;
// Keep watching a file's chunk announcements this long after the last one.
// Must be generous: uploading a single large chunk over a slow link can
// take minutes, and we should not give up while the peer is still serving.
const DOWNLOAD_IDLE: Duration = Duration::from_secs(300);
// Wait this long after a file's last modification before announcing it, so
// half-written files are not synced mid-write.
const SETTLE_SECS: i64 = 100;
/// Marks files kept when a pull would overwrite an unsynced local edit.
const CONFLICT_MARKER: &str = ".sync-conflict-";
// Republish the state manifest at most this often after a change, and at
// least this often so peers returning from offline can reconcile.
const MANIFEST_MIN_INTERVAL: u64 = 60;
const MANIFEST_MAX_INTERVAL: u64 = 20 * 60;
// Leave room for the envelope around a manifest page and for the metadata
// encryption, which expands the payload by a third (base64).
const MANIFEST_PAGE_BUDGET: usize = event::MAX_EVENT_BYTES - 30_000;
// Drop tombstones after this long so state and manifests stay bounded. A
// peer offline longer than this could resurrect a deleted file.
const TOMBSTONE_RETENTION: i64 = 30 * 24 * 3600;
const TRANSFER_TEMPLATE: &str =
    "{spinner:.green} {msg} [{bar:28.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})";

pub struct SyncCtx {
    pub folder: PathBuf,
    pub config: Config,
    pub machine: Machine,
    pub state: State,
    pub rabta: Rabta,
    pub signing: SigningKey,
    pub verifying: VerifyingKey,
    pub ttl: i64,
    /// Bytes per chunk: 80% of the relay's per-blob limit.
    chunk_size: usize,
    pub idle_timeout: Duration,
    pub last_activity: Instant,
    pub ignore: util::IgnoreRules,
    /// Allow a scan to delete most tracked paths (set by --force-deletes).
    pub force_deletes: bool,
    /// Ids already handled at the pull boundary. The cursor re-lists the last
    /// second to avoid gaps, so without this the newest event would replay on
    /// every cycle (a repair request, for example, re-serving its chunks).
    seen_at_last: HashSet<String>,
    /// Newest complete manifest received from each peer, keyed by tag.
    peer_manifests: HashMap<String, PeerManifest>,
    /// Manifest pages being assembled from peers.
    manifest_assembler: manifest::Assembler,
    manifest_dirty: bool,
    last_manifest_at: Option<Instant>,
    last_manifest_root: String,
    _lock: File,
}

struct PeerManifest {
    gen: i64,
    root: String,
    entries: Vec<manifest::Entry>,
}

/// The winning claim for one path across every peer manifest.
#[derive(Clone)]
struct Claim {
    kind: manifest::Kind,
    hash: String,
    size: u64,
    mtime: i64,
    tag: String,
    chunk_size: u64,
    /// Machine whose manifest made the claim, used to address repairs.
    from: String,
}

impl SyncCtx {
    pub fn new(
        folder: PathBuf,
        config: Config,
        machine: Machine,
        idle_timeout: Duration,
    ) -> Result<Self> {
        State::prepare_dirs(&folder)?;
        let lock_path = State::lock_path(&folder);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("open {}", lock_path.display()))?;
        if lock.try_lock().is_err() {
            bail!(
                "another syncku instance is already running in {}",
                folder.display()
            );
        }
        let mut state = State::load(&folder)?;
        let signing = config.signing_key()?;
        let verifying = config.public_key()?;
        let rabta = Rabta::new(&config.relay_base(), &config.owner());
        if let Ok(health) = rabta.health() {
            info!("relay health: {}", health);
        }
        // Every event lives for one hour. The relay prices writes, not TTL
        // hours, so adapting the TTL to battery pressure bought nothing.
        let ttl = event::DEFAULT_TTL;
        // Chunk size follows the relay's per-blob limit, read once at startup.
        let mut chunk_size = DEFAULT_CHUNK_SIZE;
        match rabta.node() {
            Ok(node) => {
                let limits = rabta::parse_limits(&node);
                chunk_size = chunk_size_for(limits.blob_max);
                info!(
                    "relay blob limit {} B -> chunk size {} B",
                    limits.blob_max, chunk_size
                );
                let mode = node
                    .pointer("/peers/local_battery/mode")
                    .and_then(|v| v.as_str());
                if let Some(mode) = mode {
                    if mode != "readwrite" {
                        warn!("relay battery mode is {}; publishes may be limited", mode);
                    }
                }
                let remaining = node
                    .pointer("/peers/local_battery/remaining")
                    .and_then(|v| v.as_f64());
                let max = node
                    .pointer("/peers/local_battery/max")
                    .and_then(|v| v.as_f64());
                if let (Some(remaining), Some(max)) = (remaining, max) {
                    if max > 0.0 && remaining / max < 0.75 {
                        debug!("relay battery low: {}/{}", remaining, max);
                    }
                }
            }
            Err(e) => warn!(
                "relay node info unavailable, using {} byte chunks: {:#}",
                chunk_size, e
            ),
        }
        state.chunk_size = chunk_size as u64;
        let ignore = util::IgnoreRules::load(&folder)?;
        Ok(Self {
            folder,
            config,
            machine,
            state,
            rabta,
            signing,
            verifying,
            ttl,
            chunk_size,
            idle_timeout,
            last_activity: Instant::now(),
            ignore,
            force_deletes: false,
            seen_at_last: HashSet::new(),
            peer_manifests: HashMap::new(),
            manifest_assembler: manifest::Assembler::new(),
            manifest_dirty: false,
            last_manifest_at: None,
            last_manifest_root: String::new(),
            _lock: lock,
        })
    }

    pub fn run(&mut self) -> Result<()> {
        info!(
            "syncku in {} | tag {} | relay {}",
            self.folder.display(),
            self.machine.tag,
            self.config.relay_base()
        );
        let mut idle_cycles = 0u32;
        let trash_ttl = self.config.trash_ttl_secs()?;
        loop {
            let started = Instant::now();
            if let Err(e) = trash::prune(&self.folder, util::now_secs(), trash_ttl) {
                debug!("trash prune failed: {:#}", e);
            }
            if let Err(e) =
                prune_blob_partials(&self.folder, util::now_secs(), event::DEFAULT_TTL)
            {
                debug!("blob partial prune failed: {:#}", e);
            }
            let mut activity = false;
            match self.scan_and_publish() {
                Ok(changed) => activity |= changed,
                Err(e) => warn!("scan failed: {:#}", e),
            }
            match self.pull() {
                Ok(changed) => activity |= changed,
                Err(e) => warn!("pull failed: {:#}", e),
            }
            if let Err(e) = self.maybe_publish_manifest(activity) {
                warn!("manifest publish failed: {:#}", e);
            }
            if activity {
                idle_cycles = 0;
                self.last_activity = Instant::now();
            } else {
                idle_cycles += 1;
                if idle_cycles.is_multiple_of(60) {
                    info!(
                        "idle for {}s, waiting for changes",
                        self.last_activity.elapsed().as_secs()
                    );
                }
            }
            if let Err(e) = self.state.save(&self.folder) {
                warn!("state save failed: {:#}", e);
            }
            debug!("cycle finished in {:.2}s", started.elapsed().as_secs_f64());
            if self.last_activity.elapsed() >= self.idle_timeout {
                info!(
                    "idle for {}s, exiting",
                    self.last_activity.elapsed().as_secs()
                );
                break;
            }
            std::thread::sleep(Duration::from_secs(10));
        }
        Ok(())
    }

    /// Re-read the relay's blob limit after it refused a blob. The next scan
    /// re-chunks files whose chunks no longer fit.
    fn refresh_chunk_size(&mut self) {
        match self.rabta.node() {
            Ok(node) => {
                let blob_max = rabta::parse_limits(&node).blob_max;
                let new = chunk_size_for(blob_max);
                if new != self.chunk_size {
                    warn!(
                        "relay blob limit is {} B; chunk size {} -> {}",
                        blob_max, self.chunk_size, new
                    );
                    self.chunk_size = new;
                    self.state.chunk_size = new as u64;
                } else {
                    debug!("relay blob limit unchanged at {} B", blob_max);
                }
            }
            Err(e) => warn!("could not re-read relay limits: {:#}", e),
        }
    }

    fn local_path(&self, rel: &str) -> PathBuf {
        self.folder.join(util::decode_rel_path(rel))
    }

    fn is_ignored_rel(&self, rel: &str, is_dir: bool) -> bool {
        let path = util::decode_rel_path(rel);
        self.ignore.is_ignored(&path, is_dir)
    }

    fn scan_and_publish(&mut self) -> Result<bool> {
        self.ignore = util::IgnoreRules::load(&self.folder)?;
        debug!("scanning {}", self.folder.display());
        let mut published = false;
        let mut scan_complete = true;
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let folder = self.folder.clone();
        let ignore_rules = self.ignore.clone();
        // Paths we deliberately do not touch: nested syncku roots. Their
        // contents are owned by another instance and must not be deleted here.
        let nested_roots: RefCell<Vec<String>> = RefCell::new(Vec::new());

        let walker = WalkDir::new(&folder)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if let Ok(rel) = entry.path().strip_prefix(&folder) {
                    if ignore_rules.is_ignored(rel, entry.file_type().is_dir()) {
                        debug!("ignoring {}", rel.display());
                        return false;
                    }
                }
                if entry.file_type().is_dir() {
                    let name = entry.file_name().to_string_lossy();
                    if name == ".syncku" {
                        return false;
                    }
                    if entry.path().join(crate::config::CONFIG_NAME).exists() {
                        if let Ok(rel) = entry.path().strip_prefix(&folder) {
                            nested_roots.borrow_mut().push(util::encode_rel_path(rel));
                        }
                        debug!("skipping nested root {}", entry.path().display());
                        return false;
                    }
                }
                true
            });

        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    warn!("walk error: {}", e);
                    // Part of the tree could not be read, so files may be
                    // missing from seen_files only because we never got there.
                    scan_complete = false;
                    continue;
                }
            };
            let path = entry.path();
            let rel = match path.strip_prefix(&folder) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if util::is_skipped_rel(rel) {
                continue;
            }

            if entry.file_type().is_dir() {
                if entry.depth() == 0 {
                    continue;
                }
                let rel_str = util::encode_rel_path(rel);
                seen_dirs.insert(rel_str.clone());
                self.state.pending_dir_deletes.remove(&rel_str);
                if !self.state.dirs.contains(&rel_str) {
                    match self.publish_dir(&rel_str) {
                        Ok(true) => published = true,
                        Ok(false) => {}
                        Err(e) => warn!("publish dir {}: {:#}", rel.display(), e),
                    }
                }
                continue;
            }

            if !entry.file_type().is_file() {
                continue;
            }
            let rel_str = util::encode_rel_path(rel);
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) => {
                    // The entry exists but cannot be read right now. Treat it
                    // as seen so a transient error never turns into a delete.
                    warn!("metadata {}: {}", path.display(), e);
                    seen_files.insert(rel_str);
                    continue;
                }
            };
            let size = meta.len();
            let mtime = mtime_of(&meta);
            let mtime_ns = mtime_ns_of(&meta);
            seen_files.insert(rel_str.clone());
            if let Some(existing) = self.state.files.get(&rel_str) {
                // Re-chunk when the relay shrank and this file's chunks may no
                // longer fit in a blob.
                if existing.size == size
                    && existing.mtime_ns == mtime_ns
                    && existing.chunk_size <= self.chunk_size as u64
                {
                    continue;
                }
            }
            if !is_settled(util::now_secs(), mtime) {
                debug!("{} modified recently, waiting", rel.display());
                continue;
            }
            match self.publish_file(path, &rel_str, size, mtime, mtime_ns) {
                Ok(true) => published = true,
                Ok(false) => {}
                Err(e) => warn!("publish {}: {:#}", rel.display(), e),
            }
        }

        let nested_roots = nested_roots.into_inner();
        if !scan_complete {
            warn!("scan incomplete, skipping delete detection this cycle");
        }
        let missing_files: Vec<String> = if scan_complete {
            self.state
                .files
                .keys()
                .filter(|key| {
                    !seen_files.contains(*key)
                        && !under_prefix(key, &nested_roots)
                        && !self.is_ignored_rel(key, false)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let missing_dirs: Vec<String> = if scan_complete {
            self.state
                .dirs
                .iter()
                .filter(|key| {
                    !seen_dirs.contains(*key)
                        && !under_prefix(key, &nested_roots)
                        && !self.is_ignored_rel(key, true)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let deletes = missing_files.len() + missing_dirs.len();
        let tracked = self.state.files.len() + self.state.dirs.len();
        if deletes > 0 && !self.force_deletes && deletes_look_suspicious(deletes, tracked) {
            warn!(
                "refusing to delete {} of {} tracked paths in one scan; \
                 if this is intended, re-run with --force-deletes",
                deletes, tracked
            );
        } else {
            for rel in missing_files {
                match self.publish_delete(&rel) {
                    Ok(true) => published = true,
                    Ok(false) => {}
                    Err(e) => warn!("delete {}: {:#}", rel, e),
                }
            }

            for rel in missing_dirs {
                match self.publish_dir_delete(&rel) {
                    Ok(true) => published = true,
                    Ok(false) => {}
                    Err(e) => warn!("delete dir {}: {:#}", rel, e),
                }
            }
        }

        debug!(
            "scan: {} files, {} dirs seen",
            seen_files.len(),
            seen_dirs.len()
        );
        Ok(published)
    }

    fn publish_dir(&mut self, rel: &str) -> Result<bool> {
        let mtime = util::now_secs();
        let data = event::dir_data(&self.machine.tag, rel, mtime);
        let labels = event::dir_labels(&self.machine.tag, "m");
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![],
            self.ttl,
        )?;
        self.rabta.publish(&envelope)?;
        self.state.dirs.insert(rel.to_string());
        self.state.pending_dir_deletes.remove(rel);
        self.state.tombstones.remove(rel);
        info!("published dir {}", rel);
        Ok(true)
    }

    fn publish_dir_delete(&mut self, rel: &str) -> Result<bool> {
        let mtime = util::now_secs();
        let data = event::dir_delete_data(&self.machine.tag, rel, mtime);
        let labels = event::dir_labels(&self.machine.tag, "x");
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![],
            self.ttl,
        )?;
        self.rabta.publish(&envelope)?;
        self.state.dirs.remove(rel);
        self.state.pending_dir_deletes.remove(rel);
        self.state.tombstones.insert(
            rel.to_string(),
            Tombstone {
                mtime,
                tag: self.machine.tag.clone(),
            },
        );
        info!("published dir delete {}", rel);
        Ok(true)
    }

    fn publish_delete(&mut self, rel: &str) -> Result<bool> {
        let mtime = util::now_secs();
        let data = event::delete_data(&self.machine.tag, rel, mtime);
        let labels = event::delete_labels(&self.machine.tag);
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![],
            self.ttl,
        )?;
        self.rabta.publish(&envelope)?;
        self.state.files.remove(rel);
        self.state.pending.remove(rel);
        self.state.tombstones.insert(
            rel.to_string(),
            Tombstone {
                mtime,
                tag: self.machine.tag.clone(),
            },
        );
        info!("published delete {}", rel);
        Ok(true)
    }

    fn publish_repair(
        &mut self,
        path: &str,
        file_hash: &str,
        missing: &[u32],
        target: Option<&str>,
        chunk_size: u32,
    ) -> Result<()> {
        let data = event::repair_data(
            &self.machine.tag,
            path,
            file_hash,
            missing,
            target,
            chunk_size,
        );
        let labels = event::repair_labels(&self.machine.tag, file_hash);
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![],
            DATA_TTL,
        )?;
        self.rabta.publish(&envelope)?;
        info!("requested repair for {} ({} chunks)", path, missing.len());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_file(
        &mut self,
        path: &Path,
        rel: &str,
        size: u64,
        mtime: i64,
        mtime_ns: i64,
    ) -> Result<bool> {
        let total = if size == 0 {
            0
        } else {
            size.div_ceil(self.chunk_size as u64) as u32
        };

        let (file_hash, hashed_size, hashed_chunks) = hash_file(path, self.chunk_size)?;
        if hashed_size != size || hashed_chunks != total {
            debug!("{} changed while hashing, will retry", rel);
            return Ok(false);
        }
        let fh_hex = hex::encode(file_hash);

        if let Some(existing) = self.state.files.get(rel) {
            if existing.hash == fh_hex
                && existing.size == size
                && existing.mtime == mtime
                && existing.mtime_ns == mtime_ns
            {
                return Ok(false);
            }
        }
        let ttl = self.ttl;

        let after = fs::metadata(path)?;
        if after.len() != size
            || mtime_of(&after) != mtime
            || mtime_ns_of(&after) != mtime_ns
        {
            debug!("{} changed during upload, skipping file event", rel);
            return Ok(false);
        }

        let data = event::file_data(
            &self.machine.tag,
            rel,
            &fh_hex,
            size,
            mtime,
            total,
            self.chunk_size as u32,
        );
        let labels = event::file_labels(&self.machine.tag, &fh_hex);
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![],
            ttl,
        )?;
        self.rabta.publish(&envelope)?;

        self.state.files.insert(
            rel.to_string(),
            FileState {
                size,
                mtime,
                mtime_ns,
                hash: fh_hex,
                tag: self.machine.tag.clone(),
                chunk_size: self.chunk_size as u64,
            },
        );
        self.state.tombstones.remove(rel);
        self.state.pending_file_deletes.remove(rel);
        if let Some(pending) = self.state.pending.remove(rel) {
            let partial =
                State::partial_dir(&self.folder).join(format!("{}.part", pending.hash));
            let _ = fs::remove_file(partial);
        }
        info!("published {} ({} bytes, {} chunks)", rel, size, total);
        Ok(true)
    }

    /// Encrypt one chunk and publish it as a chunk event. Used when serving
    /// a peer's request.
    #[allow(clippy::too_many_arguments)]
    fn publish_chunk(
        &mut self,
        rel: &str,
        fh_hex: &str,
        size: u64,
        mtime: i64,
        index: u32,
        total: u32,
        plaintext: &[u8],
        ttl: i64,
        chunk_size: u32,
    ) -> Result<()> {
        let chunk_hash = hex::encode(crypto::sha256(plaintext));
        let encrypted = crypto::encrypt_chunk(
            &self.signing.to_bytes(),
            plaintext,
            chunk_hash.as_bytes(),
        )?;
        let body =
            crypto::wrap_container(&encrypted.salt, &encrypted.nonce, &encrypted.ciphertext);
        // Deterministic encryption means a re-serve has the same hash, so an
        // existing blob only needs its announcement refreshed.
        let blob_hash = hex::encode(crypto::sha256(&body));
        if self.rabta.blob_exists(&blob_hash) {
            debug!("blob {} already on relay, re-announcing", blob_hash);
        } else if let Err(e) = self.rabta.put_blob(&body) {
            // The relay shrank since startup: re-read its limit so the next
            // scan re-chunks what no longer fits.
            if e.downcast_ref::<rabta::BlobTooLarge>().is_some() {
                self.refresh_chunk_size();
            }
            return Err(e);
        }
        let data = event::chunk_data(
            &self.machine.tag,
            rel,
            fh_hex,
            size,
            mtime,
            index,
            total,
            &chunk_hash,
            chunk_size,
            plaintext.len() as u32,
        );
        let labels = event::chunk_labels(&self.machine.tag, &chunk_hash, fh_hex);
        let envelope = event::make_envelope(
            &self.signing,
            &self.config.owner(),
            data,
            labels,
            vec![blob_hash],
            ttl,
        )?;
        self.rabta.publish(&envelope)
    }

    /// Serve a peer's request: publish only the chunks it is missing.
    #[allow(clippy::too_many_arguments)]
    fn serve_chunks(
        &mut self,
        rel: &str,
        path: &Path,
        fh_hex: &str,
        size: u64,
        mtime: i64,
        requested: &[u32],
        chunk_size: usize,
    ) -> Result<()> {
        let total = if size == 0 {
            0
        } else {
            size.div_ceil(chunk_size as u64) as u32
        };
        let wanted = wanted_chunks(requested, total);
        if wanted.is_empty() {
            return Ok(());
        }
        let ttl = DATA_TTL;
        let mut file = File::open(path)?;
        let mut buf = vec![0u8; chunk_size];
        let mut served = 0u32;
        for index in wanted {
            file.seek(SeekFrom::Start(index as u64 * chunk_size as u64))?;
            let n = read_chunk(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            self.publish_chunk(
                rel,
                fh_hex,
                size,
                mtime,
                index,
                total,
                &buf[..n],
                ttl,
                chunk_size as u32,
            )?;
            served += 1;
        }
        info!("served {} chunk(s) of {} for peer", served, rel);
        Ok(())
    }

    fn pull(&mut self) -> Result<bool> {
        self.ignore = util::IgnoreRules::load(&self.folder)?;
        let previous_last = self.state.last_created_at;
        let since = previous_last.saturating_sub(1);
        let mut max_created = previous_last;
        let mut boundary_ids: HashSet<String> = std::mem::take(&mut self.seen_at_last);
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages = 0u32;
        let mut reconciled = false;

        loop {
            pages += 1;
            if pages > MAX_PAGES {
                bail!("event pagination did not terminate");
            }
            let (mut events, next) = self.rabta.list_page(
                since,
                PULL_PAGE,
                Some("meta"),
                cursor.as_deref(),
            )?;
            // Newest first, matching the relay's own ordering. This lets old
            // versions be skipped instead of downloaded before the new one.
            events.sort_by(|a, b| {
                let ac = event::event_created_at(a);
                let bc = event::event_created_at(b);
                bc.cmp(&ac).then_with(|| {
                    b.get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .cmp(a.get("id").and_then(|v| v.as_str()).unwrap_or(""))
                })
            });

            for envelope in events {
                let created = event::event_created_at(&envelope);
                let id = envelope
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // The boundary second is listed again on the next pull; skip
                // the events already handled there.
                if created == previous_last && self.seen_at_last.contains(&id) {
                    continue;
                }
                if created > max_created {
                    max_created = created;
                    boundary_ids.clear();
                }
                if created == max_created && !id.is_empty() {
                    boundary_ids.insert(id);
                }
                if let Err(e) = event::verify_envelope(&envelope, &self.verifying) {
                    warn!("ignoring invalid event: {:#}", e);
                    continue;
                }
                let data = match event::event_data(&envelope, &self.signing) {
                    Ok(data) => data,
                    Err(e) => {
                        debug!("skipping unreadable event: {:#}", e);
                        continue;
                    }
                };
                let Some(kind) = data.get("k").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(tag) = data.get("t").and_then(|v| v.as_str()) else {
                    continue;
                };
                if tag == self.machine.tag {
                    continue;
                }
                let result = match kind {
                    "f" => self.process_file_event(&data, tag),
                    "d" => self.process_delete_event(&data, tag),
                    "r" => self.process_repair_event(&data, tag),
                    "m" => self.process_dir_event(&data, tag),
                    "x" => self.process_dir_delete_event(&data, tag),
                    "s" => self.process_manifest_event(&data, tag),
                    _ => Ok(()),
                };
                if let Err(e) = result {
                    warn!("process {} event: {:#}", kind, e);
                }
            }

            match next {
                Some(c) => {
                    if !seen_cursors.insert(c.clone()) {
                        bail!("event pagination loop detected");
                    }
                    cursor = Some(c);
                }
                None => break,
            }
        }

        debug!("pull: {} page(s) of events", pages);
        self.seen_at_last = boundary_ids;
        self.state.last_created_at = max_created;
        if self.manifest_dirty {
            self.manifest_dirty = false;
            match self.reconcile() {
                Ok(changed) => reconciled = changed,
                Err(e) => warn!("reconcile failed: {:#}", e),
            }
        }
        let retried = self.retry_pending()?;
        let dirs = self.retry_pending_dirs();
        let deletes = self.retry_pending_deletes()?;
        Ok(max_created > previous_last || retried || dirs || deletes || reconciled)
    }

    fn retry_pending(&mut self) -> Result<bool> {
        let mut pending: Vec<(String, PendingFile)> = self
            .state
            .pending
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        pending.shuffle(&mut rand::thread_rng());
        let mut changed = false;
        for (path, p) in pending {
            if self.is_ignored_rel(&path, false) || self.pending_is_stale(&path, &p) {
                self.state.pending.remove(&path);
                let partial =
                    State::partial_dir(&self.folder).join(format!("{}.part", p.hash));
                let _ = fs::remove_file(partial);
                continue;
            }
            let chunk_size = effective_chunk_size(p.chunk_size) as usize;
            let now = util::now_secs();
            let interval = if p.have.is_empty() {
                repair_interval(p.repair_attempts)
            } else {
                REPAIR_ACTIVE
            };
            if now - p.last_repair_at >= interval {
                let have: HashSet<u32> = p.have.iter().copied().collect();
                let missing: Vec<u32> =
                    (0..p.total).filter(|index| !have.contains(index)).collect();
                if !missing.is_empty() {
                    if let Err(e) = self.publish_repair(
                        &path,
                        &p.hash,
                        &missing,
                        p.target.as_deref(),
                        chunk_size as u32,
                    ) {
                        warn!("repair request failed: {:#}", e);
                    } else if let Some(entry) = self.state.pending.get_mut(&path) {
                        entry.last_repair_at = now;
                        entry.repair_attempts = entry.repair_attempts.saturating_add(1);
                    }
                }
            }
            match self.download_file(
                &path, &p.hash, p.size, p.mtime, p.total, &p.have, &p.tag, chunk_size,
            ) {
                Ok(true) => changed = true,
                Ok(false) => {}
                Err(e) => warn!("retry {}: {:#}", path, e),
            }
            if let Some(entry) = self.state.pending.get_mut(&path) {
                // Address only the first repair; later ones broadcast in case
                // the target machine went offline.
                entry.target = None;
            }
        }
        Ok(changed)
    }

    fn retry_pending_dirs(&mut self) -> bool {
        let paths: Vec<String> = self.state.pending_dir_deletes.iter().cloned().collect();
        let mut changed = false;
        for path in paths {
            let local = self.local_path(&path);
            if !local.exists() {
                self.state.pending_dir_deletes.remove(&path);
                changed = true;
                continue;
            }
            if !local.is_dir() {
                self.state.pending_dir_deletes.remove(&path);
                continue;
            }
            if fs::remove_dir(&local).is_ok() {
                info!("removed dir {}", path);
                self.state.dirs.remove(&path);
                self.state.pending_dir_deletes.remove(&path);
                changed = true;
            }
        }
        changed
    }

    fn pending_is_stale(&self, path: &str, p: &PendingFile) -> bool {
        // The chunk count must match the chunk size this download was made
        // with, or the offsets in the partial file cannot be trusted.
        if p.total != p.size.div_ceil(effective_chunk_size(p.chunk_size)) as u32 {
            return true;
        }
        if let Some(tombstone) = self.state.tombstones.get(path) {
            let same_machine = tombstone.tag == p.tag;
            if !same_machine
                && !version_newer(p.mtime, &p.tag, tombstone.mtime, &tombstone.tag)
            {
                return true;
            }
        }
        let local = self.local_path(path);
        if let Ok(meta) = fs::metadata(&local) {
            if meta.is_file() {
                let local_mtime = mtime_of(&meta);
                if local_mtime > p.mtime {
                    return true;
                }
                if local_mtime == p.mtime && self.machine.tag.as_str() > p.tag.as_str() {
                    return true;
                }
            }
        }
        false
    }

    fn process_file_event(&mut self, data: &Value, tag: &str) -> Result<()> {
        let path = data
            .get("p")
            .and_then(|v| v.as_str())
            .context("file event missing path")?;
        if !safe_event_path(path) {
            bail!("unsafe path in file event: {}", path);
        }
        if self.is_ignored_rel(path, false) {
            return Ok(());
        }
        let file_hash = data
            .get("fh")
            .and_then(|v| v.as_str())
            .context("file event missing hash")?;
        let size = data
            .get("fs")
            .and_then(|v| v.as_u64())
            .context("file event missing size")?;
        let mtime = data
            .get("m")
            .and_then(|v| v.as_i64())
            .context("file event missing mtime")?;
        let total = data
            .get("n")
            .and_then(|v| v.as_u64())
            .context("file event missing chunk count")? as u32;
        // Old events were chunked at the fixed 64 KB.
        let chunk_size =
            effective_chunk_size(data.get("cs").and_then(|v| v.as_u64()).unwrap_or(0)) as usize;

        let expected = if size == 0 {
            0
        } else {
            size.div_ceil(chunk_size as u64) as u32
        };
        if total != expected {
            bail!("file event has inconsistent chunk count");
        }

        if let Some(tombstone) = self.state.tombstones.get(path) {
            let same_machine = tombstone.tag == tag;
            if !same_machine && !version_newer(mtime, tag, tombstone.mtime, &tombstone.tag)
            {
                return Ok(());
            }
        }

        let local_path = self.local_path(path);
        if local_path.exists() {
            if local_path.is_dir() {
                // A directory lost the path to a file; only replace it when
                // it is empty. Otherwise retry after its files are deleted.
                if fs::remove_dir(&local_path).is_err() {
                    self.state.pending.insert(
                        path.to_string(),
                        PendingFile {
                            hash: file_hash.to_string(),
                            size,
                            mtime,
                            total,
                            have: vec![],
                            tag: tag.to_string(),
                            last_repair_at: 0,
                            target: None,
                            chunk_size: chunk_size as u64,
                            last_seen_at: 0,
                            repair_attempts: 0,
                        },
                    );
                    return Ok(());
                }
            } else {
                let meta = fs::metadata(&local_path)?;
                let local_mtime = mtime_of(&meta);
                if local_mtime > mtime {
                    return Ok(());
                }
                if local_mtime == mtime && self.machine.tag.as_str() > tag {
                    return Ok(());
                }
                if let Some(existing) = self.state.files.get(path) {
                    if existing.hash == file_hash && existing.mtime == mtime {
                        return Ok(());
                    }
                }
            }
        }

        info!(
            "pulling {} ({} bytes, {} chunks) from {}",
            path, size, total, tag
        );

        if total == 0 {
            util::ensure_parent(&local_path)?;
            if local_path.is_file()
                && !self.preserve_local_conflict(path, &local_path, file_hash, chunk_size)?
            {
                trash::trash_file(&self.folder, path, &local_path)?;
            }
            fs::write(&local_path, b"")?;
            set_mtime(&local_path, mtime)?;
            let meta = fs::metadata(&local_path)?;
            self.state.files.insert(
                path.to_string(),
                FileState {
                    size: 0,
                    mtime,
                    mtime_ns: mtime_ns_of(&meta),
                    hash: file_hash.to_string(),
                    tag: tag.to_string(),
                    chunk_size: chunk_size as u64,
                },
            );
            self.state.tombstones.remove(path);
            self.state.pending.remove(path);
            self.state.pending_file_deletes.remove(path);
            return Ok(());
        }

        match self.download_file(path, file_hash, size, mtime, total, &[], tag, chunk_size) {
            Ok(_) => Ok(()),
            Err(e) => {
                warn!("download {} failed: {:#}", path, e);
                self.state.pending.insert(
                    path.to_string(),
                    PendingFile {
                        hash: file_hash.to_string(),
                        size,
                        mtime,
                        total,
                        have: vec![],
                        tag: tag.to_string(),
                        last_repair_at: 0,
                        target: None,
                        chunk_size: chunk_size as u64,
                        last_seen_at: 0,
                        repair_attempts: 0,
                    },
                );
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn download_file(
        &mut self,
        path: &str,
        file_hash: &str,
        size: u64,
        mtime: i64,
        total: u32,
        have: &[u32],
        tag: &str,
        chunk_size: usize,
    ) -> Result<bool> {
        if !safe_event_path(path) {
            bail!("unsafe path in pending download: {}", path);
        }
        let was_pending = self.state.pending.contains_key(path);
        let target = self
            .state
            .pending
            .get(path)
            .and_then(|entry| entry.target.clone());
        // Only look at announcements newer than the last ones handled.
        let mut since = self
            .state
            .pending
            .get(path)
            .map(|entry| entry.last_seen_at)
            .unwrap_or(0);
        let old_attempts = self
            .state
            .pending
            .get(path)
            .map(|entry| entry.repair_attempts)
            .unwrap_or(0);
        let partial_path =
            State::partial_dir(&self.folder).join(format!("{}.part", file_hash));
        util::ensure_parent(&partial_path)?;
        // `have` only describes the partial if it is still on disk.
        let resuming = partial_path.exists();
        let mut partial = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&partial_path)?;
        partial.set_len(size)?;

        let mut received = vec![false; total as usize];
        let mut received_count = 0u32;
        if resuming {
            for &index in have {
                if let Some(slot) = received.get_mut(index as usize) {
                    if !*slot {
                        *slot = true;
                        received_count += 1;
                    }
                }
            }
        }
        let entry_received = received_count;
        let bar = transfer_bar("downloading", path, size);
        if resuming {
            bar.set_position(
                have.iter()
                    .map(|&index| chunk_len(size, index, chunk_size))
                    .sum(),
            );
        }

        let label = format!("file:{}", file_hash);
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages = 0u32;
        // The peer uploads chunks one at a time, so keep watching for new
        // announcements instead of giving up after one listing. Stop once
        // nothing new has arrived for DOWNLOAD_IDLE.
        let mut last_progress = Instant::now();

        loop {
            pages += 1;
            if pages > MAX_PAGES {
                bail!("chunk pagination did not terminate");
            }
            let before = received_count;
            let mut poll_seen = since;
            let (events, next) =
                self.rabta
                    .list_page(since, CHUNK_PAGE, Some(&label), cursor.as_deref())?;

            for envelope in events {
                let created = event::event_created_at(&envelope);
                if created > poll_seen {
                    poll_seen = created;
                }
                if let Err(e) = event::verify_envelope(&envelope, &self.verifying) {
                    debug!("skipping invalid chunk event: {:#}", e);
                    continue;
                }
                let data = match event::event_data(&envelope, &self.signing) {
                    Ok(data) => data,
                    Err(e) => {
                        debug!("skipping unreadable chunk event: {:#}", e);
                        continue;
                    }
                };
                if data.get("k").and_then(|v| v.as_str()) != Some("c") {
                    continue;
                }
                if data.get("fh").and_then(|v| v.as_str()) != Some(file_hash) {
                    continue;
                }
                let index = match data.get("i").and_then(|v| v.as_u64()) {
                    Some(i) if (i as u32) < total => i as u32,
                    _ => continue,
                };
                if received[index as usize] {
                    continue;
                }
                let chunk_hash = match data.get("h").and_then(|v| v.as_str()) {
                    Some(h) => h,
                    None => continue,
                };
                let plaintext_len = match data.get("z").and_then(|v| v.as_u64()) {
                    Some(z) => z as usize,
                    None => continue,
                };
                let blob_hash = match envelope
                    .get("blobs")
                    .and_then(|v| v.as_array())
                    .and_then(|items| items.first())
                    .and_then(|v| v.as_str())
                {
                    Some(h) => h,
                    None => continue,
                };
                // Keep the bytes on disk so an interrupted download resumes
                // with a Range request instead of starting over.
                let blob_path =
                    State::partial_dir(&self.folder).join(format!("{}.blob", blob_hash));
                match self.rabta.get_blob_to(blob_hash, &blob_path) {
                    Ok(()) => {}
                    Err(e) if e.downcast_ref::<rabta::BlobGone>().is_some() => {
                        // The relay forgot it. Keep the partial bytes (the
                        // same chunk encrypts to the same blob) and ask again
                        // next cycle instead of waiting out the backoff.
                        if let Some(entry) = self.state.pending.get_mut(path) {
                            entry.last_repair_at = 0;
                            entry.repair_attempts = 0;
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                let body = fs::read(&blob_path)?;
                let _ = fs::remove_file(&blob_path);
                let (salt, nonce, ciphertext) =
                    match crypto::unwrap_container(&body, plaintext_len) {
                        Ok(parts) => parts,
                        Err(e) => {
                            debug!("bad blob for {}:{}: {:#}", file_hash, index, e);
                            continue;
                        }
                    };
                let plaintext = match crypto::decrypt_chunk(
                    &self.signing.to_bytes(),
                    &salt,
                    &nonce,
                    chunk_hash.as_bytes(),
                    &ciphertext,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        debug!(
                            "chunk decrypt failed for {}:{}: {:#}",
                            file_hash, index, e
                        );
                        continue;
                    }
                };
                if crypto::sha256_hex(&plaintext) != chunk_hash {
                    warn!("chunk hash mismatch for {}:{}", file_hash, index);
                    continue;
                }
                partial.seek(SeekFrom::Start(index as u64 * chunk_size as u64))?;
                partial.write_all(&plaintext)?;
                received[index as usize] = true;
                received_count += 1;
                bar.set_position(bar.position() + plaintext.len() as u64);
            }

            if received_count == total {
                break;
            }

            if let Some(c) = next {
                if !seen_cursors.insert(c.clone()) {
                    bail!("chunk pagination loop detected");
                }
                cursor = Some(c);
                continue;
            }

            since = poll_seen;
            if let Some(entry) = self.state.pending.get_mut(path) {
                entry.last_seen_at = since;
            }
            cursor = None;
            seen_cursors.clear();
            if received_count > before {
                last_progress = Instant::now();
                continue;
            }
            // Nothing received yet: don't hold the cycle waiting for a peer
            // that may be offline. Once a transfer is under way, keep watching
            // for the next chunk it uploads.
            if received_count == 0 || last_progress.elapsed() >= DOWNLOAD_IDLE {
                break;
            }
            std::thread::sleep(Duration::from_secs(5));
        }

        partial.flush()?;
        partial.sync_all()?;
        drop(partial);
        bar.finish_and_clear();
        debug!(
            "{}: {} of {} chunks from relay across {} page(s)",
            path, received_count, total, pages
        );

        if received_count < total {
            let missing: Vec<u32> = received
                .iter()
                .enumerate()
                .filter(|(_, got)| !**got)
                .map(|(index, _)| index as u32)
                .collect();
            warn!(
                "{}: missing {} of {} chunks on relay, will retry",
                path,
                missing.len(),
                total
            );
            if !was_pending {
                if let Err(e) = self.publish_repair(
                    path,
                    file_hash,
                    &missing,
                    target.as_deref(),
                    chunk_size as u32,
                ) {
                    warn!("repair request failed: {:#}", e);
                }
            }
            let have: Vec<u32> = received
                .iter()
                .enumerate()
                .filter(|(_, got)| **got)
                .map(|(index, _)| index as u32)
                .collect();
            let last_repair_at = if was_pending {
                self.state
                    .pending
                    .get(path)
                    .map(|entry| entry.last_repair_at)
                    .unwrap_or(0)
            } else {
                util::now_secs()
            };
            // New chunks arrived: ask again soon if the rest is still missing.
            let repair_attempts = if received_count > entry_received {
                0
            } else {
                old_attempts
            };
            self.state.pending.insert(
                path.to_string(),
                PendingFile {
                    hash: file_hash.to_string(),
                    size,
                    mtime,
                    total,
                    have,
                    tag: tag.to_string(),
                    last_repair_at,
                    target: None,
                    chunk_size: chunk_size as u64,
                    last_seen_at: since,
                    repair_attempts,
                },
            );
            return Ok(false);
        }

        if let Err(e) = verify_file_hash(&partial_path, file_hash, total, chunk_size) {
            let _ = fs::remove_file(&partial_path);
            if let Some(entry) = self.state.pending.get_mut(path) {
                // The partial is gone: never trust the old chunk list again.
                entry.have.clear();
                entry.last_repair_at = 0;
            }
            return Err(e);
        }

        set_mtime(&partial_path, mtime)?;
        let final_path = self.local_path(path);
        util::ensure_parent(&final_path)?;
        if final_path.exists() {
            if final_path.is_dir() {
                fs::remove_dir(&final_path)
                    .with_context(|| format!("replace directory {}", final_path.display()))?;
            } else if !self.preserve_local_conflict(path, &final_path, file_hash, chunk_size)? {
                trash::trash_file(&self.folder, path, &final_path)?;
            }
        }
        fs::rename(&partial_path, &final_path)?;
        let meta = fs::metadata(&final_path)?;
        self.state.files.insert(
            path.to_string(),
            FileState {
                size,
                mtime,
                mtime_ns: mtime_ns_of(&meta),
                hash: file_hash.to_string(),
                tag: tag.to_string(),
                chunk_size: chunk_size as u64,
            },
        );
        self.state.tombstones.remove(path);
        self.state.pending.remove(path);
        self.state.pending_file_deletes.remove(path);
        info!("pulled {} ({} bytes)", path, size);
        Ok(true)
    }

    /// Before a pulled version replaces a local file, keep the local copy if
    /// it changed since the last sync and its content differs from the
    /// incoming version. Returns true when a conflict copy was made.
    fn preserve_local_conflict(
        &self,
        path: &str,
        local: &Path,
        incoming_hash: &str,
        chunk_size: usize,
    ) -> Result<bool> {
        let meta = fs::metadata(local)?;
        let existing = self.state.files.get(path);
        if let Some(existing) = existing {
            if existing.size == meta.len() && existing.mtime_ns == mtime_ns_of(&meta) {
                return Ok(false);
            }
        }
        let (hash, _, _) = hash_file(local, chunk_size)?;
        let local_hash = hex::encode(hash);
        if local_hash == incoming_hash {
            return Ok(false);
        }
        if let Some(existing) = existing {
            if existing.hash == local_hash {
                // Only the mtime changed; the content is what we synced.
                return Ok(false);
            }
        }
        let conflict = unique_conflict_path(local, &self.machine.tag);
        fs::rename(local, &conflict)
            .with_context(|| format!("keep conflict copy {}", conflict.display()))?;
        warn!(
            "{} changed locally; kept a copy as {}",
            path,
            conflict.display()
        );
        Ok(true)
    }

    fn process_delete_event(&mut self, data: &Value, tag: &str) -> Result<()> {
        let path = data
            .get("p")
            .and_then(|v| v.as_str())
            .context("delete event missing path")?;
        if !safe_event_path(path) {
            bail!("unsafe path in delete event: {}", path);
        }
        if self.is_ignored_rel(path, false) {
            return Ok(());
        }
        let mtime = data
            .get("m")
            .and_then(|v| v.as_i64())
            .context("delete event missing mtime")?;

        if let Some(tombstone) = self.state.tombstones.get(path) {
            if !version_newer(mtime, tag, tombstone.mtime, &tombstone.tag) {
                return Ok(());
            }
        }

        let local_path = self.local_path(path);
        let mut local_meta = None;
        if local_path.exists() && local_path.is_file() {
            let meta = fs::metadata(&local_path)?;
            let local_mtime = mtime_of(&meta);
            if local_mtime > mtime {
                return Ok(());
            }
            if local_mtime == mtime && self.machine.tag.as_str() > tag {
                return Ok(());
            }
            local_meta = Some((meta.len(), mtime_ns_of(&meta)));
        }

        // Record the tombstone before touching the file: even if the file
        // cannot be removed now, the event is not lost and old copies stay
        // blocked until the delete succeeds.
        self.state.tombstones.insert(
            path.to_string(),
            Tombstone {
                mtime,
                tag: tag.to_string(),
            },
        );

        if let Some((size, mtime_ns)) = local_meta {
            match self.remove_local(path, &local_path) {
                Ok(()) => {
                    info!("deleted {}", path);
                    self.state.files.remove(path);
                    self.state.pending.remove(path);
                    self.state.pending_file_deletes.remove(path);
                }
                Err(e) => {
                    warn!("delete {} failed, will retry: {:#}", path, e);
                    self.state
                        .pending_file_deletes
                        .insert(path.to_string(), PendingDelete { size, mtime_ns });
                }
            }
        } else {
            if let Some(existing) = self.state.files.remove(path) {
                let partial =
                    State::partial_dir(&self.folder).join(format!("{}.part", existing.hash));
                let _ = fs::remove_file(partial);
            }
            self.state.pending.remove(path);
            self.state.pending_file_deletes.remove(path);
        }
        Ok(())
    }

    /// Move a local file to the trash, then remove it. A missing file is fine.
    fn remove_local(&self, path: &str, local: &Path) -> std::io::Result<()> {
        if let Err(e) = trash::trash_file(&self.folder, path, local) {
            warn!("could not trash {}: {:#}; deleting", path, e);
        }
        match fs::remove_file(local) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn retry_pending_deletes(&mut self) -> Result<bool> {
        let pending: Vec<(String, PendingDelete)> = self
            .state
            .pending_file_deletes
            .iter()
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        let mut changed = false;
        for (path, pending) in pending {
            if !self.state.tombstones.contains_key(&path) {
                // A newer version was published or pulled in the meantime.
                self.state.pending_file_deletes.remove(&path);
                continue;
            }
            let local = self.local_path(&path);
            if !local.exists() {
                self.state.files.remove(&path);
                self.state.pending_file_deletes.remove(&path);
                changed = true;
                continue;
            }
            let meta = match fs::metadata(&local) {
                Ok(meta) => meta,
                Err(e) => {
                    warn!("metadata {}: {}", local.display(), e);
                    continue;
                }
            };
            if !pending_delete_matches(&meta, &pending) {
                // The file changed since the delete event; a later scan wins.
                debug!("{} changed since delete, dropping pending delete", path);
                self.state.pending_file_deletes.remove(&path);
                continue;
            }
            match self.remove_local(&path, &local) {
                Ok(()) => {
                    info!("deleted {}", path);
                    self.state.files.remove(&path);
                    self.state.pending_file_deletes.remove(&path);
                    changed = true;
                }
                Err(e) => warn!("delete {} failed, will retry: {:#}", path, e),
            }
        }
        Ok(changed)
    }

    fn process_manifest_event(&mut self, data: &Value, tag: &str) -> Result<()> {
        let Some(page) = manifest::parse_page(data)? else {
            return Ok(());
        };
        let Some(complete) = self.manifest_assembler.insert(
            tag,
            page,
            util::now_secs(),
            event::DEFAULT_TTL,
        ) else {
            return Ok(());
        };
        // A peer that stopped heartbeating ages out of the set.
        let cutoff = util::now_secs() - event::DEFAULT_TTL;
        self.peer_manifests.retain(|_, peer| peer.gen >= cutoff);
        if let Some(existing) = self.peer_manifests.get(tag) {
            if existing.root == complete.root || existing.gen > complete.gen {
                return Ok(());
            }
        }
        info!(
            "received manifest from {} ({} entries)",
            tag,
            complete.entries.len()
        );
        self.peer_manifests.insert(
            tag.to_string(),
            PeerManifest {
                gen: complete.gen,
                root: complete.root,
                entries: complete.entries,
            },
        );
        self.manifest_dirty = true;
        Ok(())
    }

    /// Merge every peer manifest with the local state and queue what the
    /// winning versions say we are missing. Returns true when something moved.
    fn reconcile(&mut self) -> Result<bool> {
        let mut claims: HashMap<String, Claim> = HashMap::new();
        for (tag, peer) in &self.peer_manifests {
            for entry in &peer.entries {
                let claim = Claim {
                    kind: entry.kind,
                    hash: entry.hash.clone(),
                    size: entry.size,
                    mtime: entry.mtime,
                    tag: entry.tag.clone(),
                    chunk_size: entry.chunk_size,
                    from: tag.clone(),
                };
                match claims.get(&entry.path) {
                    Some(best) if !claim_better(&claim, best) => {}
                    _ => {
                        claims.insert(entry.path.clone(), claim);
                    }
                }
            }
        }
        let mut paths: Vec<String> = claims.keys().cloned().collect();
        paths.shuffle(&mut rand::thread_rng());
        let mut changed = false;
        for path in paths {
            let Some(claim) = claims.get(&path).cloned() else {
                continue;
            };
            if self.is_ignored_rel(&path, false) || !self.claim_beats_local(&path, &claim) {
                continue;
            }
            match claim.kind {
                manifest::Kind::Tombstone => {
                    changed |=
                        self.apply_manifest_tombstone(&path, claim.mtime, &claim.tag)?;
                }
                manifest::Kind::File => {
                    if self
                        .state
                        .pending
                        .get(&path)
                        .map(|entry| entry.hash == claim.hash)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let chunk_size = effective_chunk_size(claim.chunk_size);
                    let total = if claim.size == 0 {
                        0
                    } else {
                        claim.size.div_ceil(chunk_size) as u32
                    };
                    self.state.pending.insert(
                        path,
                        PendingFile {
                            hash: claim.hash,
                            size: claim.size,
                            mtime: claim.mtime,
                            total,
                            have: vec![],
                            tag: claim.tag,
                            last_repair_at: 0,
                            target: Some(claim.from),
                            chunk_size,
                            last_seen_at: 0,
                            repair_attempts: 0,
                        },
                    );
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    /// Whether a manifest claim is newer than everything the local state
    /// knows about the path.
    fn claim_beats_local(&self, path: &str, claim: &Claim) -> bool {
        let mut local_mtime = -1;
        let mut local_tag = String::new();
        let mut local_hash = String::new();
        let mut local_tombstone = false;
        if let Some(file) = self.state.files.get(path) {
            local_mtime = file.mtime;
            local_tag = if file.tag.is_empty() {
                self.machine.tag.clone()
            } else {
                file.tag.clone()
            };
            local_hash = file.hash.clone();
        }
        if let Some(tomb) = self.state.tombstones.get(path) {
            if tomb.mtime > local_mtime || (tomb.mtime == local_mtime && tomb.tag > local_tag) {
                local_mtime = tomb.mtime;
                local_tag = tomb.tag.clone();
                local_tombstone = true;
            } else if tomb.mtime == local_mtime && tomb.tag == local_tag {
                local_tombstone = true;
            }
        }
        if claim.mtime != local_mtime {
            return claim.mtime > local_mtime;
        }
        if claim.tag != local_tag {
            return claim.tag > local_tag;
        }
        match (claim.kind, local_tombstone) {
            (manifest::Kind::Tombstone, false) => true,
            (manifest::Kind::File, true) => false,
            (manifest::Kind::File, false) => claim.hash < local_hash,
            _ => false,
        }
    }

    fn apply_manifest_tombstone(&mut self, path: &str, mtime: i64, tag: &str) -> Result<bool> {
        let local = self.local_path(path);
        if local.is_dir() {
            // Directories stay driven by their own events; remember the
            // delete so a stale dir event cannot win later.
            let newer = self
                .state
                .tombstones
                .get(path)
                .map(|tomb| version_newer(mtime, tag, tomb.mtime, &tomb.tag))
                .unwrap_or(true);
            if newer {
                self.state.tombstones.insert(
                    path.to_string(),
                    Tombstone {
                        mtime,
                        tag: tag.to_string(),
                    },
                );
            }
            return Ok(false);
        }
        let data = event::delete_data(tag, path, mtime);
        self.process_delete_event(&data, tag)?;
        Ok(true)
    }

    /// Publish the state manifest after a change (rate limited) and as a
    /// heartbeat, so a peer that missed events can always catch up.
    fn maybe_publish_manifest(&mut self, changed: bool) -> Result<()> {
        // Keep at least one complete manifest alive: with a short relay TTL
        // the heartbeat has to be shorter too.
        let heartbeat = ((self.ttl.max(0) as u64) * 2 / 3)
            .clamp(MANIFEST_MIN_INTERVAL, MANIFEST_MAX_INTERVAL);
        let elapsed = self
            .last_manifest_at
            .map(|at| at.elapsed().as_secs())
            .unwrap_or(u64::MAX);
        let due = elapsed >= heartbeat;
        if !due && !(changed && elapsed >= MANIFEST_MIN_INTERVAL) {
            return Ok(());
        }
        let pruned = self
            .state
            .prune_tombstones(util::now_secs(), TOMBSTONE_RETENTION);
        if pruned > 0 {
            info!("pruned {} old tombstone(s)", pruned);
        }
        let entries = manifest::local_entries(&self.state, &self.machine.tag);
        let root = manifest::root(&entries);
        if !due && root == self.last_manifest_root {
            return Ok(());
        }
        let result = self.publish_manifest(&entries, &root);
        self.last_manifest_at = Some(Instant::now());
        if result.is_ok() {
            self.last_manifest_root = root;
        }
        result
    }

    fn publish_manifest(&mut self, entries: &[manifest::Entry], root: &str) -> Result<()> {
        let gen = util::now_secs();
        let pages = manifest::pack(entries, MANIFEST_PAGE_BUDGET);
        let total = pages.len() as u32;
        let count = entries.len() as u32;
        for (index, page) in pages.iter().enumerate() {
            let data = manifest::page_data(
                &self.machine.tag,
                gen,
                index as u32,
                total,
                count,
                root,
                page,
            );
            let envelope = event::make_envelope(
                &self.signing,
                &self.config.owner(),
                data,
                manifest::page_labels(&self.machine.tag),
                vec![],
                self.ttl,
            )?;
            self.rabta.publish(&envelope)?;
        }
        info!("published manifest ({} entries, {} page(s))", count, total);
        Ok(())
    }

    fn process_repair_event(&mut self, data: &Value, _tag: &str) -> Result<()> {
        let path = data
            .get("p")
            .and_then(|v| v.as_str())
            .context("repair event missing path")?;
        if !safe_event_path(path) {
            bail!("unsafe path in repair event: {}", path);
        }
        if self.is_ignored_rel(path, false) {
            return Ok(());
        }
        if let Some(to) = data.get("to").and_then(|v| v.as_str()) {
            if to != self.machine.tag {
                return Ok(());
            }
        }
        let file_hash = data
            .get("fh")
            .and_then(|v| v.as_str())
            .context("repair event missing hash")?;
        let chunk_size =
            effective_chunk_size(data.get("cs").and_then(Value::as_u64).unwrap_or(0)) as usize;
        let known = match self.state.files.get(path) {
            Some(existing) => (
                existing.hash.clone(),
                effective_chunk_size(existing.chunk_size),
            ),
            None => return Ok(()),
        };
        // Only serve a version we hold and chunked the same way.
        if known.0 != file_hash || known.1 != chunk_size as u64 {
            return Ok(());
        }
        let local_path = self.local_path(path);
        if !local_path.is_file() {
            return Ok(());
        }
        let requested: Vec<u32> = data
            .get("miss")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                    .collect()
            })
            .unwrap_or_default();
        let meta = fs::metadata(&local_path)?;
        let size = meta.len();
        let mtime = mtime_of(&meta);
        info!("peer requested {} chunk(s) of {}", requested.len(), path);
        self.serve_chunks(
            path,
            &local_path,
            file_hash,
            size,
            mtime,
            &requested,
            chunk_size,
        )
    }

    fn process_dir_event(&mut self, data: &Value, tag: &str) -> Result<()> {
        let path = data
            .get("p")
            .and_then(|v| v.as_str())
            .context("dir event missing path")?;
        if !safe_event_path(path) {
            bail!("unsafe path in dir event: {}", path);
        }
        if self.is_ignored_rel(path, true) {
            return Ok(());
        }
        let mtime = data
            .get("m")
            .and_then(|v| v.as_i64())
            .context("dir event missing mtime")?;

        if let Some(tombstone) = self.state.tombstones.get(path) {
            let same_machine = tombstone.tag == tag;
            if !same_machine && !version_newer(mtime, tag, tombstone.mtime, &tombstone.tag)
            {
                return Ok(());
            }
        }

        let local_path = self.local_path(path);
        if local_path.exists() && !local_path.is_dir() {
            return Ok(());
        }
        if !local_path.exists() {
            fs::create_dir_all(&local_path)
                .with_context(|| format!("create dir {}", local_path.display()))?;
            // Stamp the event's mtime so a later delete (processed out of
            // order on a fresh machine) still wins.
            if let Err(e) = set_mtime(&local_path, mtime) {
                debug!("could not set mtime on dir {}: {:#}", path, e);
            }
            info!("created dir {}", path);
        }
        self.state.dirs.insert(path.to_string());
        self.state.pending_dir_deletes.remove(path);
        self.state.tombstones.remove(path);
        Ok(())
    }

    fn process_dir_delete_event(&mut self, data: &Value, tag: &str) -> Result<()> {
        let path = data
            .get("p")
            .and_then(|v| v.as_str())
            .context("dir delete event missing path")?;
        if !safe_event_path(path) {
            bail!("unsafe path in dir delete event: {}", path);
        }
        if self.is_ignored_rel(path, true) {
            return Ok(());
        }
        let mtime = data
            .get("m")
            .and_then(|v| v.as_i64())
            .context("dir delete event missing mtime")?;

        if let Some(tombstone) = self.state.tombstones.get(path) {
            if !version_newer(mtime, tag, tombstone.mtime, &tombstone.tag) {
                return Ok(());
            }
        }

        let local_path = self.local_path(path);
        if local_path.exists() {
            if !local_path.is_dir() {
                return Ok(());
            }
            let meta = fs::metadata(&local_path)?;
            if mtime_of(&meta) > mtime {
                return Ok(());
            }
            if fs::remove_dir(&local_path).is_err() {
                // Directory still has files (perhaps their deletes arrive
                // later); remember to retry once it is empty.
                debug!("dir {} not empty, deferring removal", path);
                self.state.pending_dir_deletes.insert(path.to_string());
                self.state.tombstones.insert(
                    path.to_string(),
                    Tombstone {
                        mtime,
                        tag: tag.to_string(),
                    },
                );
                return Ok(());
            }
            info!("removed dir {}", path);
        }
        self.state.dirs.remove(path);
        self.state.pending_dir_deletes.remove(path);
        self.state.tombstones.insert(
            path.to_string(),
            Tombstone {
                mtime,
                tag: tag.to_string(),
            },
        );
        Ok(())
    }
}

/// Drop abandoned blob downloads so the partial folder stays bounded.
fn prune_blob_partials(folder: &Path, now: i64, retention: i64) -> Result<()> {
    let dir = State::partial_dir(folder);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("blob") {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now - modified > retention {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

/// Most of the relay's blob limit (with sane bounds): large enough to cut
/// round trips, small enough that the container and event overhead always
/// fit. The saturating multiply keeps absurd relay values from overflowing
/// before the clamp, and the floor never exceeds what the relay accepts.
fn chunk_size_for(blob_max: u64) -> usize {
    let usable = blob_max.saturating_sub(64).max(1);
    let target = (blob_max.saturating_mul(CHUNK_PERCENT) / 100).min(usable);
    target.clamp((MIN_CHUNK as u64).min(usable), MAX_CHUNK as u64) as usize
}

/// How long to wait before re-sending a repair request, doubling each time
/// it goes unanswered: 30 s, 60 s, 2 min, 4 min, then every 10 min.
fn repair_interval(attempts: u32) -> i64 {
    REPAIR_BASE
        .saturating_mul(1i64 << attempts.min(5))
        .min(REPAIR_MAX)
}

/// Stored chunk sizes of 0 come from versions that used a fixed 64 KB.
fn effective_chunk_size(stored: u64) -> u64 {
    if stored == 0 {
        DEFAULT_CHUNK_SIZE as u64
    } else {
        stored
    }
}

/// A file is settled once it has been quiet for SETTLE_SECS. A future mtime
/// (clock skew) counts as settled instead of waiting for the clock to catch up.
fn is_settled(now: i64, mtime: i64) -> bool {
    mtime > now || now - mtime >= SETTLE_SECS
}

fn print_limited(label: &str, items: &[String]) {
    const LIMIT: usize = 20;
    for rel in items.iter().take(LIMIT) {
        println!("{label}{rel}");
    }
    if items.len() > LIMIT {
        println!("{label}... and {} more", items.len() - LIMIT);
    }
}

fn safe_event_path(path: &str) -> bool {
    util::is_safe_rel(path) && !util::is_skipped_rel(&util::decode_rel_path(path))
}

fn under_prefix(key: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| {
        key == prefix
            || (key.len() > prefix.len()
                && key.starts_with(prefix.as_str())
                && key.as_bytes()[prefix.len()] == b'/')
    })
}

/// Deleting most of what is tracked is more likely a mistake (emptied folder,
/// broken mount, wrong path) than an intentional cleanup.
fn deletes_look_suspicious(missing: usize, tracked: usize) -> bool {
    const MIN_TRACKED: usize = 10;
    tracked > MIN_TRACKED && missing * 2 > tracked
}

/// Pick the winning claim: newest version, tombstone on an exact tie, then a
/// stable hash order so two peers never both think they win.
fn claim_better(a: &Claim, b: &Claim) -> bool {
    if a.mtime != b.mtime {
        return a.mtime > b.mtime;
    }
    if a.tag != b.tag {
        return a.tag > b.tag;
    }
    match (a.kind, b.kind) {
        (manifest::Kind::Tombstone, manifest::Kind::File) => true,
        (manifest::Kind::File, manifest::Kind::Tombstone) => false,
        _ => a.hash < b.hash,
    }
}

/// Name for a diverged local version kept next to the original, in the style
/// of Syncthing: `name.sync-conflict-<machine>-<time>.ext`.
fn conflict_path(path: &Path, tag: &str, stamp: i64) -> PathBuf {
    let tag = &tag[..tag.len().min(8)];
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let name = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => {
            format!("{}{}{}-{}.{}", stem, CONFLICT_MARKER, tag, stamp, ext)
        }
        _ => format!("{}{}{}-{}", stem, CONFLICT_MARKER, tag, stamp),
    };
    path.with_file_name(name)
}

fn unique_conflict_path(path: &Path, tag: &str) -> PathBuf {
    let stamp = util::now_secs();
    let base = conflict_path(path, tag, stamp);
    if !base.exists() {
        return base;
    }
    let mut n = 1u32;
    loop {
        let mut name = base.clone().into_os_string();
        name.push(format!("-{}", n));
        let candidate = PathBuf::from(name);
        if !candidate.exists() {
            return candidate;
        }
        n += 1;
    }
}

fn version_newer(m1: i64, t1: &str, m2: i64, t2: &str) -> bool {
    m1 > m2 || (m1 == m2 && t1 > t2)
}

fn mtime_of(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn mtime_ns_of(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Whether the file on disk is still the exact version a delete event applied
/// to, so retrying the delete cannot remove a newer local edit.
fn pending_delete_matches(meta: &fs::Metadata, pending: &PendingDelete) -> bool {
    meta.is_file() && meta.len() == pending.size && mtime_ns_of(meta) == pending.mtime_ns
}

fn set_mtime(path: &Path, mtime: i64) -> Result<()> {
    let modified = UNIX_EPOCH + Duration::from_secs(mtime.max(0) as u64);
    let times = fs::FileTimes::new().set_modified(modified);
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("open {} to set mtime", path.display()))?;
    file.set_times(times)
        .with_context(|| format!("set mtime on {}", path.display()))?;
    Ok(())
}

fn read_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Stream a file and return (file hash, size, chunk count). The file hash is
/// SHA-256 over the concatenated raw chunk digests, matching `crypto::file_hash`.
fn hash_file(path: &Path, chunk_size: usize) -> Result<([u8; 32], u64, u32)> {
    use sha2::{Digest, Sha256};

    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut chunks = 0u32;
    loop {
        let n = read_chunk(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(crypto::sha256(&buf[..n]));
        size += n as u64;
        chunks += 1;
    }
    Ok((hasher.finalize().into(), size, chunks))
}

fn transfer_bar(action: &str, path: &str, size: u64) -> ProgressBar {
    let bar = ProgressBar::new(size);
    if let Ok(style) = ProgressStyle::with_template(TRANSFER_TEMPLATE) {
        bar.set_style(style.progress_chars("=>-"));
    }
    bar.set_message(format!("{action} {path}"));
    bar.enable_steady_tick(Duration::from_millis(100));
    bar
}

fn chunk_len(size: u64, index: u32, chunk_size: usize) -> u64 {
    let start = index as u64 * chunk_size as u64;
    size.saturating_sub(start).min(chunk_size as u64)
}

/// Which chunks to serve for a request: the requested ones (filtered to the
/// file and de-duplicated), or every chunk when the request names none.
fn wanted_chunks(requested: &[u32], total: u32) -> Vec<u32> {
    let mut wanted: Vec<u32> = if requested.is_empty() {
        (0..total).collect()
    } else {
        requested
            .iter()
            .copied()
            .filter(|index| *index < total)
            .collect()
    };
    wanted.sort_unstable();
    wanted.dedup();
    wanted
}

fn verify_file_hash(path: &Path, expected: &str, total: u32, chunk_size: usize) -> Result<()> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(total as usize);
    loop {
        let n = read_chunk(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hashes.push(crypto::sha256(&buf[..n]));
    }
    if hashes.len() as u32 != total {
        bail!("partial file has wrong chunk count");
    }
    let actual = hex::encode(crypto::file_hash(&hashes));
    if actual != expected {
        bail!("file hash mismatch: expected {}, got {}", expected, actual);
    }
    Ok(())
}

/// Check the folder against the last synced state using content hashes.
/// Reports files that are new, changed/corrupted, or missing on disk.
pub fn verify_folder(folder: &Path) -> Result<()> {
    let state = State::load(folder)?;
    // Chunk sizes are per file now; this covers files with no state entry.
    let fallback_chunk = if state.chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        state.chunk_size as usize
    };
    let ignore = util::IgnoreRules::load(folder)?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut new_files: Vec<String> = Vec::new();
    let mut changed: Vec<String> = Vec::new();
    let mut ok = 0u32;
    let mut nested_roots: Vec<String> = Vec::new();

    let walker = WalkDir::new(folder)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if let Ok(rel) = entry.path().strip_prefix(folder) {
                if ignore.is_ignored(rel, entry.file_type().is_dir()) {
                    return false;
                }
            }
            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                if name == ".syncku" {
                    return false;
                }
                if entry.path().join(crate::config::CONFIG_NAME).exists() {
                    if let Ok(rel) = entry.path().strip_prefix(folder) {
                        nested_roots.push(util::encode_rel_path(rel));
                    }
                    return false;
                }
            }
            true
        });

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!("walk error: {}", e);
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = match path.strip_prefix(folder) {
            Ok(rel) => rel,
            Err(_) => continue,
        };
        if util::is_skipped_rel(rel) {
            continue;
        }
        let rel_str = util::encode_rel_path(rel);
        seen.insert(rel_str.clone());
        // Each file remembers the chunk size its stored hash was made with.
        let chunk_size = state
            .files
            .get(&rel_str)
            .map(|existing| effective_chunk_size(existing.chunk_size) as usize)
            .unwrap_or(fallback_chunk);
        let (file_hash, _, _) = match hash_file(path, chunk_size) {
            Ok(hashed) => hashed,
            Err(e) => {
                warn!("hash {}: {:#}", rel.display(), e);
                continue;
            }
        };
        let hash_hex = hex::encode(file_hash);
        match state.files.get(&rel_str) {
            Some(existing) if existing.hash == hash_hex => ok += 1,
            Some(_) => changed.push(rel_str),
            None => new_files.push(rel_str),
        }
    }

    let missing: Vec<String> = state
        .files
        .keys()
        .filter(|key| {
            !seen.contains(*key)
                && !under_prefix(key, &nested_roots)
                && !ignore.is_ignored(&util::decode_rel_path(key), false)
        })
        .cloned()
        .collect();

    println!("folder:   {}", folder.display());
    println!(
        "checked:  {} files ({} ok, {} changed, {} new, {} missing)",
        seen.len(),
        ok,
        changed.len(),
        new_files.len(),
        missing.len()
    );
    if !state.pending.is_empty() {
        println!("pending:  {} downloads", state.pending.len());
    }
    print_limited("changed:  ", &changed);
    print_limited("missing:  ", &missing);
    print_limited("new:      ", &new_files);

    if !changed.is_empty() || !missing.is_empty() {
        bail!(
            "{} changed and {} missing file(s)",
            changed.len(),
            missing.len()
        );
    }
    Ok(())
}

pub fn print_status(folder: &Path) -> Result<()> {
    let config = Config::load(folder)?;
    let machine = Machine::load_or_create(folder)?;
    let state = State::load(folder)?;
    println!("folder:       {}", folder.display());
    println!("relay:        {}", config.relay_base());
    println!("owner:        {}", config.owner());
    println!("machine tag:  {}", machine.tag);
    println!("log level:    {}", config.log_level);
    println!("last event:   {}", state.last_created_at);
    println!("files known:  {}", state.files.len());
    println!("dirs known:   {}", state.dirs.len());
    println!("tombstones:   {}", state.tombstones.len());
    println!("pending:      {}", state.pending.len());
    println!("pending dirs: {}", state.pending_dir_deletes.len());
    println!("pending dels: {}", state.pending_file_deletes.len());
    let conflicts = state
        .files
        .keys()
        .filter(|key| key.contains(CONFLICT_MARKER))
        .count();
    println!("conflicts:    {}", conflicts);
    let trashed = trash::list(folder).map(|entries| entries.len()).unwrap_or(0);
    println!("trash:        {}", trashed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_template_is_valid() {
        assert!(ProgressStyle::with_template(TRANSFER_TEMPLATE).is_ok());
    }

    #[test]
    fn repair_backoff_grows_and_caps() {
        assert_eq!(repair_interval(0), REPAIR_BASE);
        assert_eq!(repair_interval(1), REPAIR_BASE * 2);
        assert_eq!(repair_interval(3), REPAIR_BASE * 8);
        assert_eq!(repair_interval(5), REPAIR_MAX);
        assert_eq!(repair_interval(99), REPAIR_MAX);
    }

    #[test]
    fn stored_chunk_size_zero_means_the_old_64kb() {
        assert_eq!(effective_chunk_size(0), DEFAULT_CHUNK_SIZE as u64);
        assert_eq!(effective_chunk_size(1234), 1234);
    }

    #[test]
    fn chunk_size_is_most_of_the_relay_blob_limit() {
        assert_eq!(chunk_size_for(23_383_166), 18_706_532);
        assert_eq!(chunk_size_for(100_000), 80_000);
        // Below the minimum chunk the relay's cap wins.
        assert_eq!(chunk_size_for(60_000), 59_936);
        assert_eq!(chunk_size_for(10_485), 10_421);
        assert_eq!(chunk_size_for(u64::MAX), MAX_CHUNK);
    }

    #[test]
    fn chunk_len_covers_partial_last_chunk() {
        assert_eq!(chunk_len(100, 0, DEFAULT_CHUNK_SIZE), 100);
        assert_eq!(
            chunk_len(DEFAULT_CHUNK_SIZE as u64 + 5, 0, DEFAULT_CHUNK_SIZE),
            DEFAULT_CHUNK_SIZE as u64
        );
        assert_eq!(
            chunk_len(DEFAULT_CHUNK_SIZE as u64 + 5, 1, DEFAULT_CHUNK_SIZE),
            5
        );
        assert_eq!(
            chunk_len(DEFAULT_CHUNK_SIZE as u64 + 5, 2, DEFAULT_CHUNK_SIZE),
            0
        );
    }

    #[test]
    fn wanted_chunks_filters_and_dedups() {
        assert_eq!(wanted_chunks(&[], 3), vec![0, 1, 2]);
        assert_eq!(wanted_chunks(&[2, 0, 2, 9], 3), vec![0, 2]);
        assert_eq!(wanted_chunks(&[0], 0), Vec::<u32>::new());
    }

    #[test]
    fn conflict_name_keeps_stem_and_extension() {
        let tag = "0123456789abcdef0123456789abcdef";
        let named = conflict_path(Path::new("dir/report.tar.gz"), tag, 1_700_000_000);
        assert_eq!(
            named,
            Path::new("dir/report.tar.sync-conflict-01234567-1700000000.gz")
        );
        let plain = conflict_path(Path::new(".bashrc"), tag, 5);
        assert_eq!(plain, Path::new(".bashrc.sync-conflict-01234567-5"));
    }

    #[test]
    fn claim_order_prefers_newest_then_tombstone() {
        let file = Claim {
            kind: manifest::Kind::File,
            hash: "aa".to_string(),
            size: 1,
            mtime: 10,
            tag: "a".to_string(),
            chunk_size: DEFAULT_CHUNK_SIZE as u64,
            from: "x".to_string(),
        };
        let newer = Claim {
            mtime: 11,
            ..file.clone()
        };
        assert!(claim_better(&newer, &file));
        assert!(!claim_better(&file, &newer));
        let tomb = Claim {
            kind: manifest::Kind::Tombstone,
            ..file.clone()
        };
        assert!(claim_better(&tomb, &file));
        assert!(!claim_better(&file, &tomb));
        let other_tag = Claim {
            tag: "b".to_string(),
            ..file.clone()
        };
        assert!(claim_better(&other_tag, &file));
    }

    #[test]
    fn pending_delete_only_matches_the_same_version() {
        let path = std::env::temp_dir().join(format!("syncku-pending-{}", rand::random::<u64>()));
        std::fs::write(&path, b"hello").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let pending = PendingDelete {
            size: meta.len(),
            mtime_ns: mtime_ns_of(&meta),
        };
        assert!(pending_delete_matches(&meta, &pending));
        std::fs::write(&path, b"hello world").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert!(!pending_delete_matches(&meta, &pending));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mass_delete_guard() {
        assert!(!deletes_look_suspicious(0, 0));
        assert!(!deletes_look_suspicious(1, 5));
        assert!(!deletes_look_suspicious(5, 10));
        assert!(!deletes_look_suspicious(50, 100));
        assert!(deletes_look_suspicious(51, 100));
        assert!(deletes_look_suspicious(10, 11));
    }

    #[test]
    fn settle_window_waits_for_quiet_files() {
        let now = 1_000_000;
        assert!(!is_settled(now, now));
        assert!(!is_settled(now, now - SETTLE_SECS + 1));
        assert!(is_settled(now, now - SETTLE_SECS));
        assert!(is_settled(now, now - 10_000));
        assert!(is_settled(now, now + 60));
    }

    #[test]
    fn hash_file_matches_chunk_hashes() {
        let path = std::env::temp_dir().join(format!("syncku-hash-{}.bin", rand::random::<u64>()));
        let data: Vec<u8> = (0..(DEFAULT_CHUNK_SIZE + 1234))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &data).unwrap();
        let (file_hash, size, chunks) = hash_file(&path, DEFAULT_CHUNK_SIZE).unwrap();
        let _ = std::fs::remove_file(&path);
        let chunk_hashes: Vec<[u8; 32]> =
            data.chunks(DEFAULT_CHUNK_SIZE).map(crypto::sha256).collect();
        assert_eq!(size, data.len() as u64);
        assert_eq!(chunks, 2);
        assert_eq!(file_hash, crypto::file_hash(&chunk_hashes));
    }
}
