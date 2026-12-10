use anyhow::Result;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fs2::FileExt;
use log::{debug, info, warn};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, Machine};
use crate::direct::{
    DirectServer, ServeInfo, SessionRegistry, Snapshot, TcpSession, UdpSession, UdpSessionRegistry,
};
use crate::event;
use crate::ignore::Ignore;
use crate::manifest::{self, FileEntry, Hello, Manifest, ManifestPage, Tomb};
use crate::relay::Relay;
use crate::scan::{local_writer, scan_folder};
use crate::state::{Pending, State};
use crate::transfer;
use crate::trash;
use crate::util::{self, CHUNK_SIZE};

const TICK_SECS: u64 = 1;
const HELLO_SECS: i64 = 60;
const MANIFEST_HEARTBEAT_SECS: i64 = 600;
const DIRECT_POLL_SECS: u64 = 5;
const TOMB_TTL_SECS: i64 = 30 * 86_400;
// Bounded parallelism with AIMD tuning against relay 429s.
const SERVE_WORKERS_MAX: usize = 4;
const DOWNLOAD_WORKERS_MAX: usize = 3;
const GROW_AFTER_SECS: u64 = 60;
pub(crate) const PIECE_REQ_MAX: usize = 256;
pub(crate) const SERVE_CAP: usize = 1024;

#[derive(Clone, Debug)]
pub(crate) struct EndpointInfo {
    pub(crate) addr: String,
    pub(crate) last_seen: Instant,
    pub(crate) retry_after: Instant,
}

#[derive(Clone, Debug)]
pub(crate) struct PunchSchedule {
    pub(crate) win: i64,
    pub(crate) addrs: Vec<String>,
    pub(crate) attempted: bool,
    pub(crate) attempted_at: Option<Instant>,
}

#[derive(Deserialize)]
struct OfferMsg {
    #[serde(rename = "to")]
    to: String,
    #[serde(rename = "addrs", default)]
    addrs: Vec<String>,
    #[serde(rename = "win", default)]
    win: i64,
    #[serde(rename = "nonce", default)]
    nonce: String,
    #[serde(rename = "ack", default)]
    ack: bool,
}

#[derive(Deserialize)]
struct PieceReqMsg {
    #[serde(rename = "fh")]
    fh: String,
    #[serde(rename = "idx", default)]
    idx: Vec<u32>,
}

pub struct SyncCtx {
    pub(crate) folder: PathBuf,
    pub(crate) cfg: Config,
    pub(crate) machine: Machine,
    pub(crate) state: State,
    pub(crate) relay: Arc<dyn Relay>,
    pub(crate) signing: SigningKey,
    pub(crate) verifying: VerifyingKey,
    pub(crate) seed: [u8; 32],
    pub(crate) force_deletes: bool,
    pub(crate) serve_workers: usize,
    pub(crate) download_workers: usize,
    pub(crate) last_429: u32,
    pub(crate) last_tune: Instant,
    pub(crate) last_root: String,
    pub(crate) last_manifest_publish: i64,
    pub(crate) last_hello: i64,
    pub(crate) peer_roots: HashMap<String, String>,
    pub(crate) peer_manifests: HashMap<String, Manifest>,
    pub(crate) seen_ids: HashSet<String>,
    pub(crate) endpoints: HashMap<String, Vec<EndpointInfo>>,
    pub(crate) udp_endpoints: HashMap<String, Vec<EndpointInfo>>,
    pub(crate) last_direct_poll: HashMap<String, Instant>,
    pub(crate) sessions: SessionRegistry,
    pub(crate) udp_sessions: UdpSessionRegistry,
    pub(crate) offers_seen: HashSet<String>,
    pub(crate) last_offer: HashMap<String, Instant>,
    pub(crate) pending_punches: HashMap<String, PunchSchedule>,
    pub(crate) direct_snapshot: Arc<Mutex<Snapshot>>,
    pub(crate) _direct_server: DirectServer,
    pub(crate) advertised_addr: Option<String>,
    pub(crate) last_activity: Instant,
    pub(crate) last_trash_prune: Instant,
    pub(crate) _lock: File,
}

impl SyncCtx {
    pub fn new(folder: PathBuf, cfg: Config, machine: Machine) -> Result<Self> {
        let relay = Arc::new(crate::relay::HttpRelay::new(
            &cfg.relay_base(),
            &cfg.owner(),
        )) as Arc<dyn Relay>;
        Self::with_transport(folder, cfg, machine, relay, false)
    }

    pub fn with_transport(
        folder: PathBuf,
        cfg: Config,
        machine: Machine,
        relay: Arc<dyn Relay>,
        force_deletes: bool,
    ) -> Result<Self> {
        cfg.check_keypair()?;
        fs::create_dir_all(State::dir(&folder))?;
        fs::create_dir_all(State::partial_dir(&folder))?;
        fs::create_dir_all(trash::trash_dir(&folder))?;
        // One syncing process per folder.
        let lock_path = State::dir(&folder).join("lock");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        lock.try_lock_exclusive().map_err(|_| {
            anyhow::anyhow!(
                "another syncku instance is already running for {}",
                folder.display()
            )
        })?;
        let state = State::load(&folder)?;
        let signing = cfg.signing_key()?;
        let verifying = cfg.public_key()?;
        let seed = signing.to_bytes();
        let snapshot = Arc::new(Mutex::new(Snapshot {
            root: manifest::empty_root().unwrap_or_default(),
            ..Default::default()
        }));
        let sessions: SessionRegistry = Arc::new(Mutex::new(HashMap::new()));
        let direct_server = DirectServer::start(
            &cfg.owner(),
            &machine.tag,
            &signing,
            &cfg.listen,
            &cfg.relay_base(),
            cfg.port_mapping,
            &cfg.stun_servers,
            cfg.direct_tcp,
            sessions.clone(),
            snapshot.clone(),
        );
        let advertised_addr = direct_server.advertised.clone();
        let udp_sessions = direct_server.udp_sessions.clone();
        Ok(Self {
            folder,
            cfg,
            machine,
            state,
            relay,
            signing,
            verifying,
            seed,
            force_deletes,
            serve_workers: SERVE_WORKERS_MAX,
            download_workers: DOWNLOAD_WORKERS_MAX,
            last_429: 0,
            last_tune: Instant::now(),
            last_root: String::new(),
            last_manifest_publish: 0,
            last_hello: 0,
            peer_roots: HashMap::new(),
            peer_manifests: HashMap::new(),
            seen_ids: HashSet::new(),
            endpoints: HashMap::new(),
            udp_endpoints: HashMap::new(),
            last_direct_poll: HashMap::new(),
            sessions,
            udp_sessions,
            offers_seen: HashSet::new(),
            last_offer: HashMap::new(),
            pending_punches: HashMap::new(),
            direct_snapshot: snapshot,
            _direct_server: direct_server,
            advertised_addr,
            last_activity: Instant::now(),
            last_trash_prune: Instant::now() - Duration::from_secs(3600),
            _lock: lock,
        })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn save_state(&self) -> Result<()> {
        self.state.save(&self.folder)
    }

    pub(crate) fn mark_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn run(&mut self) -> Result<()> {
        let direct = match &self.advertised_addr {
            Some(a) => format!("direct {a} (relay fallback)"),
            None => "relay only".to_string(),
        };
        info!(
            "syncku {} | tag {} | relay {} | {}",
            self.folder.display(),
            self.machine.tag,
            self.cfg.relay_base(),
            direct
        );
        let mut backoff = Duration::from_secs(TICK_SECS);
        loop {
            let t0 = Instant::now();
            match self.tick() {
                Ok(_) => backoff = Duration::from_secs(TICK_SECS),
                Err(e) => {
                    warn!("tick failed: {e:#}");
                    backoff = (backoff * 2).min(Duration::from_secs(300));
                    if let Err(e) = self.save_state() {
                        warn!("state save failed: {e:#}");
                    }
                }
            }
            if self.cfg.idle_timeout_secs > 0
                && self.last_activity.elapsed() >= Duration::from_secs(self.cfg.idle_timeout_secs)
            {
                info!("idle for {}s; exiting", self.cfg.idle_timeout_secs);
                break;
            }
            let wait = backoff.saturating_sub(t0.elapsed());
            thread::sleep(wait);
        }
        Ok(())
    }

    fn tune_workers(&mut self) {
        let now429 = self.relay.rate_limited();
        if now429 > self.last_429 {
            self.last_429 = now429;
            self.serve_workers = (self.serve_workers / 2).max(1);
            self.download_workers = (self.download_workers / 2).max(1);
            self.last_tune = Instant::now();
            warn!(
                "relay rate limited ({now429} x 429); workers -> serve={} download={}",
                self.serve_workers, self.download_workers
            );
        } else if self.last_tune.elapsed() >= Duration::from_secs(GROW_AFTER_SECS) {
            self.last_tune = Instant::now();
            if self.serve_workers < SERVE_WORKERS_MAX {
                self.serve_workers += 1;
            }
            if self.download_workers < DOWNLOAD_WORKERS_MAX {
                self.download_workers += 1;
            }
        }
    }

    /// One sync step. Returns true when anything changed (scan root, applied
    /// remote state, download progress).
    pub fn tick(&mut self) -> Result<bool> {
        self.tune_workers();
        let now = util::now_secs();
        // Expire ancient tombstones (a machine offline longer than this could
        // resurrect a deleted file — same tradeoff as any tombstone system).
        self.state.retain_tombs(now - TOMB_TTL_SECS);
        if self.last_trash_prune.elapsed() >= Duration::from_secs(3600) {
            self.last_trash_prune = Instant::now();
            let ttl = util::parse_duration_secs(&self.cfg.trash_ttl).unwrap_or(48 * 3600);
            let removed = trash::prune_trash(&self.folder, ttl, now);
            if removed > 0 {
                debug!("pruned {removed} trashed files");
            }
        }

        let ignore = Ignore::load(&self.folder);
        let synced_before = self.state.synced.clone();
        let synced_dirs_before = self.state.synced_dirs.clone();
        let scan = scan_folder(&self.folder, &mut self.state.cache, &ignore)?;

        // Local deletions become tombstones *before* publishing, so a peer
        // that still holds the deleted file sees the tombstone win instead of
        // resurrecting the file back to us.
        let deleted_locally =
            self.reconcile_local_deletes(&scan, &ignore, &synced_before, &synced_dirs_before);

        // Build our manifest from stable local files + known tombstones.
        let mut entries: BTreeMap<String, FileEntry> = BTreeMap::new();
        for (path, local) in scan.files.iter().filter(|(_, l)| l.stable) {
            let mut meta = local.meta.clone();
            meta.writer = local_writer(path, &meta, &synced_before, &self.machine.tag);
            entries.insert(path.clone(), FileEntry::from_meta(path, &meta));
        }
        for (path, _) in &scan.dirs {
            let writer = synced_dirs_before
                .get(path)
                .cloned()
                .unwrap_or_else(|| self.machine.tag.clone());
            entries.insert(
                path.clone(),
                FileEntry {
                    path: path.clone(),
                    hash: String::new(),
                    size: 0,
                    mtime: 0,
                    total: 0,
                    chunk_size: CHUNK_SIZE as u32,
                    writer,
                    is_dir: true,
                },
            );
        }
        let mut tombs: BTreeMap<String, Tomb> = BTreeMap::new();
        for (path, t) in &self.state.tombs {
            tombs.insert(
                path.clone(),
                Tomb {
                    path: path.clone(),
                    deleted_at: t.deleted_at,
                    writer: t.writer.clone(),
                    is_dir: t.is_dir,
                },
            );
        }
        let own = manifest::manifest_from_parts(entries.clone(), tombs.clone())?;
        let root = own.root.clone();

        // Refresh what direct peers can be served.
        {
            let by_hash = entries
                .values()
                .filter(|e| !e.is_dir)
                .map(|e| {
                    (
                        e.hash.clone(),
                        ServeInfo {
                            path: self.folder.join(&e.path),
                            total: e.total,
                            chunk_size: e.chunk_size,
                        },
                    )
                })
                .collect();
            let mut snap = self.direct_snapshot.lock().unwrap();
            snap.root = root.clone();
            snap.entries = entries.values().cloned().collect();
            snap.tombs = tombs.values().cloned().collect();
            snap.by_hash = by_hash;
        }

        let root_changed = root != self.last_root;
        // Relay publish failures are not fatal: direct peers must keep
        // working when the relay is unreachable. Only mark the manifest as
        // published when it actually went out.
        if root_changed || now - self.last_manifest_publish >= MANIFEST_HEARTBEAT_SECS {
            match self.publish_manifest(&own) {
                Ok(()) => {
                    self.last_root = root.clone();
                    self.last_manifest_publish = now;
                }
                Err(e) => warn!("manifest publish failed (continuing direct-only): {e:#}"),
            }
            if let Err(e) = self.publish_hello(&root, entries.len()) {
                debug!("hello publish failed: {e:#}");
            } else {
                self.last_hello = now;
            }
        } else if now - self.last_hello >= HELLO_SECS {
            match self.publish_hello(&root, entries.len()) {
                Ok(()) => self.last_hello = now,
                Err(e) => debug!("hello publish failed: {e:#}"),
            }
        }

        // Direct endpoints learned via LAN broadcast discovery.
        for (tag, addr) in self._direct_server.take_discovered() {
            self.insert_endpoint(&tag, &addr);
        }
        self.direct_poll(&root);
        self.process_due_punches();

        let piece_reqs = match self.pull_events(&root) {
            Ok(r) => r,
            Err(e) => {
                warn!("relay pull failed (continuing with direct peers): {e:#}");
                Vec::new()
            }
        };
        self.serve_requests(&piece_reqs, &scan)?;

        let winners = manifest::merge_winners(
            self.peer_manifests
                .iter()
                .filter(|(tag, _)| *tag != &self.machine.tag)
                .map(|(_, m)| m),
        );
        let applied = self.plan_apply(
            &winners,
            &scan,
            &ignore,
            &synced_before,
            &synced_dirs_before,
        )?;
        self.adopt_local(&scan, &winners, &synced_before, &synced_dirs_before);
        let downloaded = self.download_pending()?;

        self.save_state()?;
        let activity = root_changed || deleted_locally || applied || downloaded;
        if activity {
            self.mark_activity();
        }
        Ok(activity)
    }

    // ------------------------------------------------------------- publishing

    fn publish_meta(&self, data: Value, labels: Vec<String>, ttl: i64) -> Result<()> {
        let env = event::make_envelope(&self.signing, &self.cfg.owner(), data, labels, ttl)?;
        self.relay.publish(&env)
    }

    fn publish_manifest(&self, m: &Manifest) -> Result<()> {
        for page in manifest::pack_pages(m) {
            let data = serde_json::to_value(&page)?;
            self.publish_meta(
                data,
                vec![
                    format!("machine:{}", self.machine.tag),
                    "meta".into(),
                    "kind:manifest".into(),
                    format!("manifest:{}", m.root),
                ],
                event::TTL_META,
            )?;
        }
        debug!(
            "manifest published ({} files, {} tombs, root {})",
            m.entries.len(),
            m.tombs.len(),
            &m.root[..8.min(m.root.len())]
        );
        Ok(())
    }

    fn publish_hello(&self, root: &str, files: usize) -> Result<()> {
        let hello = Hello {
            version: 1,
            kind: "hello".into(),
            tag: self.machine.tag.clone(),
            root: root.to_string(),
            files,
            addrs: self._direct_server.candidates(),
            udp_addrs: self._direct_server.udp_candidates(),
        };
        self.publish_meta(
            serde_json::to_value(&hello)?,
            vec![
                format!("machine:{}", self.machine.tag),
                "meta".into(),
                "kind:hello".into(),
            ],
            event::TTL_META,
        )
    }

    /// Relay-coordinated hole-punch offer: tells `to` our UDP candidates and
    /// the shared attempt window (`win`, unix seconds). The ack form carries
    /// the receiver's candidates back under the same nonce/window.
    pub(crate) fn publish_offer(
        &self,
        to: &str,
        addrs: &[String],
        win: i64,
        nonce: &str,
        ack: bool,
    ) -> Result<()> {
        let data = json!({"v":1,"k":"offer","t":self.machine.tag,"to":to,"addrs":addrs,"win":win,"nonce":nonce,"ack":ack});
        self.publish_meta(
            data,
            vec![
                format!("machine:{}", self.machine.tag),
                "meta".into(),
                "kind:offer".into(),
                format!("to:{to}"),
            ],
            event::TTL_META,
        )
    }

    pub(crate) fn publish_piece_req(&self, p: &Pending, indexes: &[u32]) -> Result<()> {
        let data = json!({"v":1,"k":"piece_req","t":self.machine.tag,"fh":p.hash,"idx":indexes});
        self.publish_meta(
            data,
            vec![
                format!("machine:{}", self.machine.tag),
                "meta".into(),
                "kind:piece_req".into(),
                format!("file:{}", p.hash),
            ],
            event::TTL_META,
        )
    }

    pub(crate) fn publish_done(&self, fh: &str) -> Result<()> {
        let data = json!({"v":1,"k":"done","t":self.machine.tag,"fh":fh});
        self.publish_meta(
            data,
            vec![
                format!("machine:{}", self.machine.tag),
                "meta".into(),
                "kind:done".into(),
                format!("file:{fh}"),
            ],
            event::TTL_META,
        )
    }

    // ------------------------------------------------------------------ pull

    fn upsert_endpoint(map: &mut HashMap<String, Vec<EndpointInfo>>, tag: &str, addr: &str) {
        let list = map.entry(tag.to_string()).or_default();
        // A *changed* address deserves a fresh try; only keep the failure
        // cooldown when the address is the same one that just failed.
        if let Some(e) = list.iter_mut().find(|e| e.addr == addr) {
            e.last_seen = Instant::now();
        } else {
            list.push(EndpointInfo {
                addr: addr.to_string(),
                last_seen: Instant::now(),
                retry_after: Instant::now(),
            });
        }
    }

    pub(crate) fn existing_udp_session(&self, key: &str) -> Option<Arc<UdpSession>> {
        self.udp_sessions.lock().unwrap().get(key).cloned()
    }

    pub(crate) fn existing_session(&self, key: &str) -> Option<Arc<TcpSession>> {
        self.sessions
            .lock()
            .unwrap()
            .get(key)
            .filter(|s| !s.is_closed())
            .cloned()
    }

    /// Return the live persistent session for `key`, dialing `endpoint` and
    /// registering it under `key` if none exists yet.
    pub(crate) fn get_tcp_session(
        &mut self,
        key: &str,
        endpoint: &str,
    ) -> anyhow::Result<Arc<TcpSession>> {
        if let Some(s) = self.existing_session(key) {
            return Ok(s);
        }
        let s = crate::direct::connect_session(
            endpoint,
            &self.cfg.owner(),
            &self.machine.tag,
            &self.seed,
            &self.sessions,
            self.direct_snapshot.clone(),
        )?;
        s.register(key.to_string());
        Ok(s)
    }

    pub(crate) fn insert_endpoint(&mut self, tag: &str, addr: &str) {
        if tag == self.machine.tag {
            return;
        }
        if addr.parse::<std::net::SocketAddr>().is_err() {
            return;
        }
        Self::upsert_endpoint(&mut self.endpoints, tag, addr);
    }

    pub(crate) fn insert_udp_endpoint(&mut self, tag: &str, addr: &str) {
        if tag == self.machine.tag {
            return;
        }
        if addr.parse::<std::net::SocketAddr>().is_err() {
            return;
        }
        Self::upsert_endpoint(&mut self.udp_endpoints, tag, addr);
    }

    pub(crate) fn mark_endpoint_failure(
        &mut self,
        udp: bool,
        tag: &str,
        addr: &str,
        cooldown_secs: u64,
    ) {
        let map = if udp {
            &mut self.udp_endpoints
        } else {
            &mut self.endpoints
        };
        if let Some(list) = map.get_mut(tag) {
            for e in list.iter_mut().filter(|e| e.addr == addr) {
                e.retry_after = Instant::now() + Duration::from_secs(cooldown_secs);
            }
        }
    }

    pub(crate) fn touch_endpoint(&mut self, udp: bool, tag: &str, addr: &str) {
        let map = if udp {
            &mut self.udp_endpoints
        } else {
            &mut self.endpoints
        };
        if let Some(list) = map.get_mut(tag) {
            for e in list.iter_mut().filter(|e| e.addr == addr) {
                e.retry_after = Instant::now();
                e.last_seen = Instant::now();
            }
        }
    }

    pub(crate) fn endpoint_addrs(&self, udp: bool, tag: &str) -> Vec<String> {
        let map = if udp {
            &self.udp_endpoints
        } else {
            &self.endpoints
        };
        map.get(tag)
            .map(|list| {
                list.iter()
                    .filter(|e| e.retry_after <= Instant::now())
                    .map(|e| e.addr.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn remove_endpoint_addr(&mut self, tag: &str, addr: &str) {
        if let Some(list) = self.endpoints.get_mut(tag) {
            list.retain(|e| e.addr != addr);
        }
    }

    /// Fetch a peer's manifest: direct connection first when we know an
    /// endpoint for it, relay pages otherwise.
    fn fetch_manifest_for_peer(&mut self, tag: &str, root: &str) -> Result<()> {
        // Known endpoints for this peer, then manual peers (root verification
        // in fetch_manifest rejects a manifest from the wrong machine).
        let mut candidates = self.endpoint_addrs(false, tag);
        for ep in &self.cfg.peers {
            if !candidates.contains(ep) {
                candidates.push(ep.clone());
            }
        }
        // A live session for this peer beats dialing any endpoint.
        if let Some(session) = self.existing_session(tag) {
            candidates.insert(0, session.endpoint().to_string());
        }
        for ep in candidates {
            let session = match self.get_tcp_session(tag, &ep) {
                Ok(s) => s,
                Err(e) => {
                    debug!("direct dial to {tag} ({ep}) failed ({e:#}); trying next");
                    self.mark_endpoint_failure(false, tag, &ep, 30);
                    continue;
                }
            };
            match crate::direct::manifest_session(&session, root) {
                Ok(m) => {
                    info!("manifest from {} over direct connection", tag);
                    self.peer_manifests.insert(tag.to_string(), m);
                    self.insert_endpoint(tag, &ep);
                    self.touch_endpoint(false, tag, &ep);
                    self.mark_activity();
                    return Ok(());
                }
                Err(e) => {
                    debug!("direct manifest from {tag} ({ep}) failed ({e:#}); trying next");
                    self.mark_endpoint_failure(false, tag, &ep, 30);
                }
            }
        }
        let m = self.fetch_manifest_relay(root)?;
        self.peer_manifests.insert(tag.to_string(), m);
        self.mark_activity();
        Ok(())
    }

    fn fetch_manifest_relay(&self, root: &str) -> Result<Manifest> {
        let mut pages: Vec<ManifestPage> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        loop {
            let (events, next) = self.relay.list_page(
                0,
                100,
                Some(&format!("manifest:{root}")),
                cursor.as_deref(),
            )?;
            for env in &events {
                if event::verify(env, &self.verifying).is_err() {
                    continue;
                }
                let Ok(data) = event::data(env, &self.signing) else {
                    continue;
                };
                if data.get("k").and_then(Value::as_str) != Some("manifest") {
                    continue;
                }
                if let Ok(page) = serde_json::from_value::<ManifestPage>(data) {
                    pages.push(page);
                }
            }
            match next {
                Some(n) if seen_cursors.insert(n.clone()) => cursor = Some(n),
                _ => break,
            }
        }
        manifest::assemble(pages, root)
    }

    /// Periodically ping known direct endpoints; fetch changed manifests
    /// straight from the peer instead of waiting for relay pages.
    fn direct_poll(&mut self, own_root: &str) {
        // Manual peers: ping to learn which machine is there, then treat the
        // endpoint as a known candidate for that tag.
        for ep in self.cfg.peers.clone() {
            let key = format!("manual:{ep}");
            let due = self
                .last_direct_poll
                .get(&key)
                .map(|t| t.elapsed() >= Duration::from_secs(DIRECT_POLL_SECS))
                .unwrap_or(true);
            if !due {
                continue;
            }
            self.last_direct_poll.insert(key, Instant::now());
            let pinged = self
                .get_tcp_session(&format!("ep:{ep}"), &ep)
                .and_then(|s| crate::direct::ping_session(&s));
            if let Ok((peer_tag, root)) = pinged {
                if !peer_tag.is_empty() && peer_tag != self.machine.tag {
                    self.insert_endpoint(&peer_tag, &ep);
                    if let Some(s) = self.existing_session(&format!("ep:{ep}")) {
                        s.register(peer_tag.clone());
                    }
                    self.poll_root(&peer_tag, &root, own_root);
                }
            }
        }
        let tags: Vec<String> = self.endpoints.keys().cloned().collect();
        for tag in tags {
            let due = self
                .last_direct_poll
                .get(&tag)
                .map(|t| t.elapsed() >= Duration::from_secs(DIRECT_POLL_SECS))
                .unwrap_or(true);
            if !due {
                continue;
            }
            self.last_direct_poll.insert(tag.clone(), Instant::now());
            for ep in self.endpoint_addrs(false, &tag) {
                let pinged = self
                    .get_tcp_session(&tag, &ep)
                    .and_then(|s| crate::direct::ping_session(&s));
                match pinged {
                    Ok((peer_tag, root)) => {
                        let key_tag = if peer_tag.is_empty() {
                            tag.clone()
                        } else {
                            peer_tag
                        };
                        if key_tag != tag {
                            self.remove_endpoint_addr(&tag, &ep);
                            self.insert_endpoint(&key_tag, &ep);
                        }
                        self.touch_endpoint(false, &key_tag, &ep);
                        self.poll_root(&key_tag, &root, own_root);
                        break;
                    }
                    Err(e) => {
                        debug!("direct ping to {tag} ({ep}) failed: {e:#}");
                        self.mark_endpoint_failure(false, &tag, &ep, 30);
                    }
                }
            }
        }
    }

    fn poll_root(&mut self, key_tag: &str, root: &str, own_root: &str) {
        if root == own_root {
            self.peer_manifests.remove(key_tag);
            self.peer_roots
                .insert(key_tag.to_string(), root.to_string());
        } else if self.peer_roots.get(key_tag).map(|r| r.as_str()) != Some(root) {
            if self.fetch_manifest_for_peer(key_tag, root).is_ok() {
                self.peer_roots
                    .insert(key_tag.to_string(), root.to_string());
            }
        }
    }

    fn pull_events(&mut self, own_root: &str) -> Result<Vec<(String, Vec<u32>)>> {
        let mut piece_reqs: Vec<(String, Vec<u32>)> = Vec::new();
        let since = self.state.last_seen.saturating_sub(1);
        let mut cursor: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let (events, next) =
                self.relay
                    .list_page(since, 100, Some("meta"), cursor.as_deref())?;
            for env in &events {
                let id = env
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if !id.is_empty() && (!seen.insert(id.clone()) || self.seen_ids.contains(&id)) {
                    continue;
                }
                if event::verify(env, &self.verifying).is_err() {
                    continue;
                }
                let created = event::created_at(env);
                if created > self.state.last_seen {
                    self.state.last_seen = created;
                }
                let data = match event::data(env, &self.signing) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let k = data
                    .get("k")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let tag = data
                    .get("t")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if tag == self.machine.tag {
                    if !id.is_empty() {
                        self.seen_ids.insert(id);
                    }
                    continue;
                }
                match k.as_str() {
                    "hello" => {
                        if let Some(addrs) = data.get("addrs").and_then(Value::as_array) {
                            for a in addrs.iter().filter_map(Value::as_str) {
                                self.insert_endpoint(&tag, a);
                            }
                        }
                        if let Some(addrs) = data.get("udp").and_then(Value::as_array) {
                            for a in addrs.iter().filter_map(Value::as_str) {
                                self.insert_udp_endpoint(&tag, a);
                            }
                        }
                        let root = data
                            .get("root")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if root.is_empty() {
                            // no-op
                        } else if root == own_root {
                            if self.peer_manifests.remove(&tag).is_some() {
                                info!("converged with {tag}");
                            }
                            self.peer_roots.insert(tag.clone(), root);
                        } else if self.peer_roots.get(&tag).map(|r| r.as_str())
                            != Some(root.as_str())
                        {
                            match self.fetch_manifest_for_peer(&tag, &root) {
                                Ok(()) => {
                                    self.peer_roots.insert(tag.clone(), root);
                                }
                                Err(e) => debug!(
                                    "manifest fetch from {tag} failed: {e:#} (retry next hello)"
                                ),
                            }
                        }
                    }
                    "piece_req" => {
                        if let Ok(msg) = serde_json::from_value::<PieceReqMsg>(data.clone()) {
                            if !msg.fh.is_empty() && !msg.idx.is_empty() {
                                piece_reqs.push((msg.fh, msg.idx));
                            }
                        }
                    }
                    "offer" => {
                        if let Ok(msg) = serde_json::from_value::<OfferMsg>(data.clone()) {
                            if msg.to == self.machine.tag {
                                for a in &msg.addrs {
                                    self.insert_udp_endpoint(&tag, a);
                                }
                                if self.offers_seen.insert(msg.nonce.clone()) {
                                    if !msg.ack && !msg.addrs.is_empty() {
                                        let my_addrs = self._direct_server.udp_candidates();
                                        if let Err(e) = self.publish_offer(
                                            &tag, &my_addrs, msg.win, &msg.nonce, true,
                                        ) {
                                            debug!("offer ack publish failed: {e:#}");
                                        }
                                    }
                                    if !msg.addrs.is_empty() {
                                        self.pending_punches.insert(
                                            tag.clone(),
                                            PunchSchedule {
                                                win: msg.win,
                                                addrs: msg.addrs.clone(),
                                                attempted: false,
                                                attempted_at: None,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                    "done" => debug!("peer {tag} finished a file"),
                    _ => {} // manifest pages are fetched by root label / direct
                }
                if !id.is_empty() {
                    self.seen_ids.insert(id);
                    if self.seen_ids.len() > 100_000 {
                        self.seen_ids.clear();
                    }
                }
            }
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        Ok(piece_reqs)
    }

    // ------------------------------------------------------------ local state

    pub(crate) fn remove_pending_file(&mut self, path: &str) {
        if let Some(p) = self.state.pending.remove(path) {
            let _ = fs::remove_file(transfer::partial_path(&self.folder, &p.hash));
        }
    }
}

pub(crate) fn repair_backoff(attempts: u32) -> i64 {
    // 30s, 60s, 120s, … capped at 600s (attempts is 1-based).
    let shift = attempts.saturating_sub(1).min(5);
    (30i64 << shift).min(600)
}
