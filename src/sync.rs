use anyhow::{bail, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use log::{debug, info, warn};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, Machine};
use crate::crypto;
use crate::event;
use crate::rabta::Rabta;
use crate::state::{FileMeta, Pending, State};
use crate::util::{self, DEFAULT_CHUNK_SIZE};

const TICK_SECS: u64 = 1;
const HEARTBEAT_SECS: i64 = 300;
const BACKOFF_MAX_SECS: u64 = 300;
// Bounded parallelism: enough to hide relay round trips, low enough to stay
// clear of the relay's rate limits.
const SERVE_WORKERS_MAX: usize = 4;
const DOWNLOAD_WORKERS_MAX: usize = 3;
// Grow back one worker this often while no new 429s arrive.
const GROW_AFTER_SECS: u64 = 60;
// Event-size bounds for batched protocol messages.
const TREE_REQ_MAX: usize = 128;
const TREE_RESP_MAX: usize = 64;
const META_REQ_MAX: usize = 100;
const PIECE_REQ_MAX: usize = 256;
const SERVE_REPAIR_MAX: usize = 256;
// Repair request backoff: 30s, 60s, 2m, ... capped at 10m.
const REPAIR_BASE: i64 = 30;
const REPAIR_MAX: i64 = 600;

pub struct SyncCtx {
    folder: PathBuf,
    cfg: Config,
    machine: Machine,
    state: State,
    rabta: Rabta,
    signing: SigningKey,
    verifying: VerifyingKey,
    serve_workers: usize,
    download_workers: usize,
    last_429: u32,
    last_tune: Instant,
    last_root: String,
    /// Root hash last advertised by each peer.
    peer_roots: HashMap<String, String>,
    /// Node prefixes still to compare with each peer.
    dissect: HashMap<String, BTreeSet<String>>,
    /// Paths whose file metadata we still need from each peer.
    meta_want: HashMap<String, BTreeSet<String>>,
    /// Event ids already processed. The pull overlaps the last second to
    /// avoid gaps, so without this the newest events would replay every tick
    /// (re-queueing tree nodes forever). Bounded; cleared when it grows.
    seen_ids: HashSet<String>,
    /// Last fingerprint seen per peer node, so a replayed or stale response
    /// never re-queues children we already descended into.
    seen_nodes: HashMap<String, String>,
}

#[derive(Clone, Debug)]
struct RemoteFile {
    path: String,
    size: u64,
    mtime: i64,
    hash: String,
    total: u32,
    chunk_size: u32,
}

/// Merkle trie over files keyed by H(path). A node's hash depends only on the
/// subtree beneath a bit prefix, so two nodes with different file sets can
/// still compare any prefix and descend only where they differ.
struct TrieNode {
    hash: [u8; 32],
    kind: TrieKind,
}

enum TrieKind {
    Empty,
    Leaf { key: [u8; 32], path: String, leaf: [u8; 32] },
    Branch(Box<TrieNode>, Box<TrieNode>),
}

fn empty_hash() -> [u8; 32] {
    crypto::sha256(b"syncku/empty/v1")
}

fn leaf_hash(path: &str, m: &FileMeta) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"syncku/leaf/v1");
    h.update(path.as_bytes());
    h.update([0]);
    h.update(m.size.to_le_bytes());
    h.update(m.chunk_size.to_le_bytes());
    h.update(hex::decode(&m.hash).unwrap_or_default());
    h.finalize().into()
}

impl TrieNode {
    fn empty() -> Self {
        Self { hash: empty_hash(), kind: TrieKind::Empty }
    }

    fn leaf(key: [u8; 32], path: String, leaf: [u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"syncku/single/v1");
        h.update(key);
        h.update(leaf);
        Self { hash: h.finalize().into(), kind: TrieKind::Leaf { key, path, leaf } }
    }

    fn branch(a: Self, b: Self) -> Self {
        let mut h = Sha256::new();
        h.update(b"syncku/node/v1");
        h.update(a.hash);
        h.update(b.hash);
        Self { hash: h.finalize().into(), kind: TrieKind::Branch(Box::new(a), Box::new(b)) }
    }

    fn build(entries: &[([u8; 32], String, [u8; 32])], depth: usize) -> Self {
        match entries.len() {
            0 => return Self::empty(),
            1 => {
                let (key, path, leaf) = &entries[0];
                return Self::leaf(*key, path.clone(), *leaf);
            }
            _ => {}
        }
        if depth >= 256 {
            // Key collision (practically impossible): fold into one leaf.
            let mut acc = entries[0].2;
            for e in &entries[1..] {
                let mut h = Sha256::new();
                h.update(acc);
                h.update(e.2);
                acc = h.finalize().into();
            }
            return Self::leaf(entries[0].0, entries[0].1.clone(), acc);
        }
        let bit = |k: &[u8; 32]| (k[depth / 8] >> (7 - depth % 8)) & 1;
        let mid = entries.partition_point(|e| bit(&e.0) == 0);
        if mid == 0 || mid == entries.len() {
            return Self::build(entries, depth + 1);
        }
        let left = Self::build(&entries[..mid], depth + 1);
        let right = Self::build(&entries[mid..], depth + 1);
        Self::branch(left, right)
    }

    fn lookup(&self, bits: &str) -> Option<&TrieNode> {
        let mut cur = self;
        for ch in bits.chars() {
            match &cur.kind {
                TrieKind::Branch(a, b) => cur = if ch == '0' { a } else { b },
                _ => return None,
            }
        }
        Some(cur)
    }

    /// Hash at a prefix; prefixes beyond this tree are empty.
    fn hash_at(&self, bits: &str) -> [u8; 32] {
        self.lookup(bits).map(|n| n.hash).unwrap_or_else(empty_hash)
    }

    fn describe(&self, bits: &str) -> Value {
        // Compare the node at the requested prefix, not the root.
        let Some(node) = self.lookup(bits) else {
            return json!({"b": bits, "k": "E"});
        };
        match &node.kind {
            TrieKind::Empty => json!({"b": bits, "k": "E"}),
            TrieKind::Leaf { key, path, leaf } => json!({
                "b": bits, "k": "L", "key": hex::encode(key),
                "p": path, "lh": hex::encode(leaf),
            }),
            TrieKind::Branch(a, b) => json!({
                "b": bits, "k": "N",
                "c0": hex::encode(a.hash), "c1": hex::encode(b.hash),
            }),
        }
    }
}

impl SyncCtx {
    pub fn new(folder: PathBuf, cfg: Config, machine: Machine) -> Result<Self> {
        fs::create_dir_all(State::dir(&folder))?;
        fs::create_dir_all(State::partial_dir(&folder))?;
        let state = State::load(&folder)?;
        let signing = cfg.signing_key()?;
        let verifying = cfg.public_key()?;
        let rabta = Rabta::new(&cfg.relay_base(), &cfg.owner());
        Ok(Self {
            folder,
            cfg,
            machine,
            state,
            rabta,
            signing,
            verifying,
            serve_workers: SERVE_WORKERS_MAX,
            download_workers: DOWNLOAD_WORKERS_MAX,
            last_429: 0,
            last_tune: Instant::now(),
            last_root: String::new(),
            peer_roots: HashMap::new(),
            dissect: HashMap::new(),
            meta_want: HashMap::new(),
            seen_ids: HashSet::new(),
            seen_nodes: HashMap::new(),
        })
    }

    pub fn run(&mut self) -> Result<()> {
        info!("syncku {} | tag {} | relay {}", self.folder.display(), self.machine.tag, self.cfg.relay_base());
        let mut backoff = TICK_SECS;
        let mut last_heartbeat: i64 = 0;
        loop {
            let t0 = Instant::now();
            match self.tick(&mut last_heartbeat) {
                Ok(()) => backoff = TICK_SECS,
                Err(e) => {
                    warn!("tick failed: {:#}", e);
                    backoff = backoff.saturating_mul(2).min(BACKOFF_MAX_SECS);
                }
            }
            if let Err(e) = self.state.save(&self.folder) {
                warn!("state save failed: {:#}", e);
            }
            let wait = Duration::from_secs(backoff).saturating_sub(t0.elapsed());
            debug!("next tick in {}s", wait.as_secs());
            thread::sleep(wait);
        }
    }

    fn tick(&mut self, last_heartbeat: &mut i64) -> Result<()> {
        self.tune_workers();
        let local = self.scan_local()?;
        let trie = self.build_trie(&local);
        let root = hex::encode(trie.hash);
        let now = util::now_secs();
        if root != self.last_root || now - *last_heartbeat >= HEARTBEAT_SECS {
            self.publish_hello(&root, local.len())?;
            self.last_root = root;
            *last_heartbeat = now;
        }
        self.pull_events(&local, &trie)?;
        self.send_tree_requests()?;
        self.send_meta_requests()?;
        self.download_pending()?;
        Ok(())
    }

    fn tune_workers(&mut self) {
        let now429 = self.rabta.rate_limited();
        if now429 > self.last_429 {
            self.last_429 = now429;
            self.serve_workers = (self.serve_workers / 2).max(1);
            self.download_workers = (self.download_workers / 2).max(1);
            self.last_tune = Instant::now();
            warn!("relay rate limited ({} x 429); workers -> serve={} download={}", now429, self.serve_workers, self.download_workers);
        } else if self.last_tune.elapsed() >= Duration::from_secs(GROW_AFTER_SECS) {
            self.last_tune = Instant::now();
            if self.serve_workers < SERVE_WORKERS_MAX { self.serve_workers += 1; }
            if self.download_workers < DOWNLOAD_WORKERS_MAX { self.download_workers += 1; }
        }
    }

    fn scan_local(&self) -> Result<BTreeMap<String, FileMeta>> {
        let mut out = BTreeMap::new();
        for entry in walkdir::WalkDir::new(&self.folder).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() { continue; }
            let rel = util::rel_path(entry.path().strip_prefix(&self.folder).unwrap_or(entry.path()));
            if !util::is_safe_rel(&rel) || util::is_internal(&rel) { continue; }
            let meta = fs::metadata(entry.path())?;
            let size = meta.len();
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
            let total = if size == 0 { 0 } else { size.div_ceil(DEFAULT_CHUNK_SIZE as u64) as u32 };
            let hash = self.file_hash_cached(&rel, size, mtime, total)?;
            out.insert(rel, FileMeta { size, mtime, hash, total, chunk_size: DEFAULT_CHUNK_SIZE as u32 });
        }
        Ok(out)
    }

    fn file_hash_cached(&self, rel: &str, size: u64, mtime: i64, total: u32) -> Result<String> {
        if let Some(f) = self.state.files.get(rel) {
            if f.size == size && f.mtime == mtime && f.total == total { return Ok(f.hash.clone()); }
        }
        let (h, _, _) = hash_file(&self.folder.join(rel), DEFAULT_CHUNK_SIZE)?;
        Ok(hex::encode(h))
    }

    fn build_trie(&self, local: &BTreeMap<String, FileMeta>) -> TrieNode {
        let mut entries: Vec<([u8; 32], String, [u8; 32])> = local
            .iter()
            .map(|(path, m)| (crypto::sha256(path.as_bytes()), path.clone(), leaf_hash(path, m)))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        TrieNode::build(&entries, 0)
    }

    // ---------------------------------------------------------------- publish

    fn publish_hello(&self, root: &str, files: usize) -> Result<()> {
        let data = json!({"v":2,"k":"hello","t":self.machine.tag,"root":root,"files":files});
        self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:hello".into()])?;
        info!("hello published ({} files, root {})", files, &root[..8.min(root.len())]);
        Ok(())
    }

    fn publish_meta(&self, data: Value, labels: Vec<String>) -> Result<()> {
        let env = event::make_envelope(&self.signing, &self.cfg.owner(), data, labels)?;
        self.rabta.publish(&env)
    }

    fn publish_tree_req(&self, bits: &[String]) -> Result<()> {
        let data = json!({"v":2,"k":"tree_req","t":self.machine.tag,"nodes":bits});
        self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:tree_req".into()])
    }

    fn publish_meta_req(&self, paths: &[String]) -> Result<()> {
        let data = json!({"v":2,"k":"meta_req","t":self.machine.tag,"paths":paths});
        self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:meta_req".into()])
    }

    fn publish_piece_req(&self, p: &Pending, indexes: &[u32]) -> Result<()> {
        let data = json!({"v":2,"k":"piece_req","t":self.machine.tag,"fh":p.hash,"idx":indexes});
        self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:piece_req".into(), format!("file:{}", p.hash)])
    }

    fn publish_done(&self, fh: &str) -> Result<()> {
        let data = json!({"v":2,"k":"done","t":self.machine.tag,"fh":fh});
        self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:done".into(), format!("file:{}", fh)])
    }

    // ------------------------------------------------------------------ pull

    fn pull_events(&mut self, local: &BTreeMap<String, FileMeta>, trie: &TrieNode) -> Result<()> {
        let mut remote: Vec<RemoteFile> = Vec::new();
        let mut piece_reqs: Vec<(String, Vec<u32>)> = Vec::new();
        let since = self.state.last_seen.saturating_sub(1);
        let mut cursor: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let (events, next) = self.rabta.list_page(since, 100, Some("meta"), cursor.as_deref())?;
            for env in events {
                let id = env.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !id.is_empty() && (!seen.insert(id.clone()) || self.seen_ids.contains(&id)) { continue; }
                let created = event::created_at(&env);
                if created > self.state.last_seen { self.state.last_seen = created; }
                if event::verify(&env, &self.verifying).is_err() { continue; }
                let data = match event::data(&env, &self.signing) { Ok(d) => d, Err(_) => continue };
                let k = data.get("k").and_then(|v| v.as_str()).unwrap_or("");
                let tag = data.get("t").and_then(|v| v.as_str()).unwrap_or("");
                if tag == self.machine.tag { continue; }
                let result: Result<()> = match k {
                    "hello" => self.on_hello(tag, &data, trie),
                    "tree_req" => self.on_tree_req(tag, &data, trie),
                    "tree_resp" => self.on_tree_resp(tag, &data, local, trie),
                    "meta_req" => self.on_meta_req(&data, local),
                    "file" => { self.on_file_meta(&data, &mut remote); Ok(()) }
                    "piece_req" => {
                        let fh = data.get("fh").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let idx: Vec<u32> = data.get("idx").and_then(|v| v.as_array())
                            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect())
                            .unwrap_or_default();
                        if !fh.is_empty() && !idx.is_empty() { piece_reqs.push((fh, idx)); }
                        Ok(())
                    }
                    "done" => { debug!("peer {} finished a file", tag); Ok(()) }
                    _ => Ok(()),
                };
                result?;
                if !id.is_empty() {
                    self.seen_ids.insert(id);
                    if self.seen_ids.len() > 100_000 { self.seen_ids.clear(); }
                }
            }
            match next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        self.serve_requests(&piece_reqs, local)?;
        self.plan_downloads(&remote)
    }

    fn on_hello(&mut self, tag: &str, data: &Value, trie: &TrieNode) -> Result<()> {
        let Some(root) = data.get("root").and_then(|v| v.as_str()) else { return Ok(()) };
        let mine = hex::encode(trie.hash);
        if root == mine {
            if self.dissect.remove(tag).is_some() {
                info!("tree converged with {}", tag);
            }
            self.meta_want.remove(tag);
            self.peer_roots.insert(tag.to_string(), root.to_string());
            return Ok(());
        }
        if self.peer_roots.get(tag).map(|r| r.as_str()) != Some(root) {
            self.peer_roots.insert(tag.to_string(), root.to_string());
            let queue = self.dissect.entry(tag.to_string()).or_default();
            queue.clear();
            queue.insert(String::new());
            info!("peer {} root {} differs; dissecting", tag, &root[..8.min(root.len())]);
        }
        Ok(())
    }

    fn on_tree_req(&mut self, tag: &str, data: &Value, trie: &TrieNode) -> Result<()> {
        let bits: Vec<String> = data.get("nodes").and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        if bits.is_empty() { return Ok(()); }
        let nodes: Vec<Value> = bits.iter().map(|b| trie.describe(b)).collect();
        let pages: Vec<&[Value]> = nodes.chunks(TREE_RESP_MAX).collect();
        let total = pages.len();
        for (i, page) in pages.into_iter().enumerate() {
            let data = json!({"v":2,"k":"tree_resp","t":self.machine.tag,"i":i,"n":total,"nodes":page});
            self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:tree_resp".into()])?;
        }
        debug!("answered tree_req from {} ({} nodes)", tag, bits.len());
        Ok(())
    }

    fn on_tree_resp(&mut self, tag: &str, data: &Value, local: &BTreeMap<String, FileMeta>, trie: &TrieNode) -> Result<()> {
        let nodes = match data.get("nodes").and_then(|v| v.as_array()) { Some(n) => n.clone(), None => return Ok(()) };
        let mut to_walk: Vec<String> = Vec::new();
        let mut meta_paths: Vec<String> = Vec::new();
        for node in nodes {
            let bits = node.get("b").and_then(|v| v.as_str()).unwrap_or("");
            let kind = node.get("k").and_then(|v| v.as_str()).unwrap_or("");
            // A response can arrive late or be replayed; only act on nodes
            // whose content changed since we last looked at this prefix.
            let fingerprint = match kind {
                "N" => format!(
                    "N:{}:{}",
                    node.get("c0").and_then(|v| v.as_str()).unwrap_or(""),
                    node.get("c1").and_then(|v| v.as_str()).unwrap_or("")
                ),
                "L" => format!(
                    "L:{}:{}",
                    node.get("p").and_then(|v| v.as_str()).unwrap_or(""),
                    node.get("lh").and_then(|v| v.as_str()).unwrap_or("")
                ),
                _ => continue,
            };
            let key = format!("{}:{}", tag, bits);
            if self.seen_nodes.get(&key) == Some(&fingerprint) { continue; }
            self.seen_nodes.insert(key, fingerprint);
            if self.seen_nodes.len() > 50_000 { self.seen_nodes.clear(); }
            match kind {
                "N" => {
                    for (side, child_bits) in [("c0", format!("{}0", bits)), ("c1", format!("{}1", bits))] {
                        let peer = node.get(side).and_then(|v| v.as_str()).unwrap_or("");
                        let mine = hex::encode(trie.hash_at(&child_bits));
                        if peer != mine { to_walk.push(child_bits); }
                    }
                }
                "L" => {
                    let path = node.get("p").and_then(|v| v.as_str()).unwrap_or("");
                    let peer_leaf = node.get("lh").and_then(|v| v.as_str()).unwrap_or("");
                    if path.is_empty() || !util::is_safe_rel(path) { continue; }
                    let mine = local.get(path).map(|m| hex::encode(leaf_hash(path, m)));
                    if mine.as_deref() != Some(peer_leaf) && !self.state.pending.contains_key(path) {
                        meta_paths.push(path.to_string());
                    }
                }
                _ => {}
            }
        }
        if !to_walk.is_empty() {
            let queue = self.dissect.entry(tag.to_string()).or_default();
            for bits in to_walk {
                if bits.len() <= 256 && queue.len() < 4096 { queue.insert(bits); }
            }
            debug!("dissect queue for {}: {} pending", tag, queue.len());
        }
        if !meta_paths.is_empty() {
            let want = self.meta_want.entry(tag.to_string()).or_default();
            for path in meta_paths {
                if want.len() < 4096 { want.insert(path); }
            }
        }
        Ok(())
    }

    fn on_meta_req(&mut self, data: &Value, local: &BTreeMap<String, FileMeta>) -> Result<()> {
        let paths: Vec<String> = data.get("paths").and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let mut sent = 0;
        for path in paths {
            let Some(m) = local.get(&path) else { continue };
            let data = json!({"v":2,"k":"file","t":self.machine.tag,"p":path,"fh":m.hash,"fs":m.size,"m":m.mtime,"n":m.total,"cs":m.chunk_size});
            self.publish_meta(data, vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:file".into(), format!("file:{}", m.hash)])?;
            sent += 1;
        }
        debug!("answered meta_req ({} files)", sent);
        Ok(())
    }

    fn on_file_meta(&mut self, data: &Value, remote: &mut Vec<RemoteFile>) {
        let p = data.get("p").and_then(|v| v.as_str()).unwrap_or("");
        let fh = data.get("fh").and_then(|v| v.as_str()).unwrap_or("");
        let fs = data.get("fs").and_then(|v| v.as_u64()).unwrap_or(0);
        let m = data.get("m").and_then(|v| v.as_i64()).unwrap_or(0);
        let n = data.get("n").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let cs = data.get("cs").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_CHUNK_SIZE as u64) as u32;
        if util::is_safe_rel(p) && !util::is_internal(p) && !fh.is_empty() {
            remote.push(RemoteFile { path: p.to_string(), size: fs, mtime: m, hash: fh.to_string(), total: n, chunk_size: cs });
        }
    }

    fn send_tree_requests(&mut self) -> Result<()> {
        let mut batches: Vec<(String, Vec<String>)> = Vec::new();
        for (tag, queue) in self.dissect.iter_mut() {
            let mut batch = Vec::new();
            while batch.len() < TREE_REQ_MAX {
                match queue.pop_first() {
                    Some(bits) => batch.push(bits),
                    None => break,
                }
            }
            if !batch.is_empty() { batches.push((tag.clone(), batch)); }
        }
        for (_tag, batch) in batches {
            debug!("sending tree_req for {} node(s): {:?}", batch.len(), batch.iter().take(4).map(|b| b.chars().take(24).collect::<String>()).collect::<Vec<_>>());
            self.publish_tree_req(&batch)?;
        }
        Ok(())
    }

    fn send_meta_requests(&mut self) -> Result<()> {
        let mut batches: Vec<Vec<String>> = Vec::new();
        for want in self.meta_want.values_mut() {
            let mut batch = Vec::new();
            while batch.len() < META_REQ_MAX {
                match want.pop_first() {
                    Some(path) => batch.push(path),
                    None => break,
                }
            }
            if !batch.is_empty() { batches.push(batch); }
        }
        for batch in batches {
            debug!("sending meta_req for {} path(s)", batch.len());
            self.publish_meta_req(&batch)?;
        }
        Ok(())
    }

    fn plan_downloads(&mut self, remote: &[RemoteFile]) -> Result<()> {
        for r in remote {
            if util::is_internal(&r.path) || !util::is_safe_rel(&r.path) { continue; }
            let local = self.folder.join(&r.path);
            if let Some(f) = self.state.files.get(&r.path) {
                if f.hash == r.hash { continue; }
            }
            if local.exists() {
                let meta = fs::metadata(&local)?;
                if meta.len() == r.size {
                    let (h, _, _) = hash_file(&local, r.chunk_size as usize)?;
                    if hex::encode(h) == r.hash {
                        self.state.files.insert(r.path.clone(), FileMeta { size: r.size, mtime: r.mtime, hash: r.hash.clone(), total: r.total, chunk_size: r.chunk_size });
                        continue;
                    }
                }
            }
            if self.state.pending.contains_key(&r.path) { continue; }
            self.state.pending.insert(r.path.clone(), Pending { path: r.path.clone(), size: r.size, mtime: r.mtime, hash: r.hash.clone(), total: r.total, chunk_size: r.chunk_size, have: vec![], next_retry_at: 0, last_piece_at: 0, repair_attempts: 0 });
            info!("queued {} ({} bytes)", r.path, r.size);
        }
        Ok(())
    }

    /// Serve explicitly requested piece indexes. Batches are split over serve
    /// workers, each publishing its own pieces concurrently.
    fn serve_requests(&mut self, requests: &[(String, Vec<u32>)], local: &BTreeMap<String, FileMeta>) -> Result<()> {
        let mut by_hash: HashMap<String, String> = HashMap::new();
        for (path, m) in local { by_hash.insert(m.hash.clone(), path.clone()); }
        for (fh, indexes) in requests {
            let Some(path) = by_hash.get(fh).cloned() else { continue };
            let Some(m) = local.get(&path).cloned() else { continue };
            let local_path = self.folder.join(&path);
            if !local_path.is_file() || m.total == 0 { continue; }
            let mut seen = HashSet::new();
            let indexes: Vec<u32> = indexes.iter().copied()
                .filter(|i| *i < m.total)
                .filter(|i| seen.insert(*i))
                .take(SERVE_REPAIR_MAX)
                .collect();
            if indexes.is_empty() { continue; }
            let workers = self.serve_workers.min(indexes.len()).max(1);
            let per = indexes.len().div_ceil(workers);
            let results: Vec<Result<u32>> = thread::scope(|scope| {
                let mut handles = Vec::new();
                for batch in indexes.chunks(per) {
                    let rabta = self.rabta.clone();
                    let signing = self.signing.clone();
                    let owner = self.cfg.owner();
                    let tag = self.machine.tag.clone();
                    let path = local_path.clone();
                    let fh = fh.clone();
                    let total = m.total;
                    let chunk_size = m.chunk_size as usize;
                    let batch = batch.to_vec();
                    handles.push(scope.spawn(move || {
                        publish_piece_batch(&rabta, &signing, &owner, &tag, &path, &fh, total, chunk_size, &batch)
                    }));
                }
                handles.into_iter().map(|h| h.join().expect("serve worker panicked")).collect()
            });
            let mut sent = 0u32;
            for r in results {
                match r {
                    Ok(n) => sent += n,
                    Err(e) => warn!("serve {}: {:#}", path, e),
                }
            }
            info!("served {} pieces for {}", sent, path);
        }
        Ok(())
    }

    /// Download up to `download_workers` pending files in parallel, smallest
    /// first. Workers only touch their own partial file and return progress;
    /// shared state is updated on this thread after they join.
    fn download_pending(&mut self) -> Result<()> {
        let mut items: Vec<Pending> = self.state.pending.values().cloned().collect();
        items.sort_by(|a, b| a.size.cmp(&b.size).then(a.path.cmp(&b.path)));
        items.truncate(self.download_workers.max(1));

        let now = util::now_secs();
        for p in &items {
            if now < p.next_retry_at { continue; }
            let have: HashSet<u32> = p.have.iter().copied().collect();
            let missing: Vec<u32> = (0..p.total).filter(|i| !have.contains(i)).take(PIECE_REQ_MAX).collect();
            if missing.is_empty() { continue; }
            self.publish_piece_req(p, &missing)?;
            debug!("requested {} pieces for {}", missing.len(), p.path);
        }

        let outcomes: Vec<(Pending, Result<(Vec<u32>, i64)>)> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for p in items {
                let folder = self.folder.clone();
                let rabta = self.rabta.clone();
                let signing = self.signing.clone();
                let verifying = self.verifying.clone();
                handles.push(scope.spawn(move || {
                    let res = fetch_pieces(&folder, &rabta, &signing, &verifying, &p);
                    (p, res)
                }));
            }
            handles.into_iter().map(|h| h.join().expect("download worker panicked")).collect()
        });

        for (p, res) in outcomes {
            match res {
                Ok((got, newest)) => {
                    let progressed = got.len() > p.have.len();
                    if let Some(entry) = self.state.pending.get_mut(&p.path) {
                        entry.have = got.clone();
                        entry.last_piece_at = entry.last_piece_at.max(newest);
                        if progressed {
                            entry.repair_attempts = 0;
                            entry.next_retry_at = 0;
                        }
                    }
                    if got.len() as u32 == p.total {
                        self.finalize_download(&p)?;
                    } else {
                        info!("{}: {}/{} pieces", p.path, got.len(), p.total);
                        self.note_stall(&p, progressed)?;
                    }
                }
                Err(e) => warn!("download {}: {:#}", p.path, e),
            }
        }
        Ok(())
    }

    /// Exponential backoff for a file whose pieces stopped arriving.
    fn note_stall(&mut self, p: &Pending, _progressed: bool) -> Result<()> {
        let now = util::now_secs();
        let (attempts, next_retry_at) = match self.state.pending.get(&p.path) {
            Some(entry) => (entry.repair_attempts, entry.next_retry_at),
            None => return Ok(()),
        };
        // Count one attempt per backoff round, not per tick.
        if now < next_retry_at { return Ok(()); }
        let attempts = attempts.saturating_add(1);
        let backoff = repair_backoff(attempts);
        if let Some(entry) = self.state.pending.get_mut(&p.path) {
            entry.repair_attempts = attempts;
            entry.next_retry_at = now + backoff;
        }
        if attempts >= 5 {
            warn!("{}: still missing pieces after {} rounds; retrying in {}s (is the peer online?)", p.path, attempts, backoff);
        } else {
            debug!("{}: retrying missing pieces in {}s", p.path, backoff);
        }
        Ok(())
    }

    fn finalize_download(&mut self, p: &Pending) -> Result<()> {
        let partial = State::partial_dir(&self.folder).join(format!("{}.part", p.hash));
        let (h, _, _) = hash_file(&partial, p.chunk_size as usize)?;
        if hex::encode(h) != p.hash { bail!("hash mismatch for {}", p.path); }
        let dest = self.folder.join(&p.path);
        util::ensure_parent(&dest)?;
        fs::rename(&partial, &dest)?;
        self.state.files.insert(p.path.clone(), FileMeta { size: p.size, mtime: p.mtime, hash: p.hash.clone(), total: p.total, chunk_size: p.chunk_size });
        self.state.pending.remove(&p.path);
        if let Err(e) = self.publish_done(&p.hash) { debug!("done publish failed: {:#}", e); }
        info!("pulled {} ({} bytes)", p.path, p.size);
        Ok(())
    }
}

fn repair_backoff(attempts: u32) -> i64 {
    REPAIR_BASE.saturating_mul(1i64 << attempts.min(5)).min(REPAIR_MAX)
}

/// Pull piece events for one pending file, write verified chunks into its
/// partial file, and return the indexes now present plus the newest event
/// timestamp seen. Runs on a worker thread.
fn fetch_pieces(
    folder: &Path,
    rabta: &Rabta,
    signing: &SigningKey,
    verifying: &VerifyingKey,
    p: &Pending,
) -> Result<(Vec<u32>, i64)> {
    let mut got = p.have.clone();
    let mut got_set: HashSet<u32> = got.iter().copied().collect();
    if got.len() as u32 == p.total { return Ok((got, p.last_piece_at)); }
    // The relay lists newest first, so only read events newer than the last
    // fetch: a fresh transfer completes in a few pages instead of rescanning
    // the whole file history every tick. Once a file has stalled, rescan from
    // the start: cursor pages can shift while the peer publishes, which loses
    // events past the boundary. Events expire after 300s, so a rescan is
    // bounded by the relay's own retention window.
    let since = if p.repair_attempts > 0 || p.last_piece_at == 0 {
        0
    } else {
        p.last_piece_at.saturating_sub(1)
    };
    let mut newest = p.last_piece_at;
    let partial = State::partial_dir(folder).join(format!("{}.part", p.hash));
    util::ensure_parent(&partial)?;
    let mut f = fs::OpenOptions::new().create(true).read(true).write(true).open(&partial)?;
    f.set_len(p.size)?;
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    loop {
        let (events, next) = rabta.list_page(since, 100, Some(&format!("piece:{}", p.hash)), cursor.as_deref())?;
        for env in events {
            let lbls = event::labels(&env);
            if !lbls.iter().any(|l| l == "kind:piece") { continue; }
            let created = event::created_at(&env);
            if created > newest { newest = created; }
            if event::verify(&env, verifying).is_err() { continue; }
            let bytes = match event::bytes(&env, signing) { Ok(b) => b, Err(_) => continue };
            let (index, total, plain_len, chunk_hash, chunk) = match decode_piece_payload(&bytes) { Ok(v) => v, Err(_) => continue };
            if index >= p.total || total != p.total || got_set.contains(&index) { continue; }
            if chunk.len() != plain_len as usize { continue; }
            if crypto::sha256(&chunk) != chunk_hash { continue; }
            f.seek(SeekFrom::Start(index as u64 * p.chunk_size as u64))?;
            f.write_all(&chunk)?;
            got_set.insert(index);
            got.push(index);
        }
        if got.len() as u32 == p.total { break; }
        match next {
            Some(n) if seen_cursors.insert(n.clone()) => cursor = Some(n),
            _ => break,
        }
    }
    f.flush()?;
    Ok((got, newest))
}

/// Publish a set of piece events for one file. Runs on a worker thread.
#[allow(clippy::too_many_arguments)]
fn publish_piece_batch(
    rabta: &Rabta,
    signing: &SigningKey,
    owner: &str,
    tag: &str,
    path: &Path,
    fh: &str,
    total: u32,
    chunk_size: usize,
    indexes: &[u32],
) -> Result<u32> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut sent = 0u32;
    for &index in indexes {
        file.seek(SeekFrom::Start(index as u64 * chunk_size as u64))?;
        let n = read_chunk(&mut file, &mut buf)?;
        let ch = crypto::sha256(&buf[..n]);
        let payload = encode_piece_payload(index, total, n as u32, &ch, &buf[..n]);
        let sealed = crypto::encrypt_bytes(&signing.to_bytes(), &payload)?;
        let labels = vec![
            format!("machine:{}", tag),
            "kind:piece".into(),
            format!("piece:{}", fh),
            format!("i:{}", index),
            format!("n:{}", total),
        ];
        let env = event::make_envelope_raw(signing, owner, sealed, labels)?;
        rabta.publish(&env)?;
        sent += 1;
    }
    Ok(sent)
}

fn encode_piece_payload(index: u32, total: u32, plain_len: u32, chunk_hash: &[u8; 32], chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 4 + 4 + 32 + chunk.len());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&plain_len.to_be_bytes());
    out.extend_from_slice(chunk_hash);
    out.extend_from_slice(chunk);
    out
}

fn decode_piece_payload(bytes: &[u8]) -> Result<(u32, u32, u32, [u8; 32], Vec<u8>)> {
    if bytes.len() < 44 { bail!("piece payload too short"); }
    let index = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let total = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    let plain_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let mut ch = [0u8; 32];
    ch.copy_from_slice(&bytes[12..44]);
    Ok((index, total, plain_len, ch, bytes[44..].to_vec()))
}

fn hash_file(path: &Path, chunk_size: usize) -> Result<([u8; 32], u64, u32)> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut chunks = 0u32;
    loop {
        let n = read_chunk(&mut file, &mut buf)?;
        if n == 0 { break; }
        hasher.update(crypto::sha256(&buf[..n]));
        size += n as u64;
        chunks += 1;
    }
    Ok((hasher.finalize().into(), size, chunks))
}

fn read_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 { break; }
        filled += n;
    }
    Ok(filled)
}
