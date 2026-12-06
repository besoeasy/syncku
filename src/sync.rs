use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use log::{debug, info, warn};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, Machine};
use crate::crypto;
use crate::event::{self, TTL};
use crate::rabta::Rabta;
use crate::state::{FileMeta, Pending, State};
use crate::util::{self, DEFAULT_CHUNK_SIZE};

const TICK_SECS: u64 = 1;
const HEARTBEAT_SECS: i64 = 300;
const BACKOFF_MAX_SECS: u64 = 300;

pub struct SyncCtx {
    folder: PathBuf,
    cfg: Config,
    machine: Machine,
    state: State,
    rabta: Rabta,
    signing: SigningKey,
    verifying: VerifyingKey,
    serve_offset: HashMap<String, u32>,
}

#[derive(Clone, Debug)]
struct RemoteFile {
    path: String,
    size: u64,
    mtime: i64,
    hash: String,
    total: u32,
    chunk_size: u32,
    from: String,
}

impl SyncCtx {
    pub fn new(folder: PathBuf, cfg: Config, machine: Machine) -> Result<Self> {
        fs::create_dir_all(State::dir(&folder))?;
        fs::create_dir_all(State::partial_dir(&folder))?;
        let state = State::load(&folder)?;
        let signing = cfg.signing_key()?;
        let verifying = cfg.public_key()?;
        let rabta = Rabta::new(&cfg.relay_base(), &cfg.owner());
        Ok(Self { folder, cfg, machine, state, rabta, signing, verifying, serve_offset: HashMap::new() })
    }

    pub fn run(&mut self) -> Result<()> {
        info!("syncku {} | tag {} | relay {}", self.folder.display(), self.machine.tag, self.cfg.relay_base());
        let mut backoff = TICK_SECS;
        let mut last_heartbeat: i64 = 0;
        loop {
            let t0 = Instant::now();
            match self.tick(&mut last_heartbeat) {
                Ok(()) => { backoff = TICK_SECS; }
                Err(e) => {
                    warn!("tick failed: {:#}", e);
                    backoff = (backoff.saturating_mul(2)).min(BACKOFF_MAX_SECS);
                }
            }
            if let Err(e) = self.state.save(&self.folder) { warn!("state save failed: {:#}", e); }
            let elapsed = t0.elapsed();
            let wait = Duration::from_secs(backoff).saturating_sub(elapsed);
            debug!("next tick in {}s", wait.as_secs());
            thread::sleep(wait);
        }
    }

    fn tick(&mut self, last_heartbeat: &mut i64) -> Result<()> {
        let local = self.scan_local()?;
        let now = util::now_secs();
        if now - *last_heartbeat >= HEARTBEAT_SECS {
            self.publish_hello(&local)?;
            self.publish_manifest(&local)?;
            *last_heartbeat = now;
        }
        let (remote_files, requests) = self.pull_events()?;
        self.handle_requests(&requests, &local)?;
        self.plan_downloads(&remote_files)?;
        self.download_pending()?;
        Ok(())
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
            let total = if size == 0 { 0 } else { ((size + DEFAULT_CHUNK_SIZE as u64 - 1) / DEFAULT_CHUNK_SIZE as u64) as u32 };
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

    fn publish_hello(&self, local: &BTreeMap<String, FileMeta>) -> Result<()> {
        let data = serde_json::json!({"v":1,"k":"hello","t":self.machine.tag,"files":local.len()});
        let labels = vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:hello".into()];
        let env = event::make_envelope(&self.signing, &self.cfg.owner(), data, labels)?;
        self.rabta.publish(&env)?;
        info!("hello published ({} files)", local.len());
        Ok(())
    }

    fn publish_manifest(&mut self, local: &BTreeMap<String, FileMeta>) -> Result<()> {
        // publish one meta event per file so receivers know what exists
        for (path, m) in local {
            let data = serde_json::json!({"v":1,"k":"file","t":self.machine.tag,"p":path,"fh":m.hash,"fs":m.size,"m":m.mtime,"n":m.total,"cs":m.chunk_size});
            let labels = vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:file".into(), format!("file:{}", m.hash)];
            let env = event::make_envelope(&self.signing, &self.cfg.owner(), data, labels)?;
            self.rabta.publish(&env)?;
            self.state.files.insert(path.clone(), m.clone());
        }
        info!("manifest published ({} files)", local.len());
        Ok(())
    }

    fn pull_events(&mut self) -> Result<(Vec<RemoteFile>, Vec<(String,String,Vec<u32>)>)> {
        let mut remote = Vec::new();
        let mut requests: Vec<(String,String,Vec<u32>)> = Vec::new(); // (from, file_hash, missing)
        let since = self.state.last_seen;
        let mut cursor: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let (events, next) = self.rabta.list_page(since, 100, Some("meta"), cursor.as_deref())?;
            for env in events {
                let id = env.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
                if !id.is_empty() && !seen.insert(id.clone()) { continue; }
                let created = event::created_at(&env);
                if created > self.state.last_seen { self.state.last_seen = created; }
                if event::verify(&env, &self.verifying).is_err() { continue; }
                let data = match event::data(&env, &self.signing) { Ok(d)=>d, Err(_)=>continue };
                let k = data.get("k").and_then(|v|v.as_str()).unwrap_or("");
                let tag = data.get("t").and_then(|v|v.as_str()).unwrap_or("");
                if tag == self.machine.tag { continue; }
                match k {
                    "file" => {
                        let p = data.get("p").and_then(|v|v.as_str()).unwrap_or("");
                        let fh = data.get("fh").and_then(|v|v.as_str()).unwrap_or("");
                        let fs = data.get("fs").and_then(|v|v.as_u64()).unwrap_or(0);
                        let m = data.get("m").and_then(|v|v.as_i64()).unwrap_or(0);
                        let n = data.get("n").and_then(|v|v.as_u64()).unwrap_or(0) as u32;
                        let cs = data.get("cs").and_then(|v|v.as_u64()).unwrap_or(DEFAULT_CHUNK_SIZE as u64) as u32;
                        if util::is_safe_rel(p) && !util::is_internal(p) && !fh.is_empty() {
                            remote.push(RemoteFile { path: p.to_string(), size: fs, mtime: m, hash: fh.to_string(), total: n, chunk_size: cs, from: tag.to_string() });
                        }
                    }
                    "req" => {
                        let fh = data.get("fh").and_then(|v|v.as_str()).unwrap_or("").to_string();
                        let miss = data.get("miss").and_then(|v|v.as_array()).map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect()).unwrap_or_else(Vec::new);
                        if !fh.is_empty() { requests.push((tag.to_string(), fh, miss)); }
                    }
                    "hello" => { debug!("hello from {}", tag); }
                    _ => {}
                }
            }
            if let Some(n) = next { cursor = Some(n); } else { break; }
        }
        // dedupe remote by path keeping newest
        let mut by_path: HashMap<String, RemoteFile> = HashMap::new();
        for r in remote { by_path.insert(r.path.clone(), r); }
        let mut list: Vec<RemoteFile> = by_path.into_values().collect();
        // smallest first
        list.sort_by(|a,b| a.size.cmp(&b.size).then(a.path.cmp(&b.path)));
        Ok((list, requests))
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
                    let (h,_,_) = hash_file(&local, r.chunk_size as usize)?;
                    if hex::encode(h) == r.hash {
                        self.state.files.insert(r.path.clone(), FileMeta { size:r.size, mtime:r.mtime, hash:r.hash.clone(), total:r.total, chunk_size:r.chunk_size });
                        continue;
                    }
                }
            }
            if self.state.pending.contains_key(&r.path) { continue; }
            self.state.pending.insert(r.path.clone(), Pending { path:r.path.clone(), size:r.size, mtime:r.mtime, hash:r.hash.clone(), total:r.total, chunk_size:r.chunk_size, have:vec![], next_retry_at:0 });
            info!("queued {} ({} bytes)", r.path, r.size);
        }
        Ok(())
    }

    fn download_pending(&mut self) -> Result<()> {
        // smallest first
        let mut items: Vec<Pending> = self.state.pending.values().cloned().collect();
        items.sort_by(|a,b| a.size.cmp(&b.size).then(a.path.cmp(&b.path)));
        for p in items {
            if let Err(e) = self.download_one(&p) { warn!("download {}: {:#}", p.path, e); }
        }
        Ok(())
    }

    fn download_one(&mut self, p: &Pending) -> Result<()> {
        let local = self.folder.join(&p.path);
        // ask for pieces
        let have: HashSet<u32> = p.have.iter().copied().collect();
        let missing: Vec<u32> = (0..p.total).filter(|i| !have.contains(i)).collect();
        if missing.is_empty() {
            return self.finalize_download(p);
        }
        // request pieces (small event; no huge missing list)
        let req = serde_json::json!({"v":1,"k":"req","t":self.machine.tag,"fh":p.hash,"p":p.path,"need":missing.len()});
        let labels = vec![format!("machine:{}", self.machine.tag), "meta".into(), "kind:req".into(), format!("file:{}", p.hash)];
        let env = event::make_envelope(&self.signing, &self.cfg.owner(), req, labels)?;
        self.rabta.publish(&env)?;
        debug!("requested pieces for {} ({} missing)", p.path, missing.len());

        // fetch piece events (paginate)
        let mut got = p.have.clone();
        let mut got_set: HashSet<u32> = got.iter().copied().collect();
        let partial = State::partial_dir(&self.folder).join(format!("{}.part", p.hash));
        util::ensure_parent(&partial)?;
        let mut f = fs::OpenOptions::new().create(true).read(true).write(true).open(&partial)?;
        f.set_len(p.size)?;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        loop {
            let (events, next) = self.rabta.list_page(0, 100, Some(&format!("file:{}", p.hash)), cursor.as_deref())?;
            for env in events {
                let lbls = event::labels(&env);
                if !lbls.iter().any(|l| l=="kind:piece") { continue; }
                if event::verify(&env, &self.verifying).is_err() { continue; }
                let bytes = match event::bytes(&env, &self.signing) { Ok(b)=>b, Err(_)=>continue };
                let (index,total,plain_len,chunk_hash,chunk) = match decode_piece_payload(&bytes) { Ok(v)=>v, Err(_)=>continue };
                if index >= p.total || total != p.total || got_set.contains(&index) { continue; }
                if chunk.len() != plain_len as usize { continue; }
                if crypto::sha256(&chunk) != chunk_hash { continue; }
                f.seek(SeekFrom::Start(index as u64 * p.chunk_size as u64))?;
                f.write_all(&chunk)?;
                got_set.insert(index); got.push(index);
            }
            if got.len() as u32 == p.total { break; }
            match next {
                Some(n) if seen_cursors.insert(n.clone()) => cursor = Some(n),
                _ => break,
            }
        }
        f.flush()?; drop(f);
        if let Some(entry) = self.state.pending.get_mut(&p.path) { entry.have = got.clone(); }
        if got.len() as u32 == p.total { return self.finalize_download(p); }
        info!("{}: {}/{} pieces", p.path, got.len(), p.total);
        Ok(())
    }

    fn finalize_download(&mut self, p: &Pending) -> Result<()> {
        let partial = State::partial_dir(&self.folder).join(format!("{}.part", p.hash));
        let (h,_,_) = hash_file(&partial, p.chunk_size as usize)?;
        let hexh = hex::encode(h);
        if hexh != p.hash { bail!("hash mismatch for {}", p.path); }
        let dest = self.folder.join(&p.path);
        util::ensure_parent(&dest)?;
        fs::rename(&partial, &dest)?;
        self.state.files.insert(p.path.clone(), FileMeta { size:p.size, mtime:p.mtime, hash:p.hash.clone(), total:p.total, chunk_size:p.chunk_size });
        self.state.pending.remove(&p.path);
        info!("pulled {} ({} bytes)", p.path, p.size);
        Ok(())
    }

    fn handle_requests(&mut self, requests: &[(String,String,Vec<u32>)], local: &BTreeMap<String, FileMeta>) -> Result<()> {
        let mut by_hash: HashMap<String, String> = HashMap::new();
        for (path, m) in local { by_hash.insert(m.hash.clone(), path.clone()); }
        for (_from, fh, _miss) in requests {
            let Some(path) = by_hash.get(fh).cloned() else { continue };
            let Some(m) = local.get(&path).cloned() else { continue };
            let local_path = self.folder.join(&path);
            if !local_path.is_file() { continue; }
            let start = *self.serve_offset.get(fh).unwrap_or(&0);
            let mut file = File::open(&local_path)?;
            let mut buf = vec![0u8; m.chunk_size as usize];
            let mut sent = 0u32;
            let mut idx = start;
            while sent < 50 && sent < m.total {
                let index = idx % m.total;
                file.seek(SeekFrom::Start(index as u64 * m.chunk_size as u64))?;
                let n = read_chunk(&mut file, &mut buf)?;
                let ch = crypto::sha256(&buf[..n]);
                let payload = encode_piece_payload(index, m.total, n as u32, &ch, &buf[..n]);
                let sealed = crypto::encrypt_bytes(&self.signing.to_bytes(), &payload)?;
                let labels = vec![format!("machine:{}", self.machine.tag), "kind:piece".into(), format!("file:{}", fh), format!("i:{}", index), format!("n:{}", m.total)];
                let env = event::make_envelope_raw(&self.signing, &self.cfg.owner(), sealed, labels)?;
                self.rabta.publish(&env)?;
                idx = (idx + 1) % m.total;
                sent += 1;
            }
            self.serve_offset.insert(fh.clone(), idx);
            info!("served {} pieces for {} (offset {})", sent, path, idx);
        }
        Ok(())
    }
}

fn encode_piece_payload(index: u32, total: u32, plain_len: u32, chunk_hash: &[u8; 32], chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4+4+4+32+chunk.len());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&plain_len.to_be_bytes());
    out.extend_from_slice(chunk_hash);
    out.extend_from_slice(chunk);
    out
}
fn decode_piece_payload(bytes: &[u8]) -> Result<(u32,u32,u32,[u8;32],Vec<u8>)> {
    if bytes.len() < 44 { bail!("piece payload too short"); }
    let index = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let total = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    let plain_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let mut ch=[0u8;32]; ch.copy_from_slice(&bytes[12..44]);
    Ok((index,total,plain_len,ch,bytes[44..].to_vec()))
}

fn hash_file(path: &Path, chunk_size: usize) -> Result<([u8; 32], u64, u32)> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = Sha256::new();
    let mut size=0u64; let mut chunks=0u32;
    loop {
        let n = read_chunk(&mut file, &mut buf)?; if n==0 { break; }
        hasher.update(crypto::sha256(&buf[..n]));
        size += n as u64; chunks += 1;
    }
    Ok((hasher.finalize().into(), size, chunks))
}

fn read_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() { let n = file.read(&mut buf[filled..])?; if n==0 { break; } filled += n; }
    Ok(filled)
}
