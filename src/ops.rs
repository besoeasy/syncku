use anyhow::{bail, Context, Result};
use log::{debug, info, warn};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use crate::scan::Scan;
use crate::state::{FileMeta, Pending};
use crate::sync::{repair_backoff, PunchSchedule, SyncCtx, PIECE_REQ_MAX, SERVE_CAP};
use crate::transfer;
use crate::trash;
use crate::util;

impl SyncCtx {
    // ----------------------------------------------------------------- serve

    pub(crate) fn serve_requests(
        &mut self,
        requests: &[(String, Vec<u32>)],
        scan: &Scan,
    ) -> Result<()> {
        let mut by_hash: HashMap<String, (String, FileMeta)> = HashMap::new();
        for (path, local) in scan.files.iter().filter(|(_, l)| l.stable) {
            by_hash.insert(local.meta.hash.clone(), (path.clone(), local.meta.clone()));
        }
        let mut combined: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for (fh, idx) in requests {
            combined
                .entry(fh.clone())
                .or_default()
                .extend(idx.iter().copied());
        }
        for (fh, idx_set) in combined {
            let Some((path, meta)) = by_hash.get(&fh) else {
                continue;
            };
            if meta.total == 0 {
                continue;
            }
            let indexes: Vec<u32> = idx_set
                .iter()
                .copied()
                .filter(|i| *i < meta.total)
                .take(SERVE_CAP)
                .collect();
            if indexes.is_empty() {
                continue;
            }
            let local_path = self.folder.join(path);
            if !local_path.is_file() {
                continue;
            }
            // Verify on-disk content still matches the advertised hash
            // before publishing anything under it.
            match transfer::hash_file(&local_path, meta.chunk_size as usize) {
                Ok((h, _, _)) if hex::encode(h) == fh => {}
                _ => {
                    warn!("serve {path}: local content no longer matches {fh}; skipping");
                    continue;
                }
            }
            let workers = self.serve_workers.min(indexes.len()).max(1);
            let per = indexes.len().div_ceil(workers);
            let results: Vec<Result<u32>> = thread::scope(|scope| {
                let mut handles = Vec::new();
                for batch in indexes.chunks(per) {
                    let relay = self.relay.clone();
                    let signing = self.signing.clone();
                    let owner = self.cfg.owner();
                    let tag = self.machine.tag.clone();
                    let path = local_path.clone();
                    let fh = fh.clone();
                    let total = meta.total;
                    let chunk_size = meta.chunk_size as usize;
                    let batch = batch.to_vec();
                    handles.push(scope.spawn(move || {
                        transfer::publish_piece_batch(
                            &relay, &signing, &owner, &tag, &path, &fh, total, chunk_size, &batch,
                        )
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err(anyhow::anyhow!("serve worker panicked")))
                    })
                    .collect()
            });
            let mut sent = 0u32;
            for r in results {
                match r {
                    Ok(n) => sent += n,
                    Err(e) => warn!("serve {path}: {e:#}"),
                }
            }
            if sent > 0 {
                info!("served {sent} pieces for {path} via relay");
                self.mark_activity();
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------- download

    pub(crate) fn endpoint_candidates(&self, fh: &str) -> Vec<(String, String)> {
        let mut ordered: Vec<String> = Vec::new();
        for (tag, m) in &self.peer_manifests {
            if *tag == self.machine.tag {
                continue;
            }
            if m.entries.values().any(|e| e.hash == fh) && !ordered.contains(tag) {
                ordered.push(tag.clone());
            }
        }
        for tag in self.endpoints.keys() {
            if !ordered.contains(tag) {
                ordered.push(tag.clone());
            }
        }
        let mut out: Vec<(String, String)> = Vec::new();
        for tag in ordered {
            if let Some(eps) = self.endpoints.get(&tag) {
                for ep in eps.iter().filter(|e| e.retry_after <= Instant::now()) {
                    out.push((tag.clone(), ep.addr.clone()));
                }
            }
        }
        for ep in &self.cfg.peers {
            out.push((format!("manual:{ep}"), ep.clone()));
        }
        out
    }

    /// Try to fetch `missing` pieces directly from peers that hold the file.
    /// Returns newly received indexes. An empty result means "no direct path
    /// made progress" and the caller falls back to the relay.
    pub(crate) fn try_direct(
        &mut self,
        p: &Pending,
        missing: &[u32],
        have: &mut HashSet<u32>,
    ) -> Result<Vec<u32>> {
        let partial = transfer::partial_path(&self.folder, &p.hash);
        util::ensure_parent(&partial)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false) // keep already-fetched pieces; set_len sizes it below
            .read(true)
            .write(true)
            .open(&partial)?;
        f.set_len(p.size)?;
        let mut new_all: Vec<u32> = Vec::new();
        let mut remaining: Vec<u32> = missing.to_vec();
        // 1) Live persistent sessions to holders — no dialing needed, and
        //    this is the path that works when the holder is behind NAT but
        //    dialed us first.
        let holder_tags: Vec<String> = self
            .peer_manifests
            .iter()
            .filter(|(tag, m)| {
                **tag != self.machine.tag && m.entries.values().any(|e| e.hash == p.hash)
            })
            .map(|(tag, _)| tag.clone())
            .collect();
        for tag in &holder_tags {
            if remaining.is_empty() {
                break;
            }
            let Some(session) = self.existing_session(tag) else {
                continue;
            };
            match crate::direct::pieces_session(&session, p, &mut f, &remaining, have) {
                Ok(got) => {
                    for i in &got {
                        if !new_all.contains(i) {
                            new_all.push(*i);
                        }
                    }
                    remaining.retain(|i| !have.contains(i));
                }
                Err(e) => debug!("existing session pieces from {tag} failed: {e:#}"),
            }
        }
        // 2) Dial candidates and keep those sessions persistent.
        for (tag, ep) in self.endpoint_candidates(&p.hash) {
            if remaining.is_empty() {
                break;
            }
            let session = match self.get_tcp_session(&tag, &ep) {
                Ok(s) => s,
                Err(e) => {
                    debug!("direct dial to {tag} ({ep}) failed: {e:#}");
                    self.mark_endpoint_failure(false, &tag, &ep, 30);
                    continue;
                }
            };
            match crate::direct::pieces_session(&session, p, &mut f, &remaining, have) {
                Ok(got) => {
                    if got.is_empty() {
                        // Peer reachable but doesn't hold this file.
                        self.mark_endpoint_failure(false, &tag, &ep, 60);
                        continue;
                    }
                    self.touch_endpoint(false, &tag, &ep);
                    for i in &got {
                        if !new_all.contains(i) {
                            new_all.push(*i);
                        }
                    }
                    remaining.retain(|i| !have.contains(i));
                }
                Err(e) => {
                    debug!("direct pieces from {tag} ({ep}) failed: {e:#}");
                    self.mark_endpoint_failure(false, &tag, &ep, 30);
                }
            }
        }
        // 3) Hole-punched UDP session.
        if !remaining.is_empty() {
            let got = self.try_direct_udp(p, &remaining, have, &mut f);
            for i in &got {
                if !new_all.contains(i) {
                    new_all.push(*i);
                }
            }
            remaining.retain(|i| !have.contains(i));
        }
        f.flush()?;
        Ok(new_all)
    }

    pub(crate) fn udp_punch_pending(&self, fh: &str) -> bool {
        self.peer_manifests
            .iter()
            .filter(|(tag, m)| {
                **tag != self.machine.tag && m.entries.values().any(|e| e.hash == fh)
            })
            .any(|(tag, _)| self.pending_punches.contains_key(tag))
    }

    /// Relay-coordinated UDP hole punching: publish an offer (candidates +
    /// shared attempt window) when we have no session yet, then at the window
    /// both sides repeatedly send handshake packets from their punch sockets
    /// until each NAT lets the other's traffic through.
    pub(crate) fn try_direct_udp(
        &mut self,
        p: &Pending,
        missing: &[u32],
        have: &mut HashSet<u32>,
        partial: &mut File,
    ) -> Vec<u32> {
        let holder_tags: Vec<String> = self
            .peer_manifests
            .iter()
            .filter(|(tag, m)| {
                **tag != self.machine.tag && m.entries.values().any(|e| e.hash == p.hash)
            })
            .map(|(tag, _)| tag.clone())
            .collect();
        for tag in &holder_tags {
            if let Some(session) = self.existing_udp_session(tag) {
                match crate::direct::fetch_pieces_udp(&session, p, partial, missing, have) {
                    Ok(got) if !got.is_empty() => return got,
                    Ok(_) => {
                        debug!("UDP session to {tag} made no progress; dropping it");
                        self.udp_sessions.lock().unwrap().remove(tag);
                    }
                    Err(e) => {
                        debug!("UDP pieces from {tag} failed: {e:#}");
                        self.udp_sessions.lock().unwrap().remove(tag);
                    }
                }
            }
        }
        let Some(tag) = holder_tags
            .iter()
            .find(|t| !self.endpoint_addrs(true, t).is_empty())
            .cloned()
        else {
            return Vec::new();
        };
        let now = util::now_secs();
        // Ensure an offer is out and a punch is scheduled.
        if !self.pending_punches.contains_key(&tag) {
            let throttled = self
                .last_offer
                .get(&tag)
                .map(|t| t.elapsed() < Duration::from_secs(60))
                .unwrap_or(false);
            if throttled {
                return Vec::new();
            }
            let my_addrs = self._direct_server.udp_candidates();
            if my_addrs.is_empty() {
                return Vec::new();
            }
            self.last_offer.insert(tag.clone(), Instant::now());
            let nonce = hex::encode(crate::direct::rand_bytes(16));
            let win = now + 3;
            self.offers_seen.insert(nonce.clone());
            if let Err(e) = self.publish_offer(&tag, &my_addrs, win, &nonce, false) {
                debug!("offer publish failed: {e:#}");
                return Vec::new();
            }
            self.pending_punches.insert(
                tag.clone(),
                crate::sync::PunchSchedule {
                    win,
                    addrs: self.endpoint_addrs(true, &tag),
                    attempted: false,
                    attempted_at: None,
                },
            );
            return Vec::new(); // window is in the future; later ticks attempt
        }
        let sched = self.pending_punches.get(&tag).cloned().unwrap();
        if now < sched.win {
            return Vec::new();
        }
        if sched.attempted {
            // Our background process_due_punches attempt may still be running;
            // if it failed a while ago, reset so a fresh offer can go out.
            let stale = sched
                .attempted_at
                .map(|t| t.elapsed() > Duration::from_secs(30))
                .unwrap_or(false);
            if stale {
                self.pending_punches.remove(&tag);
                self.last_offer.remove(&tag);
            }
            return Vec::new();
        }
        if let Some(s) = self.pending_punches.get_mut(&tag) {
            s.attempted = true;
            s.attempted_at = Some(Instant::now());
        }
        let Some(socket) = self._direct_server.punch_socket() else {
            return Vec::new();
        };
        for ep in &sched.addrs {
            let session = match crate::direct::udp_connect_attempt(
                socket.clone(),
                &self.cfg.owner(),
                &self.machine.tag,
                &self.seed,
                &tag,
                ep,
                Duration::from_secs(6),
                &self.udp_sessions,
                &self._direct_server.udp_routes,
                &self._direct_server.udp_handshakes,
            ) {
                Ok(s) => s,
                Err(e) => {
                    debug!("UDP punch to {tag} ({ep}) failed: {e:#}");
                    self.mark_endpoint_failure(true, &tag, ep, 30);
                    continue;
                }
            };
            match crate::direct::fetch_pieces_udp(&session, p, partial, missing, have) {
                Ok(got) => return got,
                Err(e) => debug!("UDP pieces from {tag} failed: {e:#}"),
            }
        }
        Vec::new()
    }

    pub(crate) fn download_pending(&mut self) -> Result<bool> {
        let mut activity = false;
        let mut items: Vec<Pending> = self.state.pending.values().cloned().collect();
        items.sort_by(|a, b| a.size.cmp(&b.size).then(a.path.cmp(&b.path)));
        items.truncate(self.download_workers.max(1));
        let now = util::now_secs();

        let mut outcomes: Vec<(Pending, Result<(Vec<u32>, i64)>)> = Vec::new();
        let mut relay_items: Vec<Pending> = Vec::new();
        for p in &items {
            let have: HashSet<u32> = p.have.iter().copied().collect();
            let missing: Vec<u32> = (0..p.total)
                .filter(|i| !have.contains(i))
                .take(PIECE_REQ_MAX)
                .collect();
            if missing.is_empty() {
                relay_items.push(p.clone());
                continue;
            }
            if now < p.next_retry_at {
                // Backing off on *requests*, but still passively fetch any
                // pieces a peer has already published — a peer often serves
                // just after our first request, inside the backoff window.
                relay_items.push(p.clone());
                continue;
            }
            // Direct first.
            let mut have_mut = have.clone();
            match self.try_direct(p, &missing, &mut have_mut) {
                Ok(new_idxs) if !new_idxs.is_empty() => {
                    let mut all: Vec<u32> = have_mut.into_iter().collect();
                    all.sort_unstable();
                    info!("{}: {}/{} pieces via direct", p.path, all.len(), p.total);
                    outcomes.push((p.clone(), Ok((all, now))));
                    activity = true;
                }
                Ok(_) => {
                    if self.udp_punch_pending(&p.hash) {
                        debug!("{}: waiting for UDP hole punch", p.path);
                        continue;
                    }
                    debug!("{}: no direct progress; relay fallback", p.path);
                    if let Err(e) = self.publish_piece_req(p, &missing) {
                        debug!("{}: relay piece_req failed: {e:#}", p.path);
                    }
                    relay_items.push(p.clone());
                }
                Err(e) => {
                    if self.udp_punch_pending(&p.hash) {
                        debug!("{}: waiting for UDP hole punch", p.path);
                        continue;
                    }
                    debug!("{}: direct failed ({e:#}); relay fallback", p.path);
                    if let Err(e) = self.publish_piece_req(p, &missing) {
                        debug!("{}: relay piece_req failed: {e:#}", p.path);
                    }
                    relay_items.push(p.clone());
                }
            }
        }

        if !relay_items.is_empty() {
            let relay_outcomes: Vec<(Pending, Result<(Vec<u32>, i64)>)> = thread::scope(|scope| {
                let mut handles = Vec::new();
                for p in relay_items {
                    let folder = self.folder.clone();
                    let relay = self.relay.clone();
                    let signing = self.signing.clone();
                    let verifying = self.verifying;
                    handles.push(scope.spawn(move || {
                        let res =
                            transfer::fetch_pieces_relay(&folder, &relay, &signing, &verifying, &p);
                        (p, res)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            (
                                Pending {
                                    path: String::new(),
                                    size: 0,
                                    mtime: 0,
                                    hash: String::new(),
                                    total: 0,
                                    chunk_size: 0,
                                    writer: String::new(),
                                    have: Vec::new(),
                                    next_retry_at: 0,
                                    last_piece_at: 0,
                                    repair_attempts: 0,
                                },
                                Err(anyhow::anyhow!("download worker panicked")),
                            )
                        })
                    })
                    .collect()
            });
            outcomes.extend(relay_outcomes);
        }

        for (p, res) in outcomes {
            match res {
                Ok((got, newest)) => {
                    let progressed = got.len() > p.have.len();
                    if let Some(entry) = self.state.pending.get_mut(&p.path) {
                        if entry.hash == p.hash {
                            entry.have = got.clone();
                            entry.last_piece_at = entry.last_piece_at.max(newest);
                            if progressed {
                                entry.repair_attempts = 0;
                                entry.next_retry_at = 0;
                            }
                        }
                    }
                    if got.len() as u32 == p.total {
                        match self.finalize_download(&p) {
                            Ok(()) => activity = true,
                            Err(e) => warn!("finalize {}: {e:#}", p.path),
                        }
                    } else if progressed {
                        info!("{}: {}/{} pieces", p.path, got.len(), p.total);
                        activity = true;
                    } else {
                        self.note_stall(&p);
                    }
                }
                Err(e) => warn!("download {}: {e:#}", p.path),
            }
        }
        Ok(activity)
    }

    pub(crate) fn note_stall(&mut self, p: &Pending) {
        let now = util::now_secs();
        let Some(entry) = self.state.pending.get_mut(&p.path) else {
            return;
        };
        if now < entry.next_retry_at {
            return;
        }
        entry.repair_attempts = entry.repair_attempts.saturating_add(1);
        let backoff = repair_backoff(entry.repair_attempts);
        entry.next_retry_at = now + backoff;
        if entry.repair_attempts >= 5 {
            warn!(
                "{}: still missing pieces after {} rounds; retrying in {backoff}s (is a peer online?)",
                p.path, entry.repair_attempts
            );
        } else {
            debug!("{}: retrying missing pieces in {backoff}s", p.path);
        }
    }

    pub(crate) fn finalize_download(&mut self, p: &Pending) -> Result<()> {
        let partial = transfer::partial_path(&self.folder, &p.hash);
        if p.total == 0 {
            util::ensure_parent(&partial)?;
            File::create(&partial)?;
        }
        let (h, _, _) = transfer::hash_file(&partial, p.chunk_size.max(1) as usize)
            .with_context(|| format!("hash partial for {}", p.path))?;
        if hex::encode(h) != p.hash {
            // Recoverable: drop the partial and all progress claims so the
            // next attempt refetches from scratch, instead of wedging on a
            // "complete" but corrupt download forever.
            warn!(
                "hash mismatch for {}; discarding partial and refetching",
                p.path
            );
            let _ = fs::remove_file(&partial);
            let now = util::now_secs();
            if let Some(entry) = self.state.pending.get_mut(&p.path) {
                entry.have.clear();
                entry.last_piece_at = 0;
                entry.repair_attempts = entry.repair_attempts.saturating_add(1);
                entry.next_retry_at = now + repair_backoff(entry.repair_attempts);
            }
            return Ok(());
        }
        let dest = self.folder.join(&p.path);
        if dest.is_dir() {
            bail!("destination {} is a directory", dest.display());
        }
        if dest.exists() {
            // Preserve a differing local file as a conflict copy before the
            // pulled version replaces it.
            let differs = match transfer::hash_file(&dest, p.chunk_size.max(1) as usize) {
                Ok((dh, _, _)) => hex::encode(dh) != p.hash,
                Err(_) => true,
            };
            if differs {
                let now = util::now_secs();
                let saved = trash::copy_to_conflict(&dest, &self.machine.tag, now)?;
                info!("preserved local edit of {} at {}", p.path, saved.display());
            }
        }
        util::ensure_parent(&dest)?;
        fs::rename(&partial, &dest)
            .with_context(|| format!("install {} -> {}", partial.display(), dest.display()))?;
        if let Err(e) = util::set_mtime(&dest, p.mtime) {
            debug!("set mtime {}: {e:#}", p.path);
        }
        self.state.synced.insert(
            p.path.clone(),
            FileMeta {
                size: p.size,
                mtime: p.mtime,
                hash: p.hash.clone(),
                total: p.total,
                chunk_size: p.chunk_size,
                writer: p.writer.clone(),
            },
        );
        self.state.pending.remove(&p.path);
        if self
            .state
            .tombs
            .get(&p.path)
            .map(|t| !t.is_dir)
            .unwrap_or(false)
        {
            self.state.tombs.remove(&p.path);
        }
        if let Err(e) = self.publish_done(&p.hash) {
            debug!("done publish failed: {e:#}");
        }
        info!("pulled {} ({} bytes)", p.path, p.size);
        Ok(())
    }
}

impl SyncCtx {
    /// Spawn punch attempts whose window has arrived (offers received from
    /// peers). The attempt thread registers a UDP session on success.
    pub(crate) fn process_due_punches(&mut self) {
        let now = util::now_secs();
        let due: Vec<(String, PunchSchedule)> = self
            .pending_punches
            .iter()
            .filter(|(_, s)| s.win <= now && !s.attempted)
            .map(|(t, s)| (t.clone(), s.clone()))
            .collect();
        for (tag, sched) in due {
            if let Some(s) = self.pending_punches.get_mut(&tag) {
                s.attempted = true;
                s.attempted_at = Some(Instant::now());
            }
            let Some(socket) = self._direct_server.punch_socket() else {
                continue;
            };
            let owner = self.cfg.owner();
            let my_tag = self.machine.tag.clone();
            let seed = self.seed;
            let registry = self.udp_sessions.clone();
            let routes = self._direct_server.udp_routes.clone();
            let handshakes = self._direct_server.udp_handshakes.clone();
            let peer_tag = tag.clone();
            std::thread::spawn(move || {
                for ep in &sched.addrs {
                    match crate::direct::udp_connect_attempt(
                        socket.clone(),
                        &owner,
                        &my_tag,
                        &seed,
                        &peer_tag,
                        ep,
                        Duration::from_secs(6),
                        &registry,
                        &routes,
                        &handshakes,
                    ) {
                        Ok(_s) => {
                            info!("UDP hole punch to {peer_tag} ({ep}) succeeded");
                            break;
                        }
                        Err(e) => debug!("UDP punch to {peer_tag} ({ep}) failed: {e:#}"),
                    }
                }
            });
        }
    }
}
