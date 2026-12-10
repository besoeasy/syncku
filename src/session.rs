//! Persistent TCP direct sessions: framed, multiplexed, authenticated
//! connections that both peers can send requests over.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crate::crypto;
use crate::direct::{rand_bytes, ServerInner, Snapshot};
use crate::manifest::{self, Manifest, ManifestPage};
use crate::state::Pending;
use crate::transfer;

// ------------------------------------------------------------------ framing

pub(crate) struct FrameCipher {
    pub(crate) key: [u8; 32],
    pub(crate) prefix: [u8; 4],
    counter: u64,
}

impl FrameCipher {
    pub(crate) fn new(key: [u8; 32], prefix: [u8; 4]) -> Self {
        Self {
            key,
            prefix,
            counter: 0,
        }
    }
    pub(crate) fn nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&self.prefix);
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        n
    }
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        crypto::aes_encrypt(&self.key, &nonce, plaintext)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce();
        crypto::aes_decrypt(&self.key, &nonce, ciphertext)
    }
}

pub(crate) const FRAME_JSON: u8 = b'J';
pub(crate) const FRAME_PIECE: u8 = b'P';

fn write_frame(w: &mut TcpStream, c: &mut FrameCipher, kind: u8, body: &[u8]) -> Result<()> {
    let mut plain = Vec::with_capacity(body.len() + 1);
    plain.push(kind);
    plain.extend_from_slice(body);
    let ct = c.encrypt(&plain)?;
    w.write_all(&(ct.len() as u32).to_be_bytes())?;
    w.write_all(&ct)?;
    w.flush()?;
    Ok(())
}

fn read_frame(r: &mut BufReader<TcpStream>, c: &mut FrameCipher) -> Result<(u8, Vec<u8>)> {
    let mut lenb = [0u8; 4];
    r.read_exact(&mut lenb)?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > 2_000_000 {
        bail!("bad frame length {len}");
    }
    let mut ct = vec![0u8; len];
    r.read_exact(&mut ct)?;
    let plain = c.decrypt(&ct)?;
    if plain.is_empty() {
        bail!("empty frame");
    }
    Ok((plain[0], plain[1..].to_vec()))
}

fn read_line(r: &mut BufReader<TcpStream>) -> Result<Value> {
    let mut line = Vec::new();
    let n = r.read_until(b'\n', &mut line)?;
    if n == 0 || n > 8192 {
        bail!("bad handshake line");
    }
    Ok(serde_json::from_slice(&line)?)
}

fn write_line(w: &mut TcpStream, v: &Value) -> Result<()> {
    let mut b = serde_json::to_vec(v)?;
    b.push(b'\n');
    w.write_all(&b)?;
    w.flush()?;
    Ok(())
}

pub(crate) fn session_keys(
    seed: &[u8; 32],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    let mut salt = client_nonce.to_vec();
    salt.extend_from_slice(server_nonce);
    let master = crypto::hkdf32(seed, Some(&salt), b"syncku-direct/session/v1")?;
    let c2s = crypto::hkdf32(seed, Some(&salt), b"syncku-direct/c2s/v1")?;
    let s2c = crypto::hkdf32(seed, Some(&salt), b"syncku-direct/s2c/v1")?;
    Ok((master, c2s, s2c))
}

// ------------------------------------------------------- persistent sessions

/// Registry of live direct sessions, keyed by peer machine tag (a session
/// dialed to a manual endpoint is also reachable under an `ep:<addr>` key
/// until its real tag is learned via ping).
pub type SessionRegistry = Arc<Mutex<HashMap<String, Arc<TcpSession>>>>;

type SessionHandler = Arc<dyn Fn(Value, Arc<TcpSession>) -> Result<()> + Send + Sync>;

pub struct FrameStream {
    pub id: u64,
    rx: mpsc::Receiver<(u8, Vec<u8>)>,
}

impl FrameStream {
    pub fn next_frame(&self, timeout: Duration) -> Result<Option<(u8, Vec<u8>)>> {
        match self.rx.recv_timeout(timeout) {
            Ok(f) => Ok(Some(f)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                bail!("timed out waiting for direct response")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }
    pub fn is_end(body: &[u8], id: u64) -> bool {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return false;
        };
        v.get("k").and_then(Value::as_str) == Some("end")
            && v.get("for").and_then(Value::as_u64) == Some(id)
    }
}

/// One long-lived, multiplexed direct connection. Requests carry an `id`;
/// responses and streamed piece frames carry it back as `for` (JSON) or as a
/// 4-byte prefix (piece frames). Both ends run the same request handler, so
/// whoever dialed the connection can still be *asked* things over it — this
/// is what lets a public peer pull from a machine behind NAT that dialed out.
pub struct TcpSession {
    writer: Mutex<(TcpStream, FrameCipher)>,
    pending: Arc<Mutex<HashMap<u64, mpsc::Sender<(u8, Vec<u8>)>>>>,
    next_id: AtomicU64,
    closed: AtomicBool,
    tag: Mutex<String>,
    endpoint: String,
    registry: SessionRegistry,
}

impl TcpSession {
    #[allow(clippy::too_many_arguments)]
    fn start(
        reader: BufReader<TcpStream>,
        read_cipher: FrameCipher,
        writer: TcpStream,
        write_cipher: FrameCipher,
        endpoint: String,
        registry: SessionRegistry,
        handler: Option<SessionHandler>,
    ) -> Arc<Self> {
        let session = Arc::new(Self {
            writer: Mutex::new((writer, write_cipher)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            tag: Mutex::new(endpoint.clone()),
            endpoint,
            registry: registry.clone(),
        });
        let thread_session = session.clone();
        std::thread::spawn(move || {
            session_read_loop(reader, read_cipher, thread_session, handler, registry)
        });
        session
    }

    pub fn register(self: &Arc<Self>, key: String) {
        *self.tag.lock().unwrap() = key.clone();
        self.registry.lock().unwrap().insert(key, self.clone());
    }

    pub fn peer_tag(&self) -> String {
        self.tag.lock().unwrap().clone()
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn send_frame(&self, kind: u8, body: &[u8]) -> Result<()> {
        if self.is_closed() {
            bail!("direct session closed");
        }
        let mut w = self.writer.lock().unwrap();
        let (stream, cipher) = &mut *w;
        write_frame(stream, cipher, kind, body)
    }

    pub fn send_json_for(&self, for_id: u64, value: &Value) -> Result<()> {
        let mut v = value.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("for".into(), json!(for_id));
        }
        self.send_frame(FRAME_JSON, &serde_json::to_vec(&v)?)
    }

    pub fn send_piece_for(&self, for_id: u64, payload: &[u8]) -> Result<()> {
        let mut body = Vec::with_capacity(payload.len() + 4);
        body.extend_from_slice(&(for_id as u32).to_be_bytes());
        body.extend_from_slice(payload);
        self.send_frame(FRAME_PIECE, &body)
    }

    pub fn send_end(&self, for_id: u64, count: u32, error: Option<String>) -> Result<()> {
        let mut v = json!({"k":"end","for":for_id,"count":count});
        if let Some(e) = error {
            v.as_object_mut().unwrap().insert("error".into(), json!(e));
        }
        self.send_frame(FRAME_JSON, &serde_json::to_vec(&v)?)
    }

    pub fn request_stream(&self, req: &Value, _idle: Duration) -> Result<FrameStream> {
        if self.is_closed() {
            bail!("direct session closed");
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut req = req.clone();
        if let Some(o) = req.as_object_mut() {
            o.insert("id".into(), json!(id));
        }
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(id, tx);
        if let Err(e) = self.send_frame(FRAME_JSON, &serde_json::to_vec(&req)?) {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        Ok(FrameStream { id, rx })
    }

    /// Collect a full request/response exchange (small responses only).
    pub fn request(&self, req: &Value, idle_timeout: Duration) -> Result<Vec<(u8, Vec<u8>)>> {
        let stream = self.request_stream(req, idle_timeout)?;
        let mut out = Vec::new();
        loop {
            match stream.next_frame(idle_timeout)? {
                None => bail!("direct session closed during request"),
                Some((kind, body)) => {
                    let end = kind == FRAME_JSON && FrameStream::is_end(&body, stream.id);
                    out.push((kind, body));
                    if end {
                        return Ok(out);
                    }
                }
            }
        }
    }

    fn route(&self, id: u64, frame: (u8, Vec<u8>)) {
        if let Some(tx) = self.pending.lock().unwrap().get(&id).cloned() {
            let _ = tx.send(frame);
        }
    }
}

fn session_read_loop(
    mut reader: BufReader<TcpStream>,
    mut read_cipher: FrameCipher,
    session: Arc<TcpSession>,
    handler: Option<SessionHandler>,
    registry: SessionRegistry,
) {
    loop {
        let Ok((kind, body)) = read_frame(&mut reader, &mut read_cipher) else {
            break;
        };
        if kind == FRAME_PIECE {
            if body.len() >= 4 {
                let id = u32::from_be_bytes(body[0..4].try_into().unwrap()) as u64;
                session.route(id, (kind, body[4..].to_vec()));
            }
            continue;
        }
        if kind != FRAME_JSON {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            continue;
        };
        if let Some(for_id) = v.get("for").and_then(Value::as_u64) {
            session.route(for_id, (kind, body));
            continue;
        }
        if let Some(id) = v.get("id").and_then(Value::as_u64) {
            if let Some(h) = &handler {
                let h = h.clone();
                let sess = session.clone();
                std::thread::spawn(move || {
                    if let Err(e) = h(v, sess.clone()) {
                        let _ = sess.send_end(id, 0, Some(e.to_string()));
                    }
                });
            }
        }
    }
    session.closed.store(true, Ordering::Relaxed);
    session.pending.lock().unwrap().clear();
    registry
        .lock()
        .unwrap()
        .retain(|_, v| !Arc::ptr_eq(v, &session));
}

fn make_handler(inner: Arc<ServerInner>) -> SessionHandler {
    Arc::new(move |req, sess| handle_direct_request(req, sess, inner.clone()))
}

fn handle_direct_request(
    req: Value,
    session: Arc<TcpSession>,
    inner: Arc<ServerInner>,
) -> Result<()> {
    let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
    match req.get("k").and_then(Value::as_str).unwrap_or("") {
        "ping" => {
            let root = inner.snapshot.lock().unwrap().root.clone();
            session.send_json_for(id, &json!({"k":"pong","tag":inner.tag,"root":root}))?;
            session.send_end(id, 1, None)
        }
        "manifest" => {
            let m = {
                let snap = inner.snapshot.lock().unwrap();
                Manifest {
                    root: snap.root.clone(),
                    entries: snap
                        .entries
                        .iter()
                        .cloned()
                        .map(|e| (e.path.clone(), e))
                        .collect(),
                    tombs: snap
                        .tombs
                        .iter()
                        .cloned()
                        .map(|t| (t.path.clone(), t))
                        .collect(),
                }
            };
            let pages = manifest::pack_pages(&m);
            session.send_json_for(
                id,
                &json!({"k":"manifest_begin","root":m.root,"n":pages.len()}),
            )?;
            for page in &pages {
                session.send_json_for(id, &serde_json::to_value(page)?)?;
            }
            session.send_end(id, pages.len() as u32, None)
        }
        "pieces" => {
            let fh = req
                .get("fh")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let idx: Vec<u32> = req
                .get("idx")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().map(|n| n as u32))
                        .collect()
                })
                .unwrap_or_default();
            let info = inner.snapshot.lock().unwrap().by_hash.get(&fh).cloned();
            let Some(info) = info else {
                return session.send_end(id, 0, None);
            };
            // Never serve a file whose on-disk content no longer matches
            // the advertised hash.
            let served = (|| -> Result<u32> {
                let (h, _, _) = transfer::hash_file(&info.path, info.chunk_size as usize)?;
                if hex::encode(h) != fh {
                    bail!("hash mismatch on disk");
                }
                let mut file = File::open(&info.path)?;
                let mut buf = vec![0u8; info.chunk_size as usize];
                let mut sent = 0u32;
                for index in idx.iter().copied().filter(|&i| i < info.total) {
                    use std::io::Seek;
                    use std::io::SeekFrom;
                    file.seek(SeekFrom::Start(index as u64 * info.chunk_size as u64))?;
                    let n = transfer::read_chunk(&mut file, &mut buf)?;
                    let ch = crypto::sha256(&buf[..n]);
                    let payload =
                        transfer::encode_piece_payload(index, info.total, n as u32, &ch, &buf[..n]);
                    session.send_piece_for(id, &payload)?;
                    sent += 1;
                }
                Ok(sent)
            })();
            match served {
                Ok(sent) => session.send_end(id, sent, None),
                Err(e) => session.send_end(id, 0, Some(e.to_string())),
            }
        }
        _ => session.send_end(id, 0, Some("unknown request".into())),
    }
}

// -------------------------------------------------------------------- server

pub(crate) fn serve_conn(stream: TcpStream, inner: Arc<ServerInner>) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_nodelay(true);
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let hs = read_line(&mut reader)?;
    if hs.get("owner").and_then(Value::as_str) != Some(inner.owner.as_str()) {
        bail!("wrong folder");
    }
    let client_nonce_hex = hs.get("nonce").and_then(Value::as_str).context("nonce")?;
    let client_nonce = hex::decode(client_nonce_hex)?;
    if client_nonce.len() != 16 {
        bail!("bad client nonce");
    }
    let cprefix_hex = hs
        .get("cprefix")
        .and_then(Value::as_str)
        .context("cprefix")?;
    let cprefix_bytes = hex::decode(cprefix_hex)?;
    if cprefix_bytes.len() != 4 {
        bail!("bad client prefix");
    }
    let mut cprefix = [0u8; 4];
    cprefix.copy_from_slice(&cprefix_bytes);
    let server_nonce = rand_bytes(16);
    let sprefix = rand_bytes(4);
    let (master, c2s, s2c) = session_keys(&inner.seed, &client_nonce, &server_nonce)?;
    let sproof = crypto::hmac_sha256(
        &master,
        format!(
            "syncku-direct/server/v1|{}|{}|{}",
            hex::encode(&client_nonce),
            hex::encode(&server_nonce),
            inner.owner
        )
        .as_bytes(),
    );
    write_line(
        &mut writer,
        &json!({"nonce":hex::encode(&server_nonce),"proof":hex::encode(sproof),"sprefix":hex::encode(&sprefix)}),
    )?;
    let proofline = read_line(&mut reader)?;
    let cproof_hex = proofline
        .get("proof")
        .and_then(Value::as_str)
        .context("proof")?;
    let expect = crypto::hmac_sha256(
        &master,
        format!(
            "syncku-direct/client/v1|{}|{}|{}",
            hex::encode(&client_nonce),
            hex::encode(&server_nonce),
            inner.owner
        )
        .as_bytes(),
    );
    if hex::decode(cproof_hex)? != expect.to_vec() {
        bail!("bad client proof");
    }
    let mut sprefix_arr = [0u8; 4];
    sprefix_arr.copy_from_slice(&sprefix);
    let _ = writer.set_read_timeout(None);
    let endpoint = writer
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let client_tag = hs
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let session = TcpSession::start(
        reader,
        FrameCipher::new(c2s, cprefix),
        writer,
        FrameCipher::new(s2c, sprefix_arr),
        endpoint,
        inner.sessions.clone(),
        Some(make_handler(inner.clone())),
    );
    if !client_tag.is_empty() {
        session.register(client_tag);
    }
    Ok(())
}

// -------------------------------------------------------------------- client

/// Dial a peer and register a persistent session for the connection. The
/// session stays open: later requests (in either direction) reuse it instead
/// of dialing again.
#[allow(clippy::too_many_arguments)]
pub fn connect_session(
    endpoint: &str,
    owner: &str,
    tag: &str,
    seed: &[u8; 32],
    registry: &SessionRegistry,
    snapshot: Arc<Mutex<Snapshot>>,
) -> Result<Arc<TcpSession>> {
    let addr: SocketAddr = endpoint
        .parse()
        .or_else(|_| {
            endpoint
                .to_socket_addrs()
                .ok()
                .and_then(|mut i| i.next())
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "unresolved")
                })
        })
        .with_context(|| format!("bad endpoint {endpoint}"))?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .with_context(|| format!("connect {endpoint}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let client_nonce = rand_bytes(16);
    let cprefix = rand_bytes(4);
    write_line(
        &mut writer,
        &json!({"v":1,"owner":owner,"tag":tag,"nonce":hex::encode(&client_nonce),"cprefix":hex::encode(&cprefix)}),
    )?;
    let resp = read_line(&mut reader)?;
    let server_nonce = hex::decode(
        resp.get("nonce")
            .and_then(Value::as_str)
            .context("server nonce")?,
    )?;
    let sprefix_bytes = hex::decode(
        resp.get("sprefix")
            .and_then(Value::as_str)
            .context("sprefix")?,
    )?;
    if server_nonce.len() != 16 || sprefix_bytes.len() != 4 {
        bail!("bad server handshake");
    }
    let (master, c2s, s2c) = session_keys(seed, &client_nonce, &server_nonce)?;
    let expect = crypto::hmac_sha256(
        &master,
        format!(
            "syncku-direct/server/v1|{}|{}|{owner}",
            hex::encode(&client_nonce),
            hex::encode(&server_nonce)
        )
        .as_bytes(),
    );
    let proof = hex::decode(
        resp.get("proof")
            .and_then(Value::as_str)
            .context("server proof")?,
    )?;
    if proof != expect.to_vec() {
        bail!("server proof mismatch (wrong folder key?)");
    }
    let cproof = crypto::hmac_sha256(
        &master,
        format!(
            "syncku-direct/client/v1|{}|{}|{owner}",
            hex::encode(&client_nonce),
            hex::encode(&server_nonce)
        )
        .as_bytes(),
    );
    write_line(&mut writer, &json!({"proof":hex::encode(cproof)}))?;
    let _ = writer.set_read_timeout(None);
    let mut cp = [0u8; 4];
    cp.copy_from_slice(&cprefix);
    let mut sp = [0u8; 4];
    sp.copy_from_slice(&sprefix_bytes);
    let handler_inner = Arc::new(ServerInner {
        owner: owner.to_string(),
        tag: tag.to_string(),
        seed: *seed,
        snapshot,
        discovered: Arc::new(Mutex::new(HashMap::new())),
        sessions: registry.clone(),
        udp_sessions: Arc::new(Mutex::new(HashMap::new())),
        udp_routes: Arc::new(Mutex::new(HashMap::new())),
        udp_handshakes: Arc::new(Mutex::new(HashMap::new())),
    });
    let session = TcpSession::start(
        reader,
        FrameCipher::new(s2c, sp),
        writer,
        FrameCipher::new(c2s, cp),
        endpoint.to_string(),
        registry.clone(),
        Some(make_handler(handler_inner)),
    );
    session.register(format!("ep:{endpoint}"));
    Ok(session)
}

/// Ask a peer who it is and what its current manifest root is, over an
/// existing session.
pub fn ping_session(session: &TcpSession) -> Result<(String, String)> {
    let stream = session.request_stream(&json!({"k":"ping"}), Duration::from_secs(3))?;
    loop {
        let Some((kind, body)) = stream.next_frame(Duration::from_secs(3))? else {
            bail!("session closed during ping");
        };
        if kind != FRAME_JSON {
            continue;
        }
        let v: Value = serde_json::from_slice(&body)?;
        if v.get("k").and_then(Value::as_str) == Some("pong") {
            let t = v
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let root = v
                .get("root")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            return Ok((t, root));
        }
        if FrameStream::is_end(&body, stream.id) {
            bail!("ping refused");
        }
    }
}

/// Fetch and root-verify a peer's full manifest over an existing session.
pub fn manifest_session(session: &TcpSession, expected_root: &str) -> Result<Manifest> {
    let stream = session.request_stream(&json!({"k":"manifest"}), Duration::from_secs(10))?;
    let mut pages: Vec<ManifestPage> = Vec::new();
    loop {
        let Some((kind, body)) = stream.next_frame(Duration::from_secs(10))? else {
            bail!("session closed during manifest fetch");
        };
        if kind != FRAME_JSON {
            continue;
        }
        if FrameStream::is_end(&body, stream.id) {
            break;
        }
        let v: Value = serde_json::from_slice(&body)?;
        match v.get("k").and_then(Value::as_str).unwrap_or("") {
            "manifest_begin" => {
                if v.get("root").and_then(Value::as_str) != Some(expected_root) {
                    bail!("manifest root changed mid-request");
                }
            }
            _ => {
                let page: ManifestPage = serde_json::from_value(v)?;
                pages.push(page);
            }
        }
    }
    manifest::assemble(pages, expected_root)
}

/// Stream requested pieces from a peer over an existing session into the
/// partial file. Returns indexes newly written.
pub fn pieces_session(
    session: &TcpSession,
    p: &Pending,
    partial: &mut File,
    missing: &[u32],
    have: &mut HashSet<u32>,
) -> Result<Vec<u32>> {
    let stream = session.request_stream(
        &json!({"k":"pieces","fh":p.hash,"idx":missing}),
        Duration::from_secs(15),
    )?;
    let mut got_new = Vec::new();
    loop {
        let Some((kind, body)) = stream.next_frame(Duration::from_secs(15))? else {
            break;
        };
        match kind {
            FRAME_PIECE => {
                if transfer::write_piece(partial, p, have, &body) {
                    let (index, _, _, _, _) = transfer::decode_piece_payload(&body)?;
                    got_new.push(index);
                }
            }
            FRAME_JSON => {
                if FrameStream::is_end(&body, stream.id) {
                    break;
                }
            }
            _ => continue,
        }
    }
    Ok(got_new)
}
