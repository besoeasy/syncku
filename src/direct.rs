//! Direct peer connections.
//!
//! Peers prefer a direct TCP connection for manifest and piece transfer when
//! one can be established (same LAN, routable address, …). The relay is only
//! a rendezvous/fallback: `hello` events (relay) and UDP broadcast discovery
//! (LAN) tell machines where to dial, then the bulk transfer happens peer to
//! peer. Every direct connection is authenticated with the folder key:
//! both sides prove possession via HMAC over fresh nonces, then all traffic
//! is AES-256-GCM frames under per-session keys. A peer without the folder
//! `syncku.json` learns nothing beyond (at most) that a listener exists.

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::crypto;
use crate::manifest::{self, FileEntry, Manifest, ManifestPage, Tomb};
use crate::state::Pending;
use crate::transfer;

#[derive(Clone, Debug)]
pub struct ServeInfo {
    pub path: PathBuf,
    pub total: u32,
    pub chunk_size: u32,
}

/// What a machine currently offers to direct peers. Updated by the sync loop
/// after every scan; the server thread only ever reads clones of it.
#[derive(Default, Clone)]
pub struct Snapshot {
    pub root: String,
    pub entries: Vec<FileEntry>,
    pub tombs: Vec<Tomb>,
    pub by_hash: HashMap<String, ServeInfo>,
}

struct ServerInner {
    owner: String,
    tag: String,
    seed: [u8; 32],
    snapshot: Arc<Mutex<Snapshot>>,
    discovered: Arc<Mutex<HashMap<String, (String, Instant)>>>,
}

/// Handle to the background direct server (TCP listener + UDP discovery).
pub struct DirectServer {
    pub advertised: Option<String>,
    discovered: Arc<Mutex<HashMap<String, (String, Instant)>>>,
}

impl DirectServer {
    pub fn start(
        owner: &str,
        tag: &str,
        signing: &SigningKey,
        listen: &str,
        relay_base: &str,
        snapshot: Arc<Mutex<Snapshot>>,
    ) -> DirectServer {
        let discovered = Arc::new(Mutex::new(HashMap::new()));
        let listen_trim = listen.trim();
        if listen_trim.is_empty() || listen_trim == "off" {
            return DirectServer {
                advertised: None,
                discovered,
            };
        }
        let listener = match TcpListener::bind(listen_trim) {
            Ok(l) => l,
            Err(e) => {
                log::warn!("direct listener on {listen_trim} failed ({e}); relay-only mode");
                return DirectServer {
                    advertised: None,
                    discovered,
                };
            }
        };
        let local = listener
            .local_addr()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
        let advertised_ip = if local.ip().is_unspecified() {
            detect_lan_ip(relay_base).unwrap_or_else(|| "127.0.0.1".parse().unwrap())
        } else {
            local.ip()
        };
        let advertised = SocketAddr::new(advertised_ip, local.port()).to_string();
        let inner = Arc::new(ServerInner {
            owner: owner.to_string(),
            tag: tag.to_string(),
            seed: signing.to_bytes(),
            snapshot,
            discovered: discovered.clone(),
        });
        {
            let inner = inner.clone();
            std::thread::spawn(move || accept_loop(listener, inner));
        }
        spawn_discovery(inner.clone(), local.port());
        log::info!("direct listener at {advertised} (fallback: relay)");
        DirectServer {
            advertised: Some(advertised),
            discovered,
        }
    }

    /// Endpoints learned from UDP broadcast discovery since the last call.
    pub fn take_discovered(&self) -> Vec<(String, String)> {
        let mut map = self.discovered.lock().unwrap();
        map.drain().map(|(tag, (addr, _))| (tag, addr)).collect()
    }
}

fn accept_loop(listener: TcpListener, inner: Arc<ServerInner>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let inner = inner.clone();
        std::thread::spawn(move || {
            let _ = serve_conn(stream, &inner);
        });
    }
}

fn detect_lan_ip(relay_base: &str) -> Option<std::net::IpAddr> {
    let after_scheme = relay_base.split("://").nth(1).unwrap_or(relay_base);
    let hostport = after_scheme.split('/').next()?;
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    let mut addrs = (host, 80u16).to_socket_addrs().ok()?;
    let relay_addr = addrs.next()?;
    let udp = UdpSocket::bind("0.0.0.0:0").ok()?;
    udp.connect(relay_addr).ok()?;
    let local = udp.local_addr().ok()?;
    if local.ip().is_unspecified() {
        None
    } else {
        Some(local.ip())
    }
}

/// UDP broadcast discovery port derived from the folder owner, so all
/// machines sharing a folder listen on the same port and different folders
/// (almost surely) don't collide.
pub fn discovery_port(owner: &str) -> u16 {
    let hexpart = owner.strip_prefix("ed25519:").unwrap_or(owner);
    let bytes = hex::decode(hexpart).unwrap_or_default();
    let v = if bytes.len() >= 2 {
        u16::from_be_bytes([bytes[0], bytes[1]])
    } else {
        0
    };
    40000 + (v % 20000)
}

fn spawn_discovery(inner: Arc<ServerInner>, tcp_port: u16) {
    let port = discovery_port(&inner.owner);
    std::thread::spawn(move || {
        let socket = match make_udp_socket(port) {
            Ok(s) => s,
            Err(e) => {
                log::debug!("direct discovery disabled ({e})");
                return;
            }
        };
        if socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .is_err()
        {
            return;
        }
        let key = match crypto::meta_key(&inner.seed) {
            Ok(k) => k,
            Err(_) => return,
        };
        let mut tick = 0u64;
        let mut buf = [0u8; 4096];
        loop {
            tick += 1;
            if tick % 15 == 1 {
                let nonce = rand_hex(8);
                let msg = format!(
                    "syncku/disc/v1|{}|{}|{}|{}",
                    inner.owner, inner.tag, tcp_port, nonce
                );
                let auth = hex::encode(crypto::hmac_sha256(&key, msg.as_bytes()));
                let pkt = json!({"v":1,"k":"disc","owner":inner.owner,"tag":inner.tag,"tcp":tcp_port,"nonce":nonce,"auth":auth});
                let encoded = serde_json::to_vec(&pkt).unwrap_or_default();
                let target: SocketAddr = format!("255.255.255.255:{port}").parse().unwrap();
                let _ = socket.send_to(&encoded, target);
            }
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            let Ok(v) = serde_json::from_slice::<Value>(&buf[..n]) else {
                continue;
            };
            if v.get("owner").and_then(Value::as_str) != Some(inner.owner.as_str()) {
                continue;
            }
            let Some(tag) = v.get("tag").and_then(Value::as_str) else {
                continue;
            };
            if tag == inner.tag {
                continue;
            }
            let (Some(tcp), Some(nonce), Some(auth)) = (
                v.get("tcp").and_then(Value::as_u64),
                v.get("nonce").and_then(Value::as_str),
                v.get("auth").and_then(Value::as_str),
            ) else {
                continue;
            };
            let kind = v.get("k").and_then(Value::as_str).unwrap_or("");
            let expect_msg = format!("syncku/{kind}/v1|{}|{}|{}|{}", inner.owner, tag, tcp, nonce);
            let expect = hex::encode(crypto::hmac_sha256(&key, expect_msg.as_bytes()));
            if expect != auth {
                continue;
            }
            let endpoint = format!("{}:{}", from.ip(), tcp);
            inner
                .discovered
                .lock()
                .unwrap()
                .insert(tag.to_string(), (endpoint.clone(), Instant::now()));
            if kind == "disc" {
                let reply_msg = format!(
                    "syncku/resp/v1|{}|{}|{}|{}",
                    inner.owner, inner.tag, tcp_port, nonce
                );
                let reply_auth = hex::encode(crypto::hmac_sha256(&key, reply_msg.as_bytes()));
                let resp = json!({"v":1,"k":"resp","owner":inner.owner,"tag":inner.tag,"tcp":tcp_port,"nonce":nonce,"auth":reply_auth});
                let _ = socket.send_to(&serde_json::to_vec(&resp).unwrap_or_default(), from);
            }
        }
    });
}

fn make_udp_socket(port: u16) -> Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true)?;
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    Ok(socket.into())
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

fn rand_hex(n: usize) -> String {
    hex::encode(rand_bytes(n))
}

// ------------------------------------------------------------------ framing

struct FrameCipher {
    key: [u8; 32],
    prefix: [u8; 4],
    counter: u64,
}

impl FrameCipher {
    fn new(key: [u8; 32], prefix: [u8; 4]) -> Self {
        Self {
            key,
            prefix,
            counter: 0,
        }
    }
    fn nonce(&mut self) -> [u8; 12] {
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

const FRAME_JSON: u8 = b'J';
const FRAME_PIECE: u8 = b'P';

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

fn session_keys(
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

// -------------------------------------------------------------------- server

fn serve_conn(stream: TcpStream, inner: &ServerInner) -> Result<()> {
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
    let mut read_cipher = FrameCipher::new(c2s, cprefix);
    let mut write_cipher = FrameCipher::new(s2c, sprefix_arr);
    loop {
        let (kind, body) = match read_frame(&mut reader, &mut read_cipher) {
            Ok(v) => v,
            Err(_) => return Ok(()), // peer went away
        };
        if kind != FRAME_JSON {
            continue;
        }
        let req: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => continue,
        };
        match req.get("k").and_then(Value::as_str).unwrap_or("") {
            "ping" => {
                let root = inner.snapshot.lock().unwrap().root.clone();
                write_frame(
                    &mut writer,
                    &mut write_cipher,
                    FRAME_JSON,
                    &serde_json::to_vec(&json!({"k":"pong","tag":inner.tag,"root":root}))?,
                )?;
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
                write_frame(
                    &mut writer,
                    &mut write_cipher,
                    FRAME_JSON,
                    &serde_json::to_vec(
                        &json!({"k":"manifest_begin","root":m.root,"n":pages.len()}),
                    )?,
                )?;
                for page in &pages {
                    write_frame(
                        &mut writer,
                        &mut write_cipher,
                        FRAME_JSON,
                        &serde_json::to_vec(page)?,
                    )?;
                }
                write_frame(
                    &mut writer,
                    &mut write_cipher,
                    FRAME_JSON,
                    &serde_json::to_vec(&json!({"k":"end","count":pages.len()}))?,
                )?;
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
                    write_frame(
                        &mut writer,
                        &mut write_cipher,
                        FRAME_JSON,
                        &serde_json::to_vec(&json!({"k":"end","count":0}))?,
                    )?;
                    continue;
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
                        let payload = transfer::encode_piece_payload(
                            index,
                            info.total,
                            n as u32,
                            &ch,
                            &buf[..n],
                        );
                        write_frame(&mut writer, &mut write_cipher, FRAME_PIECE, &payload)?;
                        sent += 1;
                    }
                    Ok(sent)
                })();
                match served {
                    Ok(sent) => write_frame(
                        &mut writer,
                        &mut write_cipher,
                        FRAME_JSON,
                        &serde_json::to_vec(&json!({"k":"end","count":sent}))?,
                    )?,
                    Err(e) => write_frame(
                        &mut writer,
                        &mut write_cipher,
                        FRAME_JSON,
                        &serde_json::to_vec(&json!({"k":"end","count":0,"error":e.to_string()}))?,
                    )?,
                }
            }
            _ => {
                let _ = write_frame(
                    &mut writer,
                    &mut write_cipher,
                    FRAME_JSON,
                    b"{\"k\":\"end\",\"count\":0,\"error\":\"unknown request\"}",
                );
            }
        }
    }
}

// -------------------------------------------------------------------- client

struct Conn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    read_cipher: FrameCipher,
    write_cipher: FrameCipher,
}

fn connect(endpoint: &str, owner: &str, tag: &str, seed: &[u8; 32]) -> Result<Conn> {
    let addr: SocketAddr = endpoint
        .parse()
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
    let mut cp = [0u8; 4];
    cp.copy_from_slice(&cprefix);
    let mut sp = [0u8; 4];
    sp.copy_from_slice(&sprefix_bytes);
    Ok(Conn {
        reader,
        writer,
        read_cipher: FrameCipher::new(s2c, sp),
        write_cipher: FrameCipher::new(c2s, cp),
    })
}

impl Conn {
    fn request(&mut self, req: &Value) -> Result<()> {
        write_frame(
            &mut self.writer,
            &mut self.write_cipher,
            FRAME_JSON,
            &serde_json::to_vec(req)?,
        )
    }
}

/// Ask a peer who it is and what its current manifest root is.
pub fn ping(endpoint: &str, owner: &str, tag: &str, seed: &[u8; 32]) -> Result<(String, String)> {
    let mut conn = connect(endpoint, owner, tag, seed)?;
    conn.request(&json!({"k":"ping"}))?;
    loop {
        let (kind, body) = read_frame(&mut conn.reader, &mut conn.read_cipher)?;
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
    }
}

/// Fetch and root-verify a peer's full manifest over a direct connection.
pub fn fetch_manifest(
    endpoint: &str,
    owner: &str,
    tag: &str,
    seed: &[u8; 32],
    expected_root: &str,
) -> Result<Manifest> {
    let mut conn = connect(endpoint, owner, tag, seed)?;
    conn.request(&json!({"k":"manifest"}))?;
    let mut pages: Vec<ManifestPage> = Vec::new();
    loop {
        let (kind, body) = read_frame(&mut conn.reader, &mut conn.read_cipher)?;
        if kind != FRAME_JSON {
            continue;
        }
        let v: Value = serde_json::from_slice(&body)?;
        match v.get("k").and_then(Value::as_str).unwrap_or("") {
            "manifest_begin" => {
                if v.get("root").and_then(Value::as_str) != Some(expected_root) {
                    bail!("manifest root changed mid-request");
                }
            }
            "end" => break,
            _ => {
                // Each page arrives as its own JSON frame (a ManifestPage).
                let page: ManifestPage = serde_json::from_value(v)?;
                pages.push(page);
            }
        }
    }
    manifest::assemble(pages, expected_root)
}

/// Stream requested pieces from a peer into the partial file. Returns the
/// indexes newly written. A successful connection to a peer that doesn't hold
/// the file yields an empty vec (caller should try the next peer / relay).
#[allow(clippy::too_many_arguments)]
pub fn fetch_pieces(
    endpoint: &str,
    owner: &str,
    tag: &str,
    seed: &[u8; 32],
    p: &Pending,
    partial: &mut File,
    missing: &[u32],
    have: &mut HashSet<u32>,
) -> Result<Vec<u32>> {
    let mut conn = connect(endpoint, owner, tag, seed)?;
    conn.request(&json!({"k":"pieces","fh":p.hash,"idx":missing}))?;
    let mut got_new = Vec::new();
    loop {
        let (kind, body) = read_frame(&mut conn.reader, &mut conn.read_cipher)?;
        match kind {
            FRAME_PIECE => {
                if transfer::write_piece(partial, p, have, &body) {
                    let (index, _, _, _, _) = transfer::decode_piece_payload(&body)?;
                    got_new.push(index);
                }
            }
            FRAME_JSON => {
                let v: Value = serde_json::from_slice(&body)?;
                if v.get("k").and_then(Value::as_str) == Some("end") {
                    if let Some(err) = v.get("error").and_then(Value::as_str) {
                        if got_new.is_empty() {
                            bail!("direct serve refused: {err}");
                        }
                    }
                    break;
                }
            }
            _ => continue,
        }
    }
    Ok(got_new)
}
