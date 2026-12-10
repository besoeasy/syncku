//! UDP direct transport: STUN, hole-punch handshakes, encrypted datagram
//! sessions, and fragmented piece transfer over the shared punch socket.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::crypto;
use crate::direct::{rand_bytes, ServerInner};
use crate::session::{session_keys, FrameCipher, FRAME_JSON};
use crate::state::Pending;
use crate::transfer;

// ------------------------------------------------------------ UDP sessions

pub type UdpSessionRegistry = Arc<Mutex<HashMap<String, Arc<UdpSession>>>>;
/// session-id hex → (receive key, frame sender fed by the demux)
pub type UdpRoutes = Arc<Mutex<HashMap<String, ([u8; 32], mpsc::Sender<(u8, Vec<u8>)>)>>>;
/// handshake key → channel fed by the demux (values are the JSON packet + sender)
pub type UdpHandshakes = Arc<Mutex<HashMap<String, mpsc::Sender<(Value, SocketAddr)>>>>;

const FRAME_FRAG: u8 = b'F';
const UDP_FRAG_SIZE: usize = 1100;

/// One encrypted UDP session over the shared punch socket. The same socket
/// is used for STUN queries, hole-punch handshakes, and transport, so the
/// NAT mapping learned via STUN is the mapping punching opens.
pub struct UdpSession {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    session_id: [u8; 8],
    send_cipher: Mutex<FrameCipher>,
    recv: Mutex<mpsc::Receiver<(u8, Vec<u8>)>>,
    tag: Mutex<String>,
    registry: UdpSessionRegistry,
}

fn new_udp_session(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    session_id: [u8; 8],
    send_key: [u8; 32],
    send_prefix: [u8; 4],
    recv_key: [u8; 32],
    registry: &UdpSessionRegistry,
    routes: &UdpRoutes,
) -> Arc<UdpSession> {
    let (tx, rx) = mpsc::channel();
    routes
        .lock()
        .unwrap()
        .insert(hex::encode(session_id), (recv_key, tx));
    Arc::new(UdpSession {
        socket,
        peer,
        session_id,
        send_cipher: Mutex::new(FrameCipher::new(send_key, send_prefix)),
        recv: Mutex::new(rx),
        tag: Mutex::new(peer.to_string()),
        registry: registry.clone(),
    })
}

impl UdpSession {
    pub fn register(self: &Arc<Self>, key: String) {
        *self.tag.lock().unwrap() = key.clone();
        self.registry.lock().unwrap().insert(key, self.clone());
    }

    pub fn send_frame(&self, kind: u8, body: &[u8]) -> Result<()> {
        let (key, nonce) = {
            let mut c = self.send_cipher.lock().unwrap();
            (c.key, c.nonce())
        };
        let mut plain = Vec::with_capacity(body.len() + 1);
        plain.push(kind);
        plain.extend_from_slice(body);
        let ct = crypto::aes_encrypt(&key, &nonce, &plain)?;
        let mut pkt = Vec::with_capacity(2 + 8 + 12 + ct.len());
        pkt.extend_from_slice(b"SK");
        pkt.extend_from_slice(&self.session_id);
        pkt.extend_from_slice(&nonce);
        pkt.extend_from_slice(&ct);
        self.socket.send_to(&pkt, self.peer)?;
        Ok(())
    }

    pub fn send_json(&self, v: &Value) -> Result<()> {
        self.send_frame(FRAME_JSON, &serde_json::to_vec(v)?)
    }

    pub fn next_frame(&self, timeout: Duration) -> Result<Option<(u8, Vec<u8>)>> {
        match self.recv.lock().unwrap().recv_timeout(timeout) {
            Ok(f) => Ok(Some(f)),
            Err(mpsc::RecvTimeoutError::Timeout) => bail!("timed out waiting for UDP frame"),
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    pub fn recv_blocking(&self) -> Option<(u8, Vec<u8>)> {
        self.recv.lock().unwrap().recv().ok()
    }
}

/// Receive loop for the punch socket: routes STUN responses, encrypted
/// session datagrams, and plaintext handshake packets.
pub(crate) fn spawn_udp_demux(
    socket: Arc<UdpSocket>,
    stun_pending: Arc<Mutex<HashMap<String, std::sync::mpsc::SyncSender<Vec<u8>>>>>,
    inner: Arc<ServerInner>,
) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            let data = &buf[..n];
            // STUN response: type 0x0101, magic cookie at bytes 4..8, tid 8..20.
            if n >= 20
                && data[0] == 0x00
                && data[1] == 0x01
                && data[4..8] == [0x21, 0x12, 0xA4, 0x42]
            {
                let key = hex::encode(&data[8..20]);
                if let Some(tx) = stun_pending.lock().unwrap().get(&key).cloned() {
                    let _ = tx.send(data.to_vec());
                }
                continue;
            }
            // Encrypted session datagram: "SK" ‖ sid(8) ‖ nonce(12) ‖ ciphertext.
            if n > 22 && &data[0..2] == b"SK" {
                let sid = hex::encode(&data[2..10]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&data[10..22]);
                if let Some((key, tx)) = inner.udp_routes.lock().unwrap().get(&sid).cloned() {
                    if let Ok(plain) = crypto::aes_decrypt(&key, &nonce, &data[22..]) {
                        if !plain.is_empty() {
                            let _ = tx.send((plain[0], plain[1..].to_vec()));
                        }
                    }
                }
                continue;
            }
            // Plaintext handshake packets (JSON).
            let Ok(v) = serde_json::from_slice::<Value>(data) else {
                continue;
            };
            match v.get("k").and_then(Value::as_str).unwrap_or("") {
                "uhello" => {
                    let sock = socket.clone();
                    let inn = inner.clone();
                    std::thread::spawn(move || {
                        let _ = udp_server_handshake(sock, from, v, inn);
                    });
                }
                "uhello_resp" => {
                    if let Some(nc) = v.get("nc").and_then(Value::as_str).map(str::to_string) {
                        route_handshake(&inner, &nc, (v, from));
                    }
                }
                "uproof" => {
                    let nc = v.get("nc").and_then(Value::as_str).unwrap_or("");
                    let ns = v.get("ns").and_then(Value::as_str).unwrap_or("");
                    route_handshake(&inner, &format!("{nc}:{ns}"), (v, from));
                }
                _ => {}
            }
        }
    });
}

fn route_handshake(inner: &ServerInner, key: &str, val: (Value, SocketAddr)) {
    if let Some(tx) = inner.udp_handshakes.lock().unwrap().get(key).cloned() {
        let _ = tx.send(val);
    }
}

fn send_plain(socket: &UdpSocket, to: SocketAddr, v: &Value) -> Result<()> {
    socket.send_to(&serde_json::to_vec(v)?, to)?;
    Ok(())
}

fn udp_server_handshake(
    socket: Arc<UdpSocket>,
    from: SocketAddr,
    hs: Value,
    inner: Arc<ServerInner>,
) -> Result<()> {
    if hs.get("owner").and_then(Value::as_str) != Some(inner.owner.as_str()) {
        bail!("wrong folder");
    }
    let client_tag = hs
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let nc_hex = hs.get("nonce").and_then(Value::as_str).context("nonce")?;
    let client_nonce = hex::decode(nc_hex)?;
    if client_nonce.len() != 16 {
        bail!("bad client nonce");
    }
    let cp_bytes = hex::decode(
        hs.get("cprefix")
            .and_then(Value::as_str)
            .context("cprefix")?,
    )?;
    if cp_bytes.len() != 4 {
        bail!("bad client prefix");
    }
    let mut cprefix = [0u8; 4];
    cprefix.copy_from_slice(&cp_bytes);
    let server_nonce = rand_bytes(16);
    let sprefix = rand_bytes(4);
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&rand_bytes(8));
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
    let ns_hex = hex::encode(&server_nonce);
    let hs_key = format!("{nc_hex}:{ns_hex}");
    let (tx, rx) = mpsc::channel();
    inner
        .udp_handshakes
        .lock()
        .unwrap()
        .insert(hs_key.clone(), tx);
    send_plain(
        &socket,
        from,
        &json!({"k":"uhello_resp","nc":nc_hex,"ns":ns_hex,"proof":hex::encode(sproof),"sprefix":hex::encode(&sprefix),"sid":hex::encode(sid)}),
    )?;
    let proof_pkt = rx.recv_timeout(Duration::from_secs(5));
    inner.udp_handshakes.lock().unwrap().remove(&hs_key);
    let (proofv, _pfrom) = proof_pkt.context("timed out waiting for client proof")?;
    let expect = crypto::hmac_sha256(
        &master,
        format!(
            "syncku-direct/client/v1|{}|{}|{}",
            nc_hex, ns_hex, inner.owner
        )
        .as_bytes(),
    );
    let cproof = hex::decode(
        proofv
            .get("proof")
            .and_then(Value::as_str)
            .context("client proof")?,
    )?;
    if cproof != expect.to_vec() {
        bail!("bad client proof");
    }
    let mut sp_arr = [0u8; 4];
    sp_arr.copy_from_slice(&sprefix);
    let session = new_udp_session(
        socket,
        from,
        sid,
        s2c,
        sp_arr,
        c2s,
        &inner.udp_sessions,
        &inner.udp_routes,
    );
    if !client_tag.is_empty() {
        // Server-side sessions live under a distinct key: the fetching side
        // must only ever use sessions *it* initiated (its counterpart runs
        // the serve loop; the reverse pairing has no reader on the peer).
        session.register(format!("srv:{client_tag}"));
    }
    serve_udp_session(session, &inner);
    Ok(())
}

fn send_frag(
    session: &UdpSession,
    idx: u32,
    frag_idx: usize,
    frag_cnt: usize,
    bytes: &[u8],
) -> Result<()> {
    let mut body = Vec::with_capacity(8 + bytes.len());
    body.extend_from_slice(&idx.to_be_bytes());
    body.extend_from_slice(&(frag_idx as u16).to_be_bytes());
    body.extend_from_slice(&(frag_cnt as u16).to_be_bytes());
    body.extend_from_slice(bytes);
    session.send_frame(FRAME_FRAG, &body)
}

fn serve_udp_session(session: Arc<UdpSession>, inner: &Arc<ServerInner>) {
    let mut verified: HashMap<String, bool> = HashMap::new();
    let mut pending_req: Option<Value> = None;
    loop {
        let req = if let Some(r) = pending_req.take() {
            r
        } else {
            let Some((kind, body)) = session.recv_blocking() else {
                return;
            };
            if kind != FRAME_JSON {
                continue;
            }
            match serde_json::from_slice::<Value>(&body) {
                Ok(v) => v,
                Err(_) => continue,
            }
        };
        if req.get("k").and_then(Value::as_str) != Some("upiece") {
            continue;
        }
        let fh = req
            .get("fh")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let idx = req.get("idx").and_then(Value::as_u64).unwrap_or(0) as u32;
        let info = inner.snapshot.lock().unwrap().by_hash.get(&fh).cloned();
        let Some(info) = info else {
            let _ = session.send_json(&json!({"k":"uend","idx":idx,"ok":false}));
            continue;
        };
        let ok = *verified.entry(fh.clone()).or_insert_with(|| {
            transfer::hash_file(&info.path, info.chunk_size as usize)
                .map(|(h, _, _)| hex::encode(h) == fh)
                .unwrap_or(false)
        });
        if !ok || idx >= info.total {
            let _ = session.send_json(&json!({"k":"uend","idx":idx,"ok":false}));
            continue;
        }
        let payload = (|| -> Option<Vec<u8>> {
            let mut file = File::open(&info.path).ok()?;
            let mut buf = vec![0u8; info.chunk_size as usize];
            use std::io::Seek;
            use std::io::SeekFrom;
            file.seek(SeekFrom::Start(idx as u64 * info.chunk_size as u64))
                .ok()?;
            let n = transfer::read_chunk(&mut file, &mut buf).ok()?;
            let ch = crypto::sha256(&buf[..n]);
            Some(transfer::encode_piece_payload(
                idx,
                info.total,
                n as u32,
                &ch,
                &buf[..n],
            ))
        })();
        let Some(payload) = payload else {
            let _ = session.send_json(&json!({"k":"uend","idx":idx,"ok":false}));
            continue;
        };
        let frags: Vec<&[u8]> = payload.chunks(UDP_FRAG_SIZE).collect();
        let frag_cnt = frags.len();
        let _ = session
            .send_json(&json!({"k":"ubegin","idx":idx,"len":payload.len(),"frags":frag_cnt}));
        for (i, f) in frags.iter().enumerate() {
            let _ = send_frag(&session, idx, i, frag_cnt, f);
        }
        let _ = session.send_json(&json!({"k":"uend","idx":idx,"ok":true}));
        // Ack phase: resend missing fragments until acked or the client moves on.
        loop {
            match session.next_frame(Duration::from_secs(2)) {
                Ok(Some((kind, body))) if kind == FRAME_JSON => {
                    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                        break;
                    };
                    match v.get("k").and_then(Value::as_str).unwrap_or("") {
                        "uack" if v.get("idx").and_then(Value::as_u64) == Some(idx as u64) => {
                            let missing: Vec<usize> = v
                                .get("missing")
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_u64().map(|n| n as usize))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if missing.is_empty() {
                                let _ = session.send_json(&json!({"k":"uack_done","idx":idx}));
                                break;
                            }
                            for i in missing.into_iter().filter(|i| *i < frag_cnt) {
                                let _ = send_frag(&session, idx, i, frag_cnt, frags[i]);
                            }
                            let _ = session.send_json(&json!({"k":"uend","idx":idx,"ok":true}));
                        }
                        "upiece" => {
                            pending_req = Some(v);
                            break;
                        }
                        _ => break,
                    }
                }
                Ok(Some(_)) => continue,
                _ => break, // timeout or closed
            }
        }
    }
}

/// Simultaneously-open a UDP session to `endpoint` by repeatedly sending
/// handshake packets from the shared punch socket (which is also what opens
/// the NAT mapping for return traffic). Returns the client-side session.
#[allow(clippy::too_many_arguments)]
pub fn udp_connect_attempt(
    socket: Arc<UdpSocket>,
    owner: &str,
    tag: &str,
    seed: &[u8; 32],
    peer_tag: &str,
    endpoint: &str,
    timeout: Duration,
    registry: &UdpSessionRegistry,
    routes: &UdpRoutes,
    handshakes: &UdpHandshakes,
) -> Result<Arc<UdpSession>> {
    // NOTE: no early return for an existing registry entry: it might be a
    // server-side session (created when the *peer* punched to us), whose
    // client half nobody reads here. Always establish our own client
    // session and let it replace the registry entry; the server-side
    // session keeps serving in the background via its routes entry.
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
        .with_context(|| format!("bad UDP endpoint {endpoint}"))?;
    let client_nonce = rand_bytes(16);
    let nc_hex = hex::encode(&client_nonce);
    let cprefix = rand_bytes(4);
    let (tx, rx) = mpsc::channel();
    handshakes.lock().unwrap().insert(nc_hex.clone(), tx);
    let hello = json!({"k":"uhello","owner":owner,"tag":tag,"nonce":nc_hex,"cprefix":hex::encode(&cprefix)});
    let deadline = Instant::now() + timeout;
    let (resp, peer) = loop {
        if Instant::now() > deadline {
            handshakes.lock().unwrap().remove(&nc_hex);
            bail!("UDP handshake to {endpoint} timed out");
        }
        let _ = send_plain(&socket, addr, &hello);
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(v) => break v,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                handshakes.lock().unwrap().remove(&nc_hex);
                bail!("UDP handshake channel closed");
            }
        }
    };
    handshakes.lock().unwrap().remove(&nc_hex);
    let ns_hex = resp
        .get("ns")
        .and_then(Value::as_str)
        .context("server nonce")?;
    let server_nonce = hex::decode(ns_hex)?;
    let sprefix_bytes = hex::decode(
        resp.get("sprefix")
            .and_then(Value::as_str)
            .context("sprefix")?,
    )?;
    let sid_bytes = hex::decode(
        resp.get("sid")
            .and_then(Value::as_str)
            .context("session id")?,
    )?;
    if server_nonce.len() != 16 || sprefix_bytes.len() != 4 || sid_bytes.len() != 8 {
        bail!("bad UDP server handshake");
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&sid_bytes);
    let (master, c2s, s2c) = session_keys(seed, &client_nonce, &server_nonce)?;
    let expect = crypto::hmac_sha256(
        &master,
        format!("syncku-direct/server/v1|{nc_hex}|{ns_hex}|{owner}").as_bytes(),
    );
    let proof = hex::decode(
        resp.get("proof")
            .and_then(Value::as_str)
            .context("server proof")?,
    )?;
    if proof != expect.to_vec() {
        bail!("UDP server proof mismatch (wrong folder key?)");
    }
    let cproof = crypto::hmac_sha256(
        &master,
        format!("syncku-direct/client/v1|{nc_hex}|{ns_hex}|{owner}").as_bytes(),
    );
    send_plain(
        &socket,
        peer,
        &json!({"k":"uproof","nc":nc_hex,"ns":ns_hex,"proof":hex::encode(cproof)}),
    )?;
    let mut cp = [0u8; 4];
    cp.copy_from_slice(&cprefix);
    let session = new_udp_session(socket, peer, sid, c2s, cp, s2c, registry, routes);
    session.register(peer_tag.to_string());
    Ok(session)
}

/// Fetch pieces over a UDP session: one piece at a time, fragmented into
/// ~1.1 KB datagrams with explicit missing-fragment retransmission rounds.
pub fn fetch_pieces_udp(
    session: &UdpSession,
    p: &Pending,
    partial: &mut File,
    missing: &[u32],
    have: &mut HashSet<u32>,
) -> Result<Vec<u32>> {
    use std::io::Write as _;
    let mut got_new = Vec::new();
    for &idx in missing {
        if have.contains(&idx) {
            continue;
        }
        let mut frags: Vec<Option<Vec<u8>>> = Vec::new();
        let mut total_len: Option<usize> = None;
        let mut refused = false;
        let mut complete = false;
        for round in 0..8 {
            if round == 0 {
                session.send_json(&json!({"k":"upiece","fh":p.hash,"idx":idx}))?;
            }
            // Collect until the server's end marker or a short timeout.
            loop {
                match session.next_frame(Duration::from_millis(700)) {
                    Ok(Some((kind, body))) => {
                        if kind == FRAME_JSON {
                            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                                continue;
                            };
                            if v.get("idx").and_then(Value::as_u64) != Some(idx as u64) {
                                continue;
                            }
                            match v.get("k").and_then(Value::as_str).unwrap_or("") {
                                "ubegin" => {
                                    total_len =
                                        v.get("len").and_then(Value::as_u64).map(|n| n as usize);
                                    let cnt = v.get("frags").and_then(Value::as_u64).unwrap_or(0)
                                        as usize;
                                    if frags.len() < cnt {
                                        frags.resize_with(cnt, || None);
                                    }
                                }
                                "uend" => {
                                    if v.get("ok").and_then(Value::as_bool) != Some(true) {
                                        refused = true;
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        } else if kind == FRAME_FRAG && body.len() >= 8 {
                            let pidx = u32::from_be_bytes(body[0..4].try_into().unwrap());
                            let fi = u16::from_be_bytes([body[4], body[5]]) as usize;
                            let cnt = u16::from_be_bytes([body[6], body[7]]) as usize;
                            if pidx == idx {
                                if frags.len() < cnt {
                                    frags.resize_with(cnt, || None);
                                }
                                if fi < frags.len() {
                                    frags[fi] = Some(body[8..].to_vec());
                                }
                            }
                        }
                    }
                    Ok(None) => bail!("UDP session closed during piece fetch"),
                    Err(_) => break, // timeout: evaluate what we have
                }
            }
            if refused {
                break;
            }
            let all = total_len.is_some() && !frags.is_empty() && frags.iter().all(|f| f.is_some());
            if all {
                let mut payload = Vec::with_capacity(total_len.unwrap());
                for f in frags.iter().flatten() {
                    payload.extend_from_slice(f);
                }
                if transfer::write_piece(partial, p, have, &payload) {
                    got_new.push(idx);
                }
                let _ = session.send_json(&json!({"k":"uack","idx":idx,"missing":[]}));
                // Best-effort wait for the server's ack completion.
                let deadline = Instant::now() + Duration::from_secs(1);
                while Instant::now() < deadline {
                    match session.next_frame(Duration::from_millis(200)) {
                        Ok(Some((kind, body))) if kind == FRAME_JSON => {
                            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                                if v.get("k").and_then(Value::as_str) == Some("uack_done") {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                complete = true;
                break;
            }
            // Ask for exactly what's missing (or re-ask for the piece).
            if frags.is_empty() {
                session.send_json(&json!({"k":"upiece","fh":p.hash,"idx":idx}))?;
            } else {
                let miss: Vec<usize> = frags
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.is_none())
                    .map(|(i, _)| i)
                    .collect();
                session.send_json(&json!({"k":"uack","idx":idx,"missing":miss}))?;
            }
        }
        let _ = complete;
    }
    partial.flush()?;
    Ok(got_new)
}

pub(crate) fn stun_query(
    socket: &Arc<UdpSocket>,
    pending: &Arc<Mutex<HashMap<String, std::sync::mpsc::SyncSender<Vec<u8>>>>>,
    server: &str,
) -> Option<SocketAddr> {
    let local_is_v6 = socket
        .local_addr()
        .map(|a| a.ip().is_ipv6())
        .unwrap_or(false);
    let mut resolved = server.to_socket_addrs().ok()?;
    let addr = resolved.find(|a| a.is_ipv6() == local_is_v6)?;
    let tid = rand_bytes(12);
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
    pending.lock().unwrap().insert(hex::encode(&tid), tx);
    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&0x0001u16.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&0x2112A442u32.to_be_bytes());
    req.extend_from_slice(&tid);
    let sent = socket.send_to(&req, addr).is_ok();
    let resp = if sent {
        rx.recv_timeout(Duration::from_secs(2)).ok()
    } else {
        None
    };
    pending.lock().unwrap().remove(&hex::encode(&tid));
    let resp = resp?;
    parse_stun_mapped(&resp, &tid)
}

fn parse_stun_mapped(data: &[u8], tid: &[u8]) -> Option<SocketAddr> {
    if data.len() < 20 || data[0] != 0x00 || data[1] != 0x01 {
        return None;
    }
    if &data[8..20] != tid {
        return None;
    }
    let mut off = 20usize;
    while off + 4 <= data.len() {
        let atype = u16::from_be_bytes([data[off], data[off + 1]]);
        let alen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        let val = &data[off + 4..(off + 4 + alen).min(data.len())];
        if atype == 0x0020 && val.len() >= 8 {
            // XOR-MAPPED-ADDRESS
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]) ^ 0x2112;
            if family == 0x01 && val.len() >= 8 {
                let mut ip = [0u8; 4];
                for i in 0..4 {
                    ip[i] = val[4 + i] ^ [0x21, 0x12, 0xA4, 0x42][i];
                }
                return Some(SocketAddr::from((std::net::Ipv4Addr::from(ip), port)));
            }
            if family == 0x02 && val.len() >= 20 {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                mask[4..16].copy_from_slice(tid);
                let mut ip = [0u8; 16];
                for i in 0..16 {
                    ip[i] = val[4 + i] ^ mask[i];
                }
                return Some(SocketAddr::from((std::net::Ipv6Addr::from(ip), port)));
            }
            return None;
        }
        if atype == 0x0001 && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                return Some(SocketAddr::from((
                    std::net::Ipv4Addr::new(val[4], val[5], val[6], val[7]),
                    port,
                )));
            }
            return None;
        }
        off += 4 + ((alen + 3) / 4) * 4;
    }
    None
}
