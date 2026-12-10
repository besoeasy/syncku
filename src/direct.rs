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

use anyhow::Result;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::crypto;
use crate::manifest::{FileEntry, Tomb};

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

pub(crate) struct ServerInner {
    pub(crate) owner: String,
    pub(crate) tag: String,
    pub(crate) seed: [u8; 32],
    pub(crate) snapshot: Arc<Mutex<Snapshot>>,
    pub(crate) discovered: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    pub(crate) sessions: SessionRegistry,
    pub(crate) udp_sessions: UdpSessionRegistry,
    pub(crate) udp_routes: UdpRoutes,
    pub(crate) udp_handshakes: UdpHandshakes,
}

/// Handle to the background direct server (TCP listener + UDP discovery).
pub struct DirectServer {
    pub advertised: Option<String>,
    discovered: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    tcp_candidates: Arc<Mutex<Vec<String>>>,
    udp_candidates: Arc<Mutex<Vec<String>>>,
    punch_socket: Option<Arc<UdpSocket>>,
    pub(crate) udp_sessions: UdpSessionRegistry,
    pub(crate) udp_routes: UdpRoutes,
    pub(crate) udp_handshakes: UdpHandshakes,
}

impl DirectServer {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        owner: &str,
        tag: &str,
        signing: &SigningKey,
        listen: &str,
        relay_base: &str,
        port_mapping: bool,
        stun_servers: &[String],
        direct_tcp: bool,
        sessions: SessionRegistry,
        snapshot: Arc<Mutex<Snapshot>>,
    ) -> DirectServer {
        let discovered = Arc::new(Mutex::new(HashMap::new()));
        let tcp_candidates = Arc::new(Mutex::new(Vec::new()));
        let udp_candidates = Arc::new(Mutex::new(Vec::new()));
        let stun_pending = Arc::new(Mutex::new(HashMap::new()));
        let udp_sessions: UdpSessionRegistry = Arc::new(Mutex::new(HashMap::new()));
        let udp_routes: UdpRoutes = Arc::new(Mutex::new(HashMap::new()));
        let udp_handshakes: UdpHandshakes = Arc::new(Mutex::new(HashMap::new()));
        let empty = DirectServer {
            advertised: None,
            discovered: discovered.clone(),
            tcp_candidates: tcp_candidates.clone(),
            udp_candidates: udp_candidates.clone(),
            punch_socket: None,
            udp_sessions: udp_sessions.clone(),
            udp_routes: udp_routes.clone(),
            udp_handshakes: udp_handshakes.clone(),
        };
        let listen_trim = listen.trim();
        if listen_trim.is_empty() || listen_trim == "off" {
            return empty;
        }
        let desired: SocketAddr = match listen_trim.to_socket_addrs() {
            Ok(mut it) => match it.next() {
                Some(a) => a,
                None => return empty,
            },
            Err(e) => {
                log::warn!("cannot parse listen {listen_trim} ({e}); relay-only mode");
                return empty;
            }
        };
        // Dedicated UDP socket for STUN + (later) hole-punched transport.
        // Bound to the same numeric port as the TCP listener when fixed, so
        // a single router forwarding covers both.
        let punch_socket = UdpSocket::bind(("0.0.0.0", desired.port()))
            .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
            .ok()
            .map(Arc::new);
        let punch_port = punch_socket
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        // TCP listener (optional in UDP-only mode).
        let listener = if direct_tcp {
            match TcpListener::bind(listen_trim) {
                Ok(l) => Some(l),
                Err(e) => {
                    log::warn!(
                        "direct listener on {listen_trim} failed ({e}); trying an ephemeral port"
                    );
                    TcpListener::bind((desired.ip(), 0)).ok()
                }
            }
        } else {
            None
        };
        let tcp_port = listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        let base_ips = interface_ips(desired.ip(), relay_base);
        if direct_tcp && tcp_port != 0 {
            *tcp_candidates.lock().unwrap() = base_ips
                .iter()
                .map(|ip| format!("{ip}:{tcp_port}"))
                .collect();
        }
        if punch_port != 0 {
            *udp_candidates.lock().unwrap() = base_ips
                .iter()
                .map(|ip| format!("{ip}:{punch_port}"))
                .collect();
        }
        let advertised = tcp_candidates.lock().unwrap().first().cloned();
        let inner = Arc::new(ServerInner {
            owner: owner.to_string(),
            tag: tag.to_string(),
            seed: signing.to_bytes(),
            snapshot,
            discovered: discovered.clone(),
            sessions,
            udp_sessions: udp_sessions.clone(),
            udp_routes: udp_routes.clone(),
            udp_handshakes: udp_handshakes.clone(),
        });
        if let Some(sock) = &punch_socket {
            crate::udp::spawn_udp_demux(sock.clone(), stun_pending.clone(), inner.clone());
        }
        if let Some(listener) = listener {
            let inner2 = inner.clone();
            std::thread::spawn(move || accept_loop(listener, inner2));
        }
        spawn_discovery(inner.clone(), tcp_port);
        spawn_candidate_refresh(
            tcp_candidates.clone(),
            udp_candidates.clone(),
            punch_socket.clone(),
            stun_pending.clone(),
            stun_servers.to_vec(),
            port_mapping,
            desired.ip(),
            relay_base.to_string(),
            tcp_port,
            punch_port,
            direct_tcp,
        );
        if let Some(first) = &advertised {
            log::info!("direct listener at {first} (fallback: relay)");
        } else if punch_port != 0 {
            log::info!("direct UDP punch socket at :{punch_port} (no TCP listener)");
        }
        DirectServer {
            advertised,
            discovered,
            tcp_candidates,
            udp_candidates,
            punch_socket,
            udp_sessions,
            udp_routes,
            udp_handshakes,
        }
    }

    /// Endpoints learned from UDP broadcast discovery since the last call.
    pub fn take_discovered(&self) -> Vec<(String, String)> {
        let mut map = self.discovered.lock().unwrap();
        map.drain().map(|(tag, (addr, _))| (tag, addr)).collect()
    }

    /// Current direct TCP candidates to advertise to peers.
    pub fn candidates(&self) -> Vec<String> {
        self.tcp_candidates.lock().unwrap().clone()
    }

    /// Current UDP candidates (punch/transport endpoints) to advertise.
    pub fn udp_candidates(&self) -> Vec<String> {
        self.udp_candidates.lock().unwrap().clone()
    }

    pub fn punch_socket(&self) -> Option<Arc<UdpSocket>> {
        self.punch_socket.clone()
    }
}

fn interface_ips(desired_ip: std::net::IpAddr, relay_base: &str) -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    if !desired_ip.is_unspecified() {
        return vec![desired_ip];
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if let Ok(list) = local_ip_address::list_afinet_netifas() {
        for (_name, ip) in list {
            if ip.is_ipv4() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    if let Some(ip) = detect_lan_ip(relay_base) {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    if !ips.contains(&loopback) {
        ips.push(loopback);
    }
    ips
}

fn spawn_candidate_refresh(
    tcp_candidates: Arc<Mutex<Vec<String>>>,
    udp_candidates: Arc<Mutex<Vec<String>>>,
    punch_socket: Option<Arc<UdpSocket>>,
    stun_pending: Arc<Mutex<HashMap<String, std::sync::mpsc::SyncSender<Vec<u8>>>>>,
    stun_servers: Vec<String>,
    port_mapping: bool,
    desired_ip: std::net::IpAddr,
    relay_base: String,
    tcp_port: u16,
    punch_port: u16,
    direct_tcp: bool,
) {
    std::thread::spawn(move || loop {
        let ips = interface_ips(desired_ip, &relay_base);
        let mut tcp_extra: Vec<String> = Vec::new();
        let mut udp_extra: Vec<String> = Vec::new();
        if port_mapping && tcp_port != 0 {
            let (mtcp, mudp) = nat_pmp_map(&ips, tcp_port, punch_port);
            if let Some(a) = mtcp {
                tcp_extra.push(a.to_string());
            }
            if let Some(a) = mudp {
                udp_extra.push(a.to_string());
            }
        }
        if let Some(sock) = &punch_socket {
            for server in &stun_servers {
                if let Some(refl) = crate::udp::stun_query(sock, &stun_pending, server) {
                    udp_extra.push(refl.to_string());
                    if direct_tcp && tcp_port != 0 && refl.port() == tcp_port {
                        tcp_extra.push(format!("{}:{tcp_port}", refl.ip()));
                    }
                }
            }
        }
        if direct_tcp && tcp_port != 0 {
            let mut v: Vec<String> = ips.iter().map(|ip| format!("{ip}:{tcp_port}")).collect();
            for x in tcp_extra {
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            *tcp_candidates.lock().unwrap() = v;
        }
        if punch_port != 0 {
            let mut v: Vec<String> = ips.iter().map(|ip| format!("{ip}:{punch_port}")).collect();
            for x in udp_extra {
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            *udp_candidates.lock().unwrap() = v;
        }
        std::thread::sleep(Duration::from_secs(300));
    });
}

/// NAT-PMP port mapping against `x.x.x.1` / `x.x.x.254` gateways. Returns
/// (tcp external addr, udp external addr) for any mapping that succeeded.
fn nat_pmp_map(
    ips: &[std::net::IpAddr],
    tcp_port: u16,
    udp_port: u16,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let mut gateways: Vec<std::net::Ipv4Addr> = Vec::new();
    for ip in ips {
        if let std::net::IpAddr::V4(v4) = ip {
            if v4.is_loopback() {
                continue;
            }
            let o = v4.octets();
            for last in [1u8, 254u8] {
                let gw = std::net::Ipv4Addr::new(o[0], o[1], o[2], last);
                if !gateways.contains(&gw) {
                    gateways.push(gw);
                }
            }
        }
    }
    for gw in gateways {
        let Some(ext_ip) = nat_pmp_external_ip(gw) else {
            continue;
        };
        let tcp = if tcp_port != 0 {
            nat_pmp_mapping(gw, 0, tcp_port, tcp_port).map(|p| SocketAddr::from((ext_ip, p)))
        } else {
            None
        };
        let udp = if udp_port != 0 {
            nat_pmp_mapping(gw, 1, udp_port, udp_port).map(|p| SocketAddr::from((ext_ip, p)))
        } else {
            None
        };
        if tcp.is_some() || udp.is_some() {
            return (tcp, udp);
        }
    }
    log::debug!("NAT-PMP: no gateway responded");
    (None, None)
}

fn nat_pmp_send(gw: std::net::Ipv4Addr, req: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    let dest = SocketAddr::from((gw, 5351));
    sock.send_to(req, dest).ok()?;
    let mut buf = [0u8; 64];
    let (n, _from) = sock.recv_from(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

fn nat_pmp_external_ip(gw: std::net::Ipv4Addr) -> Option<std::net::Ipv4Addr> {
    // version 0, opcode 0 (public IP), ports/lifetime zero.
    let resp = nat_pmp_send(gw, &[0u8; 12])?;
    if resp.len() < 12 || resp[0] != 0 || resp[1] != 0 || resp[2] != 0 || resp[3] != 0 {
        return None;
    }
    Some(std::net::Ipv4Addr::new(
        resp[8], resp[9], resp[10], resp[11],
    ))
}

fn nat_pmp_mapping(
    gw: std::net::Ipv4Addr,
    opcode: u8,
    internal: u16,
    suggested: u16,
) -> Option<u16> {
    let mut req = vec![0u8, opcode, 0, 0];
    req.extend_from_slice(&internal.to_be_bytes());
    req.extend_from_slice(&suggested.to_be_bytes());
    req.extend_from_slice(&3600u32.to_be_bytes());
    let resp = nat_pmp_send(gw, &req)?;
    if resp.len() < 16 || resp[0] != 0 || resp[1] != 128 + opcode || resp[2] != 0 || resp[3] != 0 {
        return None;
    }
    Some(u16::from_be_bytes([resp[12], resp[13]]))
}

fn accept_loop(listener: TcpListener, inner: Arc<ServerInner>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let inner = inner.clone();
        std::thread::spawn(move || {
            let _ = serve_conn(stream, inner);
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
            if tcp != 0 {
                let endpoint = format!("{}:{}", from.ip(), tcp);
                inner
                    .discovered
                    .lock()
                    .unwrap()
                    .insert(tag.to_string(), (endpoint.clone(), Instant::now()));
            }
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

pub(crate) use crate::session::serve_conn;
pub use crate::session::{
    connect_session, manifest_session, pieces_session, ping_session, SessionRegistry, TcpSession,
};
pub use crate::udp::{
    fetch_pieces_udp, udp_connect_attempt, UdpHandshakes, UdpRoutes, UdpSession, UdpSessionRegistry,
};
