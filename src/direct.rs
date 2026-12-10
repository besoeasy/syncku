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
        // Dedicated UDP socket for STUN + hole-punched transport. Bound to
        // the same numeric port as the TCP listener when fixed, so a single
        // router forwarding covers both.
        let punch_socket = if desired.ip().is_ipv6() {
            UdpSocket::bind(("::", desired.port()))
                .or_else(|_| UdpSocket::bind("::0"))
                .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
                .ok()
                .map(Arc::new)
        } else {
            UdpSocket::bind(("0.0.0.0", desired.port()))
                .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
                .ok()
                .map(Arc::new)
        };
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
        let want_v4 = !desired.ip().is_ipv6() || desired.ip().is_unspecified();
        let want_v6 = desired.ip().is_ipv6();
        let listener_is_v6 = listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.ip().is_ipv6())
            .unwrap_or(false);
        let base_ips = interface_ips(desired.ip(), relay_base, want_v4, want_v6);
        if direct_tcp && tcp_port != 0 {
            *tcp_candidates.lock().unwrap() = base_ips
                .iter()
                .filter(|ip| listener_is_v6 || ip.is_ipv4())
                .map(|ip| fmt_sockaddr(*ip, tcp_port))
                .collect();
        }
        if punch_port != 0 {
            let punch_is_v6 = punch_socket
                .as_ref()
                .and_then(|s| s.local_addr().ok())
                .map(|a| a.ip().is_ipv6())
                .unwrap_or(false);
            *udp_candidates.lock().unwrap() = base_ips
                .iter()
                .filter(|ip| ip.is_ipv6() == punch_is_v6)
                .map(|ip| fmt_sockaddr(*ip, punch_port))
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
            want_v4,
            want_v6,
            listener_is_v6,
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

pub(crate) fn fmt_sockaddr(ip: std::net::IpAddr, port: u16) -> String {
    SocketAddr::new(ip, port).to_string()
}

fn interface_ips(
    desired_ip: std::net::IpAddr,
    relay_base: &str,
    want_v4: bool,
    want_v6: bool,
) -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;
    if !desired_ip.is_unspecified() {
        return vec![desired_ip];
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    let push = |ip: IpAddr, ips: &mut Vec<IpAddr>| {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    };
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    if let Ok(list) = local_ip_address::list_afinet_netifas() {
        for (_name, ip) in list {
            match ip {
                IpAddr::V4(_) if want_v4 => push(ip, &mut ips),
                IpAddr::V6(v6) if want_v6 => {
                    // Global unicast (2000::/3) or unique-local (fc00::/7);
                    // skip loopback/link-local/multicast (zone-id issues).
                    let seg0 = v6.segments()[0];
                    if (seg0 & 0xe000) == 0x2000 || (seg0 & 0xfe00) == 0xfc00 {
                        push(ip, &mut ips);
                    }
                }
                _ => {}
            }
        }
    }
    if want_v4 {
        if let Some(ip) = detect_lan_ip(relay_base) {
            push(ip, &mut ips);
        }
        push("127.0.0.1".parse().unwrap(), &mut ips);
    }
    if want_v6 {
        push("::1".parse().unwrap(), &mut ips);
    }
    ips
}

#[allow(clippy::too_many_arguments)]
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
    want_v4: bool,
    want_v6: bool,
    listener_is_v6: bool,
) {
    std::thread::spawn(move || loop {
        let ips = interface_ips(desired_ip, &relay_base, want_v4, want_v6);
        let mut tcp_extra: Vec<String> = Vec::new();
        let mut udp_extra: Vec<String> = Vec::new();
        if port_mapping && tcp_port != 0 {
            let (mut mtcp, mut mudp) = nat_pmp_map(&ips, tcp_port, punch_port);
            if mtcp.is_none() || (punch_port != 0 && mudp.is_none()) {
                let (utcp, uudp) = upnp_map(&ips, tcp_port, punch_port);
                if mtcp.is_none() {
                    mtcp = utcp;
                }
                if mudp.is_none() {
                    mudp = uudp;
                }
            }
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
                        tcp_extra.push(fmt_sockaddr(refl.ip(), tcp_port));
                    }
                }
            }
        }
        if direct_tcp && tcp_port != 0 {
            let mut v: Vec<String> = ips
                .iter()
                .filter(|ip| listener_is_v6 || ip.is_ipv4())
                .map(|ip| fmt_sockaddr(*ip, tcp_port))
                .collect();
            for x in tcp_extra {
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            *tcp_candidates.lock().unwrap() = v;
        }
        if punch_port != 0 {
            let punch_is_v6 = punch_socket
                .as_ref()
                .and_then(|s| s.local_addr().ok())
                .map(|a| a.ip().is_ipv6())
                .unwrap_or(false);
            let mut v: Vec<String> = ips
                .iter()
                .filter(|ip| ip.is_ipv6() == punch_is_v6)
                .map(|ip| fmt_sockaddr(*ip, punch_port))
                .collect();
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

// --------------------------------------------------------------------- UPnP

/// UPnP IGD port mapping (the other common router protocol beside NAT-PMP).
/// Returns (tcp external addr, udp external addr) for mappings that
/// succeeded; the external IP is learned via GetExternalIPAddress.
fn upnp_map(
    ips: &[std::net::IpAddr],
    tcp_port: u16,
    udp_port: u16,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let Some((control_url, service_type, gw_ip)) = upnp_discover() else {
        return (None, None);
    };
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(3))
        .build();
    let Some(internal) = upnp_internal_ip(ips, gw_ip) else {
        return (None, None);
    };
    let ext_ip: Option<std::net::Ipv4Addr> = upnp_soap_call(
        &agent,
        &control_url,
        &service_type,
        "GetExternalIPAddress",
        "",
    )
    .ok()
    .and_then(|resp| extract_xml_tag(&resp, "NewExternalIPAddress"))
    .and_then(|s| s.trim().parse().ok());
    let Some(ext_ip) = ext_ip else {
        log::debug!("UPnP: GetExternalIPAddress failed");
        return (None, None);
    };
    let map_one = |proto: &str, port: u16| -> Option<SocketAddr> {
        if port == 0 {
            return None;
        }
        let inner = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{proto}</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewEnabled>1</NewEnabled><NewInternalClient>{internal}</NewInternalClient><NewLeaseDuration>3600</NewLeaseDuration>"
        );
        match upnp_soap_call(
            &agent,
            &control_url,
            &service_type,
            "AddPortMapping",
            &inner,
        ) {
            Ok(_) => Some(SocketAddr::from((ext_ip, port))),
            Err(e) => {
                log::debug!("UPnP AddPortMapping {proto}/{port} failed: {e:#}");
                None
            }
        }
    };
    let tcp = if tcp_port != 0 {
        map_one("TCP", tcp_port)
    } else {
        None
    };
    let udp = if udp_port != 0 {
        map_one("UDP", udp_port)
    } else {
        None
    };
    (tcp, udp)
}

fn upnp_internal_ip(
    ips: &[std::net::IpAddr],
    gw_ip: std::net::IpAddr,
) -> Option<std::net::Ipv4Addr> {
    let std::net::IpAddr::V4(gw) = gw_ip else {
        return None;
    };
    // Prefer an interface address on the gateway's /24, else the address
    // the kernel would use to reach the gateway.
    for ip in ips {
        if let std::net::IpAddr::V4(v4) = ip {
            let (a, b) = (v4.octets(), gw.octets());
            if a[..3] == b[..3] && !v4.is_loopback() {
                return Some(*v4);
            }
        }
    }
    let udp = UdpSocket::bind("0.0.0.0:0").ok()?;
    udp.connect(SocketAddr::from((gw, 80))).ok()?;
    match udp.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

/// SSDP discovery → (control URL, service type, gateway IP).
fn upnp_discover() -> Option<(String, String, std::net::IpAddr)> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(3))
        .build();
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let target: SocketAddr = "239.255.255.250:1900".parse().ok()?;
    let mut locations: Vec<String> = Vec::new();
    for st in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    ] {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msg.as_bytes(), target);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let Ok((n, _from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            let mut parts = line.splitn(2, ':');
            if parts
                .next()
                .map(|p| p.eq_ignore_ascii_case("LOCATION"))
                .unwrap_or(false)
            {
                if let Some(loc) = parts.next() {
                    let loc = loc.trim().to_string();
                    if !loc.is_empty() && !locations.contains(&loc) {
                        locations.push(loc);
                    }
                }
            }
        }
    }
    for loc in locations {
        let Ok(resp) = agent.get(&loc).call() else {
            continue;
        };
        let Ok(xml) = resp.into_string() else {
            continue;
        };
        if let Some((control, service)) = parse_upnp_control(&xml) {
            let url = resolve_upnp_url(&loc, &control);
            if let Some(gw_ip) = upnp_url_host_ip(&loc) {
                return Some((url, service, gw_ip));
            }
        }
    }
    None
}

fn upnp_url_host_ip(url: &str) -> Option<std::net::IpAddr> {
    let after = url.split("://").nth(1)?;
    let authority = after.split('/').next()?;
    let host = authority
        .strip_prefix('[')
        .map(|r| r.split(']').next().unwrap_or(""))
        .unwrap_or_else(|| authority.split(':').next().unwrap_or(""));
    host.parse().ok()
}

fn resolve_upnp_url(base: &str, rel: &str) -> String {
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_string();
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return rel.to_string();
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(stripped) = rel.strip_prefix('/') {
        format!("{scheme}://{authority}/{stripped}")
    } else {
        match base.rfind('/') {
            Some(i) => format!("{}{rel}", &base[..=i]),
            None => rel.to_string(),
        }
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(
        xml[start..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .trim()
            .to_string(),
    )
}

/// Pick the WANIPConnection/WANPPPConnection control URL from a device
/// description document. Returns (controlURL, serviceType).
fn parse_upnp_control(xml: &str) -> Option<(String, String)> {
    let mut ip_conn: Option<(String, String)> = None;
    let mut ppp_conn: Option<(String, String)> = None;
    for block in xml.split("<service>").skip(1) {
        let Some(stype) = extract_xml_tag(block, "serviceType") else {
            continue;
        };
        let Some(url) = extract_xml_tag(block, "controlURL") else {
            continue;
        };
        if stype.contains("WANIPConnection") && ip_conn.is_none() {
            ip_conn = Some((url, stype));
        } else if stype.contains("WANPPPConnection") && ppp_conn.is_none() {
            ppp_conn = Some((url, stype));
        }
    }
    ip_conn.or(ppp_conn)
}

fn upnp_soap_call(
    agent: &ureq::Agent,
    control_url: &str,
    service_type: &str,
    action: &str,
    inner: &str,
) -> anyhow::Result<String> {
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:{service_type}\">{inner}</u:{action}></s:Body></s:Envelope>"
    );
    let soap_action = format!("\"urn:schemas-upnp-org:service:{service_type}#{action}\"");
    match agent
        .post(control_url)
        .set("Content-Type", "text/xml; charset=\"utf-8\"")
        .set("SOAPACTION", &soap_action)
        .send_string(&body)
    {
        Ok(resp) => Ok(resp.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(_code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            anyhow::bail!("UPnP {action} fault: {text}")
        }
        Err(e) => Err(e.into()),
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
    // IPv4 broadcast (255.255.255.255).
    spawn_discovery_loop(
        inner.clone(),
        tcp_port,
        SocketAddr::from(([255, 255, 255, 255], port)),
        move || make_udp_socket(port),
    );
    // IPv6 link-local multicast (ff12::8384, same scheme as Syncthing).
    let group = std::net::Ipv6Addr::from_segments([0xff12, 0, 0, 0, 0, 0, 0, 0x8384]);
    spawn_discovery_loop(
        inner,
        tcp_port,
        SocketAddr::from((group, port)),
        move || make_udp_socket_v6(port),
    );
}

fn spawn_discovery_loop<F>(
    inner: Arc<ServerInner>,
    tcp_port: u16,
    target: SocketAddr,
    make_socket: F,
) where
    F: FnOnce() -> Result<UdpSocket> + Send + 'static,
{
    std::thread::spawn(move || {
        let socket = match make_socket() {
            Ok(s) => s,
            Err(e) => {
                log::debug!("direct discovery on {target} disabled ({e})");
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
                let endpoint = fmt_sockaddr(from.ip(), tcp as u16);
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

fn make_udp_socket_v6(port: u16) -> Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)).into())?;
    let group = std::net::Ipv6Addr::from_segments([0xff12, 0, 0, 0, 0, 0, 0, 0x8384]);
    socket.join_multicast_v6(&group, 0)?;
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

#[cfg(test)]
mod upnp_tests {
    use super::*;

    #[test]
    fn parse_control_prefers_ip_connection() {
        let xml = r#"<root><device><serviceList>
        <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service>
        <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>http://192.168.1.1:5000/ip.xml</controlURL></service>
        </serviceList></device></root>"#;
        let (url, stype) = parse_upnp_control(xml).unwrap();
        assert_eq!(url, "http://192.168.1.1:5000/ip.xml");
        assert!(stype.contains("WANIPConnection:2"));
    }

    #[test]
    fn resolve_relative_url() {
        assert_eq!(
            resolve_upnp_url("http://192.168.1.1:5000/rootDesc.xml", "/ctl/IPConn"),
            "http://192.168.1.1:5000/ctl/IPConn"
        );
        assert_eq!(
            resolve_upnp_url("http://192.168.1.1:5000/a/b.xml", "c.xml"),
            "http://192.168.1.1:5000/a/c.xml"
        );
    }

    #[test]
    fn extract_external_ip() {
        let xml = "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>";
        assert_eq!(
            extract_xml_tag(xml, "NewExternalIPAddress").unwrap(),
            "203.0.113.7"
        );
    }
}
