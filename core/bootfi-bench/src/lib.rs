//! Local isolated test bench and synthetic network observers for BootFI validation (S01-S13).

pub mod dpi_lab;

use base64::Engine as _;
use bootfi_engine::{
    build_ipv4_udp_packet, create_channel_tun_pair, parse_ip_packet, BootfiSession,
    BootfiSessionConfig, BootfiSessionHandle, ChannelTunEndpoint, L4Proto, OwnerResolver,
    TunHandle,
};
use bootfi_model::*;
use bootfi_policy::{Clock, MockClock};
use bootfi_transport::{build_dns_query, NoopProtector};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Records observed payloads/DNS queries at an independent network vantage point.
#[derive(Debug, Default)]
pub struct TrafficObserver {
    pub tcp_payloads: Mutex<Vec<String>>,
    pub udp_payloads: Mutex<Vec<String>>,
    pub dns_queries: Mutex<Vec<(u16, String)>>,
}

impl TrafficObserver {
    pub fn has_tcp(&self, marker: &str) -> bool {
        self.tcp_payloads.lock().iter().any(|s| s.contains(marker))
    }

    pub fn has_udp(&self, marker: &str) -> bool {
        self.udp_payloads.lock().iter().any(|s| s.contains(marker))
    }

    pub fn has_dns(&self, qname: &str) -> bool {
        self.dns_queries
            .lock()
            .iter()
            .any(|(_, name)| name.eq_ignore_ascii_case(qname))
    }

    pub fn clear(&self) {
        self.tcp_payloads.lock().clear();
        self.udp_payloads.lock().clear();
        self.dns_queries.lock().clear();
    }
}

/// Deterministic owner mapper using source port ranges to identify simulated Android apps.
#[derive(Debug, Default)]
pub struct PortOwnerResolver {
    pub port_to_owner: Mutex<HashMap<u16, AppOwner>>,
}

impl PortOwnerResolver {
    pub fn bind_port(&self, port: u16, owner: AppOwner) {
        self.port_to_owner.lock().insert(port, owner);
    }
}

impl OwnerResolver for PortOwnerResolver {
    fn resolve_owner(&self, _proto: TransportProto, src: SocketAddr, _dst: SocketAddr) -> AppOwner {
        self.port_to_owner
            .lock()
            .get(&src.port())
            .cloned()
            .unwrap_or(AppOwner::Unknown)
    }
}

pub struct EventCollector {
    pub events: Mutex<Vec<EngineEvent>>,
}

impl Default for EventCollector {
    fn default() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

impl bootfi_engine::EventSink for EventCollector {
    fn on_event(&self, event: EngineEvent) {
        self.events.lock().push(event);
    }
}

/// Complete controlled test bench with direct servers, WireGuard peer exit, SOCKS5, HTTP, and blackhole servers.
pub struct BenchServers {
    pub direct_observer: Arc<TrafficObserver>,
    pub tunnel_observer: Arc<TrafficObserver>,
    pub direct_tcp_addr: SocketAddr,
    pub direct_udp_addr: SocketAddr,
    pub direct_dns_addr: SocketAddr,
    pub wg_udp_addr: SocketAddr,
    pub wg_peer_public_b64: String,
    pub wg_client_private_b64: String,
    pub wg_tunnel_online: Arc<AtomicBool>,
    pub socks5_addr: SocketAddr,
    pub http_proxy_addr: SocketAddr,
    pub blackhole_addr: SocketAddr,
}

impl BenchServers {
    pub async fn start() -> Result<Self, String> {
        let direct_observer = Arc::new(TrafficObserver::default());
        let tunnel_observer = Arc::new(TrafficObserver::default());
        let wg_tunnel_online = Arc::new(AtomicBool::new(true));

        // 1. Direct TCP echo server.
        let tcp_l = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let direct_tcp_addr = tcp_l.local_addr().map_err(|e| e.to_string())?;
        let obs_tcp = Arc::clone(&direct_observer);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_l.accept().await {
                let obs = Arc::clone(&obs_tcp);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.read(&mut buf).await {
                        if n > 0 {
                            obs.tcp_payloads
                                .lock()
                                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                            let _ = sock.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        // 2. Direct UDP echo server.
        let udp_s = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let direct_udp_addr = udp_s.local_addr().map_err(|e| e.to_string())?;
        let obs_udp = Arc::clone(&direct_observer);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp_s.recv_from(&mut buf).await {
                obs_udp
                    .udp_payloads
                    .lock()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = udp_s.send_to(&buf[..n], from).await;
            }
        });

        // 3. Direct DNS server.
        let dns_s = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let direct_dns_addr = dns_s.local_addr().map_err(|e| e.to_string())?;
        let obs_dns = Arc::clone(&direct_observer);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = dns_s.recv_from(&mut buf).await {
                if let Some((qid, qname, _)) = bootfi_transport::parse_dns_question(&buf[..n]) {
                    obs_dns.dns_queries.lock().push((qid, qname));
                    let resp = build_mock_dns_a_response(&buf[..n], [93, 184, 216, 34]);
                    let _ = dns_s.send_to(&resp, from).await;
                }
            }
        });

        // 4. Controlled WireGuard peer server + tunnel exit observer.
        let client_priv = StaticSecret::from([31u8; 32]);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from([42u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);

        let wg_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let wg_udp_addr = wg_sock.local_addr().map_err(|e| e.to_string())?;
        let wg_online = Arc::clone(&wg_tunnel_online);
        let obs_wg = Arc::clone(&tunnel_observer);
        tokio::spawn(async move {
            let mut tunn = Tunn::new(server_priv, client_pub, None, None, 1, None);
            let mut rx_buf = [0u8; 4096];
            let mut out_buf = [0u8; 4096];
            while let Ok((n, from)) = wg_sock.recv_from(&mut rx_buf).await {
                if !wg_online.load(Ordering::Acquire) {
                    continue;
                }
                match tunn.decapsulate(None, &rx_buf[..n], &mut out_buf) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let _ = wg_sock.send_to(pkt, from).await;
                        loop {
                            let mut drain = [0u8; 4096];
                            match tunn.decapsulate(None, &[], &mut drain) {
                                TunnResult::WriteToNetwork(more) => {
                                    let _ = wg_sock.send_to(more, from).await;
                                }
                                _ => break,
                            }
                        }
                    }
                    TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                        if let Some(parsed) = parse_ip_packet(ip_pkt) {
                            if parsed.proto == L4Proto::Udp {
                                let payload = &ip_pkt[parsed.payload_offset..parsed.total_len];
                                let mut reply_payload = payload.to_vec();
                                if parsed.dst_port == 53 {
                                    if let Some((qid, qname, _)) =
                                        bootfi_transport::parse_dns_question(payload)
                                    {
                                        obs_wg.dns_queries.lock().push((qid, qname));
                                        reply_payload =
                                            build_mock_dns_a_response(payload, [198, 51, 100, 77]);
                                    }
                                } else {
                                    obs_wg
                                        .udp_payloads
                                        .lock()
                                        .push(String::from_utf8_lossy(payload).into_owned());
                                }
                                if let (IpAddr::V4(s), IpAddr::V4(d)) =
                                    (parsed.dst_ip, parsed.src_ip)
                                {
                                    let reply_ip = build_ipv4_udp_packet(
                                        SocketAddrV4::new(s, parsed.dst_port),
                                        SocketAddrV4::new(d, parsed.src_port),
                                        &reply_payload,
                                    );
                                    let mut enc = [0u8; 4096];
                                    if let TunnResult::WriteToNetwork(w) =
                                        tunn.encapsulate(&reply_ip, &mut enc)
                                    {
                                        let _ = wg_sock.send_to(w, from).await;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        // 5. Minimal SOCKS5 no-auth TCP proxy (rejects UDP ASSOCIATE with 0x07).
        let s5_l = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let socks5_addr = s5_l.local_addr().map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = s5_l.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    if req[1] == 0x03 {
                        let _ = s
                            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n > 0 {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        // 6. Minimal HTTP CONNECT proxy.
        let http_l = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let http_proxy_addr = http_l.local_addr().map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = http_l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if s.read(&mut buf).await.is_ok() {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        if let Ok(n) = s.read(&mut buf).await {
                            if n > 0 {
                                let _ = s.write_all(&buf[..n]).await;
                            }
                        }
                    }
                });
            }
        });

        // 7. TCP blackhole server (reads uploaded bytes, returns 0 bytes).
        let bh_l = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let blackhole_addr = bh_l.local_addr().map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = bh_l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        Ok(Self {
            direct_observer,
            tunnel_observer,
            direct_tcp_addr,
            direct_udp_addr,
            direct_dns_addr,
            wg_udp_addr,
            wg_peer_public_b64: b64(server_pub.as_bytes()),
            wg_client_private_b64: b64(&client_priv.to_bytes()),
            wg_tunnel_online,
            socks5_addr,
            http_proxy_addr,
            blackhole_addr,
        })
    }
}

fn build_mock_dns_a_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
    }
    resp
}

struct ClientMemRx(Vec<u8>);
impl RxToken for ClientMemRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ClientMemTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for ClientMemTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

struct ClientTunDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl Device for ClientTunDev {
    type RxToken<'a> = ClientMemRx;
    type TxToken<'a> = ClientMemTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((ClientMemRx(p), ClientMemTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ClientMemTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1420;
        c
    }
}

/// Executes a real TCP request-response exchange across the simulated TUN interface using `smoltcp`.
pub async fn tun_tcp_exchange(
    client_tun: &ChannelTunEndpoint,
    src_port: u16,
    dst: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut dev = ClientTunDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = u64::from(src_port);
    let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Addr::new(10, 88, 0, 1)),
            24,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(10, 88, 0, 2));

    let mut sockets = SocketSet::new(vec![]);
    let sock = TcpSocket::new(
        SocketBuffer::new(vec![0u8; 65_536]),
        SocketBuffer::new(vec![0u8; 65_536]),
    );
    let handle = sockets.add(sock);
    let remote = IpEndpoint::new(IpAddress::from(dst.ip()), dst.port());
    let local = (IpAddress::Ipv4(Ipv4Addr::new(10, 88, 0, 1)), src_port);

    {
        let s = sockets.get_mut::<TcpSocket>(handle);
        s.connect(iface.context(), remote, local)
            .map_err(|e| format!("connect error: {e:?}"))?;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut ms = 1i64;
    let mut sent = false;
    let mut received = Vec::new();

    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err("TCP exchange timed out".to_string());
        }
        iface.poll(SmolInstant::from_millis(ms), &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            let _ = client_tun.send(pkt).await;
        }

        let s = sockets.get_mut::<TcpSocket>(handle);
        if s.state() == TcpState::Closed && !sent {
            return Err("connection reset or closed before data".to_string());
        }
        if s.can_send() && !sent {
            let _ = s.send_slice(payload);
            sent = true;
        }
        if s.can_recv() {
            let mut tmp = [0u8; 4096];
            if let Ok(n) = s.recv_slice(&mut tmp) {
                received.extend_from_slice(&tmp[..n]);
                if received.len() >= payload.len() {
                    s.close();
                    iface.poll(SmolInstant::from_millis(ms + 1), &mut dev, &mut sockets);
                    while let Some(pkt) = dev.tx.pop_front() {
                        let _ = client_tun.send(pkt).await;
                    }
                    return Ok(received);
                }
            }
        }

        iface.poll(SmolInstant::from_millis(ms + 1), &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            let _ = client_tun.send(pkt).await;
        }

        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(20), client_tun.recv()).await
        {
            dev.rx.push_back(in_pkt);
        }
        ms += 10;
    }
}

/// Sends a UDP or DNS query through `client_tun` and awaits a response packet or timeout.
pub async fn tun_udp_exchange(
    client_tun: &ChannelTunEndpoint,
    src_port: u16,
    dst: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let SocketAddr::V4(dst_v4) = dst else {
        return Err("only IPv4 helper supported".into());
    };
    let pkt = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), src_port),
        dst_v4,
        payload,
    );
    client_tun.send(pkt).await.map_err(|e| e.to_string())?;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("UDP exchange timed out".to_string());
        }
        let Ok(Some(in_pkt)) = tokio::time::timeout(rem, client_tun.recv()).await else {
            return Err("UDP exchange timed out".to_string());
        };
        if let Some(parsed) = parse_ip_packet(&in_pkt) {
            if parsed.proto == L4Proto::Udp && parsed.dst_port == src_port {
                return Ok(in_pkt[parsed.payload_offset..parsed.total_len].to_vec());
            }
        }
    }
}

/// Starts a full `BootfiSession` attached to `BenchServers` and returns `(handle, client_tun, resolver, events, clock)`.
pub async fn start_bench_session(
    servers: &BenchServers,
    profile: ProfileConfig,
    secrets: SecretBundle,
) -> (
    BootfiSessionHandle,
    ChannelTunEndpoint,
    Arc<PortOwnerResolver>,
    Arc<EventCollector>,
    Arc<MockClock>,
) {
    let (engine_tun, client_tun) = create_channel_tun_pair(1024);
    let resolver = Arc::new(PortOwnerResolver::default());
    let events = Arc::new(EventCollector::default());
    let clock = Arc::new(MockClock::new(100_000));

    let mut connect_addr_map = HashMap::new();
    // Map RFC 5737 public TEST-NET IPs to localhost so LanPolicy::Block remains fully enforced.
    connect_addr_map.insert(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    connect_addr_map.insert(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let cfg = BootfiSessionConfig {
        session_id: 1,
        own_package_name: "org.bootfi.android".to_string(),
        profile,
        secrets,
        network: NetworkState::default(),
        tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        tun_dns_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
        tun_dns_ipv6: Some(IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd00, 0xb007, 0, 0, 0, 0, 0, 2,
        ))),
        direct_dns_server: Some(servers.direct_dns_addr),
        wg_dns_server: Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
            53,
        )),
        max_flows: 256,
        max_total_queue_bytes: 16 * 1024 * 1024,
        connect_timeout: Duration::from_secs(3),
        tls_extra_roots_pem: Vec::new(),
        connect_addr_map,
        pcap_capture_enabled: true,
        pcap_redact_payload: false,
        plugin_registry: Arc::new(bootfi_plugin_host::PluginRegistry::new()),
        plugin_runtime_spec: None,
    };

    let handle = BootfiSession::start(
        cfg,
        TunHandle::Channel(engine_tun),
        Arc::new(NoopProtector),
        Arc::clone(&resolver) as Arc<dyn OwnerResolver>,
        Arc::clone(&events) as Arc<dyn bootfi_engine::EventSink>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    // Wait briefly until Ready event is emitted.
    for _ in 0..50 {
        if events
            .events
            .lock()
            .iter()
            .any(|e| matches!(e.kind, EngineEventKind::Ready))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    (handle, client_tun, resolver, events, clock)
}

pub fn build_dns_packet_for(host: &str) -> Vec<u8> {
    build_dns_query(0x4242, host, 1).unwrap_or_default()
}
