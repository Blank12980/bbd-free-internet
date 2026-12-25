use crate::ip_parse::{
    build_icmp_port_unreachable, build_icmp_ptb, build_tcp_rst_reply, is_ip_in_cidrs,
    parse_ip_packet, rewrite_packet_ip, try_build_ipv4_udp_packet, try_build_ipv6_udp_packet,
    L4Proto,
};
use crate::netstack::TcpUserspaceStack;
use crate::tun_io::TunHandle;
use bootfi_model::{
    is_private_or_lan_ip, AppOwner, CaptivePortalPolicy, DecisionAction, DecisionReason,
    DiagnosticSnapshot, DnsBackupEndpoint, DnsConfig, DnsFallbackMode, DnsRuntimeStatus,
    DomainDnsPolicy, DomainRouteAction, DomainStrategyMethod, EngineEvent, EngineEventKind,
    EventRingBuffer, FailureClass, FlowKey, IpFamily, LanPolicy, LocalCompatProfile,
    NetworkGeneration, NetworkState, NodeConfig, NodeHealthState, NodeId, NodeKind, PolicyVersion,
    PreviewRouteRequest, PreviewRouteResponse, ProfileConfig, QualityProfile, RulePrecedenceMode,
    SecretBundle, ServiceRuntimeHealth, SessionId, TcpDesyncMode, TransportProto,
};
use bootfi_policy::{
    evaluate_policy, normalize_domain, preview_route_with_engine, resolve_precedence_for_flow,
    Clock, FlowContext, FlowTransferStats, IngressStormSampler, PolicyDecision, PrecedenceWinner,
    RouteEngine, RouteOutcome, RouteQuery, RouteSample, SystemClock,
};
use bootfi_transport::{
    bind_udp_protected, build_dns_error_response, build_dns_nodata_response, classify_sni_category,
    connect_tcp_protected, connect_tcp_protected_with_opts, connect_wss_tcp_relay,
    connect_wss_tcp_relay_with_options, dns_response_rcode, extract_dns_answers,
    extract_dns_min_ttl, extract_tls_sni_host, global_cf_proxy_pool, has_dns_rebinding_answer,
    http_connect, http_connect_with_compat, https_connect, https_connect_with_desync,
    is_cloudflare_discord_eligible_host, is_connectivity_204_http_request,
    is_google_gfe_eligible_host, is_os_connectivity_check_host, is_quic_443_datagram,
    is_telegram_dc_ip, is_whatsapp_chat_host, is_whatsapp_mmx_eligible_host,
    parse_and_patch_mtproto_init, parse_dns_question, resolve_dns_doh, resolve_dns_doh_desync,
    resolve_dns_doh_over_stream, resolve_dns_dot, resolve_dns_dot_desync,
    resolve_dns_dot_over_stream, resolve_dns_tcp_over_stream, resolve_dns_udp,
    resolve_sni_override_mode, resolve_strategy, restore_tcp_window_clamp, send_udp_with_compat,
    socks5_connect, socks5_udp_associate, strategy_name, strategy_tcp_mss,
    strategy_tcp_window_clamp, telegram_dc_mtproto_fallback_addrs, telegram_ip_to_dc,
    tls_client_hello_expected_len, whatsapp_chat_fallback_addrs_with_family,
    whatsapp_noise_handshake_expected_len, whatsapp_noise_handshake_incomplete,
    write_tcp_initial_with_compat, write_tcp_initial_with_strategy, CfFailureKind,
    CloudflareEdgeFallbackCache, DesyncStrategy, DesyncStrategyCache, DnsCacheKey,
    GoogleGfeFallbackCache, IsolatedDnsCache, MtprotoAbridgedSplitter, ProxyAuth, ProxyTarget,
    SharedProtector, TelegramWsEvent, TelegramWsFailCache, TelegramWsStream, TlsClientProfile,
    TransportError, WhatsappVipFallbackCache, WireGuardTunnel, WsRouteWinner, AUTO_CHAIN,
    CLOUDFLARE_ALT_HTTPS_PORTS, WIN_CLAMP_RESTORE_BYTES,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
struct RuntimeVipFailover {
    gfe: GoogleGfeFallbackCache,
    wa: WhatsappVipFallbackCache,
    cf: CloudflareEdgeFallbackCache,
    allow_ipv6: AtomicBool,
    pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    inband: Arc<crate::inband_orchestrator::InBandOrchestrator>,
}

#[derive(Debug, Clone, Default)]
struct StackedBindingOverrides {
    outer_desync: Option<TcpDesyncMode>,
    edge_override: Option<SocketAddr>,
}

fn validated_edge_override(
    ip_str: Option<&str>,
    port_override: Option<u16>,
    default_sa: SocketAddr,
) -> Option<SocketAddr> {
    let port = port_override.filter(|&p| p > 0);
    match ip_str.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let ip = raw.parse::<IpAddr>().ok()?;
            if is_private_or_lan_ip(ip) {
                return None;
            }
            Some(SocketAddr::new(ip, port.unwrap_or(default_sa.port())))
        }
        None => port.map(|p| SocketAddr::new(default_sa.ip(), p)),
    }
}

fn node_configured_port(node: &NodeConfig) -> Option<u16> {
    match &node.kind {
        NodeKind::Socks5(p) => Some(p.port),
        NodeKind::HttpProxy(p) => Some(p.port),
        NodeKind::HttpsProxy(p) => Some(p.port),
        NodeKind::WssRelay(p) => url_port_hint(&p.url),
        NodeKind::XhttpRelay(p) => url_port_hint(&p.url),
        NodeKind::Vless(p) => Some(p.port),
        NodeKind::Hysteria2(p) => Some(p.port),
        NodeKind::TrustTunnel(p) => Some(p.port),
        NodeKind::AnyTls(p) => Some(p.port),
        _ => None,
    }
}

fn url_port_hint(url: &str) -> Option<u16> {
    let rest = url
        .trim()
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url.trim());
    let auth = rest.split('/').next()?;
    let host_port = auth.rsplit('@').next()?;
    if let Some((_, p)) = host_port.rsplit_once(':') {
        if !p.contains(']') {
            return p.parse::<u16>().ok().filter(|&v| v > 0);
        }
    }
    if url.starts_with("http://") || url.starts_with("ws://") {
        Some(80)
    } else {
        Some(443)
    }
}

fn compute_base_direct_ok(
    profile: &ProfileConfig,
    owner_pkg: Option<&str>,
    extracted_domain: Option<&str>,
    sni_strategy_map: &BTreeMap<String, TcpDesyncMode>,
) -> bool {
    let norm_dom = extracted_domain.map(normalize_domain);
    // An explicit per-host SNI override takes precedence over inferred Direct fallback.
    if let Some(ref host) = norm_dom {
        if resolve_sni_override_mode(Some(host), sni_strategy_map).is_some() {
            return false;
        }
    }
    for dp in profile.domain_profiles.iter().filter(|dp| dp.enabled) {
        for rule in dp.rules.iter().filter(|r| r.enabled) {
            if let Some(ref host) = norm_dom {
                if let Some(rb) = rule
                    .resolved_by_host
                    .iter()
                    .find(|(k, _)| normalize_domain(k) == *host)
                    .map(|(_, v)| v)
                {
                    return rb.method == DomainStrategyMethod::Direct
                        && rb.root_cause == bootfi_model::BlockRootCause::None;
                }
            }
            let domain_matches_rule = norm_dom.as_deref().is_some_and(|h| {
                rule.domains.iter().any(|pat| {
                    let p = normalize_domain(pat);
                    !p.is_empty() && (h == p || h.ends_with(&format!(".{p}")))
                })
            });
            let app_matches_rule = owner_pkg.is_some_and(|pkg| {
                let p = pkg.trim().to_ascii_lowercase();
                (p.starts_with("com.whatsapp") && rule.id == "whatsapp")
                    || (p.starts_with("org.telegram") && rule.id == "telegram")
                    || (p.starts_with("com.discord") && rule.id == "discord")
            });
            if (domain_matches_rule || (norm_dom.is_none() && app_matches_rule))
                && rule.resolved_binding.as_ref().is_some_and(|rb| {
                    rb.method == DomainStrategyMethod::Direct
                        && rb.root_cause == bootfi_model::BlockRootCause::None
                })
            {
                return true;
            }
        }
    }
    false
}
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};

const TCP_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_CHAT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(15);
const BLACKHOLE_WATCHDOG_BYTES: u64 = 16_384;
const BLACKHOLE_WATCHDOG_SECS: u64 = 10;
const WG_FLOW_IDLE_MS: u64 = 180_000;
const WG_DNS_NAT_TTL_MS: u64 = 15_000;

/// Resolves the Android app UID/package owning a flow from TUN.
pub trait OwnerResolver: Send + Sync {
    fn resolve_owner(&self, proto: TransportProto, src: SocketAddr, dst: SocketAddr) -> AppOwner;
}

/// Callback sink for sanitized engine lifecycle and route events.
pub trait EventSink: Send + Sync {
    fn on_event(&self, event: EngineEvent);
}

#[derive(Debug, Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn on_event(&self, _event: EngineEvent) {}
}

#[derive(Debug, Clone)]
pub struct BootfiSessionConfig {
    pub session_id: SessionId,
    pub own_package_name: String,
    pub profile: ProfileConfig,
    pub secrets: SecretBundle,
    pub network: NetworkState,
    pub tun_client_ipv4: IpAddr,
    pub tun_dns_ip: IpAddr,
    pub tun_dns_ipv6: Option<IpAddr>,
    pub direct_dns_server: Option<SocketAddr>,
    pub wg_dns_server: Option<SocketAddr>,
    pub max_flows: usize,
    pub max_total_queue_bytes: usize,
    pub connect_timeout: Duration,
    pub tls_extra_roots_pem: Vec<Vec<u8>>,
    /// Optional test/bench IP mapping (e.g. RFC 5737 TEST-NET IP -> loopback) for isolated bench runs.
    pub connect_addr_map: HashMap<IpAddr, IpAddr>,
    /// Enables bounded in-memory L3 `.pcap` ring-buffer capture (research flavor / DPI Lab only).
    pub pcap_capture_enabled: bool,
    /// When `pcap_capture_enabled` is true, strips L4+ payloads so only L3/L4 headers are kept.
    pub pcap_redact_payload: bool,
}

impl Default for BootfiSessionConfig {
    fn default() -> Self {
        Self {
            session_id: 1,
            own_package_name: "org.bootfi.android".to_string(),
            profile: ProfileConfig::default(),
            secrets: SecretBundle::default(),
            network: NetworkState::default(),
            tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
            tun_dns_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            tun_dns_ipv6: Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2))),
            direct_dns_server: None,
            wg_dns_server: None,
            max_flows: 256,
            max_total_queue_bytes: 32 * 1024 * 1024,
            connect_timeout: Duration::from_secs(5),
            tls_extra_roots_pem: Vec::new(),
            connect_addr_map: HashMap::new(),
            pcap_capture_enabled: false,
            pcap_redact_payload: true,
        }
    }
}

enum SessionCmd {
    UpdatePolicy {
        profile: Box<ProfileConfig>,
        secrets: Box<SecretBundle>,
        reply: oneshot::Sender<Result<PolicyVersion, String>>,
    },
    NotifyNetworkChange {
        network: NetworkState,
        reply: oneshot::Sender<()>,
    },
    GetStatus(oneshot::Sender<DiagnosticSnapshot>),
    ExportPcap(oneshot::Sender<Option<Vec<u8>>>),
    PreviewRoute {
        request: Box<PreviewRouteRequest>,
        reply: oneshot::Sender<PreviewRouteResponse>,
    },
    Stop(oneshot::Sender<()>),
}

/// Observations from accepted datagrams only. Interarrival variation is a proxy for
/// jitter, not packet loss (encrypted media does not expose a reliable sequence).
#[derive(Default)]
struct UdpTiming {
    first_ms: Option<u32>,
    last_ms: Option<u32>,
    last_gap: Option<u32>,
    variation: u64,
    samples: u32,
}

impl UdpTiming {
    fn observe(&mut self, ms: u32) {
        self.first_ms.get_or_insert(ms);
        if let Some(last) = self.last_ms.replace(ms) {
            let gap = ms.saturating_sub(last);
            if let Some(old) = self.last_gap.replace(gap) {
                self.variation = self.variation.saturating_add(u64::from(old.abs_diff(gap)));
                self.samples = self.samples.saturating_add(1);
            }
        }
    }

    fn jitter(&self) -> u32 {
        (self.variation / u64::from(self.samples.max(1))).min(u64::from(u32::MAX)) as u32
    }
}

enum TelemetryMsg {
    FlowOutcome {
        node_id: NodeId,
        session_id: SessionId,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        proto: TransportProto,
        family: IpFamily,
        quality: QualityProfile,
        rtt_ms: Option<u32>,
        jitter_ms: Option<u32>,
        up_bytes: u64,
        down_bytes: u64,
        is_one_way: bool,
        failure: Option<FailureClass>,
    },
    ServiceHealthUpdate {
        epoch: (NetworkGeneration, PolicyVersion),
        service_category: &'static str,
        strategy_name: Option<String>,
        failed_explicit_strategy: Option<String>,
        down_bytes: u64,
        midstream_stall: bool,
        used_fallback: bool,
        failure: Option<FailureClass>,
    },
    UdpNatClosed {
        key: FlowKey,
        nat_id: u64,
    },
    WgDecapsulatedPacket {
        node_id: NodeId,
        packet: Vec<u8>,
    },
    WgTunnelFailure {
        node_id: NodeId,
        session_id: SessionId,
        net_gen: NetworkGeneration,
        tunnel_id: u64,
        failure: FailureClass,
        fatal: bool,
    },
}

/// Thread-safe handle to control a running `BootfiSession`.
#[derive(Clone)]
pub struct BootfiSessionHandle {
    cmd_tx: mpsc::Sender<SessionCmd>,
}

impl BootfiSessionHandle {
    pub async fn update_policy(
        &self,
        profile: ProfileConfig,
        secrets: SecretBundle,
    ) -> Result<PolicyVersion, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::UpdatePolicy {
                profile: Box::new(profile),
                secrets: Box::new(secrets),
                reply: tx,
            })
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before policy reply".to_string())?
    }

    pub async fn notify_network_change(&self, network: NetworkState) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::NotifyNetworkChange { network, reply: tx })
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before network reply".to_string())
    }

    pub async fn status(&self) -> Result<DiagnosticSnapshot, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::GetStatus(tx))
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before status reply".to_string())
    }

    /// Exports the bounded L3 `.pcap` ring buffer if capture was enabled for this session.
    pub async fn export_pcap(&self) -> Result<Option<Vec<u8>>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::ExportPcap(tx))
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before pcap reply".to_string())
    }

    pub async fn preview_route(
        &self,
        request: PreviewRouteRequest,
    ) -> Result<PreviewRouteResponse, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::PreviewRoute {
                request: Box::new(request),
                reply: tx,
            })
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before preview reply".to_string())
    }

    /// Idempotent bounded shutdown waiting for the TUN loop and sockets to terminate.
    pub async fn stop(&self, timeout: Duration) {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(SessionCmd::Stop(tx)).await.is_ok() {
            let _ = tokio::time::timeout(timeout, rx).await;
        }
    }
}

struct ActiveWgEntry {
    tunnel_id: u64,
    tunnel: Arc<WireGuardTunnel>,
    tx: mpsc::Sender<Vec<u8>>,
    tx_task: tokio::task::JoinHandle<()>,
    rx_task: tokio::task::JoinHandle<()>,
    local_ipv4: Option<IpAddr>,
    local_ipv6: Option<IpAddr>,
    allowed_ips: Vec<String>,
    default_tun_v4: IpAddr,
    default_tun_v6: IpAddr,
}

impl ActiveWgEntry {
    fn shutdown(self) {
        self.tx_task.abort();
        self.rx_task.abort();
    }

    fn local_ip_for(&self, family_ip: IpAddr) -> Option<IpAddr> {
        match family_ip {
            IpAddr::V4(_) => self.local_ipv4,
            IpAddr::V6(_) => self.local_ipv6,
        }
    }

    fn default_tun_ip_for(&self, family_ip: IpAddr) -> IpAddr {
        match family_ip {
            IpAddr::V4(_) => self.default_tun_v4,
            IpAddr::V6(_) => self.default_tun_v6,
        }
    }
}

struct WgFlowMeta {
    node_id: NodeId,
    app_pkg: String,
    tun_client_ip: IpAddr,
    orig_dst_ip: Option<IpAddr>,
    last_active_ms: u64,
    is_bypass: bool,
}

struct UdpNatEntry {
    nat_id: u64,
    node_id: NodeId,
    app_pkg: String,
    tx: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
    is_bypass: bool,
}

#[derive(Clone)]
struct TcpFlowMeta {
    app_pkg: String,
    is_bypass: bool,
}

#[derive(Clone)]
struct WgDnsNatEntry {
    node_id: NodeId,
    target_dns_ip: IpAddr,
    orig_dns_ip: IpAddr,
    orig_dns_port: u16,
    orig_client_ip: IpAddr,
    created_ms: u64,
}

/// Core BootFI packet/session engine.
pub struct BootfiSession;

impl BootfiSession {
    /// Starts the session loop; emits `EngineEventKind::Ready` only after TUN and rules are active.
    pub fn start(
        cfg: BootfiSessionConfig,
        tun: TunHandle,
        protector: SharedProtector,
        owner_resolver: Arc<dyn OwnerResolver>,
        event_sink: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
    ) -> BootfiSessionHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            run_session_loop(
                cfg,
                tun,
                protector,
                owner_resolver,
                event_sink,
                clock,
                cmd_rx,
            )
            .await;
        });
        BootfiSessionHandle { cmd_tx }
    }

    pub fn start_with_system_clock(
        cfg: BootfiSessionConfig,
        tun: TunHandle,
        protector: SharedProtector,
        owner_resolver: Arc<dyn OwnerResolver>,
        event_sink: Arc<dyn EventSink>,
    ) -> BootfiSessionHandle {
        Self::start(
            cfg,
            tun,
            protector,
            owner_resolver,
            event_sink,
            Arc::new(SystemClock),
        )
    }
}

type WgDnsNatMap = Arc<Mutex<HashMap<(IpAddr, u16), WgDnsNatEntry>>>;

fn rewrite_wg_dns_reply_packet(
    wg_dns_nat: &WgDnsNatMap,
    node_id: &str,
    now_ms: u64,
    parsed: &crate::ip_parse::ParsedIpPacket,
    packet: &[u8],
) -> Option<Vec<u8>> {
    let mut nat = wg_dns_nat.lock();
    nat.retain(|_, v| now_ms.saturating_sub(v.created_ms) < WG_DNS_NAT_TTL_MS);
    let entry = nat.get(&(parsed.dst_ip, parsed.dst_port)).cloned()?;
    drop(nat);
    if entry.node_id != node_id || entry.target_dns_ip != parsed.src_ip {
        return None;
    }
    let payload = &packet[parsed.payload_offset..parsed.total_len];
    match (
        SocketAddr::new(entry.orig_dns_ip, entry.orig_dns_port),
        SocketAddr::new(entry.orig_client_ip, parsed.dst_port),
    ) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, payload),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, payload),
        _ => None,
    }
}

const DOMAIN_IP_CACHE_CAP: usize = 4096;

#[derive(Default)]
struct DomainIpCache {
    entries: Mutex<HashMap<IpAddr, (String, u64)>>,
}

impl DomainIpCache {
    fn insert_answers(&self, domain: &str, dns_resp: &[u8], now_ms: u64) {
        let Some((ips, ttl_secs)) = extract_dns_answers(dns_resp) else {
            return;
        };
        if ips.is_empty() {
            return;
        }
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        let ttl_ms = u64::from(ttl_secs).min(600).saturating_mul(1000);
        let exp_ms = now_ms.saturating_add(ttl_ms);
        let mut map = self.entries.lock();
        if map.len() >= DOMAIN_IP_CACHE_CAP {
            map.retain(|_, (_, exp)| *exp > now_ms);
            if map.len() >= DOMAIN_IP_CACHE_CAP {
                let drop_keys: Vec<IpAddr> =
                    map.keys().take(DOMAIN_IP_CACHE_CAP / 4).copied().collect();
                for k in drop_keys {
                    map.remove(&k);
                }
            }
        }
        for ip in ips {
            map.insert(ip, (norm.clone(), exp_ms));
        }
    }

    fn insert_single(&self, ip: IpAddr, domain: &str, ttl_secs: u32, now_ms: u64) {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        let exp_ms = now_ms.saturating_add(u64::from(ttl_secs.min(600)).saturating_mul(1000));
        let mut map = self.entries.lock();
        if map.len() >= DOMAIN_IP_CACHE_CAP {
            map.retain(|_, (_, exp)| *exp > now_ms);
        }
        map.insert(ip, (norm, exp_ms));
    }

    fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<String> {
        let map = self.entries.lock();
        map.get(&ip)
            .and_then(|(domain, exp)| (*exp > now_ms).then(|| domain.clone()))
    }

    fn clear(&self) {
        self.entries.lock().clear();
    }
}

#[derive(Clone)]
enum DnsOverridePlan {
    None,
    ExplicitDns(Box<DnsConfig>),
}

struct SessionState {
    session_id: SessionId,
    own_package_name: String,
    profile: Arc<ProfileConfig>,
    secrets: SecretBundle,
    network: NetworkState,
    tun_client_ipv4: IpAddr,
    tun_dns_ip: IpAddr,
    tun_dns_ipv6: Option<IpAddr>,
    direct_dns_server: Option<SocketAddr>,
    wg_dns_server: Option<SocketAddr>,
    max_flows: usize,
    connect_timeout: Duration,
    tls_extra_roots_pem: Vec<Vec<u8>>,
    connect_addr_map: HashMap<IpAddr, IpAddr>,
    policy_version: PolicyVersion,
    live_context_epoch: Arc<AtomicU64>,
    route_engine: RouteEngine,
    netstack: TcpUserspaceStack,
    netstack_wake: Arc<Notify>,
    tcp_flow_meta: HashMap<FlowKey, TcpFlowMeta>,
    wg_tunnels: HashMap<NodeId, ActiveWgEntry>,
    next_wg_tunnel_id: u64,
    wg_flows: HashMap<FlowKey, WgFlowMeta>,
    wg_dns_nat: WgDnsNatMap,
    udp_nat: HashMap<FlowKey, UdpNatEntry>,
    next_udp_nat_id: u64,
    dns_cache: Arc<IsolatedDnsCache>,
    doh_cache: Arc<DohWinnerCache>,
    domain_ip_cache: Arc<DomainIpCache>,
    dns_status: Arc<Mutex<Option<DnsRuntimeStatus>>>,
    desync_cache: Arc<DesyncStrategyCache>,
    inband_orchestrator: Arc<crate::inband_orchestrator::InBandOrchestrator>,
    pcap_ring: Arc<crate::pcap_ring::PcapRingBuffer>,
    tg_ws_cache: Arc<TelegramWsFailCache>,
    gfe_cache: Arc<RuntimeVipFailover>,
    proxy_pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    dns_tasks: tokio::task::JoinSet<()>,
    storm_sampler: IngressStormSampler<DecisionReason>,
    events: EventRingBuffer,
    blocked_flows: u64,
    total_up_bytes: u64,
    total_down_bytes: u64,
    direct_up_bytes: u64,
    direct_down_bytes: u64,
    tunnel_up_bytes: u64,
    tunnel_down_bytes: u64,
    direct_established_flows: u64,
    tunnel_established_flows: u64,
    cancelled_flows: u64,
    queue_drop_full: u64,
    queue_drop_closed: u64,
    dns_failed_flows: Arc<AtomicU64>,
    service_health: BTreeMap<String, ServiceRuntimeHealth>,
    last_health_event_ms: BTreeMap<String, u64>,
    recovery_events_remaining: BTreeMap<String, u8>,
    protector: SharedProtector,
    owner_resolver: Arc<dyn OwnerResolver>,
    event_sink: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    telemetry_tx: mpsc::Sender<TelemetryMsg>,
    tun_out_tx: mpsc::Sender<Vec<u8>>,
}

fn node_as_wg_config(kind: &NodeKind) -> Option<bootfi_model::WireGuardConfig> {
    match kind {
        NodeKind::WireGuard(wg) => Some(wg.clone()),
        NodeKind::Warp(w) => w.as_wireguard_config(),
        _ => None,
    }
}

impl SessionState {
    fn emit_event(&mut self, kind: EngineEventKind) {
        let ev = EngineEvent {
            timestamp_ms: self.clock.now_ms(),
            session_id: self.session_id,
            network_generation: self.network.generation,
            policy_version: self.policy_version,
            kind,
        };
        self.events.push(ev.clone());
        self.event_sink.on_event(ev);
    }

    fn node_by_id(&self, id: &str) -> Option<&NodeConfig> {
        self.profile.nodes.iter().find(|n| n.id == id && n.enabled)
    }

    fn is_remote_tunnel(&self, node_id: &str) -> bool {
        self.profile.nodes.iter().any(|n| {
            n.id == node_id
                && matches!(
                    n.kind,
                    NodeKind::WireGuard(_)
                        | NodeKind::Socks5(_)
                        | NodeKind::HttpProxy(_)
                        | NodeKind::HttpsProxy(_)
                        | NodeKind::WssRelay(_)
                        | NodeKind::XhttpRelay(_)
                        | NodeKind::XdriveRelay(_)
                        | NodeKind::WasmTransport(_)
                        | NodeKind::ProxyPool(_)
                        | NodeKind::DnsTunnel(_)
                        | NodeKind::Vless(_)
                        | NodeKind::Hysteria2(_)
                        | NodeKind::Warp(_)
                        | NodeKind::TrustTunnel(_)
                        | NodeKind::AnyTls(_)
                        | NodeKind::TurnRelay(_)
                        | NodeKind::WebRtcSfu(_)
                )
        })
    }

    fn resolve_dns_plan_for_owner(
        &self,
        owner: &AppOwner,
        qname: &str,
        dns_dst_ip: IpAddr,
        default_node: &NodeConfig,
    ) -> (NodeConfig, DnsOverridePlan) {
        resolve_dns_plan_for_owner_parts(&self.profile, owner, qname, dns_dst_ip, default_node)
    }

    fn record_queue_drop<T>(
        &mut self,
        res: Result<(), tokio::sync::mpsc::error::TrySendError<T>>,
    ) -> bool {
        match res {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.queue_drop_full = self.queue_drop_full.saturating_add(1);
                false
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                self.queue_drop_closed = self.queue_drop_closed.saturating_add(1);
                false
            }
        }
    }

    fn try_send_tun_out(&mut self, pkt: Vec<u8>) -> bool {
        let res = self.tun_out_tx.try_send(pkt);
        self.record_queue_drop(res)
    }

    fn is_tun_dns_ip(&self, ip: IpAddr) -> bool {
        ip == self.tun_dns_ip || self.tun_dns_ipv6 == Some(ip)
    }

    fn wg_dns_target_for_sink(&self, sink_ip: IpAddr) -> Option<IpAddr> {
        if !self.is_tun_dns_ip(sink_ip) {
            return None;
        }
        let target = if sink_ip.is_ipv4() {
            self.wg_dns_server
                .filter(|sa| sa.is_ipv4())
                .or_else(|| {
                    self.direct_dns_server
                        .filter(|sa| sa.is_ipv4() && !is_private_or_lan_ip(sa.ip()))
                })
                .map(|sa| sa.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        } else {
            self.wg_dns_server
                .filter(|sa| sa.is_ipv6())
                .or_else(|| {
                    self.direct_dns_server
                        .filter(|sa| sa.is_ipv6() && !is_private_or_lan_ip(sa.ip()))
                })
                .map(|sa| sa.ip())
                .unwrap_or_else(|| {
                    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))
                })
        };
        Some(target)
    }

    fn active_direct_dns(&self, family_ip: IpAddr) -> SocketAddr {
        if let Some(s) = self.direct_dns_server {
            return s;
        }
        if let Some(ip) = self
            .network
            .dns_servers
            .iter()
            .find(|ip| IpFamily::from_ip(**ip) == IpFamily::from_ip(family_ip))
            .or_else(|| self.network.dns_servers.first())
        {
            return SocketAddr::new(*ip, 53);
        }
        match family_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            IpAddr::V6(_) => SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                53,
            ),
        }
    }

    fn record_block_event(&mut self, app_id: &str, reason: DecisionReason, pkt: &[u8]) {
        self.blocked_flows = self.blocked_flows.saturating_add(1);
        let (should_log, count) = self.storm_sampler.record(reason);
        if should_log {
            if count > 2 {
                self.emit_event(EngineEventKind::IngressStormSuppressed {
                    reason,
                    total_count: count,
                });
            } else {
                self.emit_event(EngineEventKind::RouteDecision {
                    app_id: app_id.to_string(),
                    action: DecisionAction::Block,
                    reason,
                });
            }
        }
        if let Some(rst) = build_tcp_rst_reply(pkt) {
            self.try_send_tun_out(rst);
        } else if let Some(parsed) = parse_ip_packet(pkt) {
            if parsed.proto == L4Proto::Udp && parsed.dst_port == 53 {
                if let Some(err_dns) =
                    build_dns_error_response(&pkt[parsed.payload_offset..parsed.total_len], 5)
                {
                    self.send_udp_reply_to_tun(
                        SocketAddr::new(parsed.dst_ip, parsed.dst_port),
                        SocketAddr::new(parsed.src_ip, parsed.src_port),
                        &err_dns,
                    );
                }
            }
        }
    }

    fn send_udp_reply_to_tun(&mut self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let pkt = match (src, dst) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, payload),
            (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, payload),
            _ => None,
        };
        if let Some(p) = pkt {
            self.try_send_tun_out(p);
        }
    }

    fn snapshot(&self) -> DiagnosticSnapshot {
        DiagnosticSnapshot {
            session_id: self.session_id,
            active: true,
            network_generation: self.network.generation,
            policy_version: self.policy_version,
            network_identity: self.network.identity.clone(),
            active_flows: (self.netstack.active_flow_count()
                + self.udp_nat.len()
                + self.wg_flows.len()) as u64,
            blocked_flows: self.blocked_flows,
            total_up_bytes: self.total_up_bytes,
            total_down_bytes: self.total_down_bytes,
            nodes: self.route_engine.snapshot(),
            recent_events: self.events.snapshot(),
            dns_status: self.dns_status.lock().clone(),
            direct_up_bytes: self.direct_up_bytes,
            direct_down_bytes: self.direct_down_bytes,
            tunnel_up_bytes: self.tunnel_up_bytes,
            tunnel_down_bytes: self.tunnel_down_bytes,
            direct_established_flows: self.direct_established_flows,
            tunnel_established_flows: self.tunnel_established_flows,
            cancelled_flows: self.cancelled_flows,
            queue_drop_full: self.queue_drop_full,
            queue_drop_closed: self.queue_drop_closed,
            dns_failed_flows: self.dns_failed_flows.load(Ordering::Relaxed),
            service_health: self.service_health.clone(),
        }
    }

    fn cleanup_finished_tcp_meta(&mut self) {
        self.tcp_flow_meta.retain(|k, _| self.netstack.has_flow(k));
    }

    async fn handle_tun_packet(&mut self, mut pkt: Vec<u8>) {
        let now_ms = self.clock.now_ms();
        if pkt.len() > usize::from(self.profile.mtu.tun_mtu) {
            if let Some(ptb) = build_icmp_ptb(&pkt, self.profile.mtu.tun_mtu) {
                self.try_send_tun_out(ptb);
            }
            return;
        }

        let Some(parsed) = parse_ip_packet(&pkt) else {
            return;
        };
        let Some(flow_key) = parsed.flow_key() else {
            return;
        };

        // 1. Existing WireGuard IP flow: enforce health, AllowedIPs & NAT before sending.
        if let Some(meta) = self.wg_flows.get_mut(&flow_key) {
            let wg_node_id = meta.node_id.clone();
            meta.last_active_ms = now_ms;
            let is_healthy = !matches!(
                self.route_engine.node_health(&wg_node_id),
                Some(NodeHealthState::Cooldown { .. } | NodeHealthState::NeedsFix { .. })
            );
            if is_healthy {
                if let Some(wg_entry) = self.wg_tunnels.get(&wg_node_id) {
                    let mut wg_dst = parsed.dst_ip;
                    if let Some(orig) = self.wg_flows.get(&flow_key).and_then(|m| m.orig_dst_ip) {
                        if let Some(mapped) = self.wg_dns_target_for_sink(orig) {
                            wg_dst = mapped;
                        }
                    }
                    if !is_ip_in_cidrs(wg_dst, &wg_entry.allowed_ips) {
                        self.wg_flows.remove(&flow_key);
                        self.record_block_event(
                            "active_wg",
                            DecisionReason::MandatoryNodeUnavailable,
                            &pkt,
                        );
                        return;
                    }
                    if pkt.len() > usize::from(wg_entry.tunnel.mtu()) {
                        if let Some(ptb) = build_icmp_ptb(&pkt, wg_entry.tunnel.mtu()) {
                            self.try_send_tun_out(ptb);
                        }
                        return;
                    }
                    let Some(wg_local_ip) = wg_entry.local_ip_for(parsed.src_ip) else {
                        self.wg_flows.remove(&flow_key);
                        self.record_block_event(
                            "active_wg",
                            DecisionReason::NoIpv6SupportOnRoute,
                            &pkt,
                        );
                        return;
                    };
                    if wg_local_ip != parsed.src_ip || wg_dst != parsed.dst_ip {
                        let new_dst = (wg_dst != parsed.dst_ip).then_some(wg_dst);
                        if !rewrite_packet_ip(&mut pkt, Some(wg_local_ip), new_dst) {
                            return;
                        }
                    }
                    let pkt_len = pkt.len() as u64;
                    let send_res = wg_entry.tx.try_send(pkt);
                    if self.record_queue_drop(send_res) {
                        self.total_up_bytes = self.total_up_bytes.saturating_add(pkt_len);
                        self.tunnel_up_bytes = self.tunnel_up_bytes.saturating_add(pkt_len);
                    }
                    if parsed.tcp.is_some_and(|t| t.rst) {
                        self.wg_flows.remove(&flow_key);
                    }
                    return;
                }
            }
            self.wg_flows.remove(&flow_key);
            self.record_block_event("active_wg", DecisionReason::MandatoryNodeUnavailable, &pkt);
            return;
        }

        // 2. Existing smoltcp TCP stream flow (allow clean 5-tuple reuse when old flow is in TimeWait/Closed).
        if parsed.proto == L4Proto::Tcp && self.netstack.has_flow(&flow_key) {
            let is_fresh_syn = parsed.tcp.is_some_and(|t| t.syn && !t.ack);
            if !(is_fresh_syn && self.netstack.evict_if_finished(&flow_key)) {
                let out_pkts = self.netstack.process_packet(Some(pkt), now_ms);
                for out in out_pkts {
                    self.try_send_tun_out(out);
                }
                self.cleanup_finished_tcp_meta();
                return;
            }
            self.tcp_flow_meta.remove(&flow_key);
        }

        // 3. Existing UDP NAT flow (non-WireGuard).
        if parsed.proto == L4Proto::Udp {
            let nat_tx_res = if self.udp_nat.contains_key(&flow_key) {
                let payload = pkt[parsed.payload_offset..parsed.total_len].to_vec();
                let plen = payload.len() as u64;
                self.udp_nat
                    .get(&flow_key)
                    .map(|nat| (plen, nat.tx.try_send(payload)))
            } else {
                None
            };
            if let Some((_plen, res)) = nat_tx_res {
                if matches!(res, Err(tokio::sync::mpsc::error::TrySendError::Closed(_))) {
                    if let Some(dead) = self.udp_nat.remove(&flow_key) {
                        dead.task.abort();
                    }
                } else {
                    let _ = self.record_queue_drop(res);
                    return;
                }
            }
        }

        // 4. New flow (or DNS datagram): drop stale non-SYN TCP packets before owner lookup.
        if let Some(tcp) = parsed.tcp {
            if !tcp.syn || tcp.ack || tcp.rst {
                return;
            }
        }
        // Fail fast on non-DNS probes targeting BootFI's own virtual TUN/DNS addresses
        // (e.g. Android netd probing Private DNS on 198.18.0.2:853 or fd00:b007::2:853).
        let is_virtual_tun_self_or_non_dns = (self.is_tun_dns_ip(flow_key.dst_ip)
            && !flow_key.is_dns_port())
            || flow_key.dst_ip == self.tun_client_ipv4
            || flow_key.dst_ip == IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1));
        if is_virtual_tun_self_or_non_dns {
            match parsed.proto {
                L4Proto::Tcp => {
                    if let Some(rst) = build_tcp_rst_reply(&pkt) {
                        self.try_send_tun_out(rst);
                    }
                    return;
                }
                L4Proto::Udp => {
                    if let Some(icmp) = build_icmp_port_unreachable(&pkt) {
                        self.try_send_tun_out(icmp);
                    }
                    return;
                }
                _ => {}
            }
        }
        let src_sa = SocketAddr::new(parsed.src_ip, parsed.src_port);
        let dst_sa = SocketAddr::new(parsed.dst_ip, parsed.dst_port);
        let owner = self
            .owner_resolver
            .resolve_owner(flow_key.proto, src_sa, dst_sa);
        let app_label = match &owner {
            AppOwner::Known { package_name, .. } => package_name.clone(),
            AppOwner::Unknown => "unknown".to_string(),
            AppOwner::LocalProxy { client_id } => client_id.clone(),
        };

        let ctx = FlowContext {
            is_tun_dns: flow_key.is_dns_port() && self.is_tun_dns_ip(flow_key.dst_ip),
        };
        let decision =
            evaluate_policy(&self.profile, &flow_key, &owner, &self.network, ctx, now_ms);

        let (candidates, quality, policy_reason) = match decision {
            PolicyDecision::Block { reason } => {
                self.record_block_event(&app_label, reason, &pkt);
                return;
            }
            PolicyDecision::AllowCandidates {
                candidates,
                quality,
                primary_reason,
                private_dns_conflict: _,
            } => (candidates, quality, primary_reason),
        };
        let is_bypass = policy_reason == DecisionReason::CaptivePortalBypass;

        let quality = if flow_key.proto == TransportProto::Udp
            && quality == QualityProfile::Default
            && bootfi_transport::is_voice_discovery_udp(
                &pkt[parsed.payload_offset..parsed.total_len],
            ) {
            QualityProfile::Voice
        } else {
            quality
        };

        let (sel, ordered_candidates) =
            self.route_engine.select_route_with_fallbacks(&RouteQuery {
                candidates: &candidates,
                proto: flow_key.proto,
                requested_family: flow_key.ip_family(),
                quality,
                auto_routing: self.profile.auto_routing,
                allow_v6_to_v4_fallback: true,
                now_ms,
            });

        let node_id = match sel.action {
            DecisionAction::Allow { node_id } => node_id,
            DecisionAction::Block => {
                self.record_block_event(&app_label, sel.reason, &pkt);
                return;
            }
        };

        let Some(node_cfg) = self.node_by_id(&node_id).cloned() else {
            self.record_block_event(&app_label, DecisionReason::MandatoryNodeUnavailable, &pkt);
            return;
        };

        let decision_reason = match (&node_cfg.kind, policy_reason) {
            (NodeKind::LocalCompat(_), r) if r != DecisionReason::CaptivePortalBypass => {
                DecisionReason::LocalCompatSelected
            }
            (_, r) => r,
        };
        // 4a. Intercept UDP DNS queries on port 53 strictly over the permitted node.
        if flow_key.is_dns_port() && flow_key.proto == TransportProto::Udp {
            self.emit_event(EngineEventKind::RouteDecision {
                app_id: app_label.clone(),
                action: DecisionAction::Allow {
                    node_id: node_id.clone(),
                },
                reason: decision_reason,
            });
            let query_bytes = pkt[parsed.payload_offset..parsed.total_len].to_vec();
            self.spawn_udp_dns_handler(node_cfg, owner, src_sa, dst_sa, query_bytes, now_ms)
                .await;
            return;
        }

        // 4a-bis. Intercept TCP DNS queries on port 53 (non-WG nodes; WG/WARP rewrite TUN DNS sink in 4b).
        if flow_key.is_dns_port()
            && flow_key.proto == TransportProto::Tcp
            && node_as_wg_config(&node_cfg.kind).is_none()
        {
            self.emit_event(EngineEventKind::RouteDecision {
                app_id: app_label.clone(),
                action: DecisionAction::Allow {
                    node_id: node_id.clone(),
                },
                reason: decision_reason,
            });
            let Some((to_up_rx, from_up_tx)) =
                self.netstack.open_flow(flow_key.clone(), node_id.clone())
            else {
                self.record_block_event(&app_label, DecisionReason::ResourceLimitExceeded, &pkt);
                return;
            };
            self.tcp_flow_meta.insert(
                flow_key.clone(),
                TcpFlowMeta {
                    app_pkg: app_label,
                    is_bypass,
                },
            );
            let out_pkts = self.netstack.process_packet(Some(pkt), now_ms);
            for out in out_pkts {
                self.try_send_tun_out(out);
            }
            if !self.netstack.verify_flow_accepted(&flow_key) {
                self.tcp_flow_meta.remove(&flow_key);
                return;
            }
            self.spawn_tcp_dns_bridge(node_cfg, owner, dst_sa, to_up_rx, from_up_tx);
            return;
        }

        let has_enabled_domain_profiles =
            !is_bypass && self.profile.domain_profiles.iter().any(|p| p.enabled);
        let cached_domain = if has_enabled_domain_profiles {
            resolve_flow_domain_for_policy(
                &self.domain_ip_cache,
                flow_key.proto,
                parsed.dst_ip,
                &pkt[parsed.payload_offset..parsed.total_len],
                now_ms,
            )
        } else {
            None
        };
        let domain_override_node: Option<NodeConfig> = if has_enabled_domain_profiles {
            match resolve_precedence_for_flow(
                &self.profile,
                &owner,
                cached_domain.as_deref(),
                parsed.dst_ip,
            ) {
                PrecedenceWinner::DomainProfile(dm) => {
                    let is_ip_rule = !dm.rule.cidrs.is_empty()
                        && bootfi_policy::match_domain_in_profiles(
                            &self.profile.domain_profiles,
                            cached_domain.as_deref().unwrap_or(""),
                        )
                        .is_none();
                    if matches!(dm.rule.action, DomainRouteAction::Block)
                        && (flow_key.proto == TransportProto::Udp
                            || is_ip_rule
                            || node_as_wg_config(&node_cfg.kind).is_some())
                    {
                        self.record_block_event(&app_label, DecisionReason::ExplicitAppBlock, &pkt);
                        return;
                    }
                    if flow_key.proto == TransportProto::Udp
                        && dm.rule.block_quic_443
                        && is_quic_443_datagram(
                            dst_sa.port(),
                            &pkt[parsed.payload_offset..parsed.total_len],
                        )
                    {
                        if let Some(icmp) = build_icmp_port_unreachable(&pkt) {
                            self.try_send_tun_out(icmp);
                        }
                        return;
                    }
                    match &dm.rule.action {
                        DomainRouteAction::Direct => Some(
                            self.profile
                                .nodes
                                .iter()
                                .find(|n| n.enabled && matches!(n.kind, NodeKind::Direct))
                                .cloned()
                                .unwrap_or_else(|| NodeConfig {
                                    id: "direct".to_string(),
                                    name: "Direct".to_string(),
                                    enabled: true,
                                    priority: 100,
                                    kind: NodeKind::Direct,
                                }),
                        ),
                        DomainRouteAction::DpiDesync { .. } => self
                            .profile
                            .nodes
                            .iter()
                            .find(|n| n.enabled && matches!(n.kind, NodeKind::LocalCompat(_)))
                            .cloned()
                            .or_else(|| {
                                Some(NodeConfig {
                                    id: "local_compat".to_string(),
                                    name: "LocalCompat".to_string(),
                                    enabled: true,
                                    priority: 90,
                                    kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
                                })
                            }),
                        DomainRouteAction::Node { node_id: nid } => {
                            if let Some(cand) = self.node_by_id(nid).cloned() {
                                let health = self.route_engine.node_health(&cand.id);
                                let blocked_by_health =
                                    matches!(health, Some(NodeHealthState::NeedsFix { .. }));
                                if blocked_by_health {
                                    self.record_block_event(
                                        &app_label,
                                        DecisionReason::MandatoryNodeUnavailable,
                                        &pkt,
                                    );
                                    return;
                                }
                                Some(cand)
                            } else {
                                self.record_block_event(
                                    &app_label,
                                    DecisionReason::MandatoryNodeUnavailable,
                                    &pkt,
                                );
                                return;
                            }
                        }
                        DomainRouteAction::Auto => dm
                            .binding
                            .filter(|rb| {
                                matches!(
                                    rb.method,
                                    DomainStrategyMethod::UserProxy
                                        | DomainStrategyMethod::WssRelay
                                )
                            })
                            .and_then(|rb| rb.proxy_node_id.as_deref())
                            .and_then(|nid| self.node_by_id(nid).cloned())
                            .filter(|n| {
                                !matches!(
                                    self.route_engine.node_health(&n.id),
                                    Some(NodeHealthState::NeedsFix { .. })
                                ) && !matches!(
                                    self.route_engine.node_health(&n.id),
                                    Some(NodeHealthState::Cooldown { until_ms }) if now_ms < until_ms
                                )
                            }),
                        _ => None,
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let effective_node_cfg = domain_override_node
            .clone()
            .unwrap_or_else(|| node_cfg.clone());
        let effective_node_id = effective_node_cfg.id.clone();

        self.emit_event(EngineEventKind::RouteDecision {
            app_id: app_label.clone(),
            action: DecisionAction::Allow {
                node_id: effective_node_id.clone(),
            },
            reason: decision_reason,
        });

        // 4b. WireGuard IP-tunnel fast path (bypasses smoltcp TCP reassembly).
        if node_as_wg_config(&effective_node_cfg.kind).is_some() {
            if self.wg_flows.len() >= self.max_flows {
                self.evict_stale_wg_flows(now_ms);
            }
            if self.wg_flows.len() >= self.max_flows {
                self.record_block_event(&app_label, DecisionReason::ResourceLimitExceeded, &pkt);
                return;
            }
            if let Err(reason) = self.ensure_wg_tunnel(&effective_node_cfg).await {
                self.record_block_event(&app_label, reason, &pkt);
                return;
            }
            let Some(wg_entry) = self.wg_tunnels.get(&effective_node_id) else {
                self.record_block_event(&app_label, DecisionReason::MandatoryNodeUnavailable, &pkt);
                return;
            };
            let mut orig_dst_ip: Option<IpAddr> = None;
            let mut wg_dst_ip = parsed.dst_ip;
            if flow_key.is_dns_port() && flow_key.proto == TransportProto::Tcp && ctx.is_tun_dns {
                if let Some(mapped) = self.wg_dns_target_for_sink(parsed.dst_ip) {
                    orig_dst_ip = Some(parsed.dst_ip);
                    wg_dst_ip = mapped;
                }
            }
            if !is_ip_in_cidrs(wg_dst_ip, &wg_entry.allowed_ips) {
                self.record_block_event(&app_label, DecisionReason::MandatoryNodeUnavailable, &pkt);
                return;
            }
            if pkt.len() > usize::from(wg_entry.tunnel.mtu()) {
                if let Some(ptb) = build_icmp_ptb(&pkt, wg_entry.tunnel.mtu()) {
                    self.try_send_tun_out(ptb);
                }
                return;
            }
            let Some(wg_local_ip) = wg_entry.local_ip_for(parsed.src_ip) else {
                self.record_block_event(&app_label, DecisionReason::NoIpv6SupportOnRoute, &pkt);
                return;
            };
            if wg_local_ip != parsed.src_ip || wg_dst_ip != parsed.dst_ip {
                let new_dst = (wg_dst_ip != parsed.dst_ip).then_some(wg_dst_ip);
                if !rewrite_packet_ip(&mut pkt, Some(wg_local_ip), new_dst) {
                    return;
                }
            }
            self.wg_flows.insert(
                flow_key,
                WgFlowMeta {
                    node_id: effective_node_id,
                    app_pkg: app_label,
                    tun_client_ip: parsed.src_ip,
                    orig_dst_ip,
                    last_active_ms: now_ms,
                    is_bypass,
                },
            );
            let pkt_len = pkt.len() as u64;
            let wg_tx_res = wg_entry.tx.try_send(pkt);
            if self.record_queue_drop(wg_tx_res) {
                self.total_up_bytes = self.total_up_bytes.saturating_add(pkt_len);
                self.tunnel_up_bytes = self.tunnel_up_bytes.saturating_add(pkt_len);
            }
            return;
        }

        // 4c. UDP via Direct / LocalCompat / SOCKS5 UDP ASSOCIATE.
        if flow_key.proto == TransportProto::Udp {
            let payload = pkt[parsed.payload_offset..parsed.total_len].to_vec();
            if let NodeKind::LocalCompat(ref c) = effective_node_cfg.kind {
                if c.block_quic_443 && is_quic_443_datagram(dst_sa.port(), &payload) {
                    if let Some(icmp) = build_icmp_port_unreachable(&pkt) {
                        self.try_send_tun_out(icmp);
                    }
                    return;
                }
            }
            self.open_udp_nat(
                flow_key,
                effective_node_cfg,
                app_label,
                is_bypass,
                src_sa,
                dst_sa,
                payload,
                quality,
            )
            .await;
            return;
        }

        // 4d. TCP via smoltcp -> Domain-aware or standard upstream bridge.
        let Some((to_up_rx, from_up_tx)) = self
            .netstack
            .open_flow(flow_key.clone(), effective_node_id.clone())
        else {
            self.record_block_event(&app_label, DecisionReason::ResourceLimitExceeded, &pkt);
            return;
        };
        self.tcp_flow_meta.insert(
            flow_key.clone(),
            TcpFlowMeta {
                app_pkg: app_label,
                is_bypass,
            },
        );

        let out_pkts = self.netstack.process_packet(Some(pkt), now_ms);
        for out in out_pkts {
            self.try_send_tun_out(out);
        }
        if !self.netstack.verify_flow_accepted(&flow_key) {
            self.tcp_flow_meta.remove(&flow_key);
            return;
        }

        let mut candidate_configs = Vec::with_capacity(2);
        if let Some(ov_node) = domain_override_node {
            candidate_configs.push((ov_node, sel.effective_family));
        }
        for (cid, eff_fam) in ordered_candidates.into_iter().take(2) {
            if let Some(cfg) = self.node_by_id(&cid).cloned() {
                if node_as_wg_config(&cfg.kind).is_none()
                    && !candidate_configs.iter().any(|(c, _)| c.id == cfg.id)
                {
                    candidate_configs.push((cfg, eff_fam));
                }
            }
        }
        if candidate_configs.is_empty() {
            candidate_configs.push((effective_node_cfg, sel.effective_family));
        }

        let explicit_app_rule_wins = self.profile.rule_precedence
            == RulePrecedenceMode::AppRulesFirst
            && matches!(
                &owner,
                AppOwner::Known { package_name, .. }
                    if self.profile.app_rules.contains_key(package_name)
            );
        let owner_pkg = match &owner {
            AppOwner::Known { package_name, .. } => Some(package_name.clone()),
            _ => None,
        };
        if has_enabled_domain_profiles && !explicit_app_rule_wins {
            self.spawn_domain_aware_tcp_flow(
                flow_key,
                owner,
                cached_domain,
                candidate_configs,
                quality,
                to_up_rx,
                from_up_tx,
                now_ms,
            );
        } else {
            self.spawn_tcp_upstream_bridge(
                flow_key,
                owner_pkg,
                cached_domain,
                candidate_configs,
                quality,
                to_up_rx,
                from_up_tx,
            );
        }
    }

    fn evict_stale_wg_flows(&mut self, now_ms: u64) {
        self.wg_flows
            .retain(|_, meta| now_ms.saturating_sub(meta.last_active_ms) < WG_FLOW_IDLE_MS);
    }

    async fn ensure_wg_tunnel(&mut self, node: &NodeConfig) -> Result<(), DecisionReason> {
        if self.wg_tunnels.contains_key(&node.id) {
            return Ok(());
        }
        let Some(wg_cfg) = node_as_wg_config(&node.kind) else {
            return Err(DecisionReason::MandatoryNodeUnavailable);
        };
        let endpoint = resolve_host_port(
            &wg_cfg.endpoint_host,
            wg_cfg.endpoint_port,
            self.network.has_ipv6,
            false,
            self.connect_timeout,
        )
        .await
        .ok_or(DecisionReason::MandatoryNodeUnavailable)?;

        let tunnel =
            WireGuardTunnel::new(&wg_cfg, &self.secrets, endpoint, self.protector.as_ref())
                .map_err(|_| DecisionReason::MandatoryNodeUnavailable)?;

        let tun_arc = Arc::new(tunnel);
        let _ = tun_arc.send_handshake_initiation().await;

        let (wg_tx, mut wg_rx) = mpsc::channel::<Vec<u8>>(512);
        let tun_tx_arc = Arc::clone(&tun_arc);
        let tx_tel_tx = self.telemetry_tx.clone();
        let nid_tx = node.id.clone();
        let sid = self.session_id;
        let ngen = self.network.generation;
        let tunnel_id = self.next_wg_tunnel_id;
        self.next_wg_tunnel_id = self.next_wg_tunnel_id.wrapping_add(1);
        let tx_task = tokio::spawn(async move {
            while let Some(ip_pkt) = wg_rx.recv().await {
                if let Err(err) = tun_tx_arc.send_ip_packet(&ip_pkt).await {
                    let fatal = matches!(
                        err,
                        TransportError::Io(_) | TransportError::ProtectFailed(_)
                    );
                    let _ = tx_tel_tx
                        .send(TelemetryMsg::WgTunnelFailure {
                            node_id: nid_tx.clone(),
                            session_id: sid,
                            net_gen: ngen,
                            tunnel_id,
                            failure: err.failure_class(),
                            fatal,
                        })
                        .await;
                    if fatal {
                        break;
                    }
                }
            }
        });

        let tun_rx = Arc::clone(&tun_arc);
        let tx_tel = self.telemetry_tx.clone();
        let nid_rx = node.id.clone();
        let rx_task = tokio::spawn(async move {
            let mut consecutive_proto_errs = 0u32;
            loop {
                match tun_rx.recv_and_decapsulate(Duration::from_secs(2)).await {
                    Ok(Some(ip_pkt)) => {
                        consecutive_proto_errs = 0;
                        if tx_tel
                            .send(TelemetryMsg::WgDecapsulatedPacket {
                                node_id: nid_rx.clone(),
                                packet: ip_pkt,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        consecutive_proto_errs = 0;
                    }
                    Err(TransportError::Timeout(_)) => {
                        consecutive_proto_errs = 0;
                    }
                    Err(TransportError::Protocol(_)) => {
                        consecutive_proto_errs = consecutive_proto_errs.saturating_add(1);
                        if consecutive_proto_errs >= 8 {
                            let _ = tx_tel
                                .send(TelemetryMsg::WgTunnelFailure {
                                    node_id: nid_rx.clone(),
                                    session_id: sid,
                                    net_gen: ngen,
                                    tunnel_id,
                                    failure: FailureClass::NodeUnavailable,
                                    fatal: true,
                                })
                                .await;
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx_tel
                            .send(TelemetryMsg::WgTunnelFailure {
                                node_id: nid_rx.clone(),
                                session_id: sid,
                                net_gen: ngen,
                                tunnel_id,
                                failure: err.failure_class(),
                                fatal: true,
                            })
                            .await;
                        break;
                    }
                }
            }
        });

        self.wg_tunnels.insert(
            node.id.clone(),
            ActiveWgEntry {
                tunnel_id,
                tunnel: tun_arc,
                tx: wg_tx,
                tx_task,
                rx_task,
                local_ipv4: wg_cfg.local_ipv4.as_deref().and_then(parse_cidr_ip),
                local_ipv6: wg_cfg.local_ipv6.as_deref().and_then(parse_cidr_ip),
                allowed_ips: wg_cfg.allowed_ips.clone(),
                default_tun_v4: self.tun_client_ipv4,
                default_tun_v6: IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1)),
            },
        );
        Ok(())
    }

    async fn spawn_udp_dns_handler(
        &mut self,
        node: NodeConfig,
        owner: AppOwner,
        client_src: SocketAddr,
        dns_dst: SocketAddr,
        query: Vec<u8>,
        now_ms: u64,
    ) {
        let Some((qid, qname, qtype)) = parse_dns_question(&query) else {
            return;
        };
        let (eff_node, dns_plan) =
            self.resolve_dns_plan_for_owner(&owner, &qname, dns_dst.ip(), &node);
        let (eff_dns_cfg, cache_node_tag) = match &dns_plan {
            DnsOverridePlan::None => (self.profile.dns.clone(), eff_node.id.clone()),
            DnsOverridePlan::ExplicitDns(cfg) => {
                (cfg.as_ref().clone(), format!("ovr:{}", eff_node.id))
            }
        };
        let dns_fp = eff_dns_cfg.config_fingerprint();
        let cache_key = DnsCacheKey::for_node_and_dns(
            self.network.generation,
            self.policy_version,
            &cache_node_tag,
            dns_fp,
            &qname,
            qtype,
        );
        if let Some(mut cached) = self.dns_cache.get(&cache_key, now_ms, qid) {
            if let Some(order) = find_preferred_addresses(&self.profile, &eff_node, &qname) {
                let _ = bootfi_transport::order_verified_answers(&mut cached, &qname, order);
            }
            self.domain_ip_cache.insert_answers(&qname, &cached, now_ms);
            self.send_udp_reply_to_tun(dns_dst, client_src, &cached);
            return;
        }
        let prefer_v4 = matches!(&eff_node.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
            || (matches!(eff_node.kind, NodeKind::Direct)
                && self.profile.nodes.iter().any(|n| {
                    n.enabled && matches!(&n.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                }));
        if prefer_v4 && qtype == 28 && self.network.has_ipv4 {
            if let Some(nodata) = build_dns_nodata_response(&query) {
                self.send_udp_reply_to_tun(dns_dst, client_src, &nodata);
                return;
            }
        }

        // WireGuard DNS traverses inside the encrypted WireGuard tunnel directly.
        if node_as_wg_config(&eff_node.kind).is_some() {
            if self.ensure_wg_tunnel(&eff_node).await.is_err() {
                if let Some(err_pkt) = build_dns_error_response(&query, 2) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            }
            let target_dns = self
                .wg_dns_server
                .filter(|sa| IpFamily::from_ip(sa.ip()) == IpFamily::from_ip(client_src.ip()))
                .or_else(|| {
                    self.wg_dns_target_for_sink(dns_dst.ip())
                        .map(|ip| SocketAddr::new(ip, 53))
                })
                .unwrap_or_else(|| {
                    if !self.is_tun_dns_ip(dns_dst.ip())
                        && !is_private_or_lan_ip(dns_dst.ip())
                        && IpFamily::from_ip(dns_dst.ip()) == IpFamily::from_ip(client_src.ip())
                    {
                        dns_dst
                    } else if client_src.is_ipv6() {
                        SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                            53,
                        )
                    } else {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
                    }
                });
            let Some(wg) = self.wg_tunnels.get(&eff_node.id) else {
                return;
            };
            if !is_ip_in_cidrs(target_dns.ip(), &wg.allowed_ips) {
                if let Some(err_pkt) = build_dns_error_response(&query, 5) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            }
            let Some(wg_src_ip) = wg.local_ip_for(client_src.ip()) else {
                if let Some(err_pkt) = build_dns_error_response(&query, 5) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            };
            {
                let mut nat = self.wg_dns_nat.lock();
                nat.retain(|_, v| now_ms.saturating_sub(v.created_ms) < WG_DNS_NAT_TTL_MS);
                nat.insert(
                    (wg_src_ip, client_src.port()),
                    WgDnsNatEntry {
                        node_id: eff_node.id.clone(),
                        target_dns_ip: target_dns.ip(),
                        orig_dns_ip: dns_dst.ip(),
                        orig_dns_port: dns_dst.port(),
                        orig_client_ip: client_src.ip(),
                        created_ms: now_ms,
                    },
                );
            }
            let wg_src = SocketAddr::new(wg_src_ip, client_src.port());
            let Some(raw_pkt) = (match (wg_src, target_dns) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &query),
                (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &query),
                _ => None,
            }) else {
                return;
            };
            let send_res = wg.tx.try_send(raw_pkt);
            self.record_queue_drop(send_res);
            return;
        }

        let protector = Arc::clone(&self.protector);
        let fallback_dns = self.active_direct_dns(client_src.ip());
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let cache = Arc::clone(&self.dns_cache);
        let doh_cache = Arc::clone(&self.doh_cache);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let dns_status = Arc::clone(&self.dns_status);
        let dns_failed_flows = Arc::clone(&self.dns_failed_flows);
        let live_epoch = Arc::clone(&self.live_context_epoch);
        let expected_epoch = self.live_context_epoch.load(Ordering::Acquire);
        let net_gen = self.network.generation;
        let policy_ver = self.policy_version;
        let tun_out = self.tun_out_tx.clone();
        let block_rebinding = self.profile.lan_policy == LanPolicy::Block;

        let profile_for_dns = Arc::clone(&self.profile);
        let pool_caches = Arc::clone(&self.proxy_pool_caches);
        let clock = Arc::clone(&self.clock);
        while self.dns_tasks.try_join_next().is_some() {}
        if self.dns_tasks.len() >= self.max_flows {
            self.record_block_event("dns", DecisionReason::ResourceLimitExceeded, &[]);
            return;
        }
        self.dns_tasks.spawn(async move {
            let mut outcome = resolve_dns_for_plan(
                &eff_node,
                &eff_dns_cfg,
                &dns_plan,
                &query,
                fallback_dns,
                &secrets,
                timeout,
                &extra_roots,
                net_gen,
                policy_ver,
                doh_cache.as_ref(),
                &pool_caches,
                &live_epoch,
                expected_epoch,
                Arc::clone(&protector),
            )
            .await;

            prioritize_dns_response_with_profile(&profile_for_dns, &eff_node, &qname, &mut outcome);
            let fin_now_ms = clock.now_ms();
            let (reply_bytes, failed_outcome) = finalize_dns_reply(
                &query,
                &qname,
                outcome,
                cache_key,
                cache.as_ref(),
                domain_ip_cache.as_ref(),
                dns_status.as_ref(),
                &live_epoch,
                expected_epoch,
                policy_ver,
                block_rebinding,
                fin_now_ms,
            );
            if live_epoch.load(Ordering::Acquire) == expected_epoch && failed_outcome {
                dns_failed_flows.fetch_add(1, Ordering::Relaxed);
            }
            if reply_bytes.is_empty() {
                return;
            }
            let Some(pkt) = (match (dns_dst, client_src) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                    try_build_ipv4_udp_packet(s, d, &reply_bytes)
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    try_build_ipv6_udp_packet(s, d, &reply_bytes)
                }
                _ => None,
            }) else {
                return;
            };
            let _ = tun_out.send(pkt).await;
        });
    }

    fn spawn_tcp_dns_bridge(
        &self,
        node: NodeConfig,
        owner: AppOwner,
        dns_dst: SocketAddr,
        mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
        from_upstream_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let protector = Arc::clone(&self.protector);
        let profile = Arc::clone(&self.profile);
        let fallback_dns = self.active_direct_dns(dns_dst.ip());
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let cache = Arc::clone(&self.dns_cache);
        let doh_cache = Arc::clone(&self.doh_cache);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let dns_status = Arc::clone(&self.dns_status);
        let dns_failed_flows = Arc::clone(&self.dns_failed_flows);
        let clock = Arc::clone(&self.clock);
        let live_epoch = Arc::clone(&self.live_context_epoch);
        let expected_epoch = self.live_context_epoch.load(Ordering::Acquire);
        let net_gen = self.network.generation;
        let policy_ver = self.policy_version;
        let block_rebinding = profile.lan_policy == LanPolicy::Block;
        let netstack_wake = Arc::clone(&self.netstack_wake);
        let has_ipv4 = self.network.has_ipv4;
        let pool_caches = Arc::clone(&self.proxy_pool_caches);

        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(512);
            'outer: loop {
                let Ok(Some(chunk)) = tokio::time::timeout(timeout, to_upstream_rx.recv()).await
                else {
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                buf.extend_from_slice(&chunk);
                while buf.len() >= 2 {
                    let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if buf.len() < 2 + msg_len {
                        break;
                    }
                    let query: Vec<u8> = buf.drain(..2 + msg_len).skip(2).collect();
                    let Some((qid, qname, qtype)) = parse_dns_question(&query) else {
                        break 'outer;
                    };
                    let (mut eff_node, dns_plan) = resolve_dns_plan_for_owner_parts(
                        &profile,
                        &owner,
                        &qname,
                        dns_dst.ip(),
                        &node,
                    );
                    let (eff_dns_cfg, cache_tag) = match &dns_plan {
                        DnsOverridePlan::None => (profile.dns.clone(), eff_node.id.clone()),
                        DnsOverridePlan::ExplicitDns(cfg) => {
                            (cfg.as_ref().clone(), format!("ovr:{}", eff_node.id))
                        }
                    };
                    if node_as_wg_config(&eff_node.kind).is_some()
                        && matches!(eff_dns_cfg, DnsConfig::DoH { .. } | DnsConfig::DoT { .. })
                    {
                        eff_node = node.clone();
                    }
                    let key = DnsCacheKey::for_node_and_dns(
                        net_gen,
                        policy_ver,
                        &cache_tag,
                        eff_dns_cfg.config_fingerprint(),
                        &qname,
                        qtype,
                    );
                    let query_now_ms = clock.now_ms();
                    let reply = if let Some(mut hit) = cache.get(&key, query_now_ms, qid) {
                        if let Some(order) = find_preferred_addresses(&profile, &eff_node, &qname) {
                            let _ = bootfi_transport::order_verified_answers(&mut hit, &qname, order);
                        }
                        domain_ip_cache.insert_answers(&qname, &hit, query_now_ms);
                        hit
                    } else if has_ipv4
                        && qtype == 28
                        && (matches!(&eff_node.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                            || (matches!(eff_node.kind, NodeKind::Direct)
                                && profile.nodes.iter().any(|n| {
                                    n.enabled
                                        && matches!(&n.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                                })))
                        && build_dns_nodata_response(&query).is_some()
                    {
                        build_dns_nodata_response(&query).unwrap_or_default()
                    } else {
                        let mut outcome = resolve_dns_for_plan(
                            &eff_node,
                            &eff_dns_cfg,
                            &dns_plan,
                            &query,
                            fallback_dns,
                            &secrets,
                            timeout,
                            &extra_roots,
                            net_gen,
                            policy_ver,
                            doh_cache.as_ref(),
                            &pool_caches,
                            &live_epoch,
                            expected_epoch,
                            Arc::clone(&protector),
                        )
                        .await;
                        prioritize_dns_response_with_profile(&profile, &eff_node, &qname, &mut outcome);
                        let fin_now_ms = clock.now_ms();
                        let (reply_bytes, failed_outcome) = finalize_dns_reply(
                            &query,
                            &qname,
                            outcome,
                            key,
                            cache.as_ref(),
                            domain_ip_cache.as_ref(),
                            dns_status.as_ref(),
                            &live_epoch,
                            expected_epoch,
                            policy_ver,
                            block_rebinding,
                            fin_now_ms,
                        );
                        if live_epoch.load(Ordering::Acquire) == expected_epoch && failed_outcome {
                            dns_failed_flows.fetch_add(1, Ordering::Relaxed);
                        }
                        reply_bytes
                    };
                    if !reply.is_empty() && reply.len() <= usize::from(u16::MAX) {
                        let mut framed = Vec::with_capacity(2 + reply.len());
                        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&reply);
                        let send_err = from_upstream_tx.send(framed).await.is_err();
                        netstack_wake.notify_one();
                        if send_err {
                            return;
                        }
                    }
                }
            }
            let _ = from_upstream_tx.send(Vec::new()).await;
            netstack_wake.notify_one();
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_udp_nat(
        &mut self,
        flow_key: FlowKey,
        node: NodeConfig,
        app_pkg: String,
        is_bypass: bool,
        client_src: SocketAddr,
        tun_dst_sa: SocketAddr,
        initial_payload: Vec<u8>,
        quality: QualityProfile,
    ) {
        if let NodeKind::LocalCompat(ref c) = node.kind {
            if c.block_quic_443 && is_quic_443_datagram(tun_dst_sa.port(), &initial_payload) {
                return;
            }
        }
        if self.udp_nat.len() >= self.max_flows {
            self.record_block_event(&app_pkg, DecisionReason::ResourceLimitExceeded, &[]);
            return;
        }
        let mapped_dst_ip = self
            .connect_addr_map
            .get(&tun_dst_sa.ip())
            .copied()
            .unwrap_or(tun_dst_sa.ip());
        let outbound_dst_sa = SocketAddr::new(mapped_dst_ip, tun_dst_sa.port());
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let voice_role = if !is_bypass
            && (bootfi_transport::is_voice_discovery_udp(&initial_payload)
                || (quality == QualityProfile::Voice && tun_dst_sa.port() != 443))
        {
            match classify_flow_service(None, tun_dst_sa.ip(), Some(&app_pkg), None) {
                Some("discord") => Some("discord.voice"),
                Some("whatsapp") => Some("whatsapp.voice"),
                Some("telegram") => Some("telegram.voice"),
                _ => None,
            }
        } else {
            None
        };
        let init_len = initial_payload.len() as u64;
        let init_send_res = tx.try_send(initial_payload);
        if self.record_queue_drop(init_send_res) {
            self.total_up_bytes = self.total_up_bytes.saturating_add(init_len);
            if matches!(
                node.kind,
                NodeKind::WireGuard(_)
                    | NodeKind::Socks5(_)
                    | NodeKind::HttpProxy(_)
                    | NodeKind::HttpsProxy(_)
                    | NodeKind::WssRelay(_)
                    | NodeKind::XhttpRelay(_)
                    | NodeKind::XdriveRelay(_)
                    | NodeKind::WasmTransport(_)
                    | NodeKind::ProxyPool(_)
                    | NodeKind::DnsTunnel(_)
                    | NodeKind::Vless(_)
                    | NodeKind::Hysteria2(_)
                    | NodeKind::Warp(_)
                    | NodeKind::TrustTunnel(_)
                    | NodeKind::AnyTls(_)
                    | NodeKind::TurnRelay(_)
                    | NodeKind::WebRtcSfu(_)
            ) {
                self.tunnel_up_bytes = self.tunnel_up_bytes.saturating_add(init_len);
            } else {
                self.direct_up_bytes = self.direct_up_bytes.saturating_add(init_len);
            }
        }
        let protector = Arc::clone(&self.protector);
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let tun_out = self.tun_out_tx.clone();
        let tel_tx = self.telemetry_tx.clone();
        let sid = self.session_id;
        let ngen = self.network.generation;
        let pver = self.policy_version;
        let node_id = node.id.clone();
        let key_for_cleanup = flow_key.clone();
        let roots = self.tls_extra_roots_pem.clone();
        let has_ipv6 = self.network.has_ipv6;
        let nat_id = self.next_udp_nat_id;
        self.next_udp_nat_id = self.next_udp_nat_id.wrapping_add(1);

        let task = tokio::spawn(async move {
            let family = IpFamily::from_ip(tun_dst_sa.ip());
            let mut up_bytes = 0u64;
            let mut down_bytes = 0u64;
            let mut failure = None;
            let start = Instant::now();
            let mut timing = UdpTiming::default();

            match &node.kind {
                NodeKind::Direct | NodeKind::LocalCompat(_) => {
                    let bind_ip = if outbound_dst_sa.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    };
                    match bind_udp_protected(SocketAddr::new(bind_ip, 0), protector.as_ref()) {
                        Err(_) => {
                            failure = Some(FailureClass::PolicyDenied);
                        }
                        Ok(sock) => {
                            let compat_opt = if let NodeKind::LocalCompat(ref c) = node.kind {
                                Some(c.clone())
                            } else {
                                None
                            };
                            let mut buf = vec![0u8; 65_535];
                            loop {
                                tokio::select! {
                                    data = rx.recv() => {
                                        let Some(data) = data else { break };
                                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                                        let send_res = if let Some(ref c) = compat_opt {
                                            send_udp_with_compat(&sock, outbound_dst_sa, &data, c).await
                                        } else {
                                            sock.send_to(&data, outbound_dst_sa).await
                                        };
                                        if send_res.is_err() {
                                            failure = Some(FailureClass::Network);
                                            break;
                                        }
                                    }
                                    res = tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)) => {
                                        match res {
                                            Ok(Ok((_, peer))) if peer!=outbound_dst_sa => continue,
                                            Ok(Ok((n, _))) => {
                                                timing.observe(start.elapsed().as_millis() as u32);
                                                down_bytes = down_bytes.saturating_add(n as u64);
                                                let pkt = match (tun_dst_sa, client_src) {
                                                    (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &buf[..n]),
                                                    (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &buf[..n]),
                                                    _ => None,
                                                };
                                                if let Some(p) = pkt {
                                                    if !matches!(tokio::time::timeout(timeout, tun_out.send(p)).await, Ok(Ok(()))) { break; }
                                                }
                                            }
                                            Ok(Err(_)) => {
                                                failure = Some(FailureClass::Network);
                                                break;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                NodeKind::TurnRelay(tr) => {
                    let result = async {
                        let pw = secrets
                            .get(&tr.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing TURN password".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let alloc = bootfi_transport::allocate_turn_with_tls(
                            tr,
                            pw,
                            outbound_dst_sa,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        let mut refresh_tick = tokio::time::interval(Duration::from_secs(240));
                        refresh_tick.tick().await;
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    alloc.send_channel(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                _ = refresh_tick.tick() => {
                                    if alloc.refresh(600, Duration::from_secs(5)).await.is_err() {
                                        break;
                                    }
                                }
                                result = alloc.recv_channel(idle) => {
                                    let Ok(data) = result else { break };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::TrustTunnel(tt) if tt.udp_enabled => {
                    let result = async {
                        let pw = tt
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_trusttunnel_udp(
                            tt,
                            pw,
                            outbound_dst_sa,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::Hysteria2(h2) if h2.udp_enabled => {
                    let result = async {
                        let pw = secrets
                            .get(&h2.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing Hysteria2 password".into()))?
                            .expose();
                        let sal = h2
                            .salamander_password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let tunnel = bootfi_transport::connect_hysteria2_udp(
                            h2,
                            pw,
                            sal,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data)?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::AnyTls(at) if at.udp_enabled => {
                    let result = async {
                        let pw = secrets
                            .get(&at.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing AnyTLS password".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_anytls_udp(
                            at,
                            pw,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::Warp(w)
                    if w.udp_enabled && w.mode == bootfi_model::WarpMode::MasqueH3 =>
                {
                    let result = async {
                        let ep = resolve_host_port(
                            &w.endpoint_host,
                            w.endpoint_port,
                            w.allow_ipv6 && has_ipv6,
                            false,
                            timeout,
                        )
                        .await
                        .ok_or_else(|| TransportError::Protocol("WARP endpoint unavailable".into()))?;
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let mut tunnel = bootfi_transport::masque::connect_udp_h3(
                            ep,
                            &w.endpoint_host,
                            outbound_dst_sa,
                            None,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::Vless(v) if v.udp_enabled => {
                    let result = async {
                        let uuid = secrets
                            .get(&v.uuid_ref)
                            .ok_or_else(|| TransportError::Auth("Missing VLESS UUID secret".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: v.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_vless_udp(
                            v,
                            uuid,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &compat,
                            &tls,
                            timeout,
                            Arc::clone(&protector),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::HttpsProxy(proxy) if proxy.connect_udp => {
                    let result = async {
                        let address = resolve_host_port(
                            &proxy.host, proxy.port, proxy.allow_ipv6 && has_ipv6, false, timeout,
                        ).await.ok_or_else(|| TransportError::Protocol("MASQUE proxy unavailable".into()))?;
                        let password = match proxy.password_ref.as_deref() {
                            Some(reference) => secrets.get(reference)
                                .ok_or_else(|| TransportError::Auth("Missing proxy secret".into()))?.expose(),
                            None => "",
                        };
                        let auth = proxy.username.as_deref().map(|user| (user, password));
                        let mut tunnel = bootfi_transport::masque::connect_udp(
                            address, proxy, outbound_dst_sa, auth, roots, timeout, protector.as_ref(),
                        ).await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    tunnel.send(&data).await?;
                                    up_bytes = up_bytes.saturating_add(data.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &data),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &data),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        down_bytes = down_bytes.saturating_add(data.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }.await;
                    failure = result.err().map(|err| err.failure_class());
                }
                NodeKind::Socks5(s5) if s5.udp_associate => {
                    let Some(proxy_sa) = resolve_host_port(
                        &s5.host,
                        s5.port,
                        s5.allow_ipv6 && has_ipv6,
                        false,
                        timeout,
                    )
                    .await
                    else {
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Udp,
                                family,
                                quality,
                                rtt_ms: None,
                                jitter_ms: None,
                                up_bytes: 0,
                                down_bytes: 0,
                                is_one_way: true,
                                failure: Some(FailureClass::NodeUnavailable),
                            })
                            .await;
                        let _ = tel_tx
                            .send(TelemetryMsg::UdpNatClosed {
                                key: key_for_cleanup,
                                nat_id,
                            })
                            .await;
                        return;
                    };
                    let auth = s5.username.as_deref().map(|u| ProxyAuth {
                        username: u,
                        password: s5
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose())
                            .unwrap_or(""),
                        allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
                    });
                    match socks5_udp_associate(proxy_sa, auth, timeout, protector.as_ref()).await {
                        Err(e) => {
                            failure = Some(e.failure_class());
                        }
                        Ok(sess) => {
                            let mut buf = vec![0u8; 65_535];
                            loop {
                                tokio::select! {
                                    data = rx.recv() => {
                                        let Some(data) = data else { break };
                                        if !sess.is_control_alive() {
                                            failure = Some(FailureClass::Network);
                                            break;
                                        }
                                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                                        if let Err(e) = sess.send_to(&ProxyTarget::SocketAddr(outbound_dst_sa), &data).await {
                                            failure = Some(e.failure_class());
                                            break;
                                        }
                                    }
                                    res = tokio::time::timeout(Duration::from_secs(30), sess.recv_from(&mut buf)) => {
                                        match res {
                                            Ok(Ok((peer, _))) if peer!=outbound_dst_sa => continue,
                                            Ok(Ok((_, n))) => {
                                                timing.observe(start.elapsed().as_millis() as u32);
                                                down_bytes = down_bytes.saturating_add(n as u64);
                                                let pkt = match (tun_dst_sa, client_src) {
                                                    (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &buf[..n]),
                                                    (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &buf[..n]),
                                                    _ => None,
                                                };
                                                if let Some(p) = pkt {
                                                    if !matches!(tokio::time::timeout(timeout, tun_out.send(p)).await, Ok(Ok(()))) { break; }
                                                }
                                            }
                                            Ok(Err(e)) => {
                                                failure = Some(e.failure_class());
                                                break;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {
                    failure = Some(FailureClass::UdpUnsupported);
                }
            }

            if voice_role.is_some() && (failure.is_some() || up_bytes > 0) {
                let transport = match node.kind {
                    NodeKind::HttpsProxy(_) => "connect_udp",
                    NodeKind::Socks5(_) => "socks5_udp",
                    NodeKind::TurnRelay(_) => "turn_udp",
                    NodeKind::Hysteria2(_) => "hysteria2_udp",
                    NodeKind::AnyTls(_) => "anytls_udp",
                    NodeKind::Vless(_) => "vless_udp",
                    NodeKind::TrustTunnel(_) => "trusttunnel_udp",
                    NodeKind::Warp(_) => "warp_udp",
                    _ => "udp",
                };
                let issue = failure
                    .or_else(|| (down_bytes == 0).then_some(FailureClass::BlackholeZeroDownstream));
                emit_service_health_update(
                    (ngen, pver),
                    &tel_tx,
                    voice_role,
                    Some(transport.into()),
                    None,
                    down_bytes,
                    false,
                    false,
                    issue,
                )
                .await;
            }
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Udp,
                    family,
                    quality,
                    rtt_ms: timing.first_ms,
                    jitter_ms: Some(timing.jitter()),
                    up_bytes: up_bytes.saturating_sub(init_len),
                    down_bytes,
                    is_one_way: down_bytes == 0 && up_bytes < BLACKHOLE_WATCHDOG_BYTES,
                    failure,
                })
                .await;
            let _ = tel_tx
                .send(TelemetryMsg::UdpNatClosed {
                    key: key_for_cleanup,
                    nat_id,
                })
                .await;
        });

        if let Some(old) = self.udp_nat.insert(
            flow_key,
            UdpNatEntry {
                nat_id,
                node_id: node.id,
                app_pkg,
                tx,
                task,
                is_bypass,
            },
        ) {
            old.task.abort();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_tcp_upstream_bridge(
        &self,
        flow_key: FlowKey,
        app_pkg: Option<String>,
        cached_domain: Option<String>,
        candidates: Vec<(NodeConfig, IpFamily)>,
        quality: QualityProfile,
        mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
        from_upstream_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let protector = Arc::clone(&self.protector);
        let profile = Arc::clone(&self.profile);
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let has_ipv6 = self.network.has_ipv6;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let tel_tx = self.telemetry_tx.clone();
        let netstack_wake = Arc::clone(&self.netstack_wake);
        let desync_cache = Arc::clone(&self.desync_cache);
        let tg_ws_cache = Arc::clone(&self.tg_ws_cache);
        let gfe_cache = Arc::clone(&self.gfe_cache);
        let proxy_pool_caches = Arc::clone(&self.proxy_pool_caches);
        let sid = self.session_id;
        let ngen = self.network.generation;
        let pver = self.policy_version;
        let mapped_ip = self
            .connect_addr_map
            .get(&flow_key.dst_ip)
            .copied()
            .unwrap_or(flow_key.dst_ip);
        let dst_sa = SocketAddr::new(mapped_ip, flow_key.dst_port);

        tokio::spawn(async move {
            if let Some((first_node, eff_family)) = candidates.first().cloned() {
                if let NodeKind::LocalCompat(compat) = first_node.kind.clone() {
                    run_local_compat_tcp_flow(
                        first_node,
                        compat,
                        eff_family,
                        dst_sa,
                        app_pkg,
                        cached_domain,
                        Some(profile),
                        quality,
                        timeout,
                        &extra_roots,
                        protector,
                        desync_cache,
                        tg_ws_cache,
                        gfe_cache,
                        to_upstream_rx,
                        from_upstream_tx,
                        netstack_wake,
                        tel_tx,
                        sid,
                        ngen,
                        pver,
                    )
                    .await;
                    return;
                }
            }

            let mut last_failure = Some(FailureClass::NodeUnavailable);
            let mut last_node_id = candidates
                .first()
                .map(|(n, _)| n.id.clone())
                .unwrap_or_default();
            let mut last_family = candidates
                .first()
                .map(|(_, f)| *f)
                .unwrap_or_else(|| flow_key.ip_family());

            let total_attempts = candidates.len();
            let attempt_timeout = if total_attempts > 1 {
                timeout.min(Duration::from_secs(4))
            } else {
                timeout
            };

            for (idx, (node, eff_family)) in candidates.into_iter().enumerate() {
                let started = Instant::now();
                last_node_id = node.id.clone();
                last_family = eff_family;

                enum UpstreamConn {
                    Tcp(TcpStream, Option<bootfi_model::LocalCompatProfile>),
                    Dyn(Box<dyn AsyncReadWriteUnpin>),
                }

                let target = ProxyTarget::SocketAddr(dst_sa);
                let conn_res: Result<UpstreamConn, TransportError> = match &node.kind {
                    NodeKind::Direct => {
                        connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true)
                            .await
                            .map(|s| UpstreamConn::Tcp(s, None))
                    }
                    NodeKind::LocalCompat(c) => {
                        connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true)
                            .await
                            .map(|s| UpstreamConn::Tcp(s, Some(c.clone())))
                    }
                    NodeKind::Socks5(s5) => {
                        match resolve_host_port(
                            &s5.host,
                            s5.port,
                            s5.allow_ipv6 && has_ipv6,
                            false,
                            attempt_timeout,
                        )
                        .await
                        {
                            Some(proxy_sa) => {
                                let auth = s5.username.as_deref().map(|u| ProxyAuth {
                                    username: u,
                                    password: s5
                                        .password_ref
                                        .as_deref()
                                        .and_then(|r| secrets.get(r))
                                        .map(|v| v.expose())
                                        .unwrap_or(""),
                                    allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
                                });
                                socks5_connect(
                                    proxy_sa,
                                    &target,
                                    auth,
                                    attempt_timeout,
                                    protector.as_ref(),
                                )
                                .await
                                .map(|s| UpstreamConn::Tcp(s, None))
                            }
                            None => Err(TransportError::node_unavailable_stub()),
                        }
                    }
                    NodeKind::HttpProxy(hp) => {
                        match resolve_host_port(
                            &hp.host,
                            hp.port,
                            hp.allow_ipv6 && has_ipv6,
                            false,
                            attempt_timeout,
                        )
                        .await
                        {
                            Some(proxy_sa) => {
                                let auth = hp.username.as_deref().map(|u| ProxyAuth {
                                    username: u,
                                    password: hp
                                        .password_ref
                                        .as_deref()
                                        .and_then(|r| secrets.get(r))
                                        .map(|v| v.expose())
                                        .unwrap_or(""),
                                    allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
                                });
                                http_connect(
                                    proxy_sa,
                                    &target,
                                    auth,
                                    attempt_timeout,
                                    protector.as_ref(),
                                )
                                .await
                                .map(|s| UpstreamConn::Tcp(s, None))
                            }
                            None => Err(TransportError::node_unavailable_stub()),
                        }
                    }
                    NodeKind::HttpsProxy(hsp) => {
                        match resolve_host_port(
                            &hsp.host,
                            hsp.port,
                            hsp.allow_ipv6 && has_ipv6,
                            false,
                            attempt_timeout,
                        )
                        .await
                        {
                            Some(proxy_sa) => {
                                let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
                                let auth_pair = hsp.username.as_deref().map(|u| {
                                    let pw = hsp
                                        .password_ref
                                        .as_deref()
                                        .and_then(|r| secrets.get(r))
                                        .map(|v| v.expose())
                                        .unwrap_or("");
                                    (u, pw)
                                });
                                let tls = TlsClientProfile {
                                    classical_curves_only: false,
                                    extra_roots_pem: extra_roots.clone(),
                                    ..TlsClientProfile::default()
                                };
                                let first = https_connect(
                                    proxy_sa,
                                    sni,
                                    &target,
                                    auth_pair,
                                    &tls,
                                    attempt_timeout,
                                    protector.as_ref(),
                                )
                                .await;
                                match first {
                                    Ok(s) => Ok(UpstreamConn::Dyn(Box::new(s))),
                                    Err(err)
                                        if hsp.allow_classical_curves_fallback
                                            && !matches!(
                                                err,
                                                TransportError::TlsCert(_)
                                                    | TransportError::Auth(_)
                                            ) =>
                                    {
                                        let fallback_tls = TlsClientProfile {
                                            classical_curves_only: true,
                                            extra_roots_pem: extra_roots.clone(),
                                            ..TlsClientProfile::default()
                                        };
                                        https_connect(
                                            proxy_sa,
                                            sni,
                                            &target,
                                            auth_pair,
                                            &fallback_tls,
                                            attempt_timeout,
                                            protector.as_ref(),
                                        )
                                        .await
                                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            None => Err(TransportError::node_unavailable_stub()),
                        }
                    }
                    NodeKind::WssRelay(wr) => {
                        let token = wr
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: wr.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        connect_wss_tcp_relay(
                            wr,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            token,
                            &tls,
                            &compat,
                            attempt_timeout,
                            protector.as_ref(),
                        )
                        .await
                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::XhttpRelay(xr) => {
                        let token = xr
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: xr.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        bootfi_transport::connect_xhttp_relay(
                            xr,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            token,
                            &tls,
                            &compat,
                            attempt_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::XdriveRelay(xd) => {
                        let token = xd
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let s3_secret = xd
                            .s3_secret_key_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: xd.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        bootfi_transport::connect_xdrive_relay_with_secrets(
                            xd,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            token,
                            s3_secret,
                            &tls,
                            &compat,
                            None,
                            None,
                            true,
                            true,
                            attempt_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::WasmTransport(wt) => {
                        let token = wt
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: wt.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        bootfi_transport::connect_wasm_transport_with_arc(
                            wt,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            token,
                            &tls,
                            &compat,
                            None,
                            None,
                            true,
                            true,
                            attempt_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::ProxyPool(pp) => {
                        let token = pp
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let vless_uuid = pp
                            .vless_uuid_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: pp.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        let pool_cache = {
                            let mut map = proxy_pool_caches.lock();
                            Arc::clone(map.entry(node.id.clone()).or_insert_with(|| {
                                Arc::new(bootfi_transport::ProxyIpPoolCache::default())
                            }))
                        };
                        bootfi_transport::connect_proxy_pool_cached_with_secrets(
                            pool_cache.as_ref(),
                            pp,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            token,
                            vless_uuid,
                            &tls,
                            &compat,
                            None,
                            None,
                            attempt_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::DnsTunnel(dt) => {
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: dt.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        bootfi_transport::connect_dns_tunnel(
                            dt,
                            &dst_sa.ip().to_string(),
                            dst_sa.port(),
                            &tls,
                            &compat,
                            attempt_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::Vless(v) => {
                        if let Some(uuid_str) = secrets.get(&v.uuid_ref).map(|s| s.expose()) {
                            let tls = TlsClientProfile {
                                classical_curves_only: false,
                                extra_roots_pem: extra_roots.clone(),
                                ..TlsClientProfile::default()
                            };
                            let compat = LocalCompatProfile {
                                desync_mode: v.desync_mode,
                                ..LocalCompatProfile::default()
                            };
                            let target = ProxyTarget::SocketAddr(dst_sa);
                            bootfi_transport::connect_vless_stream(
                                v,
                                uuid_str,
                                bootfi_transport::VlessCmd::Tcp,
                                &target,
                                None,
                                &compat,
                                &tls,
                                attempt_timeout,
                                Arc::clone(&protector),
                            )
                            .await
                            .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
                        } else {
                            Err(TransportError::Auth("Missing VLESS UUID secret".into()))
                        }
                    }
                    NodeKind::Hysteria2(h2) => {
                        if let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) {
                            let sal = h2
                                .salamander_password_ref
                                .as_deref()
                                .and_then(|r| secrets.get(r))
                                .map(|s| s.expose());
                            let tls = TlsClientProfile {
                                classical_curves_only: false,
                                extra_roots_pem: extra_roots.clone(),
                                ..TlsClientProfile::default()
                            };
                            let target = ProxyTarget::SocketAddr(dst_sa);
                            bootfi_transport::connect_hysteria2_tcp(
                                h2,
                                pw,
                                sal,
                                &target,
                                &tls,
                                attempt_timeout,
                                protector.as_ref(),
                            )
                            .await
                            .map(|s| UpstreamConn::Dyn(Box::new(s)))
                        } else {
                            Err(TransportError::Auth(
                                "Missing Hysteria2 password secret".into(),
                            ))
                        }
                    }
                    NodeKind::TrustTunnel(tt) => {
                        let pw = tt
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let target = ProxyTarget::SocketAddr(dst_sa);
                        bootfi_transport::connect_trusttunnel(
                            tt,
                            pw,
                            &target,
                            &tls,
                            attempt_timeout,
                            protector.as_ref(),
                        )
                        .await
                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::AnyTls(at) => {
                        if let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) {
                            let tls = TlsClientProfile {
                                classical_curves_only: false,
                                extra_roots_pem: extra_roots.clone(),
                                ..TlsClientProfile::default()
                            };
                            let target = ProxyTarget::SocketAddr(dst_sa);
                            bootfi_transport::connect_anytls_tcp(
                                at,
                                pw,
                                &target,
                                &tls,
                                attempt_timeout,
                                protector.as_ref(),
                            )
                            .await
                            .map(|s| UpstreamConn::Dyn(Box::new(s)))
                        } else {
                            Err(TransportError::Auth(
                                "Missing AnyTLS password secret".into(),
                            ))
                        }
                    }
                    NodeKind::WebRtcSfu(sfu) => {
                        let tok = sfu
                            .auth_token_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = TlsClientProfile {
                            classical_curves_only: false,
                            extra_roots_pem: extra_roots.clone(),
                            ..TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile::default();
                        let h = dst_sa.ip().to_string();
                        bootfi_transport::connect_webrtc_sfu(
                            sfu,
                            tok,
                            &h,
                            dst_sa.port(),
                            &tls,
                            &compat,
                            attempt_timeout,
                            protector.as_ref(),
                        )
                        .await
                        .map(|s| UpstreamConn::Dyn(Box::new(s)))
                    }
                    NodeKind::TurnRelay(_) | NodeKind::Warp(_) | NodeKind::WireGuard(_) => {
                        Err(TransportError::node_unavailable_stub())
                    }
                };

                match conn_res {
                    Ok(conn) => {
                        let rtt = started.elapsed().as_millis() as u32;
                        let (up_bytes, down_bytes, failure) = match conn {
                            UpstreamConn::Tcp(mut s, compat) => {
                                pump_tcp_stream(
                                    &mut s,
                                    &mut to_upstream_rx,
                                    &from_upstream_tx,
                                    &netstack_wake,
                                    compat.as_ref(),
                                )
                                .await
                            }
                            UpstreamConn::Dyn(mut s) => {
                                pump_generic_stream(
                                    s.as_mut(),
                                    &mut to_upstream_rx,
                                    &from_upstream_tx,
                                    &netstack_wake,
                                )
                                .await
                            }
                        };
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: Some(rtt),
                                jitter_ms: None,
                                up_bytes,
                                down_bytes,
                                is_one_way: false,
                                failure,
                            })
                            .await;
                        return;
                    }
                    Err(e) => {
                        let fc = e.failure_class();
                        last_failure = Some(fc);
                        if idx + 1 < total_attempts && !fc.is_neutral_to_node() {
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(fc),
                                })
                                .await;
                            continue;
                        }
                        break;
                    }
                }
            }

            let _ = from_upstream_tx.send(Vec::new()).await;
            netstack_wake.notify_one();
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: last_node_id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: last_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: 0,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: last_failure,
                })
                .await;
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_domain_aware_tcp_flow(
        &self,
        flow_key: FlowKey,
        owner: AppOwner,
        cached_domain: Option<String>,
        candidates: Vec<(NodeConfig, IpFamily)>,
        quality: QualityProfile,
        mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
        from_upstream_tx: mpsc::Sender<Vec<u8>>,
        now_ms: u64,
    ) {
        let profile = Arc::clone(&self.profile);
        let protector = Arc::clone(&self.protector);
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let has_ipv6 = self.network.has_ipv6;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let tel_tx = self.telemetry_tx.clone();
        let wake = Arc::clone(&self.netstack_wake);
        let desync_cache = Arc::clone(&self.desync_cache);
        let tg_ws_cache = Arc::clone(&self.tg_ws_cache);
        let gfe_cache = Arc::clone(&self.gfe_cache);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let needs_fix_nodes: HashSet<NodeId> = self
            .profile
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    self.route_engine.node_health(&n.id),
                    Some(NodeHealthState::NeedsFix { .. })
                )
            })
            .map(|n| n.id.clone())
            .collect();
        let sid = self.session_id;
        let ngen = self.network.generation;
        let pver = self.policy_version;
        let mapped_ip = self
            .connect_addr_map
            .get(&flow_key.dst_ip)
            .copied()
            .unwrap_or(flow_key.dst_ip);
        let dst_sa = SocketAddr::new(mapped_ip, flow_key.dst_port);

        tokio::spawn(async move {
            let attempt_timeout = timeout.min(Duration::from_secs(4));
            let started = Instant::now();
            let mut pre_up_bytes = 0u64;
            let mut client_done = false;
            let default_node = candidates
                .first()
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| NodeConfig {
                    id: "direct".to_string(),
                    name: "Direct".to_string(),
                    enabled: true,
                    priority: 100,
                    kind: NodeKind::Direct,
                });
            let default_family = candidates
                .first()
                .map(|(_, f)| *f)
                .unwrap_or_else(|| flow_key.ip_family());

            // Mirror run_local_compat_tcp_flow's 300ms wait so server-speaks-first protocols never stall.
            let first_chunk = tokio::select! {
                _ = from_upstream_tx.closed() => {
                    let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
                        node_id: default_node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: default_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: 0,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(FailureClass::ClientCancelled),
                    }).await;
                    return;
                }
                res = tokio::time::timeout(Duration::from_millis(300), to_upstream_rx.recv()) => res,
            };

            let mut initial = match first_chunk {
                Ok(Some(data)) if !data.is_empty() => {
                    pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
                    data
                }
                Ok(Some(_)) | Ok(None) => {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: default_node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: default_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: 0,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::ClientCancelled),
                        })
                        .await;
                    return;
                }
                Err(_) => {
                    // Server-speaks-first protocol: verify domain/safety rules before connecting via default node.
                    match resolve_precedence_for_flow(
                        &profile,
                        &owner,
                        cached_domain.as_deref(),
                        dst_sa.ip(),
                    ) {
                        PrecedenceWinner::SafetyBlock(_) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::PolicyDenied),
                                })
                                .await;
                            return;
                        }
                        PrecedenceWinner::DomainProfile(dm)
                            if matches!(dm.rule.action, DomainRouteAction::Block) =>
                        {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::PolicyDenied),
                                })
                                .await;
                            return;
                        }
                        _ => {}
                    }
                    // Server-speaks-first protocol: connect straight via default primary node.
                    match connect_external_or_direct(
                        &default_node,
                        &ProxyTarget::SocketAddr(dst_sa),
                        default_family,
                        has_ipv6,
                        &secrets,
                        &extra_roots,
                        attempt_timeout,
                        &protector,
                        cached_domain.as_deref(),
                        &gfe_cache,
                        &StackedBindingOverrides::default(),
                        ngen,
                    )
                    .await
                    {
                        Ok(mut s) => {
                            let rtt = started.elapsed().as_millis() as u32;
                            let (up_b, down_b, failure) = pump_generic_stream(
                                s.as_mut(),
                                &mut to_upstream_rx,
                                &from_upstream_tx,
                                &wake,
                            )
                            .await;
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: Some(rtt),
                                    jitter_ms: None,
                                    up_bytes: up_b,
                                    down_bytes: down_b,
                                    is_one_way: false,
                                    failure,
                                })
                                .await;
                        }
                        Err(e) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(e.failure_class()),
                                })
                                .await;
                        }
                    }
                    return;
                }
            };

            collect_tls_client_hello_tail(
                &mut initial,
                &mut to_upstream_rx,
                &mut pre_up_bytes,
                &mut client_done,
            )
            .await;
            collect_whatsapp_noise_handshake_tail(
                &mut initial,
                &mut to_upstream_rx,
                &mut pre_up_bytes,
                &mut client_done,
            )
            .await;

            let extracted_domain = extract_tls_sni_host(&initial)
                .or_else(|| extract_http_host_header(&initial))
                .or_else(|| cached_domain.clone())
                .or_else(|| domain_ip_cache.lookup(dst_sa.ip(), now_ms));

            if let PrecedenceWinner::DomainProfile(dm) = resolve_precedence_for_flow(
                &profile,
                &owner,
                extracted_domain.as_deref(),
                dst_sa.ip(),
            ) {
                if matches!(dm.rule.action, DomainRouteAction::Block) {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: default_node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: default_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: pre_up_bytes,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::PolicyDenied),
                        })
                        .await;
                    return;
                }

                // Resolve effective node, desync compat, or Smart DNS execution.
                let base_compat = match &default_node.kind {
                    NodeKind::LocalCompat(c) => c.clone(),
                    _ => profile
                        .nodes
                        .iter()
                        .filter(|n| n.enabled)
                        .find_map(|n| match &n.kind {
                            NodeKind::LocalCompat(c) => Some(c.clone()),
                            _ => None,
                        })
                        .unwrap_or_default(),
                };

                let mut target_node_id: Option<&str> = None;
                let mut compat_override: Option<LocalCompatProfile> = None;
                let mut stacked = StackedBindingOverrides::default();
                let mut effective_dst_sa = dst_sa;
                let domain_rule_id = Some(dm.rule.id.clone());
                let owner_pkg = match &owner {
                    AppOwner::Known { package_name, .. } => Some(package_name.clone()),
                    _ => None,
                };

                // A healthy exact-host result must not inherit another role's TCP workaround.
                // Never replace a policy-selected external node or manually configured action.
                let verified_local = matches!(default_node.kind, NodeKind::LocalCompat(_))
                    && matches!(dm.rule.action, DomainRouteAction::Auto)
                    && extracted_domain.as_deref().is_some_and(|host| {
                        let nh = normalize_domain(host);
                        dm.rule
                            .resolved_by_host
                            .iter()
                            .find(|(k, _)| normalize_domain(k) == nh)
                            .is_some_and(|(_, rb)| {
                                rb.method == DomainStrategyMethod::Direct
                                    && rb.root_cause == bootfi_model::BlockRootCause::None
                            })
                    });
                match &dm.rule.action {
                    DomainRouteAction::Direct => {
                        let direct_node = NodeConfig {
                            id: "direct".to_string(),
                            name: "Direct".to_string(),
                            enabled: true,
                            priority: 100,
                            kind: NodeKind::Direct,
                        };
                        let direct_dst = dm
                            .binding
                            .and_then(|rb| {
                                validated_edge_override(
                                    rb.edge_ip_override.as_deref(),
                                    rb.edge_port_override,
                                    dst_sa,
                                )
                            })
                            .unwrap_or(dst_sa);
                        if let Err(fc) = send_initial_and_pump_node(
                            &direct_node,
                            &ProxyTarget::SocketAddr(direct_dst),
                            default_family,
                            has_ipv6,
                            &initial,
                            client_done,
                            pre_up_bytes,
                            started,
                            &secrets,
                            &extra_roots,
                            attempt_timeout,
                            &protector,
                            extracted_domain.as_deref(),
                            &gfe_cache,
                            &stacked,
                            &mut to_upstream_rx,
                            &from_upstream_tx,
                            &wake,
                            &tel_tx,
                            sid,
                            ngen,
                            pver,
                            quality,
                        )
                        .await
                        {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: direct_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(fc),
                                })
                                .await;
                        }
                        return;
                    }
                    DomainRouteAction::Node { node_id } => {
                        target_node_id = Some(node_id.as_str());
                    }
                    DomainRouteAction::DpiDesync { mode } => {
                        let mut c = base_compat.clone();
                        c.desync_mode = *mode;
                        if let Some(host) = extracted_domain.as_deref() {
                            c.sni_strategy_map.insert(normalize_domain(host), *mode);
                        }
                        compat_override = Some(c);
                    }
                    DomainRouteAction::SmartDns { desync_mode, .. } => {
                        if let Some(edge_sa) = dm.binding.and_then(|rb| {
                            validated_edge_override(
                                rb.edge_ip_override.as_deref(),
                                rb.edge_port_override,
                                dst_sa,
                            )
                        }) {
                            effective_dst_sa = edge_sa;
                        }
                        let dmode =
                            (*desync_mode).or_else(|| dm.binding.and_then(|rb| rb.desync_mode));
                        if let Some(m) = dmode {
                            let mut c = base_compat.clone();
                            c.desync_mode = m;
                            if let Some(host) = extracted_domain.as_deref() {
                                c.sni_strategy_map.insert(normalize_domain(host), m);
                            }
                            compat_override = Some(c);
                        }
                    }
                    DomainRouteAction::Auto => {
                        if let Some(rb) = dm.binding {
                            let edge_ov = validated_edge_override(
                                rb.edge_ip_override.as_deref(),
                                rb.edge_port_override,
                                dst_sa,
                            );
                            match rb.method {
                                DomainStrategyMethod::Direct if verified_local => {
                                    if let Some(edge_sa) = edge_ov {
                                        effective_dst_sa = edge_sa;
                                    }
                                    compat_override = Some(base_compat.clone());
                                }
                                DomainStrategyMethod::Direct => {
                                    if let Some(edge_sa) = edge_ov {
                                        effective_dst_sa = edge_sa;
                                    }
                                }
                                DomainStrategyMethod::DpiDesync
                                | DomainStrategyMethod::SmartDnsWithDesync => {
                                    if let Some(edge_sa) = edge_ov {
                                        effective_dst_sa = edge_sa;
                                    }
                                    let mut c = base_compat.clone();
                                    if let Some(m) = rb.desync_mode {
                                        c.desync_mode = m;
                                        // Override any stale category/host key so host-scoped repairs take effect.
                                        if let Some(host) = extracted_domain.as_deref() {
                                            let nh = normalize_domain(host);
                                            let cat = classify_sni_category(&nh);
                                            c.sni_strategy_map.remove(cat);
                                            c.sni_strategy_map.insert(nh, m);
                                        }
                                    }
                                    if let Some(mss) = rb.tcp_mss {
                                        c.tcp_mss = Some(mss);
                                    }
                                    compat_override = Some(c);
                                }
                                DomainStrategyMethod::TelegramWs => {
                                    let mut c = base_compat.clone();
                                    c.telegram_ws_bridge = true;
                                    compat_override = Some(c);
                                }
                                DomainStrategyMethod::UserProxy
                                | DomainStrategyMethod::WssRelay => {
                                    target_node_id = rb.proxy_node_id.as_deref();
                                    stacked.outer_desync = rb.outer_desync_mode;
                                    let proxy_default_port = profile
                                        .nodes
                                        .iter()
                                        .find(|n| {
                                            n.enabled && Some(n.id.as_str()) == target_node_id
                                        })
                                        .and_then(node_configured_port)
                                        .unwrap_or(443);
                                    stacked.edge_override = rb
                                        .edge_ip_override
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .and_then(|s| s.parse::<IpAddr>().ok())
                                        .filter(|ip| !is_private_or_lan_ip(*ip))
                                        .map(|ip| {
                                            SocketAddr::new(
                                                ip,
                                                rb.edge_port_override
                                                    .filter(|&p| p > 0)
                                                    .unwrap_or(proxy_default_port),
                                            )
                                        });
                                }
                                DomainStrategyMethod::SmartDns => {
                                    if let Some(edge_sa) = edge_ov {
                                        effective_dst_sa = edge_sa;
                                    }
                                }
                            }
                        } else if dm.rule.telegram_ws_bridge {
                            let mut c = base_compat.clone();
                            c.telegram_ws_bridge = true;
                            compat_override = Some(c);
                        }
                    }
                    DomainRouteAction::Block => unreachable!(),
                }

                // A) Proxy / WSS Relay selected by domain rule
                if let Some(nid) = target_node_id {
                    if needs_fix_nodes.contains(nid) {
                        let _ = from_upstream_tx.send(Vec::new()).await;
                        wake.notify_one();
                        return;
                    }
                    if let Some(bound_node) =
                        profile.nodes.iter().find(|n| n.id == nid && n.enabled)
                    {
                        if let NodeKind::LocalCompat(ref c) = bound_node.kind {
                            continue_local_compat_tcp_with_initial(
                                bound_node.clone(),
                                c.clone(),
                                default_family,
                                effective_dst_sa,
                                owner_pkg,
                                domain_rule_id,
                                extracted_domain.clone(),
                                verified_local,
                                quality,
                                attempt_timeout,
                                started,
                                pre_up_bytes,
                                client_done,
                                initial,
                                &extra_roots,
                                protector,
                                desync_cache,
                                tg_ws_cache,
                                gfe_cache,
                                to_upstream_rx,
                                from_upstream_tx,
                                wake,
                                tel_tx,
                                sid,
                                ngen,
                                pver,
                            )
                            .await;
                            return;
                        }
                        let proxy_target = match extracted_domain.as_deref() {
                            Some(dom)
                                if !matches!(
                                    bound_node.kind,
                                    NodeKind::Direct
                                        | NodeKind::LocalCompat(_)
                                        | NodeKind::WireGuard(_)
                                        | NodeKind::Warp(_)
                                ) =>
                            {
                                ProxyTarget::Domain {
                                    host: dom.to_string(),
                                    port: flow_key.dst_port,
                                }
                            }
                            _ => ProxyTarget::SocketAddr(dst_sa),
                        };
                        if let Err(fc) = send_initial_and_pump_node(
                            bound_node,
                            &proxy_target,
                            default_family,
                            has_ipv6,
                            &initial,
                            client_done,
                            pre_up_bytes,
                            started,
                            &secrets,
                            &extra_roots,
                            attempt_timeout,
                            &protector,
                            extracted_domain.as_deref(),
                            &gfe_cache,
                            &stacked,
                            &mut to_upstream_rx,
                            &from_upstream_tx,
                            &wake,
                            &tel_tx,
                            sid,
                            ngen,
                            pver,
                            quality,
                        )
                        .await
                        {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: bound_node.id.clone(),
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(fc),
                                })
                                .await;
                        }
                        return;
                    }
                    // Explicit DomainRouteAction::Node missing/disabled -> fail closed instead of leaking.
                    if matches!(dm.rule.action, DomainRouteAction::Node { .. }) {
                        let _ = from_upstream_tx.send(Vec::new()).await;
                        wake.notify_one();
                        return;
                    }
                }

                // B) Domain rule requested DPI Desync or Telegram WS
                if let Some(c) = compat_override {
                    continue_local_compat_tcp_with_initial(
                        default_node,
                        c,
                        default_family,
                        effective_dst_sa,
                        owner_pkg,
                        domain_rule_id,
                        extracted_domain.clone(),
                        verified_local,
                        quality,
                        attempt_timeout,
                        started,
                        pre_up_bytes,
                        client_done,
                        initial,
                        &extra_roots,
                        protector,
                        desync_cache,
                        tg_ws_cache,
                        gfe_cache,
                        to_upstream_rx,
                        from_upstream_tx,
                        wake,
                        tel_tx,
                        sid,
                        ngen,
                        pver,
                    )
                    .await;
                    return;
                }
            }

            // Default fallback to standard candidate chain with already-read `initial`.
            if let NodeKind::LocalCompat(compat) = default_node.kind.clone() {
                let owner_pkg = match &owner {
                    AppOwner::Known { package_name, .. } => Some(package_name.clone()),
                    _ => None,
                };
                let base_direct_ok = compute_base_direct_ok(
                    &profile,
                    owner_pkg.as_deref(),
                    extracted_domain.as_deref(),
                    &compat.sni_strategy_map,
                );
                continue_local_compat_tcp_with_initial(
                    default_node,
                    compat,
                    default_family,
                    dst_sa,
                    owner_pkg,
                    None,
                    extracted_domain.clone(),
                    base_direct_ok,
                    quality,
                    attempt_timeout,
                    started,
                    pre_up_bytes,
                    client_done,
                    initial,
                    &extra_roots,
                    protector,
                    desync_cache,
                    tg_ws_cache,
                    gfe_cache,
                    to_upstream_rx,
                    from_upstream_tx,
                    wake,
                    tel_tx,
                    sid,
                    ngen,
                    pver,
                )
                .await;
                return;
            }

            let mut last_failure = Some(FailureClass::NodeUnavailable);
            let mut last_node_id = default_node.id.clone();
            let mut last_family = default_family;
            for (cand, eff_fam) in &candidates {
                last_node_id = cand.id.clone();
                last_family = *eff_fam;
                let tgt = match extracted_domain.as_deref() {
                    Some(dom)
                        if !matches!(
                            cand.kind,
                            NodeKind::Direct
                                | NodeKind::LocalCompat(_)
                                | NodeKind::WireGuard(_)
                                | NodeKind::Warp(_)
                        ) =>
                    {
                        ProxyTarget::Domain {
                            host: dom.to_string(),
                            port: flow_key.dst_port,
                        }
                    }
                    _ => ProxyTarget::SocketAddr(dst_sa),
                };
                match send_initial_and_pump_node(
                    cand,
                    &tgt,
                    *eff_fam,
                    has_ipv6,
                    &initial,
                    client_done,
                    pre_up_bytes,
                    started,
                    &secrets,
                    &extra_roots,
                    attempt_timeout,
                    &protector,
                    extracted_domain.as_deref(),
                    &gfe_cache,
                    &StackedBindingOverrides::default(),
                    &mut to_upstream_rx,
                    &from_upstream_tx,
                    &wake,
                    &tel_tx,
                    sid,
                    ngen,
                    pver,
                    quality,
                )
                .await
                {
                    Ok(()) => return,
                    Err(fc) => {
                        last_failure = Some(fc);
                        if fc.is_neutral_to_node() {
                            break;
                        }
                    }
                }
            }

            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: last_node_id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: last_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: pre_up_bytes,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: last_failure,
                })
                .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_external_or_direct(
    node: &NodeConfig,
    target: &ProxyTarget,
    eff_family: IpFamily,
    has_ipv6: bool,
    secrets: &SecretBundle,
    extra_roots: &[Vec<u8>],
    attempt_timeout: Duration,
    protector: &SharedProtector,
    gfe_domain_hint: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    stacked: &StackedBindingOverrides,
    ngen: NetworkGeneration,
) -> Result<Box<dyn AsyncReadWriteUnpin>, TransportError> {
    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => match target {
            ProxyTarget::SocketAddr(sa) => {
                let s = connect_tcp_with_fallbacks(
                    *sa,
                    attempt_timeout,
                    protector,
                    None,
                    None,
                    is_telegram_dc_ip(sa.ip()),
                    gfe_domain_hint,
                    gfe_cache,
                    ngen,
                )
                .await?;
                Ok(Box::new(s))
            }
            ProxyTarget::Domain { host, port } => {
                let sa = resolve_host_port(
                    host,
                    *port,
                    eff_family == IpFamily::V6,
                    false,
                    attempt_timeout,
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?;
                let s = connect_tcp_with_fallbacks(
                    sa,
                    attempt_timeout,
                    protector,
                    None,
                    None,
                    is_telegram_dc_ip(sa.ip()),
                    Some(host.as_str()),
                    gfe_cache,
                    ngen,
                )
                .await?;
                Ok(Box::new(s))
            }
        },
        NodeKind::Socks5(s5) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &s5.host,
                    s5.port,
                    s5.allow_ipv6 && has_ipv6,
                    false,
                    attempt_timeout,
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
            let auth = s5.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: s5
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
            });
            let s =
                socks5_connect(proxy_sa, target, auth, attempt_timeout, protector.as_ref()).await?;
            Ok(Box::new(s))
        }
        NodeKind::HttpProxy(hp) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &hp.host,
                    hp.port,
                    hp.allow_ipv6 && has_ipv6,
                    false,
                    attempt_timeout,
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
            let auth = hp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: hp
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
            });
            let s = match stacked.outer_desync {
                Some(mode) if mode != TcpDesyncMode::Auto => {
                    let strat = resolve_strategy(mode, None);
                    http_connect_with_compat(
                        proxy_sa,
                        target,
                        auth,
                        &LocalCompatProfile::default(),
                        Some(strat),
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await?
                }
                _ => {
                    http_connect(proxy_sa, target, auth, attempt_timeout, protector.as_ref())
                        .await?
                }
            };
            Ok(Box::new(s))
        }
        NodeKind::HttpsProxy(hsp) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &hsp.host,
                    hsp.port,
                    hsp.allow_ipv6 && has_ipv6,
                    false,
                    attempt_timeout,
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let auth_pair = hsp.username.as_deref().map(|u| {
                let pw = hsp
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or("");
                (u, pw)
            });
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            if let Some(mode) = stacked.outer_desync.filter(|&m| m != TcpDesyncMode::Auto) {
                let strat = resolve_strategy(mode, None);
                let compat = LocalCompatProfile {
                    desync_mode: mode,
                    ..LocalCompatProfile::default()
                };
                match https_connect_with_desync(
                    proxy_sa,
                    sni,
                    target,
                    auth_pair,
                    &tls,
                    &compat,
                    strat,
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                {
                    Ok(s) => return Ok(Box::new(s)),
                    Err(err @ (TransportError::TlsCert(_) | TransportError::Auth(_))) => {
                        return Err(err);
                    }
                    Err(_err) if hsp.allow_classical_curves_fallback => {
                        let fallback_tls = TlsClientProfile {
                            classical_curves_only: true,
                            extra_roots_pem: extra_roots.to_vec(),
                            ..TlsClientProfile::default()
                        };
                        let s = https_connect_with_desync(
                            proxy_sa,
                            sni,
                            target,
                            auth_pair,
                            &fallback_tls,
                            &compat,
                            strat,
                            attempt_timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        return Ok(Box::new(s));
                    }
                    Err(err) => return Err(err),
                }
            }
            match https_connect(
                proxy_sa,
                sni,
                target,
                auth_pair,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            {
                Ok(s) => Ok(Box::new(s)),
                Err(err)
                    if hsp.allow_classical_curves_fallback
                        && !matches!(err, TransportError::TlsCert(_) | TransportError::Auth(_)) =>
                {
                    let fallback_tls = TlsClientProfile {
                        classical_curves_only: true,
                        extra_roots_pem: extra_roots.to_vec(),
                        ..TlsClientProfile::default()
                    };
                    let s = https_connect(
                        proxy_sa,
                        sni,
                        target,
                        auth_pair,
                        &fallback_tls,
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await?;
                    Ok(Box::new(s))
                }
                Err(err) => Err(err),
            }
        }
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(wr.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = connect_wss_tcp_relay_with_options(
                wr,
                &t_host,
                t_port,
                token,
                &tls,
                &compat,
                stacked.edge_override,
                outer_strat,
                true,
                true,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(xr.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_xhttp_relay_with_options(
                xr,
                &t_host,
                t_port,
                token,
                &tls,
                &compat,
                stacked.edge_override,
                outer_strat,
                true,
                true,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(xd.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_xdrive_relay_with_secrets(
                xd,
                &t_host,
                t_port,
                token,
                xd.s3_secret_key_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose()),
                &tls,
                &compat,
                stacked.edge_override,
                outer_strat,
                true,
                true,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(wt.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_wasm_transport_with_arc(
                wt,
                &t_host,
                t_port,
                token,
                &tls,
                &compat,
                stacked.edge_override,
                outer_strat,
                true,
                true,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::ProxyPool(pp) => {
            let token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(pp.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let pool_cache = {
                let mut map = gfe_cache.pool_caches.lock();
                Arc::clone(
                    map.entry(node.id.clone())
                        .or_insert_with(|| Arc::new(bootfi_transport::ProxyIpPoolCache::default())),
                )
            };
            let (s, _meta) = bootfi_transport::connect_proxy_pool_cached_with_secrets(
                pool_cache.as_ref(),
                pp,
                &t_host,
                t_port,
                token,
                vless_uuid,
                &tls,
                &compat,
                stacked.edge_override,
                outer_strat,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::DnsTunnel(dt) => {
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: dt.desync_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let s = bootfi_transport::connect_dns_tunnel(
                dt,
                &t_host,
                t_port,
                &tls,
                &compat,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::Vless(v) => {
            let uuid = secrets
                .get(&v.uuid_ref)
                .ok_or_else(|| TransportError::Auth("Missing VLESS UUID secret".into()))?
                .expose();
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(v.desync_mode);
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (s, _meta) = bootfi_transport::connect_vless_stream(
                v,
                uuid,
                bootfi_transport::VlessCmd::Tcp,
                target,
                stacked.edge_override,
                &compat,
                &tls,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::Hysteria2(h2) => {
            let pw = secrets
                .get(&h2.password_ref)
                .ok_or_else(|| TransportError::Auth("Missing Hysteria2 password".into()))?
                .expose();
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let s = bootfi_transport::connect_hysteria2_tcp(
                h2,
                pw,
                sal,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let s = bootfi_transport::connect_trusttunnel(
                tt,
                pw,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::AnyTls(at) => {
            let pw = secrets
                .get(&at.password_ref)
                .ok_or_else(|| TransportError::Auth("Missing AnyTLS password".into()))?
                .expose();
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let s = bootfi_transport::connect_anytls_tcp(
                at,
                pw,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile::default();
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                ProxyTarget::SocketAddr(sa) => {
                    let h = sa.ip().to_string();
                    let s = bootfi_transport::connect_webrtc_sfu(
                        sfu,
                        tok,
                        &h,
                        sa.port(),
                        &tls,
                        &compat,
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await?;
                    return Ok(Box::new(s));
                }
            };
            let s = bootfi_transport::connect_webrtc_sfu(
                sfu,
                tok,
                t_host,
                t_port,
                &tls,
                &compat,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::TurnRelay(_) | NodeKind::Warp(_) | NodeKind::WireGuard(_) => {
            Err(TransportError::node_unavailable_stub())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_initial_and_pump_node(
    node: &NodeConfig,
    target: &ProxyTarget,
    eff_family: IpFamily,
    has_ipv6: bool,
    initial: &[u8],
    client_done: bool,
    pre_up_bytes: u64,
    started: Instant,
    secrets: &SecretBundle,
    extra_roots: &[Vec<u8>],
    attempt_timeout: Duration,
    protector: &SharedProtector,
    gfe_domain_hint: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    stacked: &StackedBindingOverrides,
    to_upstream_rx: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    tel_tx: &mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
    quality: QualityProfile,
) -> Result<(), FailureClass> {
    let mut s = connect_external_or_direct(
        node,
        target,
        eff_family,
        has_ipv6,
        secrets,
        extra_roots,
        attempt_timeout,
        protector,
        gfe_domain_hint,
        gfe_cache,
        stacked,
        ngen,
    )
    .await
    .map_err(|e| e.failure_class())?;

    if !initial.is_empty() && s.write_all(initial).await.is_err() {
        return Err(FailureClass::Network);
    }
    if client_done {
        let _ = s.shutdown().await;
    }
    let rtt = started.elapsed().as_millis() as u32;
    let (up_b, down_b, failure) =
        pump_generic_stream(s.as_mut(), to_upstream_rx, from_upstream_tx, wake).await;
    let _ = tel_tx
        .send(TelemetryMsg::FlowOutcome {
            node_id: node.id.clone(),
            session_id: sid,
            net_gen: ngen,
            policy_ver: pver,
            proto: TransportProto::Tcp,
            family: eff_family,
            quality,
            rtt_ms: Some(rtt),
            jitter_ms: None,
            up_bytes: pre_up_bytes.saturating_add(up_b),
            down_bytes: down_b,
            is_one_way: false,
            failure,
        })
        .await;
    Ok(())
}

trait TransportErrExt {
    fn node_unavailable_stub() -> Self;
}

impl TransportErrExt for TransportError {
    fn node_unavailable_stub() -> Self {
        Self::Protocol("unable to resolve node/DNS endpoint".to_string())
    }
}

fn parse_cidr_ip(raw: &str) -> Option<IpAddr> {
    if let Ok(net) = raw.trim().parse::<ipnet::IpNet>() {
        return Some(net.addr());
    }
    raw.trim().parse::<IpAddr>().ok()
}

fn resolve_dns_plan_for_owner_parts(
    profile: &ProfileConfig,
    owner: &AppOwner,
    qname: &str,
    dns_dst_ip: IpAddr,
    default_node: &NodeConfig,
) -> (NodeConfig, DnsOverridePlan) {
    let has_domain_profiles = profile.domain_profiles.iter().any(|p| p.enabled);
    let has_app_dns_override = profile.app_rules.values().any(|r| r.dns_override.is_some());
    if !has_domain_profiles && !has_app_dns_override {
        return (default_node.clone(), DnsOverridePlan::None);
    }
    let find_enabled_node = |nid: &str| -> Option<NodeConfig> {
        profile
            .nodes
            .iter()
            .find(|n| n.id == nid && n.enabled)
            .cloned()
    };

    match resolve_precedence_for_flow(profile, owner, Some(qname), dns_dst_ip) {
        PrecedenceWinner::AppRule { rule, .. } => {
            if let Some(ref dns_ov) = rule.dns_override {
                return (
                    default_node.clone(),
                    DnsOverridePlan::ExplicitDns(Box::new(dns_ov.clone())),
                );
            }
            (default_node.clone(), DnsOverridePlan::None)
        }
        PrecedenceWinner::DomainProfile(dm) => {
            let effective_node = match &dm.rule.action {
                DomainRouteAction::Node { node_id } => {
                    find_enabled_node(node_id).unwrap_or_else(|| default_node.clone())
                }
                DomainRouteAction::Auto => dm
                    .binding
                    .filter(|rb| {
                        matches!(
                            rb.method,
                            DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
                        )
                    })
                    .and_then(|rb| rb.proxy_node_id.as_deref())
                    .and_then(find_enabled_node)
                    .unwrap_or_else(|| default_node.clone()),
                _ => default_node.clone(),
            };

            match &dm.rule.dns_policy {
                DomainDnsPolicy::Auto | DomainDnsPolicy::SmartDns { .. } => {
                    (effective_node, DnsOverridePlan::None)
                }
                DomainDnsPolicy::CleanDoh => {
                    if matches!(
                        profile.dns,
                        DnsConfig::PlainUdp { .. } | DnsConfig::SystemTunnel
                    ) {
                        let clean = DnsConfig::DoH {
                            url: "https://dns.quad9.net/dns-query".to_string(),
                            bootstrap_ips: vec![
                                "9.9.9.9".to_string(),
                                "149.112.112.112".to_string(),
                            ],
                            fallback_mode: DnsFallbackMode::Balanced,
                            backup_doh: bootfi_model::default_backup_doh_endpoints(),
                            allow_plain_udp_fallback: false,
                        };
                        (
                            effective_node,
                            DnsOverridePlan::ExplicitDns(Box::new(clean)),
                        )
                    } else {
                        (effective_node, DnsOverridePlan::None)
                    }
                }
                DomainDnsPolicy::CustomDoh { url, bootstrap_ips } => {
                    let cfg = DnsConfig::DoH {
                        url: url.clone(),
                        bootstrap_ips: bootstrap_ips.clone(),
                        fallback_mode: DnsFallbackMode::Balanced,
                        backup_doh: Vec::new(),
                        allow_plain_udp_fallback: false,
                    };
                    (effective_node, DnsOverridePlan::ExplicitDns(Box::new(cfg)))
                }
                DomainDnsPolicy::CustomDot {
                    host,
                    port,
                    bootstrap_ips,
                } => {
                    let cfg = DnsConfig::DoT {
                        host: host.clone(),
                        port: *port,
                        bootstrap_ips: bootstrap_ips.clone(),
                        fallback_mode: DnsFallbackMode::Balanced,
                        backup_doh: Vec::new(),
                        allow_plain_udp_fallback: false,
                    };
                    (effective_node, DnsOverridePlan::ExplicitDns(Box::new(cfg)))
                }
                DomainDnsPolicy::SystemTunnel => (
                    effective_node,
                    DnsOverridePlan::ExplicitDns(Box::new(DnsConfig::SystemTunnel)),
                ),
            }
        }
        PrecedenceWinner::SafetyBlock(_) | PrecedenceWinner::DefaultRule(_) => {
            (default_node.clone(), DnsOverridePlan::None)
        }
    }
}

fn extract_http_host_header(buf: &[u8]) -> Option<String> {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    let head = &buf[..buf.len().min(2048)];
    if !METHODS.iter().any(|m| head.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let val = v.trim();
                let host = if val.starts_with('[') {
                    val.split(']').next().unwrap_or(val).trim_start_matches('[')
                } else {
                    val.split(':').next().unwrap_or(val)
                };
                let clean = normalize_domain(host);
                if !clean.is_empty()
                    && clean.len() <= 253
                    && (clean.parse::<IpAddr>().is_ok()
                        || clean
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
                {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn parse_doh_url(url: &str) -> (&str, u16, &str) {
    let trimmed = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        url
    };
    let auth_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let authority = &trimmed[..auth_end];
    let path = if auth_end < trimmed.len() && trimmed.as_bytes()[auth_end] == b'/' {
        &trimmed[auth_end..]
    } else {
        "/dns-query"
    };
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(443);
            return (host, port, path);
        }
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return (host, port, path);
                }
            }
        }
    }
    (authority, 443, path)
}

#[derive(Debug, Clone)]
struct CachedDohEndpoint {
    net_gen: NetworkGeneration,
    policy_ver: PolicyVersion,
    node_id: String,
    dns_fingerprint: u64,
    addr: SocketAddr,
    host: String,
    path: String,
    use_desync: bool,
    is_backup: bool,
    consecutive_failures: u8,
}

const MAX_DOH_WINNER_ENTRIES: usize = 32;

#[derive(Debug, Default)]
struct DohWinnerCache {
    winners: Mutex<HashMap<(String, u64), CachedDohEndpoint>>,
}

impl DohWinnerCache {
    fn get(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
    ) -> Option<CachedDohEndpoint> {
        let guard = self.winners.lock();
        guard
            .get(&(node_id.to_string(), dns_fingerprint))
            .filter(|ep| ep.net_gen == net_gen && ep.policy_ver == policy_ver)
            .cloned()
    }

    fn set(&self, mut ep: CachedDohEndpoint) {
        ep.consecutive_failures = 0;
        let mut guard = self.winners.lock();
        guard.retain(|_, existing| {
            existing.net_gen == ep.net_gen && existing.policy_ver == ep.policy_ver
        });
        let key = (ep.node_id.clone(), ep.dns_fingerprint);
        if guard.len() >= MAX_DOH_WINNER_ENTRIES && !guard.contains_key(&key) {
            if let Some(evict_key) = guard.keys().next().cloned() {
                guard.remove(&evict_key);
            }
        }
        guard.insert(key, ep);
    }

    fn record_success(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        addr: SocketAddr,
    ) {
        let mut guard = self.winners.lock();
        if let Some(ep) = guard.get_mut(&(node_id.to_string(), dns_fingerprint)) {
            if ep.net_gen == net_gen && ep.policy_ver == policy_ver && ep.addr == addr {
                ep.consecutive_failures = 0;
            }
        }
    }

    fn record_failure(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        addr: SocketAddr,
        immediate_evict: bool,
    ) {
        let key = (node_id.to_string(), dns_fingerprint);
        let mut guard = self.winners.lock();
        let evict = guard.get_mut(&key).is_some_and(|ep| {
            if ep.net_gen != net_gen || ep.policy_ver != policy_ver || ep.addr != addr {
                return false;
            }
            if immediate_evict {
                return true;
            }
            ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
            ep.consecutive_failures >= 2
        });
        if evict {
            guard.remove(&key);
        }
    }

    fn clear(&self) {
        self.winners.lock().clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsPlanStep {
    DoH {
        host: String,
        port: u16,
        path: String,
        bootstrap_ips: Vec<String>,
        is_backup: bool,
        allow_system_bootstrap: bool,
    },
    DoT {
        host: String,
        port: u16,
        bootstrap_ips: Vec<String>,
        allow_system_bootstrap: bool,
    },
    PlainUdp {
        server: SocketAddr,
        is_backup: bool,
    },
}

fn push_backup_doh_steps(
    plan: &mut Vec<DnsPlanStep>,
    backup_doh: &[DnsBackupEndpoint],
    primary_url_or_host: &str,
) {
    for ep in backup_doh {
        let (bhost, bport, bpath) = parse_doh_url(&ep.url);
        if bhost.eq_ignore_ascii_case(primary_url_or_host)
            || ep.url.eq_ignore_ascii_case(primary_url_or_host)
        {
            continue;
        }
        plan.push(DnsPlanStep::DoH {
            host: bhost.to_string(),
            port: bport,
            path: bpath.to_string(),
            bootstrap_ips: ep.bootstrap_ips.clone(),
            is_backup: true,
            allow_system_bootstrap: false,
        });
    }
}

/// Pure ordered attempt planner implementing B06 / D5 isolation rules.
fn build_dns_attempt_plan(
    dns_cfg: &DnsConfig,
    fallback_dns: SocketAddr,
    allow_plain_for_node: bool,
) -> Vec<DnsPlanStep> {
    let mut plan = Vec::new();
    match dns_cfg {
        DnsConfig::DoH {
            url,
            bootstrap_ips,
            fallback_mode,
            backup_doh,
            allow_plain_udp_fallback,
        } => {
            let (host, port, path) = parse_doh_url(url);
            let allow_sys = *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node;
            plan.push(DnsPlanStep::DoH {
                host: host.to_string(),
                port,
                path: path.to_string(),
                bootstrap_ips: bootstrap_ips.clone(),
                is_backup: false,
                allow_system_bootstrap: allow_sys,
            });
            if *fallback_mode != DnsFallbackMode::Strict {
                push_backup_doh_steps(&mut plan, backup_doh, url);
            }
            if *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node
            {
                plan.push(DnsPlanStep::PlainUdp {
                    server: fallback_dns,
                    is_backup: true,
                });
            }
        }
        DnsConfig::DoT {
            host,
            port,
            bootstrap_ips,
            fallback_mode,
            backup_doh,
            allow_plain_udp_fallback,
        } => {
            let allow_sys = *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node;
            plan.push(DnsPlanStep::DoT {
                host: host.clone(),
                port: *port,
                bootstrap_ips: bootstrap_ips.clone(),
                allow_system_bootstrap: allow_sys,
            });
            if *fallback_mode != DnsFallbackMode::Strict {
                push_backup_doh_steps(&mut plan, backup_doh, host);
            }
            if *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node
            {
                plan.push(DnsPlanStep::PlainUdp {
                    server: fallback_dns,
                    is_backup: true,
                });
            }
        }
        DnsConfig::PlainUdp { servers } => {
            let sa = servers
                .first()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, 53))
                .unwrap_or(fallback_dns);
            plan.push(DnsPlanStep::PlainUdp {
                server: sa,
                is_backup: false,
            });
        }
        DnsConfig::SystemTunnel => {
            plan.push(DnsPlanStep::PlainUdp {
                server: fallback_dns,
                is_backup: false,
            });
        }
    }
    plan
}

struct DnsResolutionOutcome {
    result: Result<Vec<u8>, TransportError>,
    transport: &'static str,
    provider_label: String,
    using_fallback: bool,
    fallback_reason: Option<String>,
}

struct DohTarget<'a> {
    addr: SocketAddr,
    host: &'a str,
    path: &'a str,
}

async fn try_single_doh_endpoint(
    target: DohTarget<'_>,
    query: &[u8],
    tls: &TlsClientProfile,
    local_compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn bootfi_transport::SocketProtector,
) -> (Result<Vec<u8>, TransportError>, bool) {
    match resolve_dns_doh(
        target.addr,
        target.host,
        target.path,
        query,
        tls,
        timeout,
        protector,
    )
    .await
    {
        Ok(resp) => (Ok(resp), false),
        Err(err @ TransportError::TlsCert(_)) => (Err(err), false),
        Err(err) => {
            let is_conn_refused = matches!(
                &err,
                TransportError::Io(io_err) if io_err.kind() == std::io::ErrorKind::ConnectionRefused
            );
            if !is_conn_refused {
                let desync_timeout = timeout.min(Duration::from_millis(1000));
                match resolve_dns_doh_desync(
                    target.addr,
                    target.host,
                    target.path,
                    query,
                    tls,
                    local_compat,
                    desync_timeout,
                    protector,
                )
                .await
                {
                    Ok(resp) => (Ok(resp), true),
                    Err(e2) => (Err(e2), true),
                }
            } else {
                (Err(err), false)
            }
        }
    }
}

fn dns_transport_label(cfg: &DnsConfig) -> (&'static str, String) {
    match cfg {
        DnsConfig::SystemTunnel => ("system_tunnel", "system".to_string()),
        DnsConfig::DoH { url, .. } => ("doh", parse_doh_url(url).0.to_string()),
        DnsConfig::DoT { host, .. } => ("dot", host.clone()),
        DnsConfig::PlainUdp { servers } => (
            "plain_udp",
            servers
                .first()
                .cloned()
                .unwrap_or_else(|| "system".to_string()),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_dns_over_node_checked(
    node: &NodeConfig,
    dns_cfg: &DnsConfig,
    query: &[u8],
    fallback_dns: SocketAddr,
    secrets: &SecretBundle,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    net_gen: NetworkGeneration,
    policy_ver: PolicyVersion,
    doh_cache: &DohWinnerCache,
    pool_caches: &Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    protector: SharedProtector,
) -> DnsResolutionOutcome {
    let tls = TlsClientProfile {
        classical_curves_only: false,
        extra_roots_pem: extra_roots.to_vec(),
        ..TlsClientProfile::default()
    };
    let prot_ref = protector.as_ref();
    let (default_transport, default_label) = dns_transport_label(dns_cfg);
    let dns_fp = dns_cfg.config_fingerprint();

    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => {
            let prefer_v4 = matches!(node.kind, NodeKind::LocalCompat(ref c) if c.prefer_ipv4);
            let local_compat = match &node.kind {
                NodeKind::LocalCompat(c) => c.clone(),
                _ => LocalCompatProfile::default(),
            };
            let per_try_timeout = timeout.min(Duration::from_millis(1200));
            let node_cache_key = if matches!(node.kind, NodeKind::Direct | NodeKind::LocalCompat(_))
            {
                "local"
            } else {
                node.id.as_str()
            };

            if matches!(dns_cfg, DnsConfig::DoH { .. }) {
                if let Some(cached) = doh_cache.get(net_gen, policy_ver, node_cache_key, dns_fp) {
                    let cached_res = if cached.use_desync {
                        resolve_dns_doh_desync(
                            cached.addr,
                            &cached.host,
                            &cached.path,
                            query,
                            &tls,
                            &local_compat,
                            per_try_timeout,
                            prot_ref,
                        )
                        .await
                    } else {
                        resolve_dns_doh(
                            cached.addr,
                            &cached.host,
                            &cached.path,
                            query,
                            &tls,
                            per_try_timeout,
                            prot_ref,
                        )
                        .await
                    };
                    match cached_res {
                        Ok(resp) => {
                            doh_cache.record_success(
                                net_gen,
                                policy_ver,
                                node_cache_key,
                                dns_fp,
                                cached.addr,
                            );
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "doh",
                                provider_label: cached.host,
                                using_fallback: cached.is_backup,
                                fallback_reason: cached
                                    .is_backup
                                    .then(|| "cached_backup_doh".to_string()),
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            if live_epoch.load(Ordering::Acquire) == expected_epoch {
                                doh_cache.record_failure(
                                    net_gen,
                                    policy_ver,
                                    node_cache_key,
                                    dns_fp,
                                    cached.addr,
                                    true,
                                );
                            }
                            return DnsResolutionOutcome {
                                result: Err(err),
                                transport: "doh",
                                provider_label: cached.host,
                                using_fallback: cached.is_backup,
                                fallback_reason: Some("tls_cert_error".to_string()),
                            };
                        }
                        Err(err) => {
                            if live_epoch.load(Ordering::Acquire) == expected_epoch {
                                let conn_refused = matches!(
                                    &err,
                                    TransportError::Io(io_err)
                                        if io_err.kind() == std::io::ErrorKind::ConnectionRefused
                                );
                                doh_cache.record_failure(
                                    net_gen,
                                    policy_ver,
                                    node_cache_key,
                                    dns_fp,
                                    cached.addr,
                                    conn_refused,
                                );
                            }
                        }
                    }
                }
            }

            let plan = build_dns_attempt_plan(dns_cfg, fallback_dns, true);
            let mut last_err: Option<TransportError> = None;
            let mut last_fail_reason: Option<String> = None;

            let mut primary_steps = Vec::new();
            let mut backup_doh_steps = Vec::new();
            let mut trailing_steps = Vec::new();
            for step in plan {
                match step {
                    DnsPlanStep::DoH {
                        is_backup: true, ..
                    } => backup_doh_steps.push(step),
                    DnsPlanStep::PlainUdp { .. } if !backup_doh_steps.is_empty() => {
                        trailing_steps.push(step)
                    }
                    _ => primary_steps.push(step),
                }
            }

            for step in primary_steps {
                if live_epoch.load(Ordering::Acquire) != expected_epoch {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::Protocol(
                            "policy_or_network_changed".to_string(),
                        )),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("context_invalidated".to_string()),
                    };
                }
                match step {
                    DnsPlanStep::DoH {
                        host,
                        port,
                        path,
                        bootstrap_ips,
                        is_backup,
                        allow_system_bootstrap,
                    } => {
                        let addrs = resolve_bootstrap_candidates(
                            &host,
                            port,
                            &bootstrap_ips,
                            prefer_v4,
                            per_try_timeout,
                            allow_system_bootstrap,
                        )
                        .await;
                        if addrs.is_empty() {
                            last_err = Some(TransportError::InvalidConfig(
                                "strict_dns_missing_bootstrap".to_string(),
                            ));
                            last_fail_reason = Some("missing_bootstrap".to_string());
                            continue;
                        }
                        for addr in addrs.into_iter().take(2) {
                            let (res, used_desync) = try_single_doh_endpoint(
                                DohTarget {
                                    addr,
                                    host: &host,
                                    path: &path,
                                },
                                query,
                                &tls,
                                &local_compat,
                                per_try_timeout,
                                prot_ref,
                            )
                            .await;
                            match res {
                                Ok(resp) => {
                                    if live_epoch.load(Ordering::Acquire) == expected_epoch
                                        && matches!(dns_cfg, DnsConfig::DoH { .. })
                                    {
                                        doh_cache.set(CachedDohEndpoint {
                                            net_gen,
                                            policy_ver,
                                            node_id: node_cache_key.to_string(),
                                            dns_fingerprint: dns_fp,
                                            addr,
                                            host: host.clone(),
                                            path: path.clone(),
                                            use_desync: used_desync,
                                            is_backup,
                                            consecutive_failures: 0,
                                        });
                                    }
                                    return DnsResolutionOutcome {
                                        result: Ok(resp),
                                        transport: "doh",
                                        provider_label: host,
                                        using_fallback: is_backup,
                                        fallback_reason: if is_backup {
                                            last_fail_reason
                                                .or_else(|| Some("primary_unavailable".to_string()))
                                        } else {
                                            None
                                        },
                                    };
                                }
                                Err(err @ TransportError::TlsCert(_)) => {
                                    // B06: Never downgrade protection on TLS certificate trust error.
                                    return DnsResolutionOutcome {
                                        result: Err(err),
                                        transport: "doh",
                                        provider_label: host,
                                        using_fallback: is_backup,
                                        fallback_reason: Some("tls_cert_error".to_string()),
                                    };
                                }
                                Err(err) => {
                                    last_fail_reason = Some(
                                        format!("{:?}", err.failure_class()).to_ascii_lowercase(),
                                    );
                                    last_err = Some(err);
                                }
                            }
                        }
                    }
                    DnsPlanStep::DoT {
                        host,
                        port,
                        bootstrap_ips,
                        allow_system_bootstrap,
                    } => {
                        let candidates = resolve_bootstrap_candidates(
                            &host,
                            port,
                            &bootstrap_ips,
                            prefer_v4,
                            per_try_timeout,
                            allow_system_bootstrap,
                        )
                        .await;
                        if candidates.is_empty() {
                            last_err = Some(TransportError::InvalidConfig(
                                "strict_dns_missing_bootstrap".to_string(),
                            ));
                            last_fail_reason = Some("missing_bootstrap".to_string());
                            continue;
                        }
                        for addr in candidates.into_iter().take(2) {
                            match resolve_dns_dot(
                                addr,
                                &host,
                                query,
                                &tls,
                                per_try_timeout,
                                prot_ref,
                            )
                            .await
                            {
                                Ok(resp) => {
                                    return DnsResolutionOutcome {
                                        result: Ok(resp),
                                        transport: "dot",
                                        provider_label: host,
                                        using_fallback: false,
                                        fallback_reason: None,
                                    };
                                }
                                Err(err @ TransportError::TlsCert(_)) => {
                                    return DnsResolutionOutcome {
                                        result: Err(err),
                                        transport: "dot",
                                        provider_label: host,
                                        using_fallback: false,
                                        fallback_reason: Some("tls_cert_error".to_string()),
                                    };
                                }
                                Err(err) => {
                                    let is_conn_refused = matches!(
                                        &err,
                                        TransportError::Io(io_err)
                                            if io_err.kind() == std::io::ErrorKind::ConnectionRefused
                                    );
                                    if !is_conn_refused {
                                        let desync_timeout =
                                            per_try_timeout.min(Duration::from_millis(1000));
                                        match resolve_dns_dot_desync(
                                            addr,
                                            &host,
                                            query,
                                            &tls,
                                            &local_compat,
                                            desync_timeout,
                                            prot_ref,
                                        )
                                        .await
                                        {
                                            Ok(resp) => {
                                                return DnsResolutionOutcome {
                                                    result: Ok(resp),
                                                    transport: "dot",
                                                    provider_label: host,
                                                    using_fallback: false,
                                                    fallback_reason: None,
                                                };
                                            }
                                            Err(err2 @ TransportError::TlsCert(_)) => {
                                                return DnsResolutionOutcome {
                                                    result: Err(err2),
                                                    transport: "dot",
                                                    provider_label: host,
                                                    using_fallback: false,
                                                    fallback_reason: Some(
                                                        "tls_cert_error".to_string(),
                                                    ),
                                                };
                                            }
                                            Err(err2) => {
                                                last_fail_reason = Some(
                                                    format!("{:?}", err2.failure_class())
                                                        .to_ascii_lowercase(),
                                                );
                                                last_err = Some(err2);
                                            }
                                        }
                                    } else {
                                        last_fail_reason = Some(
                                            format!("{:?}", err.failure_class())
                                                .to_ascii_lowercase(),
                                        );
                                        last_err = Some(err);
                                    }
                                }
                            }
                        }
                    }
                    DnsPlanStep::PlainUdp { server, is_backup } => {
                        match resolve_dns_udp(server, query, per_try_timeout, prot_ref).await {
                            Ok(resp) => {
                                return DnsResolutionOutcome {
                                    result: Ok(resp),
                                    transport: if is_backup {
                                        "plain_udp_fallback"
                                    } else {
                                        default_transport
                                    },
                                    provider_label: server.ip().to_string(),
                                    using_fallback: is_backup,
                                    fallback_reason: if is_backup {
                                        last_fail_reason.or_else(|| {
                                            Some("encrypted_dns_unavailable".to_string())
                                        })
                                    } else {
                                        None
                                    },
                                };
                            }
                            Err(err) => {
                                last_fail_reason =
                                    Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                                last_err = Some(err);
                            }
                        }
                    }
                }
            }

            if !backup_doh_steps.is_empty() {
                if live_epoch.load(Ordering::Acquire) != expected_epoch {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::Protocol(
                            "policy_or_network_changed".to_string(),
                        )),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("context_invalidated".to_string()),
                    };
                }
                let mut race = tokio::task::JoinSet::new();
                for bstep in backup_doh_steps {
                    if let DnsPlanStep::DoH {
                        host,
                        port,
                        path,
                        bootstrap_ips,
                        allow_system_bootstrap,
                        ..
                    } = bstep
                    {
                        let addrs = resolve_bootstrap_candidates(
                            &host,
                            port,
                            &bootstrap_ips,
                            prefer_v4,
                            per_try_timeout,
                            allow_system_bootstrap,
                        )
                        .await;
                        let Some(addr) = addrs.into_iter().next() else {
                            last_err = Some(TransportError::InvalidConfig(
                                "strict_dns_missing_bootstrap".to_string(),
                            ));
                            last_fail_reason = Some("missing_bootstrap".to_string());
                            continue;
                        };
                        let q_c = query.to_vec();
                        let tls_c = tls.clone();
                        let lc_c = local_compat.clone();
                        let prot_c = Arc::clone(&protector);
                        race.spawn(async move {
                            let (res, used_desync) = try_single_doh_endpoint(
                                DohTarget {
                                    addr,
                                    host: &host,
                                    path: &path,
                                },
                                &q_c,
                                &tls_c,
                                &lc_c,
                                per_try_timeout,
                                prot_c.as_ref(),
                            )
                            .await;
                            (addr, host, path, used_desync, res)
                        });
                    }
                }
                let mut tls_cert_err: Option<(String, TransportError)> = None;
                while let Some(joined) = race.join_next().await {
                    let Ok((addr, host, path, used_desync, res)) = joined else {
                        continue;
                    };
                    match res {
                        Ok(resp) => {
                            race.abort_all();
                            if live_epoch.load(Ordering::Acquire) == expected_epoch
                                && matches!(dns_cfg, DnsConfig::DoH { .. })
                            {
                                doh_cache.set(CachedDohEndpoint {
                                    net_gen,
                                    policy_ver,
                                    node_id: node_cache_key.to_string(),
                                    dns_fingerprint: dns_fp,
                                    addr,
                                    host: host.clone(),
                                    path,
                                    use_desync: used_desync,
                                    is_backup: true,
                                    consecutive_failures: 0,
                                });
                            }
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: true,
                                fallback_reason: last_fail_reason
                                    .or_else(|| Some("primary_unavailable".to_string())),
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            // B06: Record TLS cert failure and never downgrade to plain UDP.
                            tls_cert_err = Some((host, err));
                        }
                        Err(err) => {
                            last_fail_reason =
                                Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                            last_err = Some(err);
                        }
                    }
                }
                if let Some((host, err)) = tls_cert_err {
                    return DnsResolutionOutcome {
                        result: Err(err),
                        transport: "doh",
                        provider_label: host,
                        using_fallback: true,
                        fallback_reason: Some("tls_cert_error".to_string()),
                    };
                }
            }

            for step in trailing_steps {
                if live_epoch.load(Ordering::Acquire) != expected_epoch {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::Protocol(
                            "policy_or_network_changed".to_string(),
                        )),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("context_invalidated".to_string()),
                    };
                }
                if let DnsPlanStep::PlainUdp { server, is_backup } = step {
                    match resolve_dns_udp(server, query, per_try_timeout, prot_ref).await {
                        Ok(resp) => {
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: if is_backup {
                                    "plain_udp_fallback"
                                } else {
                                    default_transport
                                },
                                provider_label: server.ip().to_string(),
                                using_fallback: is_backup,
                                fallback_reason: if is_backup {
                                    last_fail_reason
                                        .or_else(|| Some("encrypted_dns_unavailable".to_string()))
                                } else {
                                    None
                                },
                            };
                        }
                        Err(err) => {
                            last_fail_reason =
                                Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                            last_err = Some(err);
                        }
                    }
                }
            }

            DnsResolutionOutcome {
                result: Err(last_err.unwrap_or_else(TransportError::node_unavailable_stub)),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: last_fail_reason,
            }
        }
        NodeKind::Socks5(s5) => {
            let proxy_sa =
                match resolve_host_port(&s5.host, s5.port, s5.allow_ipv6, false, timeout).await {
                    Some(sa) => sa,
                    None => {
                        return DnsResolutionOutcome {
                            result: Err(TransportError::node_unavailable_stub()),
                            transport: default_transport,
                            provider_label: default_label,
                            using_fallback: false,
                            fallback_reason: Some("proxy_unreachable".to_string()),
                        };
                    }
                };
            let auth = s5.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: s5
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
            });
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Socks5 {
                    proxy_sa,
                    auth,
                    udp_associate: s5.udp_associate,
                    remote_dns: s5.remote_dns,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::HttpProxy(hp) => {
            let proxy_sa =
                match resolve_host_port(&hp.host, hp.port, hp.allow_ipv6, false, timeout).await {
                    Some(sa) => sa,
                    None => {
                        return DnsResolutionOutcome {
                            result: Err(TransportError::node_unavailable_stub()),
                            transport: default_transport,
                            provider_label: default_label,
                            using_fallback: false,
                            fallback_reason: Some("proxy_unreachable".to_string()),
                        };
                    }
                };
            let auth = hp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: hp
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
            });
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::HttpConnect {
                    proxy_sa,
                    https_sni: None,
                    auth,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::HttpsProxy(hsp) => {
            let proxy_sa = match resolve_host_port(
                &hsp.host,
                hsp.port,
                hsp.allow_ipv6,
                false,
                timeout,
            )
            .await
            {
                Some(sa) => sa,
                None => {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::node_unavailable_stub()),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("proxy_unreachable".to_string()),
                    };
                }
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let pw = hsp
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose())
                .unwrap_or("");
            let auth = hsp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
                allow_plaintext_auth: true,
            });
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::HttpConnect {
                    proxy_sa,
                    https_sni: Some((sni, &tls)),
                    auth,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WireGuard(_) => DnsResolutionOutcome {
            result: Err(TransportError::UdpUnsupported),
            transport: default_transport,
            provider_label: default_label,
            using_fallback: false,
            fallback_reason: None,
        },
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: wr.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WssRelay {
                    cfg: wr,
                    token,
                    relay_tls: &tls,
                    compat,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: xr.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::XhttpRelay {
                    cfg: xr,
                    token,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Vless(v) => {
            let Some(uuid) = secrets.get(&v.uuid_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing VLESS UUID secret".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            let compat = LocalCompatProfile {
                desync_mode: v.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Vless {
                    cfg: v,
                    uuid,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Hysteria2(h2) => {
            let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing Hysteria2 password".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Hysteria2 {
                    cfg: h2,
                    password: pw,
                    salamander_password: sal,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::TrustTunnel {
                    cfg: tt,
                    password: pw,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::AnyTls(at) => {
            let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing AnyTLS password".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::AnyTls {
                    cfg: at,
                    password: pw,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: xd.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::XdriveRelay {
                    cfg: xd,
                    token,
                    s3_secret,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: wt.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WasmTransport {
                    cfg: wt,
                    token,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::ProxyPool(pp) => {
            let source_token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: pp.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::ProxyPool {
                    node_id: &node.id,
                    pool_caches: Arc::clone(pool_caches),
                    cfg: pp,
                    source_token,
                    vless_uuid,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::DnsTunnel(dt) => {
            let compat = LocalCompatProfile {
                desync_mode: dt.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::DnsTunnel {
                    cfg: dt,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WebRtcSfu(sfu) => {
            let token = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile::default();
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WebRtcSfu {
                    cfg: sfu,
                    token,
                    relay_tls: &tls,
                    compat,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Warp(w) if w.mode == bootfi_model::WarpMode::MasqueH3 => {
            let target_dns = if is_private_or_lan_ip(fallback_dns.ip()) {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
            } else {
                fallback_dns
            };
            let res = async {
                let mut tun = {
                    let remote = bootfi_transport::wss_relay::resolve_public_host_protected(
                        &w.endpoint_host,
                        w.endpoint_port,
                        w.allow_ipv6,
                        timeout,
                        prot_ref,
                    )
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(TransportError::node_unavailable_stub)?;
                    let sni = if w.endpoint_host.trim().is_empty() {
                        "engage.cloudflareclient.com"
                    } else {
                        w.endpoint_host.trim()
                    };
                    bootfi_transport::masque::connect_udp_h3(
                        remote, sni, target_dns, None, &tls, timeout, prot_ref,
                    )
                    .await?
                };
                tun.send(query).await?;
                tokio::time::timeout(timeout, tun.recv())
                    .await
                    .map_err(|_| TransportError::Timeout("WARP MASQUE DNS timed out".into()))?
                    .map(|b| b.to_vec())
            }
            .await;
            DnsResolutionOutcome {
                result: res,
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: None,
            }
        }
        NodeKind::TurnRelay(_) | NodeKind::Warp(_) => DnsResolutionOutcome {
            result: Err(TransportError::UdpUnsupported),
            transport: default_transport,
            provider_label: default_label,
            using_fallback: false,
            fallback_reason: None,
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_dns_for_plan(
    node: &NodeConfig,
    dns_cfg: &DnsConfig,
    _plan: &DnsOverridePlan,
    query: &[u8],
    fallback_dns: SocketAddr,
    secrets: &SecretBundle,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    net_gen: NetworkGeneration,
    policy_ver: PolicyVersion,
    doh_cache: &DohWinnerCache,
    pool_caches: &Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    protector: SharedProtector,
) -> DnsResolutionOutcome {
    resolve_dns_over_node_checked(
        node,
        dns_cfg,
        query,
        fallback_dns,
        secrets,
        timeout,
        extra_roots,
        net_gen,
        policy_ver,
        doh_cache,
        pool_caches,
        live_epoch,
        expected_epoch,
        protector,
    )
    .await
}

#[derive(Clone)]
enum ProxyDnsTransport<'a> {
    Socks5 {
        proxy_sa: SocketAddr,
        auth: Option<ProxyAuth<'a>>,
        udp_associate: bool,
        remote_dns: bool,
    },
    HttpConnect {
        proxy_sa: SocketAddr,
        https_sni: Option<(&'a str, &'a TlsClientProfile)>,
        auth: Option<ProxyAuth<'a>>,
    },
    WssRelay {
        cfg: &'a bootfi_model::WssRelayConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
    },
    XhttpRelay {
        cfg: &'a bootfi_model::XhttpRelayConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    Vless {
        cfg: &'a bootfi_model::VlessConfig,
        uuid: &'a str,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    Hysteria2 {
        cfg: &'a bootfi_model::Hysteria2Config,
        password: &'a str,
        salamander_password: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
    },
    TrustTunnel {
        cfg: &'a bootfi_model::TrustTunnelConfig,
        password: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
    },
    AnyTls {
        cfg: &'a bootfi_model::AnyTlsConfig,
        password: &'a str,
        relay_tls: &'a TlsClientProfile,
    },
    XdriveRelay {
        cfg: &'a bootfi_model::XdriveRelayConfig,
        token: Option<&'a str>,
        s3_secret: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    WasmTransport {
        cfg: &'a bootfi_model::WasmTransportConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    ProxyPool {
        node_id: &'a str,
        pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
        cfg: &'a bootfi_model::ProxyPoolConfig,
        source_token: Option<&'a str>,
        vless_uuid: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    DnsTunnel {
        cfg: &'a bootfi_model::DnsTunnelConfig,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    WebRtcSfu {
        cfg: &'a bootfi_model::WebRtcSfuConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
    },
}

impl ProxyDnsTransport<'_> {
    fn remote_dns(&self) -> bool {
        match self {
            Self::Socks5 { remote_dns, .. } => *remote_dns,
            Self::HttpConnect { .. }
            | Self::WssRelay { .. }
            | Self::XhttpRelay { .. }
            | Self::Vless { .. }
            | Self::Hysteria2 { .. }
            | Self::TrustTunnel { .. }
            | Self::AnyTls { .. }
            | Self::XdriveRelay { .. }
            | Self::WasmTransport { .. }
            | Self::ProxyPool { .. }
            | Self::DnsTunnel { .. }
            | Self::WebRtcSfu { .. } => true,
        }
    }

    async fn open_stream(
        &self,
        target: &ProxyTarget,
        timeout: Duration,
        protector: &dyn bootfi_transport::SocketProtector,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, TransportError> {
        match self {
            Self::Socks5 { proxy_sa, auth, .. } => {
                let s = socks5_connect(*proxy_sa, target, auth.clone(), timeout, protector).await?;
                Ok(Box::new(s))
            }
            Self::HttpConnect {
                proxy_sa,
                https_sni: Some((sni, proxy_tls)),
                auth,
            } => {
                let auth_pair = auth.as_ref().map(|a| (a.username, a.password));
                let s = https_connect(
                    *proxy_sa, sni, target, auth_pair, proxy_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::HttpConnect {
                proxy_sa,
                https_sni: None,
                auth,
            } => {
                let s = http_connect(*proxy_sa, target, auth.clone(), timeout, protector).await?;
                Ok(Box::new(s))
            }
            Self::WssRelay {
                cfg,
                token,
                relay_tls,
                compat,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                    ProxyTarget::SocketAddr(sa) => {
                        let owned = sa.ip().to_string();
                        let ws = connect_wss_tcp_relay(
                            cfg,
                            &owned,
                            sa.port(),
                            *token,
                            relay_tls,
                            compat,
                            timeout,
                            protector,
                        )
                        .await?;
                        return Ok(Box::new(ws));
                    }
                };
                let ws = connect_wss_tcp_relay(
                    cfg, t_host, t_port, *token, relay_tls, compat, timeout, protector,
                )
                .await?;
                Ok(Box::new(ws))
            }
            Self::XhttpRelay {
                cfg,
                token,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                    ProxyTarget::SocketAddr(sa) => {
                        let owned = sa.ip().to_string();
                        let s = bootfi_transport::connect_xhttp_relay(
                            cfg,
                            &owned,
                            sa.port(),
                            *token,
                            relay_tls,
                            compat,
                            timeout,
                            Arc::clone(protector),
                        )
                        .await?;
                        return Ok(Box::new(s));
                    }
                };
                let s = bootfi_transport::connect_xhttp_relay(
                    cfg,
                    t_host,
                    t_port,
                    *token,
                    relay_tls,
                    compat,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::Vless {
                cfg,
                uuid,
                relay_tls,
                compat,
                protector,
            } => {
                let (s, _) = bootfi_transport::connect_vless_stream(
                    cfg,
                    uuid,
                    bootfi_transport::VlessCmd::Tcp,
                    target,
                    None,
                    compat,
                    relay_tls,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::Hysteria2 {
                cfg,
                password,
                salamander_password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_hysteria2_tcp(
                    cfg,
                    password,
                    *salamander_password,
                    target,
                    relay_tls,
                    timeout,
                    protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::TrustTunnel {
                cfg,
                password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_trusttunnel(
                    cfg, *password, target, relay_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::AnyTls {
                cfg,
                password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_anytls_tcp(
                    cfg, password, target, relay_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::XdriveRelay {
                cfg,
                token,
                s3_secret,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let (s, _) = bootfi_transport::connect_xdrive_relay_with_secrets(
                    cfg,
                    &t_host,
                    t_port,
                    *token,
                    *s3_secret,
                    relay_tls,
                    compat,
                    None,
                    None,
                    true,
                    true,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::WasmTransport {
                cfg,
                token,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let (s, _) = bootfi_transport::connect_wasm_transport_with_arc(
                    cfg,
                    &t_host,
                    t_port,
                    *token,
                    relay_tls,
                    compat,
                    None,
                    None,
                    true,
                    true,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::ProxyPool {
                node_id,
                pool_caches,
                cfg,
                source_token,
                vless_uuid,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let cache =
                    {
                        let mut map = pool_caches.lock();
                        Arc::clone(map.entry((*node_id).to_string()).or_insert_with(|| {
                            Arc::new(bootfi_transport::ProxyIpPoolCache::default())
                        }))
                    };
                let (s, _) = bootfi_transport::connect_proxy_pool_cached_with_secrets(
                    cache.as_ref(),
                    cfg,
                    &t_host,
                    t_port,
                    *source_token,
                    *vless_uuid,
                    relay_tls,
                    compat,
                    None,
                    None,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::DnsTunnel {
                cfg,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let s = bootfi_transport::connect_dns_tunnel(
                    cfg,
                    &t_host,
                    t_port,
                    relay_tls,
                    compat,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::WebRtcSfu {
                cfg,
                token,
                relay_tls,
                compat,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let s = bootfi_transport::connect_webrtc_sfu(
                    cfg, *token, &t_host, t_port, relay_tls, compat, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_dns_plan_via_proxy(
    transport: ProxyDnsTransport<'_>,
    dns_cfg: &DnsConfig,
    query: &[u8],
    fallback_dns: SocketAddr,
    inner_tls: &TlsClientProfile,
    timeout: Duration,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    protector: &dyn bootfi_transport::SocketProtector,
) -> DnsResolutionOutcome {
    let (default_transport, default_label) = dns_transport_label(dns_cfg);
    let plan = build_dns_attempt_plan(dns_cfg, fallback_dns, true);
    let per_try_timeout = timeout.min(Duration::from_millis(2500));
    let remote_dns = transport.remote_dns();
    let mut last_err: Option<TransportError> = None;
    let mut last_fail_reason: Option<String> = None;

    for step in plan {
        if live_epoch.load(Ordering::Acquire) != expected_epoch {
            return DnsResolutionOutcome {
                result: Err(TransportError::Protocol(
                    "policy_or_network_changed".to_string(),
                )),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: Some("context_invalidated".to_string()),
            };
        }
        match step {
            DnsPlanStep::DoH {
                host,
                port,
                path,
                bootstrap_ips,
                is_backup,
                allow_system_bootstrap,
            } => {
                let target = match dns_proxy_target(
                    &host,
                    port,
                    &bootstrap_ips,
                    remote_dns,
                    allow_system_bootstrap,
                    per_try_timeout,
                )
                .await
                {
                    Ok(t) => t,
                    Err(err) => {
                        last_fail_reason =
                            Some(if matches!(err, TransportError::InvalidConfig(_)) {
                                "missing_bootstrap".to_string()
                            } else {
                                format!("{:?}", err.failure_class()).to_ascii_lowercase()
                            });
                        last_err = Some(err);
                        continue;
                    }
                };
                match transport
                    .open_stream(&target, per_try_timeout, protector)
                    .await
                {
                    Ok(stream) => match resolve_dns_doh_over_stream(
                        stream,
                        &host,
                        &path,
                        query,
                        inner_tls,
                        per_try_timeout,
                    )
                    .await
                    {
                        Ok(resp) => {
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: if is_backup {
                                    last_fail_reason
                                        .or_else(|| Some("primary_unavailable".to_string()))
                                } else {
                                    None
                                },
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            return DnsResolutionOutcome {
                                result: Err(err),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: Some("tls_cert_error".to_string()),
                            };
                        }
                        Err(err) => {
                            last_fail_reason =
                                Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                            last_err = Some(err);
                        }
                    },
                    Err(err @ TransportError::TlsCert(_)) => {
                        return DnsResolutionOutcome {
                            result: Err(err),
                            transport: "doh",
                            provider_label: host,
                            using_fallback: is_backup,
                            fallback_reason: Some("tls_cert_error".to_string()),
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
            DnsPlanStep::DoT {
                host,
                port,
                bootstrap_ips,
                allow_system_bootstrap,
            } => {
                let target = match dns_proxy_target(
                    &host,
                    port,
                    &bootstrap_ips,
                    remote_dns,
                    allow_system_bootstrap,
                    per_try_timeout,
                )
                .await
                {
                    Ok(t) => t,
                    Err(err) => {
                        last_fail_reason =
                            Some(if matches!(err, TransportError::InvalidConfig(_)) {
                                "missing_bootstrap".to_string()
                            } else {
                                format!("{:?}", err.failure_class()).to_ascii_lowercase()
                            });
                        last_err = Some(err);
                        continue;
                    }
                };
                match transport
                    .open_stream(&target, per_try_timeout, protector)
                    .await
                {
                    Ok(stream) => {
                        match resolve_dns_dot_over_stream(
                            stream,
                            &host,
                            query,
                            inner_tls,
                            per_try_timeout,
                        )
                        .await
                        {
                            Ok(resp) => {
                                return DnsResolutionOutcome {
                                    result: Ok(resp),
                                    transport: "dot",
                                    provider_label: host,
                                    using_fallback: false,
                                    fallback_reason: None,
                                };
                            }
                            Err(err @ TransportError::TlsCert(_)) => {
                                return DnsResolutionOutcome {
                                    result: Err(err),
                                    transport: "dot",
                                    provider_label: host,
                                    using_fallback: false,
                                    fallback_reason: Some("tls_cert_error".to_string()),
                                };
                            }
                            Err(err) => {
                                last_fail_reason =
                                    Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                                last_err = Some(err);
                            }
                        }
                    }
                    Err(err @ TransportError::TlsCert(_)) => {
                        return DnsResolutionOutcome {
                            result: Err(err),
                            transport: "dot",
                            provider_label: host,
                            using_fallback: false,
                            fallback_reason: Some("tls_cert_error".to_string()),
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
            DnsPlanStep::PlainUdp { server, is_backup } => {
                let step_res = match &transport {
                    ProxyDnsTransport::Socks5 {
                        proxy_sa,
                        auth,
                        udp_associate: true,
                        ..
                    } => {
                        match socks5_udp_associate(
                            *proxy_sa,
                            auth.clone(),
                            per_try_timeout,
                            protector,
                        )
                        .await
                        {
                            Ok(sess) => {
                                if let Err(e) =
                                    sess.send_to(&ProxyTarget::SocketAddr(server), query).await
                                {
                                    Err(e)
                                } else {
                                    let mut buf = vec![0u8; 65_535];
                                    match tokio::time::timeout(
                                        per_try_timeout,
                                        sess.recv_from(&mut buf),
                                    )
                                    .await
                                    {
                                        Ok(Ok((_, n))) => Ok(buf[..n].to_vec()),
                                        Ok(Err(e)) => Err(e),
                                        Err(_) => Err(TransportError::Timeout(
                                            "SOCKS5 DNS timeout".to_string(),
                                        )),
                                    }
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    _ => match transport
                        .open_stream(&ProxyTarget::SocketAddr(server), per_try_timeout, protector)
                        .await
                    {
                        Ok(mut stream) => {
                            resolve_dns_tcp_over_stream(&mut stream, query, per_try_timeout).await
                        }
                        Err(e) => Err(e),
                    },
                };
                match step_res {
                    Ok(resp) => {
                        return DnsResolutionOutcome {
                            result: Ok(resp),
                            transport: if is_backup {
                                "plain_udp_fallback"
                            } else {
                                default_transport
                            },
                            provider_label: server.ip().to_string(),
                            using_fallback: is_backup,
                            fallback_reason: if is_backup {
                                last_fail_reason
                                    .or_else(|| Some("encrypted_dns_unavailable".to_string()))
                            } else {
                                None
                            },
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
        }
    }

    DnsResolutionOutcome {
        result: Err(last_err.unwrap_or_else(TransportError::node_unavailable_stub)),
        transport: default_transport,
        provider_label: default_label,
        using_fallback: false,
        fallback_reason: last_fail_reason,
    }
}

trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

async fn dns_proxy_target(
    host: &str,
    port: u16,
    bootstrap_ips: &[String],
    remote_dns: bool,
    allow_system_bootstrap: bool,
    timeout: Duration,
) -> Result<ProxyTarget, TransportError> {
    if let Some(ip) = bootstrap_ips.iter().find_map(|s| s.parse::<IpAddr>().ok()) {
        return Ok(ProxyTarget::SocketAddr(SocketAddr::new(ip, port)));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ProxyTarget::SocketAddr(SocketAddr::new(ip, port)));
    }
    if remote_dns {
        return Ok(ProxyTarget::Domain {
            host: host.to_string(),
            port,
        });
    }
    if !allow_system_bootstrap {
        return Err(TransportError::InvalidConfig(
            "strict_dns_missing_bootstrap".to_string(),
        ));
    }
    let sa = resolve_host_port(host, port, true, false, timeout)
        .await
        .ok_or_else(TransportError::node_unavailable_stub)?;
    Ok(ProxyTarget::SocketAddr(sa))
}

fn find_preferred_addresses<'a>(
    profile: &'a ProfileConfig,
    node: &'a NodeConfig,
    qname: &str,
) -> Option<&'a [IpAddr]> {
    let key = normalize_domain(qname);
    if let NodeKind::LocalCompat(compat) = &node.kind {
        return compat.preferred_addresses.get(&key).map(Vec::as_slice);
    }
    if matches!(node.kind, NodeKind::Direct) {
        let mut compat_nodes: Vec<&NodeConfig> = profile
            .nodes
            .iter()
            .filter(|n| n.enabled && matches!(n.kind, NodeKind::LocalCompat(_)))
            .collect();
        compat_nodes.sort_by_key(|n| n.priority);
        for n in compat_nodes {
            if let NodeKind::LocalCompat(c) = &n.kind {
                if let Some(order) = c.preferred_addresses.get(&key) {
                    return Some(order.as_slice());
                }
            }
        }
    }
    None
}

fn prioritize_dns_response_with_profile(
    profile: &ProfileConfig,
    node: &NodeConfig,
    qname: &str,
    outcome: &mut DnsResolutionOutcome,
) {
    if let Ok(resp) = &mut outcome.result {
        if let Some(order) = find_preferred_addresses(profile, node, qname) {
            if bootfi_transport::order_verified_answers(resp, qname, order).is_none() {
                tracing::debug!("DNS response not eligible for address ordering");
            }
        }
    }
}

#[allow(dead_code)]
fn prioritize_dns_response(node: &NodeConfig, qname: &str, outcome: &mut DnsResolutionOutcome) {
    if let (NodeKind::LocalCompat(compat), Ok(resp)) = (&node.kind, &mut outcome.result) {
        if let Some(order) = compat.preferred_addresses.get(&normalize_domain(qname)) {
            if bootfi_transport::order_verified_answers(resp, qname, order).is_none() {
                tracing::debug!("DNS response not eligible for address ordering");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_dns_reply(
    query: &[u8],
    qname: &str,
    outcome: DnsResolutionOutcome,
    cache_key: DnsCacheKey,
    cache: &IsolatedDnsCache,
    domain_ip_cache: &DomainIpCache,
    status_slot: &Mutex<Option<DnsRuntimeStatus>>,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    policy_version: PolicyVersion,
    block_rebinding: bool,
    now_ms: u64,
) -> (Vec<u8>, bool) {
    let context_still_valid = live_epoch.load(Ordering::Acquire) == expected_epoch;
    match outcome.result {
        Ok(resp) => {
            if block_rebinding && has_dns_rebinding_answer(&resp, qname) {
                if context_still_valid {
                    *status_slot.lock() = Some(DnsRuntimeStatus {
                        transport: outcome.transport.to_string(),
                        provider_label: outcome.provider_label,
                        using_fallback: outcome.using_fallback,
                        fallback_reason: outcome.fallback_reason,
                        last_success_ms: None,
                        last_error_code: Some("dns_rebinding_blocked".to_string()),
                        policy_version,
                    });
                }
                return (build_dns_error_response(query, 5).unwrap_or_default(), true);
            }
            if context_still_valid {
                if dns_response_rcode(&resp) == Some(0) {
                    let raw_ttl = extract_dns_min_ttl(&resp).unwrap_or(60).min(300);
                    cache.insert(cache_key, resp.clone(), raw_ttl, now_ms);
                    domain_ip_cache.insert_answers(qname, &resp, now_ms);
                }
                *status_slot.lock() = Some(DnsRuntimeStatus {
                    transport: outcome.transport.to_string(),
                    provider_label: outcome.provider_label,
                    using_fallback: outcome.using_fallback,
                    fallback_reason: outcome.fallback_reason,
                    last_success_ms: Some(now_ms),
                    last_error_code: None,
                    policy_version,
                });
            }
            (resp, false)
        }
        Err(err) => {
            if context_still_valid {
                let err_code = match err {
                    TransportError::TlsCert(_) => "tls_cert_error".to_string(),
                    TransportError::InvalidConfig(ref m) if m.contains("bootstrap") => {
                        "strict_dns_missing_bootstrap".to_string()
                    }
                    TransportError::Timeout(_) => "dns_timeout".to_string(),
                    _ => format!("{:?}", err.failure_class()).to_ascii_lowercase(),
                };
                *status_slot.lock() = Some(DnsRuntimeStatus {
                    transport: outcome.transport.to_string(),
                    provider_label: outcome.provider_label,
                    using_fallback: outcome.using_fallback,
                    fallback_reason: outcome.fallback_reason,
                    last_success_ms: None,
                    last_error_code: Some(err_code),
                    policy_version,
                });
            }
            (build_dns_error_response(query, 2).unwrap_or_default(), true)
        }
    }
}

async fn collect_tls_client_hello_tail(
    initial: &mut Vec<u8>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    up_bytes: &mut u64,
    client_done: &mut bool,
) {
    if bootfi_transport::client_hello_incomplete(initial) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        while bootfi_transport::client_hello_incomplete(initial) {
            match tokio::time::timeout_at(deadline, to_upstream.recv()).await {
                Ok(Some(more)) if !more.is_empty() => {
                    *up_bytes = up_bytes.saturating_add(more.len() as u64);
                    initial.extend_from_slice(&more);
                }
                Ok(Some(_)) | Ok(None) => {
                    *client_done = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

async fn collect_whatsapp_noise_handshake_tail(
    initial: &mut Vec<u8>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    up_bytes: &mut u64,
    client_done: &mut bool,
) {
    if whatsapp_noise_handshake_incomplete(initial) && !*client_done {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
        while whatsapp_noise_handshake_incomplete(initial)
            && initial.len() < 16_384
            && !*client_done
        {
            match tokio::time::timeout_at(deadline, to_upstream.recv()).await {
                Ok(Some(more)) if !more.is_empty() => {
                    *up_bytes = up_bytes.saturating_add(more.len() as u64);
                    initial.extend_from_slice(&more);
                }
                Ok(Some(_)) | Ok(None) => {
                    *client_done = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_tcp_with_fallbacks(
    dst_sa: SocketAddr,
    attempt_timeout: Duration,
    protector: &SharedProtector,
    tcp_mss: Option<u16>,
    tcp_window_clamp: Option<u32>,
    is_tg_dc: bool,
    sni_host: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    ngen: NetworkGeneration,
) -> Result<tokio::net::TcpStream, bootfi_transport::TransportError> {
    connect_tcp_with_fallbacks_inner(
        dst_sa,
        attempt_timeout,
        protector,
        tcp_mss,
        tcp_window_clamp,
        is_tg_dc,
        sni_host,
        gfe_cache,
        ngen,
        443,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_tcp_with_fallbacks_inner(
    dst_sa: SocketAddr,
    attempt_timeout: Duration,
    protector: &SharedProtector,
    tcp_mss: Option<u16>,
    tcp_window_clamp: Option<u32>,
    is_tg_dc: bool,
    sni_host: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    ngen: NetworkGeneration,
    gfe_trigger_port: u16,
) -> Result<tokio::net::TcpStream, bootfi_transport::TransportError> {
    let gfe_eligible =
        dst_sa.port() == gfe_trigger_port && sni_host.is_some_and(is_google_gfe_eligible_host);
    let wa_eligible = !gfe_eligible
        && dst_sa.port() == gfe_trigger_port
        && sni_host.is_some_and(is_whatsapp_mmx_eligible_host);
    let cf_eligible = !gfe_eligible
        && !wa_eligible
        && !is_private_or_lan_ip(dst_sa.ip())
        && dst_sa.port() == gfe_trigger_port
        && sni_host.is_some_and(is_cloudflare_discord_eligible_host);
    let wa_chat_eligible = !gfe_eligible
        && !wa_eligible
        && !cf_eligible
        && !is_private_or_lan_ip(dst_sa.ip())
        && (dst_sa.port() == 443 || dst_sa.port() == 5222)
        && sni_host.is_some_and(is_whatsapp_chat_host);
    if gfe_eligible {
        if let Some(cached_ip) = gfe_cache.gfe.cached_ip(ngen, dst_sa.ip()) {
            let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
            if allow_v6 || cached_ip.is_ipv4() {
                let cached_timeout = attempt_timeout.min(Duration::from_millis(1500));
                match connect_tcp_protected_with_opts(
                    SocketAddr::new(cached_ip, gfe_trigger_port),
                    cached_timeout,
                    protector.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await
                {
                    Ok(s) => return Ok(s),
                    Err(_) => gfe_cache.gfe.invalidate_gfe_ip(ngen, cached_ip),
                }
            }
        }
    } else if wa_eligible {
        if let Some(cached_ip) = gfe_cache.wa.cached_ip(ngen, dst_sa.ip()) {
            let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
            if allow_v6 || cached_ip.is_ipv4() {
                let cached_timeout = attempt_timeout.min(Duration::from_millis(1500));
                match connect_tcp_protected_with_opts(
                    SocketAddr::new(cached_ip, gfe_trigger_port),
                    cached_timeout,
                    protector.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await
                {
                    Ok(s) => return Ok(s),
                    Err(_) => gfe_cache.wa.invalidate_vip_ip(ngen, cached_ip),
                }
            }
        }
    } else if cf_eligible {
        let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
        for edge in gfe_cache
            .cf
            .cached_for_blocked_filtered(Some(dst_sa.ip()), &CLOUDFLARE_ALT_HTTPS_PORTS, allow_v6)
            .into_iter()
            .take(2)
        {
            let cached_timeout = attempt_timeout.min(Duration::from_millis(1400));
            match connect_tcp_protected_with_opts(
                edge,
                cached_timeout,
                protector.as_ref(),
                true,
                tcp_mss,
                tcp_window_clamp,
            )
            .await
            {
                Ok(s) => return Ok(s),
                Err(_) => gfe_cache.cf.invalidate(edge),
            }
        }
    }

    let first_timeout = if gfe_eligible || wa_eligible || cf_eligible || wa_chat_eligible {
        attempt_timeout.min(Duration::from_millis(1200))
    } else {
        attempt_timeout
    };
    match connect_tcp_protected_with_opts(
        dst_sa,
        first_timeout,
        protector.as_ref(),
        true,
        tcp_mss,
        tcp_window_clamp,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(first_err) => {
            if gfe_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                if let Ok((stream, _gfe_ip)) = gfe_cache
                    .gfe
                    .resolve_and_connect_with_family(
                        ngen,
                        dst_sa.ip(),
                        gfe_trigger_port,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1800)),
                        Arc::clone(protector),
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                {
                    return Ok(stream);
                }
            } else if wa_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                if let Ok((stream, _wa_ip)) = gfe_cache
                    .wa
                    .resolve_and_connect_with_family(
                        ngen,
                        dst_sa.ip(),
                        gfe_trigger_port,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1800)),
                        Arc::clone(protector),
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                {
                    return Ok(stream);
                }
            } else if cf_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                let edges = gfe_cache
                    .cf
                    .get_or_discover_filtered(
                        Some(dst_sa.ip()),
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1600)),
                        Arc::clone(protector),
                    )
                    .await;
                let cf_timeout = attempt_timeout.min(Duration::from_millis(1600));
                for edge in edges.into_iter().take(3) {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        edge,
                        cf_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        gfe_cache.cf.record_success(Some(dst_sa.ip()), edge);
                        return Ok(s);
                    }
                    gfe_cache.cf.invalidate(edge);
                }
            } else if wa_chat_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                let alt_timeout = attempt_timeout.min(Duration::from_millis(1600));
                for alt_sa in
                    whatsapp_chat_fallback_addrs_with_family(dst_sa.ip(), dst_sa.port(), allow_v6)
                        .into_iter()
                        .take(4)
                {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        alt_sa,
                        alt_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        return Ok(s);
                    }
                }
            }
            if is_tg_dc {
                let dc_id = telegram_ip_to_dc(dst_sa.ip())
                    .map(|(dc, _)| dc)
                    .unwrap_or(2);
                let alt_timeout = attempt_timeout.min(Duration::from_millis(1800));
                for alt_sa in telegram_dc_mtproto_fallback_addrs(dc_id, dst_sa)
                    .into_iter()
                    .take(4)
                {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        alt_sa,
                        alt_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        return Ok(s);
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn should_bypass_desync_for_whatsapp_chat(
    initial: &[u8],
    is_tls_hello: bool,
    is_plain_http: bool,
    effective_host: Option<&str>,
    dst_port: u16,
    svc_cat: Option<&str>,
) -> bool {
    bootfi_transport::is_whatsapp_noise_handshake(initial)
        || (!is_tls_hello && !is_plain_http && effective_host.is_some_and(is_whatsapp_chat_host))
        || (!is_tls_hello
            && !is_plain_http
            && (dst_port == 443 || dst_port == 5222)
            && svc_cat.is_some_and(|c| c.starts_with("whatsapp")))
}

fn classify_flow_service(
    sni: Option<&str>,
    dst_ip: IpAddr,
    app_pkg: Option<&str>,
    domain_rule_id: Option<&str>,
) -> Option<&'static str> {
    if let Some(rule_id) = domain_rule_id {
        match rule_id {
            "youtube" => return Some("youtube"),
            "telegram" => return Some("telegram"),
            "discord" => return Some("discord"),
            "whatsapp" => return Some("whatsapp"),
            _ => {}
        }
    }
    if is_telegram_dc_ip(dst_ip) {
        return Some("telegram");
    }
    if let Some(host) = sni {
        if let cat @ ("youtube" | "telegram" | "discord" | "whatsapp") = classify_sni_category(host)
        {
            return Some(cat);
        }
    }
    if let Some(pkg) = app_pkg {
        let p = pkg.trim().to_ascii_lowercase();
        if p.starts_with("com.google.android.youtube")
            || (p.contains("revanced") && p.contains("youtube"))
        {
            return Some("youtube");
        }
        if p.starts_with("org.telegram")
            || p.starts_with("org.thunderdog.challegram")
            || p.starts_with("tw.nekomimi.nekogram")
            || p.starts_with("xyz.nextalone.nagram")
        {
            return Some("telegram");
        }
        if p.starts_with("com.discord") {
            return Some("discord");
        }
        if p.starts_with("com.whatsapp") {
            return Some("whatsapp");
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn should_emit_service_health_event(
    previous_consecutive: u32,
    current: &ServiceRuntimeHealth,
    midstream_stall: bool,
    used_fallback: bool,
    down_bytes: u64,
    failure_present: bool,
    last_emit_ms: Option<u64>,
    now_ms: u64,
) -> bool {
    if previous_consecutive >= 2 && current.consecutive_failures == 0 {
        return true;
    }
    let throttle_ok = last_emit_ms.is_none_or(|prev| now_ms.saturating_sub(prev) >= 5_000);
    if !throttle_ok {
        return false;
    }
    current.consecutive_failures >= 2
        || midstream_stall
        || (used_fallback && !failure_present && down_bytes > 0)
}

#[allow(clippy::too_many_arguments)]
fn apply_service_health_update(
    map: &mut BTreeMap<String, ServiceRuntimeHealth>,
    service_category: &'static str,
    strategy_name: Option<String>,
    failed_explicit_strategy: Option<String>,
    down_bytes: u64,
    midstream_stall: bool,
    used_fallback: bool,
    failure: Option<FailureClass>,
) {
    if matches!(
        failure,
        Some(FailureClass::ClientCancelled | FailureClass::PolicyDenied)
    ) {
        return;
    }
    let entry = map.entry(service_category.to_string()).or_default();
    if used_fallback {
        entry.fallback_count = entry.fallback_count.saturating_add(1);
        if let Some(ref fs) = failed_explicit_strategy {
            entry.last_failed_strategy = Some(fs.clone());
        }
    }
    if failure.is_some() || midstream_stall {
        entry.failure_count = entry.failure_count.saturating_add(1);
        if midstream_stall {
            entry.stall_count = entry.stall_count.saturating_add(1);
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if let Some(sn) = failed_explicit_strategy.or(strategy_name) {
            entry.last_failed_strategy = Some(sn);
        }
    } else if down_bytes > 0 && used_fallback {
        entry.fallback_success_count = entry.fallback_success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.active_strategy = strategy_name;
    } else if down_bytes > 0 {
        entry.success_count = entry.success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        if let Some(sn) = strategy_name {
            entry.active_strategy = Some(sn);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn emit_service_health_update(
    epoch: (NetworkGeneration, PolicyVersion),
    tel_tx: &mpsc::Sender<TelemetryMsg>,
    service_category: Option<&'static str>,
    strategy_name: Option<String>,
    failed_explicit_strategy: Option<String>,
    down_bytes: u64,
    midstream_stall: bool,
    used_fallback: bool,
    failure: Option<FailureClass>,
) {
    if let Some(cat) = service_category {
        let _ = tel_tx
            .send(TelemetryMsg::ServiceHealthUpdate {
                epoch,
                service_category: cat,
                strategy_name,
                failed_explicit_strategy,
                down_bytes,
                midstream_stall,
                used_fallback,
                failure,
            })
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_local_compat_tcp_flow(
    node: NodeConfig,
    compat: LocalCompatProfile,
    eff_family: IpFamily,
    dst_sa: SocketAddr,
    app_pkg: Option<String>,
    resolved_domain: Option<String>,
    profile: Option<Arc<ProfileConfig>>,
    quality: QualityProfile,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    protector: SharedProtector,
    desync_cache: Arc<DesyncStrategyCache>,
    tg_ws_cache: Arc<TelegramWsFailCache>,
    gfe_cache: Arc<RuntimeVipFailover>,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
    tel_tx: mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
) {
    let attempt_timeout = timeout.min(Duration::from_secs(4));
    let started = Instant::now();
    let mut pre_up_bytes = 0u64;
    let mut client_done = false;

    let first_chunk = tokio::select! {
        _ = from_upstream_tx.closed() => {
            let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
                node_id: node.id,
                session_id: sid,
                net_gen: ngen,
                policy_ver: pver,
                proto: TransportProto::Tcp,
                family: eff_family,
                quality,
                rtt_ms: None,
                jitter_ms: None,
                up_bytes: 0,
                down_bytes: 0,
                is_one_way: false,
                failure: Some(FailureClass::ClientCancelled),
            }).await;
            return;
        }
        res = tokio::time::timeout(Duration::from_millis(300), to_upstream_rx.recv()) => res,
    };

    let mut initial = match first_chunk {
        Ok(Some(data)) if !data.is_empty() => {
            pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
            data
        }
        Ok(Some(_)) | Ok(None) => {
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: node.id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: eff_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: 0,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: Some(FailureClass::ClientCancelled),
                })
                .await;
            return;
        }
        Err(_) => {
            // Server-speaks-first protocol (300ms without client bytes): connect normally.
            match connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true).await {
                Ok(mut s) => {
                    let rtt = started.elapsed().as_millis() as u32;
                    let (up_b, down_b, failure, _) = pump_tcp_stream_inner(
                        &mut s,
                        &mut to_upstream_rx,
                        &from_upstream_tx,
                        &wake,
                        Some(&compat),
                        true,
                        0,
                        0,
                        None,
                        false,
                        TCP_CHAT_IDLE_TIMEOUT,
                    )
                    .await;
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: Some(rtt),
                            jitter_ms: None,
                            up_bytes: up_b,
                            down_bytes: down_b,
                            is_one_way: false,
                            failure,
                        })
                        .await;
                }
                Err(e) => {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: 0,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(e.failure_class()),
                        })
                        .await;
                }
            }
            return;
        }
    };

    collect_tls_client_hello_tail(
        &mut initial,
        &mut to_upstream_rx,
        &mut pre_up_bytes,
        &mut client_done,
    )
    .await;
    collect_whatsapp_noise_handshake_tail(
        &mut initial,
        &mut to_upstream_rx,
        &mut pre_up_bytes,
        &mut client_done,
    )
    .await;

    let sni_or_domain = extract_tls_sni_host(&initial).or_else(|| resolved_domain.clone());
    let prefer_direct = profile.as_deref().is_some_and(|p| {
        compute_base_direct_ok(
            p,
            app_pkg.as_deref(),
            sni_or_domain.as_deref(),
            &compat.sni_strategy_map,
        )
    });
    continue_local_compat_tcp_with_initial(
        node,
        compat,
        eff_family,
        dst_sa,
        app_pkg,
        None,
        resolved_domain,
        prefer_direct,
        quality,
        attempt_timeout,
        started,
        pre_up_bytes,
        client_done,
        initial,
        extra_roots,
        protector,
        desync_cache,
        tg_ws_cache,
        gfe_cache,
        to_upstream_rx,
        from_upstream_tx,
        wake,
        tel_tx,
        sid,
        ngen,
        pver,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn continue_local_compat_tcp_with_initial(
    node: NodeConfig,
    compat: LocalCompatProfile,
    eff_family: IpFamily,
    dst_sa: SocketAddr,
    app_pkg: Option<String>,
    domain_rule_id: Option<String>,
    resolved_domain: Option<String>,
    prefer_direct: bool,
    quality: QualityProfile,
    attempt_timeout: Duration,
    started: Instant,
    mut pre_up_bytes: u64,
    mut client_done: bool,
    mut initial: Vec<u8>,
    extra_roots: &[Vec<u8>],
    protector: SharedProtector,
    desync_cache: Arc<DesyncStrategyCache>,
    tg_ws_cache: Arc<TelegramWsFailCache>,
    gfe_cache: Arc<RuntimeVipFailover>,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
    tel_tx: mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
) {
    // Telegram MTProto-over-WebSocket bridge (wss://kws{dc}.web.telegram.org/apiws)
    if compat.telegram_ws_bridge && is_telegram_dc_ip(dst_sa.ip()) {
        if initial.len() < 64 && !client_done {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            while initial.len() < 64 {
                match tokio::time::timeout_at(deadline, to_upstream_rx.recv()).await {
                    Ok(Some(more)) if !more.is_empty() => {
                        pre_up_bytes = pre_up_bytes.saturating_add(more.len() as u64);
                        initial.extend_from_slice(&more);
                    }
                    Ok(Some(_)) | Ok(None) => {
                        client_done = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if let Some(mut mtproto) = parse_and_patch_mtproto_init(&initial, dst_sa.ip()) {
            if !tg_ws_cache.is_cooling_down(ngen, mtproto.dc_id, mtproto.is_media) {
                let tls_profile = TlsClientProfile {
                    classical_curves_only: false,
                    extra_roots_pem: extra_roots.to_vec(),
                    alpn_http11: true,
                    alpn_h2: false,
                };
                let skip_direct = tg_ws_cache.is_direct_blocked(ngen);
                let preferred = tg_ws_cache.preferred_winner(ngen, mtproto.dc_id, mtproto.is_media);
                if let Ok((mut ws, winner, direct_tcp_blocked)) =
                    TelegramWsStream::connect_with_winner(
                        dst_sa.ip(),
                        mtproto.dc_id,
                        mtproto.is_media,
                        &compat,
                        &tls_profile,
                        attempt_timeout,
                        protector.as_ref(),
                        true,
                        skip_direct,
                        preferred,
                    )
                    .await
                {
                    if direct_tcp_blocked {
                        tg_ws_cache.mark_direct_blocked(ngen, Duration::from_secs(120));
                    }
                    let winner_cf_domain = match &winner {
                        WsRouteWinner::CfProxy { domain, .. } => Some(domain.clone()),
                        _ => None,
                    };
                    let winner_label = match &winner {
                        WsRouteWinner::CfProxy { port, .. } => format!("cf_ws{port}"),
                        WsRouteWinner::CustomRelay { .. } => "ws_relay".to_string(),
                        WsRouteWinner::Direct { .. } => "ws_direct".to_string(),
                    };
                    tg_ws_cache.record_success(ngen, mtproto.dc_id, mtproto.is_media);
                    tg_ws_cache.record_winner(ngen, mtproto.dc_id, mtproto.is_media, winner);
                    let mut init_ok = ws.send_binary(&mtproto.patched_init[..64]).await.is_ok();
                    if init_ok && mtproto.patched_init.len() > 64 {
                        let tail = &mtproto.patched_init[64..];
                        let tail_parts = match mtproto.splitter.as_mut() {
                            Some(sp) => sp.split_chunk(tail),
                            None => vec![tail.to_vec()],
                        };
                        for part in tail_parts {
                            if ws.send_binary(&part).await.is_err() {
                                init_ok = false;
                                break;
                            }
                        }
                    }
                    if init_ok {
                        let rtt = started.elapsed().as_millis() as u32;
                        let (ws_up, ws_down, ws_fail) = pump_telegram_ws_stream(
                            &mut ws,
                            mtproto.splitter,
                            &mut to_upstream_rx,
                            &from_upstream_tx,
                            &wake,
                            pre_up_bytes,
                        )
                        .await;
                        if ws_down == 0
                            || matches!(
                                ws_fail,
                                Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                            )
                        {
                            tg_ws_cache.clear_winner(ngen, mtproto.dc_id, mtproto.is_media);
                            if let Some(ref cf_dom) = winner_cf_domain {
                                global_cf_proxy_pool().record_failure(
                                    mtproto.dc_id,
                                    cf_dom,
                                    CfFailureKind::Timeout,
                                );
                            }
                        }
                        emit_service_health_update(
                            (ngen, pver),
                            &tel_tx,
                            Some(bootfi_transport::service_role::telegram_role(
                                mtproto.dc_id,
                                mtproto.is_media,
                            )),
                            Some(winner_label),
                            None,
                            ws_down,
                            ws_down == 0 && ws_fail.is_some(),
                            false,
                            ws_fail,
                        )
                        .await;
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: Some(rtt),
                                jitter_ms: None,
                                up_bytes: ws_up,
                                down_bytes: ws_down,
                                is_one_way: false,
                                failure: ws_fail,
                            })
                            .await;
                        return;
                    }
                    if let Some(ref cf_dom) = winner_cf_domain {
                        global_cf_proxy_pool().record_failure(
                            mtproto.dc_id,
                            cf_dom,
                            CfFailureKind::WebSocket,
                        );
                    }
                    emit_service_health_update(
                        (ngen, pver),
                        &tel_tx,
                        Some(bootfi_transport::service_role::telegram_role(
                            mtproto.dc_id,
                            mtproto.is_media,
                        )),
                        Some(winner_label),
                        None,
                        0,
                        false,
                        false,
                        Some(FailureClass::Network),
                    )
                    .await;
                } else {
                    emit_service_health_update(
                        (ngen, pver),
                        &tel_tx,
                        Some(bootfi_transport::service_role::telegram_role(
                            mtproto.dc_id,
                            mtproto.is_media,
                        )),
                        compat
                            .sni_strategy_map
                            .get("telegram")
                            .map(|m| strategy_name(resolve_strategy(*m, None)).to_string()),
                        None,
                        0,
                        false,
                        false,
                        Some(FailureClass::NodeUnavailable),
                    )
                    .await;
                }
                tg_ws_cache.clear_winner(ngen, mtproto.dc_id, mtproto.is_media);
                tg_ws_cache.record_failure(ngen, mtproto.dc_id, mtproto.is_media);
            }
        }
    }

    let sni_host = extract_tls_sni_host(&initial);
    let http_host = extract_http_host_header(&initial);
    let is_plain_http = http_host.is_some();
    let effective_host = sni_host.clone().or(resolved_domain);
    let is_tls_hello = tls_client_hello_expected_len(&initial).is_some();
    let is_connectivity_probe = is_connectivity_204_http_request(&initial)
        || effective_host
            .as_deref()
            .is_some_and(is_os_connectivity_check_host)
        || http_host
            .as_deref()
            .is_some_and(is_os_connectivity_check_host);
    if is_connectivity_probe && !is_tls_hello {
        match connect_tcp_protected_with_opts(
            dst_sa,
            attempt_timeout,
            protector.as_ref(),
            true,
            None,
            None,
        )
        .await
        {
            Ok(mut s) => {
                if s.write_all(&initial).await.is_err() || s.flush().await.is_err() {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: pre_up_bytes,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::Network),
                        })
                        .await;
                    return;
                }
                if client_done {
                    let _ = s.shutdown().await;
                }
                let rtt = started.elapsed().as_millis() as u32;
                let (total_up, total_down, failure, _) = pump_tcp_stream_inner(
                    &mut s,
                    &mut to_upstream_rx,
                    &from_upstream_tx,
                    &wake,
                    None,
                    false,
                    pre_up_bytes,
                    0,
                    None,
                    false,
                    TCP_READ_IDLE_TIMEOUT,
                )
                .await;
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: Some(rtt),
                        jitter_ms: None,
                        up_bytes: total_up,
                        down_bytes: total_down,
                        is_one_way: false,
                        failure,
                    })
                    .await;
            }
            Err(e) => {
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(e.failure_class()),
                    })
                    .await;
            }
        }
        return;
    }
    let prefer_direct = prefer_direct || (is_connectivity_probe && is_tls_hello);
    let is_tg_dc = is_telegram_dc_ip(dst_sa.ip());
    let svc_cat = classify_flow_service(
        effective_host.as_deref(),
        dst_sa.ip(),
        app_pkg.as_deref(),
        domain_rule_id.as_deref(),
    );
    let svc_cat = svc_cat.map(|category| {
        bootfi_transport::service_role::service_role(
            category,
            effective_host.as_deref().unwrap_or_default(),
            Some(dst_sa.ip()),
        )
    });
    let sni_group = effective_host
        .as_deref()
        .map(classify_sni_category)
        .or_else(|| is_tg_dc.then_some("telegram"));

    // WhatsApp Noise_XX / ED chat connections are strict binary framing: pass through unmodified
    // with no OOB/TTL/split/MSS clamping, no 12s midstream-stall kill, and 300s mobile idle timeout.
    // Guard host-based matching with `!is_tls_hello && !is_plain_http` so TLS/HTTP still work properly.
    let is_wa_noise_chat = should_bypass_desync_for_whatsapp_chat(
        &initial,
        is_tls_hello,
        is_plain_http,
        effective_host.as_deref(),
        dst_sa.port(),
        svc_cat,
    );
    if is_wa_noise_chat {
        let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
        let mut wa_addrs = Vec::with_capacity(5);
        wa_addrs.push(dst_sa);
        for fb in bootfi_transport::whatsapp_chat_fallback_addrs_with_family(
            dst_sa.ip(),
            dst_sa.port(),
            allow_v6,
        )
        .into_iter()
        .take(4)
        {
            if !wa_addrs.contains(&fb) {
                wa_addrs.push(fb);
            }
        }
        let mut connected_ok: Option<(TcpStream, Vec<u8>)> = None;
        let mut last_wa_fail = FailureClass::Network;
        let mut replay_buf = initial.clone();
        let mut can_replay_handshake = true;
        let total_wa_addrs = wa_addrs.len();
        for (idx, addr) in wa_addrs.into_iter().enumerate() {
            let try_timeout = if idx == 0 {
                attempt_timeout.min(Duration::from_millis(2200))
            } else {
                attempt_timeout.min(Duration::from_millis(1600))
            };
            let mut s = match connect_tcp_protected_with_opts(
                addr,
                try_timeout,
                protector.as_ref(),
                true,
                None,
                None,
            )
            .await
            {
                Ok(stream) => stream,
                Err(e) => {
                    last_wa_fail = e.failure_class();
                    continue;
                }
            };
            if s.write_all(&replay_buf).await.is_err() || s.flush().await.is_err() {
                last_wa_fail = FailureClass::Network;
                let retryable = can_replay_handshake
                    && whatsapp_noise_handshake_expected_len(&replay_buf)
                        .is_some_and(|exp| replay_buf.len() == exp);
                if retryable && idx + 1 < total_wa_addrs {
                    continue;
                }
                break;
            }
            if client_done {
                let _ = s.shutdown().await;
                connected_ok = Some((s, Vec::new()));
                break;
            }
            let mut first_rx = vec![0u8; 4096];
            let hard_deadline = tokio::time::Instant::now() + Duration::from_millis(4500);
            let mut response_deadline =
                (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard_deadline);
            let mut retry_next_addr = false;
            let mut fatal_no_retry = false;
            loop {
                tokio::select! {
                    _ = from_upstream_tx.closed() => {
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: None,
                                jitter_ms: None,
                                up_bytes: pre_up_bytes,
                                down_bytes: 0,
                                is_one_way: false,
                                failure: Some(FailureClass::ClientCancelled),
                            })
                            .await;
                        return;
                    }
                    chunk = to_upstream_rx.recv(), if !client_done => {
                        match chunk {
                            Some(data) if data.is_empty() => {
                                client_done = true;
                                let _ = s.shutdown().await;
                            }
                            Some(data) => {
                                pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
                                if can_replay_handshake
                                    && replay_buf.len().saturating_add(data.len()) <= 16_384
                                {
                                    replay_buf.extend_from_slice(&data);
                                } else {
                                    can_replay_handshake = false;
                                }
                                if s.write_all(&data).await.is_err() || s.flush().await.is_err() {
                                    last_wa_fail = FailureClass::Network;
                                    let retryable = can_replay_handshake
                                        && whatsapp_noise_handshake_expected_len(&replay_buf)
                                            .is_some_and(|exp| replay_buf.len() == exp);
                                    if retryable && idx + 1 < total_wa_addrs {
                                        retry_next_addr = true;
                                    } else {
                                        fatal_no_retry = true;
                                    }
                                    break;
                                }
                                response_deadline = (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard_deadline);
                            }
                            None => {
                                client_done = true;
                                let _ = s.shutdown().await;
                            }
                        }
                    }
                    res = s.read(&mut first_rx) => {
                        match res {
                            Ok(n) if n > 0 => {
                                connected_ok = Some((s, first_rx[..n].to_vec()));
                                break;
                            }
                            Ok(_) | Err(_) => {
                                last_wa_fail = FailureClass::Network;
                                let retryable = can_replay_handshake
                                    && whatsapp_noise_handshake_expected_len(&replay_buf)
                                        .is_some_and(|exp| replay_buf.len() == exp);
                                if retryable && idx + 1 < total_wa_addrs {
                                    retry_next_addr = true;
                                } else {
                                    fatal_no_retry = true;
                                }
                                break;
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(response_deadline) => {
                        let retryable = can_replay_handshake
                            && whatsapp_noise_handshake_expected_len(&replay_buf)
                                .is_some_and(|exp| replay_buf.len() == exp);
                        if retryable && idx + 1 < total_wa_addrs {
                            last_wa_fail = FailureClass::BlackholeZeroDownstream;
                            retry_next_addr = true;
                        } else if !retryable {
                            // Server hasn't spoken yet and we do not have a complete retryable ClientHello;
                            // hand the live socket straight to pump_tcp_stream_inner instead of killing it.
                            connected_ok = Some((s, Vec::new()));
                        } else {
                            last_wa_fail = FailureClass::BlackholeZeroDownstream;
                            fatal_no_retry = true;
                        }
                        break;
                    }
                }
            }
            if connected_ok.is_some() || fatal_no_retry {
                break;
            }
            if retry_next_addr {
                continue;
            }
        }
        if let Some((mut s, first_bytes)) = connected_ok {
            let initial_down = first_bytes.len() as u64;
            if !first_bytes.is_empty() {
                if from_upstream_tx.send(first_bytes).await.is_err() {
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: pre_up_bytes,
                            down_bytes: initial_down,
                            is_one_way: false,
                            failure: Some(FailureClass::ClientCancelled),
                        })
                        .await;
                    return;
                }
                wake.notify_one();
            }
            let rtt = started.elapsed().as_millis() as u32;
            let (total_up, total_down, failure, _) = pump_tcp_stream_inner(
                &mut s,
                &mut to_upstream_rx,
                &from_upstream_tx,
                &wake,
                None,
                false,
                pre_up_bytes,
                initial_down,
                None,
                false,
                TCP_CHAT_IDLE_TIMEOUT,
            )
            .await;
            let eff_failure = failure.or_else(|| {
                (total_down == 0 && !client_done).then_some(FailureClass::BlackholeZeroDownstream)
            });
            emit_service_health_update(
                (ngen, pver),
                &tel_tx,
                svc_cat,
                Some("direct".to_string()),
                None,
                total_down,
                false,
                false,
                eff_failure,
            )
            .await;
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: node.id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: eff_family,
                    quality,
                    rtt_ms: Some(rtt),
                    jitter_ms: None,
                    up_bytes: total_up,
                    down_bytes: total_down,
                    is_one_way: false,
                    failure: eff_failure,
                })
                .await;
        } else {
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            emit_service_health_update(
                (ngen, pver),
                &tel_tx,
                svc_cat,
                Some("direct".to_string()),
                None,
                0,
                false,
                false,
                Some(last_wa_fail),
            )
            .await;
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: node.id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: eff_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: pre_up_bytes,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: Some(last_wa_fail),
                })
                .await;
        }
        return;
    }

    let cache_key = effective_host.as_deref().or(svc_cat).or(sni_group);
    let inband_proto = if is_tls_hello {
        bootfi_model::IrProtocolContext::Tls
    } else if is_plain_http {
        bootfi_model::IrProtocolContext::Http
    } else {
        bootfi_model::IrProtocolContext::Any
    };
    let inband_host_buf = dst_sa.ip().to_string();
    let inband_host = effective_host
        .as_deref()
        .or(cache_key)
        .unwrap_or(inband_host_buf.as_str());
    let effective_mode =
        resolve_sni_override_mode(effective_host.as_deref(), &compat.sni_strategy_map)
            .or_else(|| {
                if is_tg_dc {
                    compat
                        .sni_strategy_map
                        .iter()
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                        .map(|(_, &m)| m)
                } else {
                    None
                }
            })
            .unwrap_or(compat.desync_mode);

    if prefer_direct || effective_mode == TcpDesyncMode::Auto {
        let allow_tls_rec = compat.tls_record_split && is_tls_hello;
        let start_idx =
            desync_cache.preferred_for_flow_filtered(ngen, dst_sa.ip(), cache_key, allow_tls_rec);
        let mut attempt_plan = build_auto_attempt_plan(start_idx, is_tls_hello, allow_tls_rec);
        if !allow_tls_rec {
            attempt_plan
                .retain(|(_, s)| !s.is_some_and(bootfi_transport::strategy_uses_tls_record_split));
        }
        let mut pinned_reserve = false;
        if let Some(reserve) = desync_cache.reserve_for_flow(ngen, dst_sa.ip(), cache_key) {
            if attempt_plan.len() > 2
                && Some(reserve) != attempt_plan[0].0
                && is_tls_hello
                && (allow_tls_rec
                    || !bootfi_transport::strategy_uses_tls_record_split(AUTO_CHAIN[reserve]))
            {
                attempt_plan.retain(|(idx, _)| *idx != Some(reserve));
                attempt_plan.insert(1, (Some(reserve), Some(AUTO_CHAIN[reserve])));
                pinned_reserve = true;
                if attempt_plan.len() > 9 {
                    attempt_plan.remove(8);
                }
            }
        }
        let sort_start = if pinned_reserve { 2 } else { 1 };
        if attempt_plan.len() > sort_start + 1 {
            let tail = &mut attempt_plan[sort_start..];
            tail.sort_by(|a, b| {
                let fa =
                    a.1.map(|s| desync_cache.family_failure_score(ngen, s))
                        .unwrap_or(u32::MAX);
                let fb =
                    b.1.map(|s| desync_cache.family_failure_score(ngen, s))
                        .unwrap_or(u32::MAX);
                fa.cmp(&fb).then_with(|| {
                    let ua =
                        a.1.map(|s| desync_cache.ucb1_family_score(ngen, s))
                            .unwrap_or(f64::NEG_INFINITY);
                    let ub =
                        b.1.map(|s| desync_cache.ucb1_family_score(ngen, s))
                            .unwrap_or(f64::NEG_INFINITY);
                    ub.total_cmp(&ua)
                })
            });
        }
        if prefer_direct {
            attempt_plan.retain(|(_, strategy)| strategy.is_some());
            attempt_plan.insert(0, (None, None));
        }
        promote_inband_strategy(
            &mut attempt_plan,
            &gfe_cache.inband,
            inband_host,
            inband_proto,
            SystemClock.now_ms(),
            prefer_direct,
            allow_tls_rec,
        );
        // Never repeat an application write or TLS early data on a second connection.
        if !bootfi_transport::standalone_client_hello(&initial) {
            attempt_plan.truncate(1);
        }
        let total_planned = attempt_plan.len();
        let mut last_failure = Some(FailureClass::NodeUnavailable);

        for (attempt, (strat_idx_opt, strat_opt)) in attempt_plan.into_iter().enumerate() {
            if attempt >= 1 {
                if let Some(host) = effective_host.as_deref() {
                    let pace_wait = desync_cache.pace_handshake(host, Instant::now());
                    if !pace_wait.is_zero() {
                        tokio::time::sleep(pace_wait).await;
                    }
                }
            }
            let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, &compat));
            let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);

            let mut s = match connect_tcp_with_fallbacks(
                dst_sa,
                attempt_timeout,
                &protector,
                mss,
                win_clamp,
                is_tg_dc,
                effective_host.as_deref(),
                &gfe_cache,
                ngen,
            )
            .await
            {
                Ok(stream) => stream,
                Err(e) => {
                    last_failure = Some(e.failure_class());
                    break;
                }
            };

            let write_res = match strat_opt {
                Some(strat) => {
                    write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(strat)).await
                }
                None => s.write_all(&initial).await,
            };
            if write_res.is_err() {
                let _ = gfe_cache.inband.record_failure(
                    inband_host,
                    crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                    crate::inband_orchestrator::InBandContext {
                        is_ipv6: eff_family == IpFamily::V6,
                        protocol: inband_proto,
                        ..Default::default()
                    },
                    SystemClock.now_ms(),
                );
                if let Some(strat_idx) = strat_idx_opt {
                    desync_cache.advance_for_flow_filtered(
                        ngen,
                        dst_sa.ip(),
                        cache_key,
                        strat_idx,
                        allow_tls_rec,
                    );
                }
                if let Some(strat) = strat_opt {
                    desync_cache.record_family_failure(ngen, strat);
                }
                last_failure = Some(FailureClass::Network);
                continue;
            }
            if client_done {
                let _ = s.shutdown().await;
            }

            if total_planned == 1 {
                let pending_clamp = win_clamp.map(|_| WIN_CLAMP_RESTORE_BYTES as u64);
                let rtt = started.elapsed().as_millis() as u32;
                let mut first_down_sample = Vec::new();
                let (total_up, total_down, failure, midstream_stall) =
                    pump_tcp_stream_inner_sampled(
                        &mut s,
                        &mut to_upstream_rx,
                        &from_upstream_tx,
                        &wake,
                        None,
                        false,
                        pre_up_bytes,
                        0,
                        pending_clamp,
                        is_tls_hello,
                        if is_tls_hello {
                            TCP_READ_IDLE_TIMEOUT
                        } else {
                            TCP_CHAT_IDLE_TIMEOUT
                        },
                        is_plain_http.then_some(&mut first_down_sample),
                    )
                    .await;
                let http_dpi_redir = is_plain_http
                    && crate::inband_orchestrator::is_dpi_http_redirect(
                        &first_down_sample,
                        effective_host.as_deref(),
                    );
                let inband_now_ms = SystemClock.now_ms();
                if http_dpi_redir {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HttpDpiRedirect,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            bytes_recv: total_down,
                            ..Default::default()
                        },
                        inband_now_ms,
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                } else if !midstream_stall && failure.is_none() && total_down > 0 {
                    if let Some(idx) = strat_idx_opt {
                        desync_cache.record_success_for_flow(ngen, dst_sa.ip(), cache_key, idx);
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_success(ngen, strat);
                    }
                    gfe_cache
                        .inband
                        .record_success_for(inband_host, inband_proto, inband_now_ms);
                } else if midstream_stall
                    || matches!(
                        failure,
                        Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                    )
                {
                    let sig = if midstream_stall {
                        crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                    } else if matches!(failure, Some(FailureClass::BlackholeZeroDownstream)) {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout
                    } else {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                    };
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        sig,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            bytes_recv: total_down,
                            ..Default::default()
                        },
                        inband_now_ms,
                    );
                    if midstream_stall
                        || matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                    {
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                    }
                }
                emit_service_health_update(
                    (ngen, pver),
                    &tel_tx,
                    svc_cat,
                    strat_opt.map(|st| strategy_name(st).to_string()),
                    None,
                    total_down,
                    midstream_stall,
                    false,
                    failure,
                )
                .await;
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: Some(rtt),
                        jitter_ms: None,
                        up_bytes: total_up,
                        down_bytes: total_down,
                        is_one_way: false,
                        failure,
                    })
                    .await;
                return;
            }

            let mut first_rx = vec![0u8; 16_384];
            let server_hello_timeout = if attempt >= 4 {
                Duration::from_millis(1000)
            } else {
                Duration::from_millis(1400)
            };
            let read_outcome = tokio::select! {
                _ = from_upstream_tx.closed() => {
                    let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(FailureClass::ClientCancelled),
                    }).await;
                    return;
                }
                res = tokio::time::timeout(server_hello_timeout, s.read(&mut first_rx)) => res,
            };

            match read_outcome {
                Ok(Ok(n)) if n > 0 => {
                    let pending_clamp = if win_clamp.is_some() {
                        if n >= WIN_CLAMP_RESTORE_BYTES {
                            restore_tcp_window_clamp(&s);
                            None
                        } else {
                            Some(WIN_CLAMP_RESTORE_BYTES as u64)
                        }
                    } else {
                        None
                    };
                    let is_tls_fatal = n >= 7 && first_rx[0] == 0x15 && first_rx[5] == 0x02;
                    let is_http_dpi_redir = !is_tls_hello
                        && crate::inband_orchestrator::is_dpi_http_redirect(
                            &first_rx[..n],
                            effective_host.as_deref(),
                        );
                    let inband_now_ms = SystemClock.now_ms();
                    if (is_tls_fatal || is_http_dpi_redir) && attempt + 1 < total_planned {
                        let sig = if is_http_dpi_redir {
                            crate::inband_orchestrator::InBandFailureSignal::HttpDpiRedirect
                        } else {
                            crate::inband_orchestrator::InBandFailureSignal::IncomingRst
                        };
                        let _ = gfe_cache.inband.record_failure(
                            inband_host,
                            sig,
                            crate::inband_orchestrator::InBandContext {
                                is_ipv6: eff_family == IpFamily::V6,
                                protocol: inband_proto,
                                ..Default::default()
                            },
                            inband_now_ms,
                        );
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                        last_failure = Some(FailureClass::Network);
                        continue;
                    }
                    let send_err = from_upstream_tx.send(first_rx[..n].to_vec()).await.is_err();
                    wake.notify_one();
                    if send_err {
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: None,
                                jitter_ms: None,
                                up_bytes: pre_up_bytes,
                                down_bytes: n as u64,
                                is_one_way: false,
                                failure: Some(FailureClass::ClientCancelled),
                            })
                            .await;
                        return;
                    }

                    let rtt = started.elapsed().as_millis() as u32;
                    let (total_up, total_down, failure, midstream_stall) = pump_tcp_stream_inner(
                        &mut s,
                        &mut to_upstream_rx,
                        &from_upstream_tx,
                        &wake,
                        None,
                        false,
                        pre_up_bytes,
                        n as u64,
                        pending_clamp,
                        is_tls_hello,
                        if is_tls_hello {
                            TCP_READ_IDLE_TIMEOUT
                        } else {
                            TCP_CHAT_IDLE_TIMEOUT
                        },
                    )
                    .await;
                    if !is_tls_fatal
                        && !midstream_stall
                        && failure.is_none()
                        && total_down > n as u64
                    {
                        if let Some(idx) = strat_idx_opt {
                            desync_cache.record_success_for_flow(ngen, dst_sa.ip(), cache_key, idx);
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_success(ngen, strat);
                        }
                        gfe_cache.inband.record_success_for(
                            inband_host,
                            inband_proto,
                            inband_now_ms,
                        );
                    }
                    if midstream_stall
                        || matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                    {
                        let sig = if midstream_stall {
                            crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                        } else {
                            crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                        };
                        let _ = gfe_cache.inband.record_failure(
                            inband_host,
                            sig,
                            crate::inband_orchestrator::InBandContext {
                                is_ipv6: eff_family == IpFamily::V6,
                                protocol: inband_proto,
                                bytes_recv: total_down,
                                ..Default::default()
                            },
                            inband_now_ms,
                        );
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                    }
                    emit_service_health_update(
                        (ngen, pver),
                        &tel_tx,
                        svc_cat,
                        strat_opt.map(|st| strategy_name(st).to_string()),
                        None,
                        total_down,
                        midstream_stall,
                        prefer_direct && attempt > 0,
                        failure,
                    )
                    .await;
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: Some(rtt),
                            jitter_ms: None,
                            up_bytes: total_up,
                            down_bytes: total_down,
                            is_one_way: false,
                            failure,
                        })
                        .await;
                    return;
                }
                Ok(Ok(_)) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::Network);
                }
                Ok(Err(e)) => {
                    let sig = if e.kind() == std::io::ErrorKind::ConnectionReset {
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst
                    } else {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                    };
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        sig,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::Network);
                }
                Err(_) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::BlackholeZeroDownstream);
                }
            }
        }

        let _ = from_upstream_tx.send(Vec::new()).await;
        wake.notify_one();
        emit_service_health_update(
            (ngen, pver),
            &tel_tx,
            svc_cat,
            None,
            None,
            0,
            false,
            false,
            last_failure,
        )
        .await;
        let _ = tel_tx
            .send(TelemetryMsg::FlowOutcome {
                node_id: node.id,
                session_id: sid,
                net_gen: ngen,
                policy_ver: pver,
                proto: TransportProto::Tcp,
                family: eff_family,
                quality,
                rtt_ms: None,
                jitter_ms: None,
                up_bytes: pre_up_bytes,
                down_bytes: 0,
                is_one_way: false,
                failure: last_failure,
            })
            .await;
        return;
    }

    // Explicit non-Auto LocalCompat mode (or per-SNI override): bounded TLS fallback if explicit mode fails.
    let explicit_strat = resolve_strategy(effective_mode, None);
    let explicit_strat_name = strategy_name(explicit_strat).to_string();
    if !is_tls_hello || !bootfi_transport::standalone_client_hello(&initial) {
        let explicit_mss = strategy_tcp_mss(explicit_strat, &compat);
        let explicit_win_clamp = strategy_tcp_window_clamp(explicit_strat);
        match connect_tcp_with_fallbacks(
            dst_sa,
            attempt_timeout,
            &protector,
            explicit_mss,
            explicit_win_clamp,
            is_tg_dc,
            effective_host.as_deref(),
            &gfe_cache,
            ngen,
        )
        .await
        {
            Ok(mut s) => {
                if write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(explicit_strat))
                    .await
                    .is_err()
                {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    emit_service_health_update(
                        (ngen, pver),
                        &tel_tx,
                        svc_cat,
                        Some(explicit_strat_name.clone()),
                        Some(explicit_strat_name),
                        0,
                        false,
                        false,
                        Some(FailureClass::Network),
                    )
                    .await;
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: pre_up_bytes,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::Network),
                        })
                        .await;
                    return;
                }
                if client_done {
                    let _ = s.shutdown().await;
                }
                let mut initial_down_bytes = 0u64;
                let mut pending_clamp = explicit_win_clamp.map(|_| WIN_CLAMP_RESTORE_BYTES as u64);
                if explicit_win_clamp.is_some() {
                    let mut first_rx = vec![0u8; 16_384];
                    match tokio::time::timeout(Duration::from_millis(2000), s.read(&mut first_rx))
                        .await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            if n >= WIN_CLAMP_RESTORE_BYTES {
                                restore_tcp_window_clamp(&s);
                                pending_clamp = None;
                            }
                            initial_down_bytes = n as u64;
                            if from_upstream_tx.send(first_rx[..n].to_vec()).await.is_err() {
                                let _ = tel_tx
                                    .send(TelemetryMsg::FlowOutcome {
                                        node_id: node.id,
                                        session_id: sid,
                                        net_gen: ngen,
                                        policy_ver: pver,
                                        proto: TransportProto::Tcp,
                                        family: eff_family,
                                        quality,
                                        rtt_ms: None,
                                        jitter_ms: None,
                                        up_bytes: pre_up_bytes,
                                        down_bytes: initial_down_bytes,
                                        is_one_way: false,
                                        failure: Some(FailureClass::ClientCancelled),
                                    })
                                    .await;
                                return;
                            }
                            wake.notify_one();
                        }
                        Ok(Ok(_)) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: None,
                                })
                                .await;
                            return;
                        }
                        Ok(Err(_)) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::Network),
                                })
                                .await;
                            return;
                        }
                        Err(_) => {}
                    }
                }
                let rtt = started.elapsed().as_millis() as u32;
                let (total_up, total_down, failure, midstream_stall) = pump_tcp_stream_inner(
                    &mut s,
                    &mut to_upstream_rx,
                    &from_upstream_tx,
                    &wake,
                    None,
                    false,
                    pre_up_bytes,
                    initial_down_bytes,
                    pending_clamp,
                    is_tls_hello,
                    if is_tls_hello {
                        TCP_READ_IDLE_TIMEOUT
                    } else {
                        TCP_CHAT_IDLE_TIMEOUT
                    },
                )
                .await;
                emit_service_health_update(
                    (ngen, pver),
                    &tel_tx,
                    svc_cat,
                    Some(explicit_strat_name.clone()),
                    if failure.is_some() || midstream_stall {
                        Some(explicit_strat_name)
                    } else {
                        None
                    },
                    total_down,
                    midstream_stall,
                    false,
                    failure,
                )
                .await;
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: Some(rtt),
                        jitter_ms: None,
                        up_bytes: total_up,
                        down_bytes: total_down,
                        is_one_way: false,
                        failure,
                    })
                    .await;
            }
            Err(e) => {
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let fc = e.failure_class();
                emit_service_health_update(
                    (ngen, pver),
                    &tel_tx,
                    svc_cat,
                    Some(explicit_strat_name.clone()),
                    Some(explicit_strat_name),
                    0,
                    false,
                    false,
                    Some(fc),
                )
                .await;
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(fc),
                    })
                    .await;
            }
        }
        return;
    }

    let flow_cache_key = format!(
        "{}|{}|{:?}",
        sni_host.as_deref().unwrap_or_default(),
        dst_sa.ip(),
        effective_mode
    );
    let cached_fb = desync_cache.explicit_fallback(ngen, &flow_cache_key);
    let mut initial_candidates: Vec<Option<DesyncStrategy>> = Vec::with_capacity(6);
    if let Some(fb_opt) = cached_fb {
        initial_candidates.push(fb_opt);
    }
    if !initial_candidates.contains(&Some(explicit_strat)) {
        initial_candidates.push(Some(explicit_strat));
    }

    let mut last_failure = Some(FailureClass::NodeUnavailable);
    let mut tried: Vec<Option<DesyncStrategy>> = Vec::with_capacity(6);
    let mut queue: std::collections::VecDeque<Option<DesyncStrategy>> =
        initial_candidates.into_iter().collect();
    let mut expanded_fallbacks = false;

    while let Some(cand) = queue.pop_front() {
        if !tried.is_empty() {
            if let Some(host) = effective_host.as_deref() {
                let pace_wait = desync_cache.pace_handshake(host, Instant::now());
                if !pace_wait.is_zero() {
                    tokio::time::sleep(pace_wait).await;
                }
            }
        }
        tried.push(cand);
        let mss = cand.and_then(|s| strategy_tcp_mss(s, &compat));
        let win_clamp = cand.and_then(strategy_tcp_window_clamp);
        let mut s = match connect_tcp_with_fallbacks(
            dst_sa,
            attempt_timeout,
            &protector,
            mss,
            win_clamp,
            is_tg_dc,
            effective_host.as_deref(),
            &gfe_cache,
            ngen,
        )
        .await
        {
            Ok(stream) => stream,
            Err(e) => {
                last_failure = Some(e.failure_class());
                break;
            }
        };

        let write_res = match cand {
            Some(strat) => {
                write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(strat)).await
            }
            None => s.write_all(&initial).await,
        };
        let mut saw_tls_fatal = false;
        if write_res.is_err() {
            let _ = gfe_cache.inband.record_failure(
                inband_host,
                crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                crate::inband_orchestrator::InBandContext {
                    is_ipv6: eff_family == IpFamily::V6,
                    protocol: inband_proto,
                    ..Default::default()
                },
                SystemClock.now_ms(),
            );
            last_failure = Some(FailureClass::Network);
        } else {
            if client_done {
                let _ = s.shutdown().await;
            }
            let mut first_rx = vec![0u8; 16_384];
            let read_outcome = tokio::select! {
                _ = from_upstream_tx.closed() => {
                    let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(FailureClass::ClientCancelled),
                    }).await;
                    return;
                }
                res = tokio::time::timeout(Duration::from_millis(1400), s.read(&mut first_rx)) => res,
            };
            match read_outcome {
                Ok(Ok(n)) if n > 0 => {
                    let is_tls_fatal = n >= 7 && first_rx[0] == 0x15 && first_rx[5] == 0x02;
                    if !is_tls_fatal {
                        let pending_clamp = if win_clamp.is_some() {
                            if n >= WIN_CLAMP_RESTORE_BYTES {
                                restore_tcp_window_clamp(&s);
                                None
                            } else {
                                Some(WIN_CLAMP_RESTORE_BYTES as u64)
                            }
                        } else {
                            None
                        };
                        if tried.len() > 1 || cached_fb.is_some() {
                            desync_cache.record_explicit_fallback(ngen, &flow_cache_key, cand);
                        }
                        let send_err = from_upstream_tx.send(first_rx[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: n as u64,
                                    is_one_way: false,
                                    failure: Some(FailureClass::ClientCancelled),
                                })
                                .await;
                            return;
                        }
                        let rtt = started.elapsed().as_millis() as u32;
                        let (total_up, total_down, failure, midstream_stall) =
                            pump_tcp_stream_inner(
                                &mut s,
                                &mut to_upstream_rx,
                                &from_upstream_tx,
                                &wake,
                                None,
                                false,
                                pre_up_bytes,
                                n as u64,
                                pending_clamp,
                                is_tls_hello,
                                if is_tls_hello {
                                    TCP_READ_IDLE_TIMEOUT
                                } else {
                                    TCP_CHAT_IDLE_TIMEOUT
                                },
                            )
                            .await;
                        if (midstream_stall || failure.is_some())
                            && (cached_fb.is_some() || cand != Some(explicit_strat))
                        {
                            desync_cache.clear_explicit_fallback(ngen, &flow_cache_key);
                        }
                        let inband_now_ms = SystemClock.now_ms();
                        if !midstream_stall && failure.is_none() && total_down > n as u64 {
                            gfe_cache.inband.record_success_for(
                                inband_host,
                                inband_proto,
                                inband_now_ms,
                            );
                        } else if midstream_stall
                            || matches!(
                                failure,
                                Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                            )
                        {
                            let sig = if midstream_stall {
                                crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                            } else if matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                            {
                                crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout
                            } else {
                                crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                            };
                            let _ = gfe_cache.inband.record_failure(
                                inband_host,
                                sig,
                                crate::inband_orchestrator::InBandContext {
                                    is_ipv6: eff_family == IpFamily::V6,
                                    protocol: inband_proto,
                                    bytes_recv: total_down,
                                    ..Default::default()
                                },
                                inband_now_ms,
                            );
                        }
                        let used_fallback = cand != Some(explicit_strat);
                        let cand_name = cand.map(|s| strategy_name(s).to_string());
                        let failed_explicit =
                            if used_fallback || failure.is_some() || midstream_stall {
                                Some(explicit_strat_name.clone())
                            } else {
                                None
                            };
                        emit_service_health_update(
                            (ngen, pver),
                            &tel_tx,
                            svc_cat,
                            cand_name,
                            failed_explicit,
                            total_down,
                            midstream_stall,
                            used_fallback,
                            failure,
                        )
                        .await;
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: Some(rtt),
                                jitter_ms: None,
                                up_bytes: total_up,
                                down_bytes: total_down,
                                is_one_way: false,
                                failure,
                            })
                            .await;
                        return;
                    }
                    saw_tls_fatal = true;
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    last_failure = Some(FailureClass::Network);
                }
                Ok(Ok(_)) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    last_failure = Some(FailureClass::Network);
                }
                Ok(Err(e)) => {
                    let sig = if e.kind() == std::io::ErrorKind::ConnectionReset {
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst
                    } else {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                    };
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        sig,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    last_failure = Some(FailureClass::Network);
                }
                Err(_) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    last_failure = Some(FailureClass::BlackholeZeroDownstream);
                }
            }
        }

        if !expanded_fallbacks {
            expanded_fallbacks = true;
            if let Some(active) = gfe_cache.inband.active_strategy_for(
                inband_host,
                inband_proto,
                SystemClock.now_ms(),
            ) {
                if let Some(strat) =
                    bootfi_transport::parse_desync_strategy_name(&active.legacy_name)
                {
                    if compat.tls_record_split
                        || !bootfi_transport::strategy_uses_tls_record_split(strat)
                    {
                        let cand_opt = Some(strat);
                        if !tried.contains(&cand_opt) && !queue.contains(&cand_opt) {
                            queue.push_back(cand_opt);
                        }
                    }
                }
            }
            let extras: [Option<DesyncStrategy>; 10] = if saw_tls_fatal {
                [
                    None,
                    Some(DesyncStrategy::Split1DisorderSni),
                    Some(DesyncStrategy::Disorder1TlsRecSni),
                    Some(DesyncStrategy::RawMultiSplitSni),
                    Some(DesyncStrategy::MssSplitSni),
                    Some(DesyncStrategy::MultiSplitSniTlsRec),
                    Some(DesyncStrategy::RawSplitSni),
                    Some(DesyncStrategy::Split1OobSni),
                    Some(DesyncStrategy::RawOobSni),
                    Some(DesyncStrategy::WinClampMssDisorder),
                ]
            } else {
                [
                    Some(DesyncStrategy::Split1DisorderSni),
                    Some(DesyncStrategy::Disorder1TlsRecSni),
                    Some(DesyncStrategy::RawMultiSplitSni),
                    Some(DesyncStrategy::MssSplitSni),
                    Some(DesyncStrategy::MultiSplitSniTlsRec),
                    Some(DesyncStrategy::RawSplitSni),
                    Some(DesyncStrategy::Split1OobSni),
                    Some(DesyncStrategy::RawOobSni),
                    Some(DesyncStrategy::WinClampMssDisorder),
                    None,
                ]
            };
            for extra in extras {
                if extra.is_some_and(|s| {
                    !compat.tls_record_split && bootfi_transport::strategy_uses_tls_record_split(s)
                }) {
                    continue;
                }
                if !tried.contains(&extra) && !queue.contains(&extra) {
                    queue.push_back(extra);
                }
            }
        }
    }

    desync_cache.clear_explicit_fallback(ngen, &flow_cache_key);
    let _ = from_upstream_tx.send(Vec::new()).await;
    wake.notify_one();
    emit_service_health_update(
        (ngen, pver),
        &tel_tx,
        svc_cat,
        Some(explicit_strat_name.clone()),
        Some(explicit_strat_name),
        0,
        false,
        tried.iter().any(|c| *c != Some(explicit_strat)),
        last_failure,
    )
    .await;
    let _ = tel_tx
        .send(TelemetryMsg::FlowOutcome {
            node_id: node.id,
            session_id: sid,
            net_gen: ngen,
            policy_ver: pver,
            proto: TransportProto::Tcp,
            family: eff_family,
            quality,
            rtt_ms: None,
            jitter_ms: None,
            up_bytes: pre_up_bytes,
            down_bytes: 0,
            is_one_way: false,
            failure: last_failure,
        })
        .await;
}

async fn pump_telegram_ws_stream(
    ws: &mut TelegramWsStream,
    mut splitter: Option<MtprotoAbridgedSplitter>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    initial_up: u64,
) -> (u64, u64, Option<FailureClass>) {
    let mut up_bytes = initial_up;
    let mut down_bytes = 0u64;
    let mut client_done = false;
    let mut last_activity_at = Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        let parts = match splitter.as_mut() {
                            Some(sp) => sp.split_chunk(&data),
                            None => vec![data],
                        };
                        for part in parts {
                            if ws.send_binary(&part).await.is_err() {
                                let _ = from_upstream.send(Vec::new()).await;
                                wake.notify_one();
                                return (up_bytes, down_bytes, Some(FailureClass::Network));
                            }
                        }
                    }
                    None => {
                        client_done = true;
                    }
                }
            }
            read_res = ws.recv_event() => {
                match read_res {
                    Ok(TelegramWsEvent::Binary(payload)) => {
                        down_bytes = down_bytes.saturating_add(payload.len() as u64);
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(payload).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled));
                        }
                    }
                    Ok(TelegramWsEvent::Ping(payload)) => {
                        last_activity_at = Instant::now();
                        if ws.send_pong(&payload).await.is_err() {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            return (up_bytes, down_bytes, Some(FailureClass::Network));
                        }
                    }
                    Ok(TelegramWsEvent::Close(payload)) => {
                        let _ = ws.send_close(&payload).await;
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let fail = if down_bytes == 0 {
                            Some(FailureClass::BlackholeZeroDownstream)
                        } else {
                            None
                        };
                        return (up_bytes, down_bytes, fail);
                    }
                    Ok(TelegramWsEvent::Eof) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let fail = if down_bytes == 0 {
                            Some(FailureClass::BlackholeZeroDownstream)
                        } else {
                            None
                        };
                        return (up_bytes, down_bytes, fail);
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, Some(FailureClass::Network));
                    }
                }
            }
            _ = watchdog.tick() => {
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    TCP_READ_IDLE_TIMEOUT
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    let fail = if down_bytes == 0 {
                        Some(FailureClass::BlackholeZeroDownstream)
                    } else {
                        None
                    };
                    return (up_bytes, down_bytes, fail);
                }
            }
        }
    }
}

async fn pump_tcp_stream(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
) -> (u64, u64, Option<FailureClass>) {
    let (up, down, fail, _) = pump_tcp_stream_inner(
        stream,
        to_upstream,
        from_upstream,
        wake,
        compat,
        true,
        0,
        0,
        None,
        true,
        TCP_READ_IDLE_TIMEOUT,
    )
    .await;
    (up, down, fail)
}

#[allow(clippy::too_many_arguments)]
async fn pump_tcp_stream_inner(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
    first_write: bool,
    initial_up: u64,
    initial_down: u64,
    restore_clamp_at_bytes: Option<u64>,
    enable_16k_stall_watchdog: bool,
    idle_timeout: Duration,
) -> (u64, u64, Option<FailureClass>, bool) {
    pump_tcp_stream_inner_sampled(
        stream,
        to_upstream,
        from_upstream,
        wake,
        compat,
        first_write,
        initial_up,
        initial_down,
        restore_clamp_at_bytes,
        enable_16k_stall_watchdog,
        idle_timeout,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pump_tcp_stream_inner_sampled(
    stream: &mut TcpStream,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
    compat: Option<&bootfi_model::LocalCompatProfile>,
    mut first_write: bool,
    initial_up: u64,
    initial_down: u64,
    mut restore_clamp_at_bytes: Option<u64>,
    enable_16k_stall_watchdog: bool,
    idle_timeout: Duration,
    mut first_down_sample: Option<&mut Vec<u8>>,
) -> (u64, u64, Option<FailureClass>, bool) {
    let mut up_bytes = initial_up;
    let mut down_bytes = initial_down;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_activity_at = Instant::now();
    let mut unanswered_up_since: Option<Instant> = None;
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        if unanswered_up_since.is_none() {
                            unanswered_up_since = Some(Instant::now());
                        }
                        let res = if first_write {
                            first_write = false;
                            if let Some(c) = compat {
                                let mut initial = data;
                                if c.tls_record_split {
                                    collect_tls_client_hello_tail(
                                        &mut initial,
                                        to_upstream,
                                        &mut up_bytes,
                                        &mut client_done,
                                    )
                                    .await;
                                }
                                write_tcp_initial_with_compat(stream, &initial, c).await
                            } else {
                                stream.write_all(&data).await
                            }
                        } else {
                            stream.write_all(&data).await
                        };
                        if res.is_err() {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            let mid_stall = enable_16k_stall_watchdog
                                && (8_192..=24_576).contains(&down_bytes);
                            return (up_bytes, down_bytes, Some(FailureClass::Network), mid_stall);
                        }
                    }
                    None => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                }
            }
            read_res = stream.read(&mut rx_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, None, false);
                    }
                    Ok(n) => {
                        down_bytes = down_bytes.saturating_add(n as u64);
                        if let Some(sample) = first_down_sample.as_deref_mut() {
                            if sample.len() < 2048 {
                                let take = n.min(2048 - sample.len());
                                sample.extend_from_slice(&rx_buf[..take]);
                            }
                        }
                        if let Some(threshold) = restore_clamp_at_bytes {
                            if down_bytes >= threshold {
                                restore_tcp_window_clamp(stream);
                                restore_clamp_at_bytes = None;
                            }
                        }
                        unanswered_up_since = None;
                        last_down_at = Instant::now();
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(rx_buf[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled), false);
                        }
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        let mid_stall = enable_16k_stall_watchdog
                            && (8_192..=24_576).contains(&down_bytes)
                            && unanswered_up_since.is_some();
                        let fc = if mid_stall {
                            FailureClass::BlackholeZeroDownstream
                        } else {
                            FailureClass::Network
                        };
                        return (up_bytes, down_bytes, Some(fc), mid_stall);
                    }
                }
            }
            _ = watchdog.tick() => {
                if up_bytes >= BLACKHOLE_WATCHDOG_BYTES
                    && down_bytes == 0
                    && last_down_at.elapsed() >= Duration::from_secs(BLACKHOLE_WATCHDOG_SECS)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream), false);
                }
                if enable_16k_stall_watchdog
                    && (8_192..=24_576).contains(&down_bytes)
                    && !client_done
                    && unanswered_up_since
                        .is_some_and(|since| since.elapsed() >= Duration::from_secs(12))
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream), true);
                }
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    idle_timeout
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, None, false);
                }
            }
        }
    }
}

async fn pump_generic_stream<S>(
    stream: &mut S,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    from_upstream: &mpsc::Sender<Vec<u8>>,
    wake: &Notify,
) -> (u64, u64, Option<FailureClass>)
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;
    let mut client_done = false;
    let mut rx_buf = vec![0u8; 16_384];
    let mut last_down_at = Instant::now();
    let mut last_activity_at = Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            chunk = to_upstream.recv(), if !client_done => {
                match chunk {
                    Some(data) if data.is_empty() => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                    Some(data) => {
                        up_bytes = up_bytes.saturating_add(data.len() as u64);
                        last_activity_at = Instant::now();
                        if stream.write_all(&data).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            let _ = from_upstream.send(Vec::new()).await;
                            wake.notify_one();
                            return (up_bytes, down_bytes, Some(FailureClass::Network));
                        }
                    }
                    None => {
                        client_done = true;
                        let _ = stream.shutdown().await;
                    }
                }
            }
            read_res = stream.read(&mut rx_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, None);
                    }
                    Ok(n) => {
                        down_bytes = down_bytes.saturating_add(n as u64);
                        last_down_at = Instant::now();
                        last_activity_at = Instant::now();
                        let send_err = from_upstream.send(rx_buf[..n].to_vec()).await.is_err();
                        wake.notify_one();
                        if send_err {
                            return (up_bytes, down_bytes, Some(FailureClass::ClientCancelled));
                        }
                    }
                    Err(_) => {
                        let _ = from_upstream.send(Vec::new()).await;
                        wake.notify_one();
                        return (up_bytes, down_bytes, Some(FailureClass::Network));
                    }
                }
            }
            _ = watchdog.tick() => {
                if up_bytes >= BLACKHOLE_WATCHDOG_BYTES
                    && down_bytes == 0
                    && last_down_at.elapsed() >= Duration::from_secs(BLACKHOLE_WATCHDOG_SECS)
                {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, Some(FailureClass::BlackholeZeroDownstream));
                }
                let idle_limit = if client_done {
                    TCP_HALF_CLOSE_TIMEOUT
                } else {
                    TCP_READ_IDLE_TIMEOUT
                };
                if last_activity_at.elapsed() >= idle_limit {
                    let _ = from_upstream.send(Vec::new()).await;
                    wake.notify_one();
                    return (up_bytes, down_bytes, None);
                }
            }
        }
    }
}

/// Only automatic routing hints can change without invalidating established flows.
/// Compare the rest of the complete profile so new policy fields fail closed.
fn bindings_share_transport(
    a: Option<&bootfi_model::ResolvedDomainStrategy>,
    b: Option<&bootfi_model::ResolvedDomainStrategy>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.method == y.method && x.proxy_node_id == y.proxy_node_id,
        _ => false,
    }
}

fn effective_proxy_transport(
    binding: Option<&bootfi_model::ResolvedDomainStrategy>,
) -> Option<(DomainStrategyMethod, &str)> {
    binding.and_then(|rb| {
        if matches!(
            rb.method,
            DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
        ) {
            rb.proxy_node_id.as_deref().map(|id| (rb.method, id))
        } else {
            None
        }
    })
}

fn only_tuning_changed(previous: &ProfileConfig, next: &ProfileConfig) -> bool {
    if previous.revision != next.revision || previous.profile_id != next.profile_id {
        return false;
    }
    let mut normalized = next.clone();
    for (new, old) in normalized.nodes.iter_mut().zip(&previous.nodes) {
        if let (NodeKind::LocalCompat(a), NodeKind::LocalCompat(b)) = (&mut new.kind, &old.kind) {
            a.desync_mode = b.desync_mode;
            a.tcp_mss = b.tcp_mss;
            a.sni_strategy_map.clone_from(&b.sni_strategy_map);
            a.preferred_addresses.clone_from(&b.preferred_addresses);
            a.telegram_dc_ips.clone_from(&b.telegram_dc_ips);
        }
    }
    for (new, old) in normalized
        .domain_profiles
        .iter_mut()
        .zip(&previous.domain_profiles)
    {
        for (rule, original) in new.rules.iter_mut().zip(&old.rules) {
            if rule.action == DomainRouteAction::Auto {
                if !bindings_share_transport(
                    rule.resolved_binding.as_ref(),
                    original.resolved_binding.as_ref(),
                ) {
                    return false;
                }
                let all_hosts: std::collections::BTreeSet<&String> = rule
                    .resolved_by_host
                    .keys()
                    .chain(original.resolved_by_host.keys())
                    .collect();
                for host in all_hosts {
                    let nb = rule.resolved_by_host.get(host);
                    let ob = original.resolved_by_host.get(host);
                    if effective_proxy_transport(nb) != effective_proxy_transport(ob) {
                        return false;
                    }
                    if let (Some(n), Some(o)) = (nb, ob) {
                        if !bindings_share_transport(Some(n), Some(o)) {
                            return false;
                        }
                    }
                }
                rule.resolved_binding.clone_from(&original.resolved_binding);
                rule.resolved_by_host.clone_from(&original.resolved_by_host);
            }
        }
    }
    &normalized == previous
}

async fn run_session_loop(
    cfg: BootfiSessionConfig,
    tun: TunHandle,
    protector: SharedProtector,
    owner_resolver: Arc<dyn OwnerResolver>,
    event_sink: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    let tun = Arc::new(tun);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (telemetry_tx, mut telemetry_rx) = mpsc::channel::<TelemetryMsg>(512);

    let pcap_ring = Arc::new(crate::pcap_ring::PcapRingBuffer::new(
        cfg.pcap_capture_enabled,
        cfg.pcap_redact_payload,
        256,
        512 * 1024,
    ));
    let pcap_ring_writer = Arc::clone(&pcap_ring);
    let tun_writer = Arc::clone(&tun);
    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = tun_out_rx.recv().await {
            pcap_ring_writer.record_l3_packet(&pkt);
            if tun_writer.send_packet(pkt).await.is_err() {
                break;
            }
        }
    });

    let now_ms = clock.now_ms();
    let route_engine = RouteEngine::new(
        cfg.session_id,
        cfg.network.generation,
        1,
        &cfg.profile.nodes,
    );
    let tun_dns_v4 = match cfg.tun_dns_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::new(10, 88, 0, 2),
    };
    let netstack = TcpUserspaceStack::new_with_tun_dns(
        usize::from(cfg.profile.mtu.tun_mtu),
        cfg.max_flows,
        cfg.max_total_queue_bytes,
        tun_dns_v4,
        now_ms,
    );
    let netstack_wake = Arc::new(Notify::new());

    let init_allow_ipv6 = cfg.profile.allow_ipv6 && cfg.network.has_ipv6;
    let shared_pool_caches = Arc::new(Mutex::new(HashMap::new()));
    let shared_inband_orchestrator =
        Arc::new(crate::inband_orchestrator::InBandOrchestrator::new());
    let mut state = SessionState {
        session_id: cfg.session_id,
        own_package_name: cfg.own_package_name,
        profile: Arc::new(cfg.profile),
        secrets: cfg.secrets,
        network: cfg.network,
        tun_client_ipv4: cfg.tun_client_ipv4,
        tun_dns_ip: cfg.tun_dns_ip,
        tun_dns_ipv6: cfg.tun_dns_ipv6,
        direct_dns_server: cfg.direct_dns_server,
        wg_dns_server: cfg.wg_dns_server,
        max_flows: cfg.max_flows,
        connect_timeout: cfg.connect_timeout,
        tls_extra_roots_pem: cfg.tls_extra_roots_pem,
        connect_addr_map: cfg.connect_addr_map,
        policy_version: 1,
        live_context_epoch: Arc::new(AtomicU64::new(1)),
        route_engine,
        netstack,
        netstack_wake: Arc::clone(&netstack_wake),
        tcp_flow_meta: HashMap::new(),
        wg_tunnels: HashMap::new(),
        next_wg_tunnel_id: 1,
        wg_flows: HashMap::new(),
        wg_dns_nat: Arc::new(Mutex::new(HashMap::new())),
        udp_nat: HashMap::new(),
        next_udp_nat_id: 1,
        dns_cache: Arc::new(IsolatedDnsCache::default()),
        doh_cache: Arc::new(DohWinnerCache::default()),
        domain_ip_cache: Arc::new(DomainIpCache::default()),
        dns_status: Arc::new(Mutex::new(None)),
        desync_cache: Arc::new(DesyncStrategyCache::default()),
        inband_orchestrator: Arc::clone(&shared_inband_orchestrator),
        pcap_ring,
        tg_ws_cache: Arc::new(TelegramWsFailCache::default()),
        gfe_cache: Arc::new(RuntimeVipFailover {
            allow_ipv6: AtomicBool::new(init_allow_ipv6),
            pool_caches: Arc::clone(&shared_pool_caches),
            inband: Arc::clone(&shared_inband_orchestrator),
            ..RuntimeVipFailover::default()
        }),
        proxy_pool_caches: shared_pool_caches,
        dns_tasks: tokio::task::JoinSet::new(),
        storm_sampler: IngressStormSampler::new(),
        events: EventRingBuffer::new(128),
        blocked_flows: 0,
        total_up_bytes: 0,
        total_down_bytes: 0,
        direct_up_bytes: 0,
        direct_down_bytes: 0,
        tunnel_up_bytes: 0,
        tunnel_down_bytes: 0,
        direct_established_flows: 0,
        tunnel_established_flows: 0,
        cancelled_flows: 0,
        queue_drop_full: 0,
        queue_drop_closed: 0,
        dns_failed_flows: Arc::new(AtomicU64::new(0)),
        service_health: BTreeMap::new(),
        last_health_event_ms: BTreeMap::new(),
        recovery_events_remaining: BTreeMap::new(),
        protector,
        owner_resolver,
        event_sink,
        clock: Arc::clone(&clock),
        telemetry_tx,
        tun_out_tx,
    };

    // Session is now listening on TUN with validated rules active.
    state.emit_event(EngineEventKind::Ready);

    let mut stack_tick = tokio::time::interval(Duration::from_millis(25));
    stack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut wg_tick = tokio::time::interval(Duration::from_secs(1));
    wg_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stop_reply: Option<oneshot::Sender<()>> = None;

    loop {
        tokio::select! {
            maybe_pkt = tun.recv_packet() => {
                match maybe_pkt {
                    Some(pkt) => {
                        state.pcap_ring.record_l3_packet(&pkt);
                        state.handle_tun_packet(pkt).await;
                    }
                    None => break,
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    SessionCmd::UpdatePolicy { profile, secrets, reply } => {
                        let clean = bootfi_model::strip_own_package_from_allow_list(
                            &profile,
                            &state.own_package_name,
                        );
                        let report = bootfi_model::validate_profile(&clean, &state.own_package_name);
                        if !report.valid {
                            let msg = report.errors.first().map(|e| e.message.clone()).unwrap_or_else(|| "invalid policy".into());
                            let _ = reply.send(Err(msg));
                            continue;
                        }
                        let new_ver = state.policy_version + 1;
                        let now = state.clock.now_ms();
                        let prev_profile = std::mem::replace(&mut state.profile, Arc::new(clean));
                        let prev_secrets = std::mem::replace(&mut state.secrets, *secrets);
                        let tuning_only = only_tuning_changed(&prev_profile, &state.profile)
                            && state.secrets.diff_keys(&prev_secrets).is_empty();
                        state.policy_version = new_ver;
                        state.live_context_epoch.fetch_add(1, Ordering::Release);
                        state
                            .gfe_cache
                            .allow_ipv6
                            .store(state.profile.allow_ipv6 && state.network.has_ipv6, Ordering::Relaxed);
                        state.dns_cache.clear();
                        state.doh_cache.clear();
                        if !tuning_only {
                            state.domain_ip_cache.clear();
                            state.desync_cache.clear();
                            state.inband_orchestrator.clear();
                        }
                        let tg_cfg_changed = state.profile.nodes.iter().any(|n| {
                            if let NodeKind::LocalCompat(new_c) = &n.kind {
                                prev_profile
                                    .nodes
                                    .iter()
                                    .find(|o| o.id == n.id)
                                    .is_none_or(|o| match &o.kind {
                                        NodeKind::LocalCompat(old_c) => {
                                            new_c.telegram_cf_proxy_enabled
                                                != old_c.telegram_cf_proxy_enabled
                                                || new_c.telegram_cf_proxy_domains
                                                    != old_c.telegram_cf_proxy_domains
                                                || new_c.telegram_ws_relay_url
                                                    != old_c.telegram_ws_relay_url
                                                || new_c.telegram_dc_ips != old_c.telegram_dc_ips
                                        }
                                        _ => true,
                                    })
                            } else {
                                false
                            }
                        });
                        if tg_cfg_changed {
                            state.tg_ws_cache.clear();
                        }
                        state.proxy_pool_caches.lock().clear();
                        state.gfe_cache.pool_caches.lock().clear();

                        // Identify changed/disabled nodes and apps whose effective rule changed.
                        let still_enabled: HashSet<NodeId> = state
                            .profile
                            .nodes
                            .iter()
                            .filter(|n| n.enabled)
                            .map(|n| n.id.clone())
                            .collect();
                        let mut changed_nodes: HashSet<NodeId> = HashSet::new();
                        for new_node in &state.profile.nodes {
                            if let Some(old_node) = prev_profile.nodes.iter().find(|o| o.id == new_node.id) {
                                if (!tuning_only && old_node.kind != new_node.kind) || !new_node.enabled {
                                    changed_nodes.insert(new_node.id.clone());
                                }
                            }
                        }
                        let changed_secrets = state.secrets.diff_keys(&prev_secrets);
                        for n in &state.profile.nodes {
                            let uses_changed_secret = match &n.kind {
                                NodeKind::WireGuard(wg) => {
                                    changed_secrets.contains(&wg.private_key_ref)
                                        || wg
                                            .preshared_key_ref
                                            .as_deref()
                                            .is_some_and(|r| changed_secrets.contains(r))
                                }
                                NodeKind::Socks5(s5) => s5
                                    .password_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::HttpProxy(hp) => hp
                                    .password_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::HttpsProxy(hsp) => hsp
                                    .password_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::WssRelay(wr) => wr
                                    .auth_token_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::XhttpRelay(xr) => xr
                                    .auth_token_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::XdriveRelay(xd) => {
                                    xd.auth_token_ref
                                        .as_deref()
                                        .is_some_and(|r| changed_secrets.contains(r))
                                        || xd
                                            .s3_secret_key_ref
                                            .as_deref()
                                            .is_some_and(|r| changed_secrets.contains(r))
                                }
                                NodeKind::WasmTransport(wt) => wt
                                    .auth_token_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::ProxyPool(pp) => {
                                    pp.auth_token_ref
                                        .as_deref()
                                        .is_some_and(|r| changed_secrets.contains(r))
                                        || pp
                                            .vless_uuid_ref
                                            .as_deref()
                                            .is_some_and(|r| changed_secrets.contains(r))
                                }
                                NodeKind::DnsTunnel(_) => false,
                                NodeKind::Vless(v) => changed_secrets.contains(&v.uuid_ref),
                                NodeKind::Hysteria2(h2) => {
                                    changed_secrets.contains(&h2.password_ref)
                                        || h2
                                            .salamander_password_ref
                                            .as_deref()
                                            .is_some_and(|r| changed_secrets.contains(r))
                                }
                                NodeKind::Warp(w) => w
                                    .private_key_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::TrustTunnel(tt) => tt
                                    .password_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::AnyTls(at) => changed_secrets.contains(&at.password_ref),
                                NodeKind::TurnRelay(tr) => changed_secrets.contains(&tr.password_ref),
                                NodeKind::WebRtcSfu(sfu) => sfu
                                    .auth_token_ref
                                    .as_deref()
                                    .is_some_and(|r| changed_secrets.contains(r)),
                                NodeKind::Direct | NodeKind::LocalCompat(_) => false,
                            };
                            if uses_changed_secret {
                                changed_nodes.insert(n.id.clone());
                            }
                        }
                        let changed_nodes_btree: std::collections::BTreeSet<NodeId> =
                            changed_nodes.iter().cloned().collect();
                        state.route_engine.update_policy_with_changed_nodes(
                            new_ver,
                            &state.profile.nodes,
                            &changed_nodes_btree,
                        );

                        let global_tightened = state.profile.kill_switch != prev_profile.kill_switch
                            || state.profile.captive_portal_policy != prev_profile.captive_portal_policy
                            || state.profile.default_rule != prev_profile.default_rule
                            || state.profile.allow_ipv6 != prev_profile.allow_ipv6
                            || state.profile.lan_policy != prev_profile.lan_policy
                            || state.profile.scope != prev_profile.scope
                            || state.profile.rule_precedence != prev_profile.rule_precedence
                            || (!tuning_only && state.profile.domain_profiles != prev_profile.domain_profiles)
                            || state.profile.smart_dns_catalog != prev_profile.smart_dns_catalog;
                        if global_tightened || !changed_nodes.is_empty() || tuning_only {
                            state.service_health.clear();
                            state.last_health_event_ms.clear();
                            state.recovery_events_remaining.clear();
                        }

                        let changed_apps: HashSet<String> = state
                            .profile
                            .app_rules
                            .keys()
                            .chain(prev_profile.app_rules.keys())
                            .filter(|pkg| {
                                state.profile.app_rules.get(*pkg) != prev_profile.app_rules.get(*pkg)
                            })
                            .cloned()
                            .collect();

                        let tcp_meta = &state.tcp_flow_meta;
                        let abort_pkts = state.netstack.abort_flows_by_node(|k, node_id| {
                            !still_enabled.contains(node_id)
                                || changed_nodes.contains(node_id)
                                || global_tightened
                                || tcp_meta
                                    .get(k)
                                    .is_some_and(|m| changed_apps.contains(&m.app_pkg))
                        }, now);
                        for p in abort_pkts {
                            state.try_send_tun_out(p);
                        }
                        state.cleanup_finished_tcp_meta();

                        state.wg_flows.retain(|_, meta| {
                            still_enabled.contains(&meta.node_id)
                                && !changed_nodes.contains(&meta.node_id)
                                && !global_tightened
                                && !changed_apps.contains(&meta.app_pkg)
                        });
                        state.udp_nat.retain(|_, u| {
                            let keep = still_enabled.contains(&u.node_id)
                                && !changed_nodes.contains(&u.node_id)
                                && !global_tightened
                                && !changed_apps.contains(&u.app_pkg);
                            if !keep {
                                u.task.abort();
                            }
                            keep
                        });

                        let removed_wg: Vec<NodeId> = state
                            .wg_tunnels
                            .keys()
                            .filter(|id| !still_enabled.contains(*id) || changed_nodes.contains(*id))
                            .cloned()
                            .collect();
                        for id in removed_wg {
                            if let Some(entry) = state.wg_tunnels.remove(&id) {
                                entry.shutdown();
                            }
                        }

                        state.emit_event(EngineEventKind::PolicyUpdated { policy_version: new_ver });
                        let _ = reply.send(Ok(new_ver));
                    }
                    SessionCmd::NotifyNetworkChange { network: net, reply } => {
                        if net == state.network {
                            let _ = reply.send(());
                            continue;
                        }
                        let portal = net.captive_portal;
                        let ngen = net.generation;
                        let now = state.clock.now_ms();
                        state.network = net;
                        state.live_context_epoch.fetch_add(1, Ordering::Release);
                        state.route_engine.notify_network_change(ngen);
                        state
                            .gfe_cache
                            .allow_ipv6
                            .store(state.profile.allow_ipv6 && state.network.has_ipv6, Ordering::Relaxed);
                        state.gfe_cache.cf.clear();
                        state.gfe_cache.pool_caches.lock().clear();
                        state.dns_tasks.abort_all();
                        *state.dns_status.lock() = None;
                        state.dns_cache.clear();
                        state.doh_cache.clear();
                        state.domain_ip_cache.clear();
                        state.desync_cache.clear();
                        state.inband_orchestrator.clear();
                        state.tg_ws_cache.clear();
                        state.service_health.clear();
                        state.last_health_event_ms.clear();
                        state.recovery_events_remaining.clear();
                        state.proxy_pool_caches.lock().clear();
                        // Tear down WireGuard sockets/flows so endpoints re-resolve & rebind to new link.
                        for (_, entry) in state.wg_tunnels.drain() {
                            entry.shutdown();
                        }
                        state.wg_flows.clear();
                        state.wg_dns_nat.lock().clear();
                        let rst_pkts = state.netstack.abort_all(now);
                        for p in rst_pkts {
                            state.try_send_tun_out(p);
                        }
                        state.cleanup_finished_tcp_meta();
                        for (_, entry) in state.udp_nat.drain() {
                            entry.task.abort();
                        }
                        state.emit_event(EngineEventKind::NetworkChanged {
                            network_generation: ngen,
                            captive_portal: portal,
                        });
                        let _ = reply.send(());
                    }
                    SessionCmd::ExportPcap(reply) => {
                        let data = if state.pcap_ring.is_enabled() {
                            Some(state.pcap_ring.export_pcap_bytes())
                        } else {
                            None
                        };
                        let _ = reply.send(data);
                    }
                    SessionCmd::GetStatus(reply) => {
                        let _ = reply.send(state.snapshot());
                    }
                    SessionCmd::PreviewRoute { request, reply } => {
                        let resp = preview_route_with_engine(
                            &request,
                            &state.profile,
                            &state.route_engine,
                            state.policy_version,
                            &state.network,
                            true,
                        );
                        let _ = reply.send(resp);
                    }
                    SessionCmd::Stop(reply) => {
                        state.live_context_epoch.fetch_add(1, Ordering::Release);
                        state.dns_tasks.abort_all();
                        let now = state.clock.now_ms();
                        let _ = state.netstack.abort_all(now);
                        state.tcp_flow_meta.clear();
                        state.wg_flows.clear();
                        for (_, entry) in state.wg_tunnels.drain() {
                            entry.shutdown();
                        }
                        for (_, entry) in state.udp_nat.drain() {
                            entry.task.abort();
                        }
                        state.emit_event(EngineEventKind::Stopped);
                        stop_reply = Some(reply);
                        break;
                    }
                }
            }
            Some(tel) = telemetry_rx.recv() => {
                match tel {
                    TelemetryMsg::FlowOutcome {
                        node_id,
                        session_id,
                        net_gen,
                        policy_ver,
                        proto,
                        family,
                        quality,
                        rtt_ms,
                        jitter_ms,
                        up_bytes,
                        down_bytes,
                        is_one_way,
                        failure,
                    } => {
                        state.total_up_bytes = state.total_up_bytes.saturating_add(up_bytes);
                        state.total_down_bytes = state.total_down_bytes.saturating_add(down_bytes);
                        if state.is_remote_tunnel(&node_id) {
                            state.tunnel_up_bytes = state.tunnel_up_bytes.saturating_add(up_bytes);
                            state.tunnel_down_bytes =
                                state.tunnel_down_bytes.saturating_add(down_bytes);
                            if failure.is_none() {
                                state.tunnel_established_flows =
                                    state.tunnel_established_flows.saturating_add(1);
                            }
                        } else {
                            state.direct_up_bytes = state.direct_up_bytes.saturating_add(up_bytes);
                            state.direct_down_bytes =
                                state.direct_down_bytes.saturating_add(down_bytes);
                            if failure.is_none() {
                                state.direct_established_flows =
                                    state.direct_established_flows.saturating_add(1);
                            }
                        }
                        if matches!(failure, Some(FailureClass::ClientCancelled)) {
                            state.cancelled_flows = state.cancelled_flows.saturating_add(1);
                        }
                        let now = state.clock.now_ms();
                        let skip_blackhole = failure.is_some_and(|f| {
                            f.is_neutral_to_node() || f.requires_user_fix()
                        });
                        let (bh, bh_health) = if skip_blackhole {
                            (false, None)
                        } else {
                            state
                                .route_engine
                                .record_flow_transfer_with_health(&FlowTransferStats {
                                    node_id: &node_id,
                                    session_id,
                                    net_gen,
                                    policy_ver,
                                    up_bytes,
                                    down_bytes,
                                    is_one_way,
                                    now_ms: now,
                                })
                        };
                        if let Some(new_health) = bh_health {
                            state.emit_event(EngineEventKind::NodeHealthChanged {
                                node_id: node_id.clone(),
                                health: new_health,
                                failure_class: Some(FailureClass::BlackholeZeroDownstream),
                            });
                        }
                        if !bh {
                            let is_silent_udp_idle = proto == TransportProto::Udp
                                && failure.is_none()
                                && down_bytes == 0
                                && rtt_ms.is_none();
                            let sample = if failure.is_none() && !is_silent_udp_idle {
                                let lat = rtt_ms.unwrap_or(10).max(1);
                                let approx_kbps = if down_bytes > 0 {
                                    ((down_bytes * 8) / u64::from(lat)).clamp(64, 500_000) as u32
                                } else {
                                    1000
                                };
                                Some(RouteSample {
                                    success: true,
                                    latency_ms: lat,
                                    jitter_ms: jitter_ms.unwrap_or(lat / 10),
                                    throughput_kbps: approx_kbps,
                                })
                            } else {
                                None
                            };
                            let (_, new_health_opt) = state.route_engine.record_outcome_with_health(&RouteOutcome {
                                node_id: &node_id,
                                session_id,
                                net_gen,
                                policy_ver,
                                proto,
                                family,
                                quality,
                                sample,
                                failure,
                                now_ms: now,
                            });
                            if let Some(new_health) = new_health_opt {
                                state.emit_event(EngineEventKind::NodeHealthChanged {
                                    node_id,
                                    health: new_health,
                                    failure_class: failure,
                                });
                            }
                        }
                    }
                    TelemetryMsg::ServiceHealthUpdate {
                        epoch,
                        service_category,
                        strategy_name,
                        failed_explicit_strategy,
                        down_bytes,
                        midstream_stall,
                        used_fallback,
                        failure,
                    } => {
                        if epoch!=(state.network.generation,state.policy_version){continue;}
                        let previous = state.service_health.get(service_category)
                            .map_or(0, |h| h.consecutive_failures);
                        let failure_present = failure.is_some();
                        apply_service_health_update(
                            &mut state.service_health,
                            service_category,
                            strategy_name,
                            failed_explicit_strategy,
                            down_bytes,
                            midstream_stall,
                            used_fallback,
                            failure,
                        );
                        // Notify on recovery immediately (both transfers for 2-transfer confirmation),
                        // and throttle threshold/stall/reserve signals per role (skip .voice for TLS triggers).
                        let now = state.clock.now_ms();
                        let last_emit = state.last_health_event_ms.get(service_category).copied();
                        let is_voice_role = service_category.ends_with(".voice");
                        if !is_voice_role {
                            let is_clean_ok = !failure_present
                                && !midstream_stall
                                && !used_fallback
                                && down_bytes > 0;
                            let base_emit = state.service_health.get(service_category).is_some_and(|h| {
                                should_emit_service_health_event(
                                    previous,
                                    h,
                                    midstream_stall,
                                    used_fallback,
                                    down_bytes,
                                    failure_present,
                                    last_emit,
                                    now,
                                )
                            });
                            let recovery_emit = is_clean_ok
                                && state
                                    .recovery_events_remaining
                                    .get(service_category)
                                    .is_some_and(|&rem| rem > 0);
                            if base_emit && (failure_present || midstream_stall) {
                                state
                                    .recovery_events_remaining
                                    .insert(service_category.to_string(), 2);
                            } else if recovery_emit {
                                if let Some(rem) =
                                    state.recovery_events_remaining.get_mut(service_category)
                                {
                                    *rem = rem.saturating_sub(1);
                                    if *rem == 0 {
                                        state.recovery_events_remaining.remove(service_category);
                                    }
                                }
                            }
                            if base_emit || recovery_emit {
                                state
                                    .last_health_event_ms
                                    .insert(service_category.to_string(), now);
                                state.emit_event(EngineEventKind::ServiceHealthChanged);
                            }
                        }
                    }
                    TelemetryMsg::UdpNatClosed { key, nat_id } => {
                        if state.udp_nat.get(&key).is_some_and(|e| e.nat_id == nat_id) {
                            state.udp_nat.remove(&key);
                        }
                    }
                    TelemetryMsg::WgDecapsulatedPacket { node_id, mut packet } => {
                        let Some(parsed) = parse_ip_packet(&packet) else {
                            continue;
                        };
                        let now = state.clock.now_ms();
                        let allowed_src_and_dst = state.wg_tunnels.get(&node_id).is_some_and(|wg| {
                            is_ip_in_cidrs(parsed.src_ip, &wg.allowed_ips)
                                && wg.local_ip_for(parsed.dst_ip) == Some(parsed.dst_ip)
                        });
                        if !allowed_src_and_dst {
                            continue;
                        }

                        if parsed.proto == L4Proto::Udp && parsed.src_port == 53 {
                            let Some(rewritten) = rewrite_wg_dns_reply_packet(
                                &state.wg_dns_nat,
                                &node_id,
                                now,
                                &parsed,
                                &packet,
                            ) else {
                                continue;
                            };
                            let dns_payload = &packet[parsed.payload_offset..parsed.total_len];
                            if let Some((_, qname, _)) = parse_dns_question(dns_payload) {
                                if state.profile.lan_policy == LanPolicy::Block
                                    && has_dns_rebinding_answer(dns_payload, &qname)
                                {
                                    continue;
                                }
                                state.domain_ip_cache.insert_answers(&qname, dns_payload, now);
                            }
                            packet = rewritten;
                        } else if let Some(wg) = state.wg_tunnels.get(&node_id) {
                            if wg.local_ip_for(parsed.dst_ip) != Some(parsed.dst_ip) {
                                continue;
                            }
                            let default_client_ip = wg.default_tun_ip_for(parsed.dst_ip);
                            let rev_key = parsed.flow_key().map(|fk| FlowKey {
                                proto: fk.proto,
                                src_ip: wg.default_tun_ip_for(fk.dst_ip),
                                src_port: fk.dst_port,
                                dst_ip: fk.src_ip,
                                dst_port: fk.src_port,
                            });
                            let matched_key = rev_key.and_then(|rk| {
                                state
                                    .wg_flows
                                    .iter()
                                    .find(|(fk, meta)| {
                                        meta.node_id == node_id
                                            && fk.proto == rk.proto
                                            && (fk.dst_ip == rk.dst_ip
                                                || meta.orig_dst_ip.is_some_and(|orig| {
                                                    state.wg_dns_target_for_sink(orig)
                                                        == Some(rk.dst_ip)
                                                }))
                                            && fk.dst_port == rk.dst_port
                                            && fk.src_port == rk.src_port
                                    })
                                    .map(|(fk, _)| fk.clone())
                            });
                            let matched_meta = matched_key.and_then(|mk| {
                                state.wg_flows.get_mut(&mk).map(|m| {
                                    m.last_active_ms = now;
                                    (m.tun_client_ip, m.orig_dst_ip)
                                })
                            });
                            let target_client_ip = matched_meta
                                .map(|(cip, _)| cip)
                                .unwrap_or(default_client_ip);
                            let orig_src_ip = matched_meta
                                .and_then(|(_, orig)| orig)
                                .filter(|&orig| orig != parsed.src_ip);

                            if (target_client_ip != parsed.dst_ip || orig_src_ip.is_some())
                                && !rewrite_packet_ip(
                                    &mut packet,
                                    orig_src_ip,
                                    (target_client_ip != parsed.dst_ip)
                                        .then_some(target_client_ip),
                                )
                            {
                                continue;
                            }
                        }
                        let pkt_len = packet.len() as u64;
                        if state.try_send_tun_out(packet) {
                            state.total_down_bytes = state.total_down_bytes.saturating_add(pkt_len);
                            state.tunnel_down_bytes = state.tunnel_down_bytes.saturating_add(pkt_len);
                        }
                    }
                    TelemetryMsg::WgTunnelFailure {
                        node_id,
                        session_id,
                        net_gen,
                        tunnel_id,
                        failure,
                        fatal,
                    } => {
                        let is_current = session_id == state.session_id
                            && net_gen == state.network.generation
                            && state
                                .wg_tunnels
                                .get(&node_id)
                                .is_some_and(|e| e.tunnel_id == tunnel_id);
                        if !is_current {
                            continue;
                        }
                        let now = state.clock.now_ms();
                        let (_, new_health_opt) = state.route_engine.record_outcome_with_health(&RouteOutcome {
                            node_id: &node_id,
                            session_id,
                            net_gen,
                            policy_ver: state.policy_version,
                            proto: TransportProto::Udp,
                            family: IpFamily::V4,
                            quality: QualityProfile::Default,
                            sample: None,
                            failure: Some(failure),
                            now_ms: now,
                        });
                        if let Some(new_health) = new_health_opt {
                            state.emit_event(EngineEventKind::NodeHealthChanged {
                                node_id: node_id.clone(),
                                health: new_health,
                                failure_class: Some(failure),
                            });
                        }
                        if fatal {
                            if let Some(entry) = state.wg_tunnels.remove(&node_id) {
                                entry.shutdown();
                            }
                            state.wg_flows.retain(|_, meta| meta.node_id != node_id);
                        }
                    }
                }
            }
            _ = netstack_wake.notified(), if state.netstack.active_flow_count() > 0 => {
                let now = state.clock.now_ms();
                let out = state.netstack.process_packet(None, now);
                for p in out {
                    state.try_send_tun_out(p);
                }
                state.cleanup_finished_tcp_meta();
            }
            _ = stack_tick.tick(), if state.netstack.active_flow_count() > 0 => {
                let now = state.clock.now_ms();
                let out = state.netstack.process_packet(None, now);
                for p in out {
                    state.try_send_tun_out(p);
                }
                state.cleanup_finished_tcp_meta();
            }
            _ = wg_tick.tick(), if !state.wg_tunnels.is_empty() || matches!(state.profile.captive_portal_policy, CaptivePortalPolicy::TemporaryBypass { .. }) => {
                let now = state.clock.now_ms();
                if let CaptivePortalPolicy::TemporaryBypass { expires_at_ms } = state.profile.captive_portal_policy {
                    if now >= expires_at_ms {
                        let tcp_meta = &state.tcp_flow_meta;
                        let abort_pkts = state.netstack.abort_flows_by_node(|k, _| {
                            tcp_meta.get(k).is_some_and(|m| m.is_bypass)
                        }, now);
                        for p in abort_pkts {
                            state.try_send_tun_out(p);
                        }
                        state.cleanup_finished_tcp_meta();
                        state.wg_flows.retain(|_, m| !m.is_bypass);
                        state.udp_nat.retain(|_, u| {
                            if u.is_bypass {
                                u.task.abort();
                                false
                            } else {
                                true
                            }
                        });
                    }
                }
                state.evict_stale_wg_flows(now);

                let sid = state.session_id;
                let ngen = state.network.generation;
                for (nid, entry) in &state.wg_tunnels {
                    let tun = Arc::clone(&entry.tunnel);
                    let tunnel_id = entry.tunnel_id;
                    let tel_tx = state.telemetry_tx.clone();
                    let node_id = nid.clone();
                    tokio::spawn(async move {
                        if let Err(err) = tun.tick_timers().await {
                            let fatal = matches!(err, TransportError::Protocol(_) | TransportError::Io(_));
                            let _ = tel_tx
                                .send(TelemetryMsg::WgTunnelFailure {
                                    node_id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    tunnel_id,
                                    failure: err.failure_class(),
                                    fatal,
                                })
                                .await;
                        }
                    });
                }
            }
        }
    }

    drop(state);
    let _ = writer_task.await;
    if let Ok(t) = Arc::try_unwrap(tun) {
        t.close();
    }
    if let Some(reply) = stop_reply {
        let _ = reply.send(());
    }
}

async fn resolve_host_port(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    prefer_ipv4: bool,
    timeout: Duration,
) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_ipv6() && !allow_ipv6 {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    let mut first_v4 = None;
    let mut first_v6 = None;
    for sa in addrs {
        if sa.is_ipv4() && first_v4.is_none() {
            first_v4 = Some(sa);
        } else if sa.is_ipv6() && allow_ipv6 && first_v6.is_none() {
            first_v6 = Some(sa);
        }
    }
    if prefer_ipv4 {
        first_v4.or(first_v6)
    } else {
        first_v6.or(first_v4)
    }
}

async fn resolve_bootstrap_candidates(
    host: &str,
    port: u16,
    bootstrap_ips: &[String],
    prefer_ipv4: bool,
    timeout: Duration,
    allow_system_bootstrap: bool,
) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in bootstrap_ips {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            let sa = SocketAddr::new(ip, port);
            if sa.is_ipv4() {
                v4.push(sa);
            } else {
                v6.push(sa);
            }
        }
    }
    let mut out = if prefer_ipv4 {
        v4.into_iter().chain(v6).collect::<Vec<_>>()
    } else {
        let mut combined = v4;
        combined.extend(v6);
        combined
    };
    if out.is_empty() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, port));
        } else if allow_system_bootstrap {
            if let Some(sa) = resolve_host_port(host, port, true, prefer_ipv4, timeout).await {
                out.push(sa);
            }
        }
    }
    out
}

fn resolve_flow_domain_for_policy(
    domain_ip_cache: &DomainIpCache,
    proto: TransportProto,
    dst_ip: IpAddr,
    payload: &[u8],
    now_ms: u64,
) -> Option<String> {
    if proto == TransportProto::Udp {
        if let Some(sni) = bootfi_transport::extract_quic_initial_sni(payload) {
            domain_ip_cache.insert_single(dst_ip, &sni, 300, now_ms);
            return Some(sni);
        }
    }
    domain_ip_cache.lookup(dst_ip, now_ms)
}

fn promote_inband_strategy(
    attempt_plan: &mut Vec<(Option<usize>, Option<DesyncStrategy>)>,
    inband: &crate::inband_orchestrator::InBandOrchestrator,
    host: &str,
    protocol: bootfi_model::IrProtocolContext,
    now_ms: u64,
    prefer_direct: bool,
    allow_tls_rec: bool,
) {
    let Some(active) = inband.active_strategy_for(host, protocol, now_ms) else {
        return;
    };
    let Some(strat) = bootfi_transport::parse_desync_strategy_name(&active.legacy_name) else {
        return;
    };
    if !allow_tls_rec && bootfi_transport::strategy_uses_tls_record_split(strat) {
        return;
    }
    let idx_opt = AUTO_CHAIN.iter().position(|&s| s == strat);
    attempt_plan.retain(|(_, s)| *s != Some(strat));
    let insert_at = if prefer_direct && !attempt_plan.is_empty() {
        1
    } else {
        0
    };
    attempt_plan.insert(insert_at, (idx_opt, Some(strat)));
    if attempt_plan.len() > 9 {
        if attempt_plan.last() == Some(&(None, None)) && attempt_plan.len() >= 2 {
            attempt_plan.remove(attempt_plan.len() - 2);
        } else {
            attempt_plan.pop();
        }
    }
}

fn build_auto_attempt_plan(
    start_idx: usize,
    is_tls_hello: bool,
    allow_tls_rec: bool,
) -> Vec<(Option<usize>, Option<DesyncStrategy>)> {
    let is_eligible = |idx: usize| {
        allow_tls_rec || !bootfi_transport::strategy_uses_tls_record_split(AUTO_CHAIN[idx])
    };
    let normalized_start = start_idx % AUTO_CHAIN.len();
    let eligible_count = (0..AUTO_CHAIN.len()).filter(|&i| is_eligible(i)).count();
    let max_attempts = AUTO_CHAIN.len().min(9);
    let desync_slots = if is_tls_hello {
        (max_attempts - 1).min(eligible_count)
    } else {
        max_attempts.min(eligible_count)
    };
    let mut attempt_plan: Vec<(Option<usize>, Option<DesyncStrategy>)> =
        Vec::with_capacity(desync_slots + usize::from(is_tls_hello));
    if normalized_start == 0 {
        for (idx, strat) in AUTO_CHAIN.iter().enumerate() {
            if attempt_plan.len() >= desync_slots {
                break;
            }
            if is_eligible(idx) {
                attempt_plan.push((Some(idx), Some(*strat)));
            }
        }
    } else {
        if is_eligible(normalized_start) && attempt_plan.len() < desync_slots {
            attempt_plan.push((Some(normalized_start), Some(AUTO_CHAIN[normalized_start])));
        }
        for safe_idx in [0usize, 1usize] {
            if attempt_plan.len() < desync_slots
                && is_eligible(safe_idx)
                && !attempt_plan.iter().any(|(i, _)| *i == Some(safe_idx))
            {
                attempt_plan.push((Some(safe_idx), Some(AUTO_CHAIN[safe_idx])));
            }
        }
        for step in 1..AUTO_CHAIN.len() {
            if attempt_plan.len() >= desync_slots {
                break;
            }
            let cand_idx = (normalized_start + step) % AUTO_CHAIN.len();
            if is_eligible(cand_idx) && !attempt_plan.iter().any(|(i, _)| *i == Some(cand_idx)) {
                attempt_plan.push((Some(cand_idx), Some(AUTO_CHAIN[cand_idx])));
            }
        }
    }
    if is_tls_hello && attempt_plan.len() < max_attempts {
        attempt_plan.push((None, None));
    }
    attempt_plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_parse::{build_ipv4_udp_packet, build_ipv6_udp_packet};
    use bootfi_transport::{
        build_dns_query, dns_response_rcode, extract_dns_answers, NoopProtector,
    };
    use std::net::{SocketAddrV4, SocketAddrV6};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn prefer_ipv4_nodata_response_sets_noerror_zero_answers() -> Result<(), TransportError> {
        let query = build_dns_query(0x4242, "www.youtube.com", 28)?;
        let resp = build_dns_nodata_response(&query)
            .ok_or_else(|| TransportError::Protocol("nodata build failed".to_string()))?;
        assert_eq!(dns_response_rcode(&resp), Some(0));
        let (ips, _) = extract_dns_answers(&resp)
            .ok_or_else(|| TransportError::Protocol("answer parse failed".to_string()))?;
        assert!(ips.is_empty());
        Ok(())
    }

    #[test]
    fn t06_build_dns_attempt_plan_respects_strict_balanced_and_max_availability() {
        let fallback_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
        let backups = vec![DnsBackupEndpoint {
            url: "https://127.0.0.1:9443/dns-query".to_string(),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
        }];

        let strict_cfg = DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string()],
            fallback_mode: DnsFallbackMode::Strict,
            backup_doh: backups.clone(),
            allow_plain_udp_fallback: true,
        };
        let strict_plan = build_dns_attempt_plan(&strict_cfg, fallback_sa, true);
        assert_eq!(strict_plan.len(), 1);
        assert!(matches!(
            strict_plan[0],
            DnsPlanStep::DoH {
                is_backup: false,
                ..
            }
        ));

        let balanced_cfg = DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string()],
            fallback_mode: DnsFallbackMode::Balanced,
            backup_doh: backups.clone(),
            allow_plain_udp_fallback: true,
        };
        let balanced_plan = build_dns_attempt_plan(&balanced_cfg, fallback_sa, true);
        assert_eq!(balanced_plan.len(), 2);
        assert!(matches!(
            balanced_plan[1],
            DnsPlanStep::DoH {
                is_backup: true,
                ..
            }
        ));

        let max_no_plain = DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string()],
            fallback_mode: DnsFallbackMode::MaxAvailability,
            backup_doh: backups.clone(),
            allow_plain_udp_fallback: false,
        };
        assert_eq!(
            build_dns_attempt_plan(&max_no_plain, fallback_sa, true).len(),
            2
        );

        let max_with_plain = DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string()],
            fallback_mode: DnsFallbackMode::MaxAvailability,
            backup_doh: backups,
            allow_plain_udp_fallback: true,
        };
        let max_plan = build_dns_attempt_plan(&max_with_plain, fallback_sa, true);
        assert_eq!(max_plan.len(), 3);
        assert!(matches!(
            max_plan[2],
            DnsPlanStep::PlainUdp {
                is_backup: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn t06_independent_observers_verify_strict_balanced_and_stale_epoch_isolation(
    ) -> Result<(), TransportError> {
        async fn spawn_tcp_counter(
        ) -> Result<(u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>), TransportError> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_c = Arc::clone(&hits);
            let h = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    drop(stream);
                }
            });
            Ok((port, hits, h))
        }

        let (p_port, primary_hits, primary_task) = spawn_tcp_counter().await?;
        let (b_port, backup_hits, backup_task) = spawn_tcp_counter().await?;
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_addr = udp_sock.local_addr()?;
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits_c = Arc::clone(&udp_hits);
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                udp_hits_c.fetch_add(1, Ordering::SeqCst);
                if let Some(err_pkt) = build_dns_error_response(&buf[..n], 3) {
                    let _ = udp_sock.send_to(&err_pkt, peer).await;
                }
            }
        });

        let node = NodeConfig::direct_default();
        let query = build_dns_query(0x3131, "example.org", 1)?;
        let secrets = SecretBundle::default();
        let doh_cache = DohWinnerCache::default();
        let epoch = AtomicU64::new(1);
        let prot: SharedProtector = Arc::new(NoopProtector);

        let strict_cfg = DnsConfig::DoH {
            url: format!("https://127.0.0.1:{p_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
            fallback_mode: DnsFallbackMode::Strict,
            backup_doh: vec![DnsBackupEndpoint {
                url: format!("https://127.0.0.1:{b_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
            }],
            allow_plain_udp_fallback: true,
        };
        let out_strict = resolve_dns_over_node_checked(
            &node,
            &strict_cfg,
            &query,
            udp_addr,
            &secrets,
            Duration::from_millis(400),
            &[],
            1,
            1,
            &doh_cache,
            &Arc::new(Mutex::new(HashMap::new())),
            &epoch,
            1,
            Arc::clone(&prot),
        )
        .await;
        assert!(out_strict.result.is_err());
        assert!(primary_hits.load(Ordering::SeqCst) > 0);
        assert_eq!(backup_hits.load(Ordering::SeqCst), 0);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

        // Balanced mode hits backup observer, still ZERO hits to plain UDP.
        let bal_cfg = DnsConfig::DoH {
            url: format!("https://127.0.0.1:{p_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
            fallback_mode: DnsFallbackMode::Balanced,
            backup_doh: vec![DnsBackupEndpoint {
                url: format!("https://127.0.0.1:{b_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
            }],
            allow_plain_udp_fallback: true,
        };
        let _ = resolve_dns_over_node_checked(
            &node,
            &bal_cfg,
            &query,
            udp_addr,
            &secrets,
            Duration::from_millis(400),
            &[],
            1,
            2,
            &doh_cache,
            &Arc::new(Mutex::new(HashMap::new())),
            &epoch,
            1,
            Arc::clone(&prot),
        )
        .await;
        assert!(backup_hits.load(Ordering::SeqCst) > 0);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

        // MaxAvailability + allow_plain_udp_fallback=true reaches plain UDP responder,
        // and stale epoch prevents writing to cache/status!
        let max_cfg = DnsConfig::DoH {
            url: format!("https://127.0.0.1:{p_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
            fallback_mode: DnsFallbackMode::MaxAvailability,
            backup_doh: vec![DnsBackupEndpoint {
                url: format!("https://127.0.0.1:{b_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
            }],
            allow_plain_udp_fallback: true,
        };
        let out_max = resolve_dns_over_node_checked(
            &node,
            &max_cfg,
            &query,
            udp_addr,
            &secrets,
            Duration::from_millis(400),
            &[],
            1,
            3,
            &doh_cache,
            &Arc::new(Mutex::new(HashMap::new())),
            &epoch,
            1,
            Arc::clone(&prot),
        )
        .await;
        assert!(out_max.result.is_ok());
        assert!(out_max.using_fallback);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 1);

        // Simulate epoch change before finalize_dns_reply -> status & cache must NOT be polluted.
        epoch.store(2, Ordering::Release);
        let cache = IsolatedDnsCache::default();
        let status_slot = Mutex::new(None);
        let key = DnsCacheKey::for_node_and_dns(
            1,
            3,
            "local",
            max_cfg.config_fingerprint(),
            "example.org",
            1,
        );
        let _ = finalize_dns_reply(
            &query,
            "example.org",
            out_max,
            key.clone(),
            &cache,
            &DomainIpCache::default(),
            &status_slot,
            &epoch,
            1,
            3,
            true,
            5_000,
        );
        assert!(cache.is_empty());
        assert!(status_slot.lock().is_none());

        // DohWinnerCache is partitioned by policy_version and dns_fingerprint.
        doh_cache.set(CachedDohEndpoint {
            net_gen: 1,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: strict_cfg.config_fingerprint(),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p_port),
            host: "127.0.0.1".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        assert!(doh_cache
            .get(1, 1, "local", strict_cfg.config_fingerprint())
            .is_some());
        assert!(doh_cache
            .get(1, 2, "local", strict_cfg.config_fingerprint())
            .is_none());
        assert!(doh_cache
            .get(1, 1, "local", max_cfg.config_fingerprint())
            .is_none());

        // Strict TlsCert failure aborts without touching cache or plain fallback.
        let tls_fail_outcome = DnsResolutionOutcome {
            result: Err(TransportError::TlsCert("untrusted_cert".to_string())),
            transport: "doh",
            provider_label: "dns.quad9.net".to_string(),
            using_fallback: false,
            fallback_reason: Some("tls_cert_error".to_string()),
        };
        let _ = finalize_dns_reply(
            &query,
            "example.org",
            tls_fail_outcome,
            key,
            &cache,
            &DomainIpCache::default(),
            &status_slot,
            &epoch,
            2,
            4,
            true,
            6_000,
        );
        let st = status_slot.lock().clone();
        assert_eq!(
            st.and_then(|s| s.last_error_code),
            Some("tls_cert_error".to_string())
        );

        primary_task.abort();
        backup_task.abort();
        udp_task.abort();
        Ok(())
    }

    #[test]
    fn t14_t15_queue_drop_accounting_and_path_share_metrics() {
        struct TestOwner;
        impl OwnerResolver for TestOwner {
            fn resolve_owner(
                &self,
                _proto: TransportProto,
                _src: SocketAddr,
                _dst: SocketAddr,
            ) -> AppOwner {
                AppOwner::Unknown
            }
        }
        struct TestEventSink;
        impl EventSink for TestEventSink {
            fn on_event(&self, _event: EngineEvent) {}
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
        let (tel_tx, _tel_rx) = mpsc::channel::<TelemetryMsg>(4);
        let clock = Arc::new(bootfi_policy::SystemClock);
        let net = NetworkState::default();
        let profile = ProfileConfig {
            nodes: vec![
                NodeConfig {
                    id: "direct".to_string(),
                    name: "Direct".to_string(),
                    enabled: true,
                    priority: 100,
                    kind: NodeKind::Direct,
                },
                NodeConfig {
                    id: "wg1".to_string(),
                    name: "WG1".to_string(),
                    enabled: true,
                    priority: 10,
                    kind: NodeKind::WireGuard(bootfi_model::WireGuardConfig {
                        endpoint_host: "203.0.113.10".to_string(),
                        endpoint_port: 51820,
                        local_ipv4: Some("10.0.0.2/32".to_string()),
                        local_ipv6: None,
                        peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                            .to_string(),
                        private_key_ref: "wg1_priv".to_string(),
                        preshared_key_ref: None,
                        allowed_ips: vec!["0.0.0.0/0".to_string()],
                        keepalive_secs: Some(25),
                        mtu: 1280,
                        obfuscation: None,
                    }),
                },
            ],
            ..ProfileConfig::default()
        };
        let mut st = SessionState {
            session_id: 1,
            own_package_name: "org.bootfi.android".to_string(),
            profile: Arc::new(profile.clone()),
            network: net.clone(),
            secrets: SecretBundle::default(),
            tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            tun_dns_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            tun_dns_ipv6: None,
            direct_dns_server: None,
            wg_dns_server: None,
            max_flows: 16,
            connect_timeout: Duration::from_secs(2),
            tls_extra_roots_pem: Vec::new(),
            connect_addr_map: HashMap::new(),
            policy_version: 1,
            live_context_epoch: Arc::new(AtomicU64::new(1)),
            route_engine: RouteEngine::new(1, 1, 1, &profile.nodes),
            netstack: TcpUserspaceStack::new(1420, 16, 65536, 0),
            netstack_wake: Arc::new(Notify::new()),
            tcp_flow_meta: HashMap::new(),
            wg_tunnels: HashMap::new(),
            next_wg_tunnel_id: 1,
            wg_flows: HashMap::new(),
            wg_dns_nat: Arc::new(Mutex::new(HashMap::new())),
            udp_nat: HashMap::new(),
            next_udp_nat_id: 1,
            dns_cache: Arc::new(IsolatedDnsCache::default()),
            doh_cache: Arc::new(DohWinnerCache::default()),
            domain_ip_cache: Arc::new(DomainIpCache::default()),
            dns_status: Arc::new(Mutex::new(None)),
            desync_cache: Arc::new(DesyncStrategyCache::default()),
            inband_orchestrator: Arc::new(crate::inband_orchestrator::InBandOrchestrator::new()),
            pcap_ring: Arc::new(crate::pcap_ring::PcapRingBuffer::default()),
            tg_ws_cache: Arc::new(TelegramWsFailCache::default()),
            gfe_cache: Arc::new(RuntimeVipFailover::default()),
            proxy_pool_caches: Arc::new(Mutex::new(HashMap::new())),
            dns_tasks: tokio::task::JoinSet::new(),
            storm_sampler: IngressStormSampler::new(),
            events: EventRingBuffer::new(16),
            blocked_flows: 0,
            total_up_bytes: 0,
            total_down_bytes: 0,
            direct_up_bytes: 0,
            direct_down_bytes: 0,
            tunnel_up_bytes: 0,
            tunnel_down_bytes: 0,
            direct_established_flows: 0,
            tunnel_established_flows: 0,
            cancelled_flows: 0,
            queue_drop_full: 0,
            queue_drop_closed: 0,
            dns_failed_flows: Arc::new(AtomicU64::new(0)),
            service_health: BTreeMap::new(),
            last_health_event_ms: BTreeMap::new(),
            recovery_events_remaining: BTreeMap::new(),
            protector: Arc::new(bootfi_transport::NoopProtector),
            owner_resolver: Arc::new(TestOwner),
            event_sink: Arc::new(TestEventSink),
            clock,
            telemetry_tx: tel_tx,
            tun_out_tx: tx,
        };

        assert!(!st.is_remote_tunnel("direct"));
        assert!(st.is_remote_tunnel("wg1"));

        assert!(st.try_send_tun_out(vec![1, 2, 3]));
        assert!(!st.try_send_tun_out(vec![4, 5, 6]));
        assert_eq!(st.queue_drop_full, 1);
        assert_eq!(st.queue_drop_closed, 0);

        drop(rx);
        assert!(!st.try_send_tun_out(vec![7, 8, 9]));
        assert_eq!(st.queue_drop_closed, 1);

        let snap = st.snapshot();
        assert_eq!(snap.queue_drop_full, 1);
        assert_eq!(snap.queue_drop_closed, 1);
        assert_eq!(snap.total_up_bytes, 0);
        assert_eq!(snap.total_down_bytes, 0);
    }

    #[test]
    fn routing_hints_do_not_invalidate_live_flows_but_policy_changes_do() {
        let mut old = ProfileConfig::default();
        old.nodes.push(NodeConfig {
            id: "local".to_string(),
            name: "Local".to_string(),
            enabled: true,
            priority: 0,
            kind: NodeKind::LocalCompat(Default::default()),
        });
        let mut new = old.clone();
        if let Some(NodeConfig {
            kind: NodeKind::LocalCompat(c),
            ..
        }) = new.nodes.last_mut()
        {
            c.preferred_addresses
                .insert("test.example".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
        assert_ne!(old, new);
        assert!(only_tuning_changed(&old, &new));
        new.allow_ipv6 = !old.allow_ipv6;
        assert!(!only_tuning_changed(&old, &new));
        new.allow_ipv6 = old.allow_ipv6;
        new.revision += 1;
        assert!(!only_tuning_changed(&old, &new));
        new.revision = old.revision;
        if let Some(NodeConfig {
            kind: NodeKind::LocalCompat(c),
            ..
        }) = new.nodes.last_mut()
        {
            c.telegram_cf_proxy_enabled = !c.telegram_cf_proxy_enabled;
        }
        assert!(!only_tuning_changed(&old, &new));
    }

    #[test]
    fn split_dns_plan_and_precedence_respect_app_rules_first_vs_domain_profiles() {
        use bootfi_model::{
            AppRule, AppRuleKind, DomainProfileConfig, DomainServiceRule, WssRelayConfig,
        };
        let mut profile = ProfileConfig::default();
        let direct = NodeConfig {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            enabled: true,
            priority: 100,
            kind: NodeKind::Direct,
        };
        profile.nodes.push(direct.clone());
        profile.nodes.push(NodeConfig {
            id: "relay1".to_string(),
            name: "Relay".to_string(),
            enabled: true,
            priority: 10,
            kind: NodeKind::WssRelay(WssRelayConfig {
                url: "wss://relay.example.com/tunnel".to_string(),
                backup_urls: Vec::new(),
                auth_token_ref: None,
                sni_override: None,
                allow_ipv6: false,
                desync_mode: TcpDesyncMode::Auto,
            }),
        });
        profile.domain_profiles.push(DomainProfileConfig {
            id: "pack_ai".to_string(),
            name: "AI".to_string(),
            description: String::new(),
            enabled: true,
            builtin: true,
            strategy_chain: Vec::new(),
            rules: vec![DomainServiceRule {
                id: "chatgpt".to_string(),
                label: "ChatGPT".to_string(),
                enabled: true,
                domains: vec!["chatgpt.com".to_string()],
                cidrs: vec![],
                action: DomainRouteAction::DpiDesync {
                    mode: TcpDesyncMode::RawSplit,
                },
                dns_policy: DomainDnsPolicy::CustomDoh {
                    url: "https://dns.quad9.net/dns-query".to_string(),
                    bootstrap_ips: vec!["9.9.9.9".to_string()],
                },
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: Vec::new(),
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        });
        profile.app_rules.insert(
            "com.manual.app".to_string(),
            AppRule {
                kind: AppRuleKind::DirectOnly,
                quality: QualityProfile::Default,
                allow_direct: true,
                allowed_nodes: Vec::new(),
                dns_override: Some(DnsConfig::PlainUdp {
                    servers: vec!["8.8.8.8".to_string()],
                }),
            },
        );

        let manual_owner = AppOwner::Known {
            uid: 1001,
            package_name: "com.manual.app".to_string(),
        };
        let other_owner = AppOwner::Known {
            uid: 1002,
            package_name: "com.browser.app".to_string(),
        };
        let dns_dst = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));

        // 1. Other app gets CustomDoh plan for chatgpt.com
        let (_, plan_browser) = resolve_dns_plan_for_owner_parts(
            &profile,
            &other_owner,
            "chatgpt.com",
            dns_dst,
            &direct,
        );
        assert!(matches!(
            plan_browser,
            DnsOverridePlan::ExplicitDns(ref cfg)
                if matches!(cfg.as_ref(), DnsConfig::DoH { url, .. } if url == "https://dns.quad9.net/dns-query")
        ));

        // 2. Default AppRulesFirst: manual app uses its explicit dns_override instead of domain pack
        let (_, plan_manual) = resolve_dns_plan_for_owner_parts(
            &profile,
            &manual_owner,
            "chatgpt.com",
            dns_dst,
            &direct,
        );
        assert!(matches!(
            plan_manual,
            DnsOverridePlan::ExplicitDns(ref cfg)
                if matches!(cfg.as_ref(), DnsConfig::PlainUdp { .. })
        ));

        // 3. Switching to DomainProfilesFirst makes chatgpt.com CustomDoh win over app rule
        profile.rule_precedence = RulePrecedenceMode::DomainProfilesFirst;
        let (_, plan_flipped) = resolve_dns_plan_for_owner_parts(
            &profile,
            &manual_owner,
            "chatgpt.com",
            dns_dst,
            &direct,
        );
        assert!(matches!(
            plan_flipped,
            DnsOverridePlan::ExplicitDns(ref cfg)
                if matches!(cfg.as_ref(), DnsConfig::DoH { url, .. } if url == "https://dns.quad9.net/dns-query")
        ));
    }

    #[test]
    fn http_host_extractor_and_domain_ip_cache_work() {
        let req = b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n";
        assert_eq!(
            extract_http_host_header(req).as_deref(),
            Some("api.openai.com")
        );
        let not_http = b"\x16\x03\x01\x00\x50hello";
        assert_eq!(extract_http_host_header(not_http), None);

        // Minimal valid DNS response with A record 104.18.32.47 for example.com (ID=1, 1Q, 1A)
        let mut resp = Vec::new();
        resp.extend_from_slice(&[
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        resp.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04,
        ]);
        resp.extend_from_slice(&[104, 18, 32, 47]);

        let cache = DomainIpCache::default();
        cache.insert_answers("api.openai.com", &resp, 1_000);
        let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47));
        assert_eq!(cache.lookup(ip, 50_000).as_deref(), Some("api.openai.com"));
        cache.clear();
        assert_eq!(cache.lookup(ip, 50_000), None);
    }

    #[test]
    fn icmp_port_unreachable_builds_valid_v4_and_v6_packets() {
        let udp_v4 = build_ipv4_udp_packet(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 40001),
            SocketAddrV4::new(Ipv4Addr::new(142, 250, 74, 14), 443),
            &[0x43; 32],
        );
        let icmp_v4 = match build_icmp_port_unreachable(&udp_v4) {
            Some(p) => p,
            None => panic!("expected IPv4 ICMP Port Unreachable packet"),
        };
        assert_eq!(icmp_v4[0] >> 4, 4);
        assert_eq!(icmp_v4[9], 1);
        assert_eq!(&icmp_v4[12..16], &[142, 250, 74, 14]);
        assert_eq!(&icmp_v4[16..20], &[198, 18, 0, 1]);
        assert_eq!(icmp_v4[20], 3);
        assert_eq!(icmp_v4[21], 3);

        let udp_v6 = build_ipv6_udp_packet(
            SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1), 40002, 0, 0),
            SocketAddrV6::new(
                Ipv6Addr::new(0x2a00, 0x1450, 0x4010, 0, 0, 0, 0, 0x200e),
                443,
                0,
                0,
            ),
            &[0x43; 32],
        );
        let icmp_v6 = match build_icmp_port_unreachable(&udp_v6) {
            Some(p) => p,
            None => panic!("expected IPv6 ICMPv6 Port Unreachable packet"),
        };
        assert_eq!(icmp_v6[0] >> 4, 6);
        assert_eq!(icmp_v6[6], 58);
        assert_eq!(icmp_v6[40], 1);
        assert_eq!(icmp_v6[41], 4);
    }

    #[test]
    fn udp_packet_builders_reject_oversized_and_preserve_limits() {
        let s4 = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53);
        let d4 = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 40000);
        assert!(try_build_ipv4_udp_packet(s4, d4, &vec![0u8; 65_507]).is_some());
        assert!(try_build_ipv4_udp_packet(s4, d4, &vec![0u8; 65_508]).is_none());
        assert_eq!(
            build_ipv4_udp_packet(s4, d4, &vec![0u8; 70_000]).len(),
            65_535
        );

        let s6 = SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2), 53, 0, 0);
        let d6 = SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1), 40000, 0, 0);
        assert!(try_build_ipv6_udp_packet(s6, d6, &vec![0u8; 65_527]).is_some());
        assert!(try_build_ipv6_udp_packet(s6, d6, &vec![0u8; 65_528]).is_none());
        assert_eq!(
            build_ipv6_udp_packet(s6, d6, &vec![0u8; 70_000]).len(),
            40 + 65_535
        );
    }

    #[test]
    fn wg_dns_nat_retains_mapping_for_duplicate_replies_until_ttl() {
        let map: WgDnsNatMap = Arc::new(Mutex::new(HashMap::new()));
        let wg_client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let orig_client = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let orig_dns = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        map.lock().insert(
            (wg_client, 51234),
            WgDnsNatEntry {
                node_id: "wg1".to_string(),
                target_dns_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                orig_dns_ip: orig_dns,
                orig_dns_port: 53,
                orig_client_ip: orig_client,
                created_ms: 1_000,
            },
        );

        let reply_from_wg = build_ipv4_udp_packet(
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 51234),
            b"dns-resp-payload",
        );
        let parsed = match parse_ip_packet(&reply_from_wg) {
            Some(p) => p,
            None => panic!("expected parsed packet"),
        };

        // First and duplicate second reply both preserve orig_dns -> orig_client rewrite.
        let r1 = rewrite_wg_dns_reply_packet(&map, "wg1", 1_500, &parsed, &reply_from_wg);
        let r2 = rewrite_wg_dns_reply_packet(&map, "wg1", 2_000, &parsed, &reply_from_wg);
        assert!(r1.is_some());
        assert_eq!(r1, r2);
        // Spoofed node_id or source IP must be rejected.
        assert!(rewrite_wg_dns_reply_packet(&map, "wg2", 1_500, &parsed, &reply_from_wg).is_none());
        let rewritten = match r1 {
            Some(p) => p,
            None => panic!("expected rewritten packet"),
        };
        let rp = match parse_ip_packet(&rewritten) {
            Some(p) => p,
            None => panic!("expected parsed rewritten packet"),
        };
        assert_eq!(rp.src_ip, orig_dns);
        assert_eq!(rp.dst_ip, orig_client);

        // After TTL expiration, entry is evicted and unsolicited DNS reply returns None.
        assert!(rewrite_wg_dns_reply_packet(
            &map,
            "wg1",
            1_000 + WG_DNS_NAT_TTL_MS + 1,
            &parsed,
            &reply_from_wg
        )
        .is_none());
        assert!(map.lock().is_empty());
    }

    #[tokio::test]
    async fn proxy_dns_cascades_across_dot_to_backup_and_socks5_balanced_blocks_sys_dns() {
        let prot: SharedProtector = Arc::new(NoopProtector);
        let doh_cache = DohWinnerCache::default();
        let epoch = AtomicU64::new(1);
        let query = match build_dns_query(0x7777, "example.org", 1) {
            Ok(q) => q,
            Err(e) => panic!("query build failed: {e}"),
        };

        // 1. BUG-006: SOCKS5 with remote_dns=false and empty bootstrap_ips in Balanced must NOT leak to system DNS.
        let s5_l = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind failed: {e}"),
        };
        let s5_addr = match s5_l.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("addr failed: {e}"),
        };
        let s5_node = NodeConfig {
            id: "s5".to_string(),
            name: "SOCKS5".to_string(),
            enabled: true,
            priority: 10,
            kind: NodeKind::Socks5(bootfi_model::Socks5Config {
                host: "127.0.0.1".to_string(),
                port: s5_addr.port(),
                username: None,
                password_ref: None,
                udp_associate: false,
                remote_dns: false,
                allow_ipv6: false,
                allow_insecure_plaintext_auth: false,
            }),
        };
        let balanced_doh = DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: Vec::new(),
            fallback_mode: DnsFallbackMode::Balanced,
            backup_doh: Vec::new(),
            allow_plain_udp_fallback: true,
        };
        let s5_out = resolve_dns_over_node_checked(
            &s5_node,
            &balanced_doh,
            &query,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            &SecretBundle::default(),
            Duration::from_millis(600),
            &[],
            1,
            1,
            &doh_cache,
            &Arc::new(Mutex::new(HashMap::new())),
            &epoch,
            1,
            Arc::clone(&prot),
        )
        .await;
        assert!(matches!(
            s5_out.result,
            Err(TransportError::InvalidConfig(_))
        ));

        // 2. BUG-005: HTTP CONNECT DoT node must try primary DoT, then backup DoH, then MaxAvailability TCP fallback.
        let http_l = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("http proxy bind failed: {e}"),
        };
        let http_addr = match http_l.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("http proxy addr failed: {e}"),
        };
        let connect_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let connect_targets_srv = Arc::clone(&connect_targets);
        let q_clone = query.clone();
        let http_srv = tokio::spawn(async move {
            for idx in 0..3 {
                let Ok((mut s, _)) = http_l.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some(first_line) = req.lines().next() {
                    connect_targets_srv.lock().push(first_line.to_string());
                }
                if idx < 2 {
                    // Reject primary DoT and backup DoH with 502 so cascade advances cleanly.
                    let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                } else {
                    // Accept third attempt (MaxAvailability PlainUdp/TCP fallback) and return a DNS response.
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let mut len_buf = [0u8; 2];
                    if s.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        let mut qbody = vec![0u8; qlen];
                        if s.read_exact(&mut qbody).await.is_ok() {
                            let mut resp = q_clone.clone();
                            resp[2] = 0x81;
                            resp[3] = 0x80;
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            let _ = s.write_all(&framed).await;
                        }
                    }
                }
            }
        });

        let http_node = NodeConfig {
            id: "hp1".to_string(),
            name: "HTTP".to_string(),
            enabled: true,
            priority: 10,
            kind: NodeKind::HttpProxy(bootfi_model::HttpProxyConfig {
                host: "127.0.0.1".to_string(),
                port: http_addr.port(),
                username: None,
                password_ref: None,
                allow_ipv6: false,
                allow_insecure_plaintext_auth: false,
            }),
        };
        let dot_max_cfg = DnsConfig::DoT {
            host: "dot.primary.test".to_string(),
            port: 853,
            bootstrap_ips: Vec::new(),
            fallback_mode: DnsFallbackMode::MaxAvailability,
            backup_doh: vec![DnsBackupEndpoint {
                url: "https://backup.doh.test/dns-query".to_string(),
                bootstrap_ips: Vec::new(),
            }],
            allow_plain_udp_fallback: true,
        };
        let http_out = resolve_dns_over_node_checked(
            &http_node,
            &dot_max_cfg,
            &query,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), 53),
            &SecretBundle::default(),
            Duration::from_secs(2),
            &[],
            1,
            1,
            &doh_cache,
            &Arc::new(Mutex::new(HashMap::new())),
            &epoch,
            1,
            Arc::clone(&prot),
        )
        .await;
        assert!(http_out.result.is_ok());
        assert!(http_out.using_fallback);
        assert_eq!(http_out.transport, "plain_udp_fallback");
        assert_eq!(http_out.provider_label, "198.51.100.53");
        let seen = connect_targets.lock().clone();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].contains("dot.primary.test:853"));
        assert!(seen[1].contains("backup.doh.test:443"));
        assert!(seen[2].contains("198.51.100.53:53"));
        let _ = http_srv.await;
    }

    #[tokio::test]
    async fn verified_plain_route_keeps_fallback_and_role_telemetry(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut hello = vec![22, 3, 1, 0, 64, 1, 0, 0, 60];
        hello.resize(69, 0);
        let original = hello.clone();
        let (_sender, rx) = mpsc::channel(4);
        let (tx, mut downstream) = mpsc::channel(4);
        let (events, mut messages) = mpsc::channel(4);
        let compat = LocalCompatProfile::default();
        let client = continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            None,
            Some("youtube".into()),
            None,
            true,
            QualityProfile::Video,
            Duration::from_secs(1),
            Instant::now(),
            hello.len() as u64,
            false,
            hello,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            rx,
            tx,
            Arc::default(),
            events,
            1,
            2,
            3,
        );
        let server = async {
            let (mut stream, _) = listener.accept().await?;
            let mut first = vec![0; original.len()];
            stream.read_exact(&mut first).await?;
            assert_eq!(first, original);
            drop(stream);
            let (mut reserve, _) = listener.accept().await?;
            let mut record = [0; 5];
            reserve.read_exact(&mut record).await?;
            assert_eq!(&record[..3], &[22, 3, 1]);
            let len = u16::from_be_bytes([record[3], record[4]]) as usize;
            let mut data = vec![0; len];
            reserve.read_exact(&mut data).await?;
            assert_eq!(data[0], 1);
            if len < 64 {
                reserve.read_exact(&mut record).await?;
                let mut rest = vec![0; 64 - len];
                reserve.read_exact(&mut rest).await?;
                data.extend(rest);
            }
            assert_eq!(data, original[5..]);
            reserve.write_all(b"response").await?;
            reserve.shutdown().await?;
            Ok::<_, std::io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            let ((), result) = tokio::join!(client, server);
            result
        })
        .await??;
        assert_eq!(downstream.recv().await, Some(b"response".to_vec()));
        assert!(matches!(
            messages.recv().await,
            Some(TelemetryMsg::ServiceHealthUpdate {
                epoch: (2, 3),
                service_category: "youtube",
                used_fallback: true,
                down_bytes: 8,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn udp_quality_uses_reply_timing_and_interarrival_variation() {
        let mut timing = UdpTiming::default();
        assert_eq!(timing.first_ms, None);
        for ms in [41, 61, 91, 111] {
            timing.observe(ms);
        }
        assert_eq!(timing.first_ms, Some(41));
        assert_eq!(timing.jitter(), 10);
    }

    #[test]
    fn auto_attempt_plan_covers_wave2_and_plain_tls_fallback() {
        let from_zero = build_auto_attempt_plan(0, true, true);
        assert_eq!(from_zero.len(), 9);
        assert_eq!(from_zero.last(), Some(&(None, None)));
        assert!(from_zero
            .iter()
            .any(|(idx_opt, _)| idx_opt.is_some_and(|i| i >= 6)));

        let rotated = build_auto_attempt_plan(12, true, true);
        assert_eq!(rotated.len(), 9);
        assert_eq!(rotated[0].0, Some(12));
        assert_eq!(rotated.last(), Some(&(None, None)));

        let non_tls = build_auto_attempt_plan(0, false, true);
        assert_eq!(non_tls.len(), 9);
        assert!(non_tls
            .iter()
            .all(|(idx_opt, strat)| idx_opt.is_some() && strat.is_some()));
    }

    #[tokio::test]
    async fn gfe_fallback_connects_to_cached_ip_for_youtubei_and_skips_non_gfe_hosts(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let local_port = listener.local_addr()?.port();
        let blocked_vip_ip = IpAddr::V4(Ipv4Addr::new(172, 217, 114, 4));
        let public_gfe_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147));
        let gfe_cache = RuntimeVipFailover::default();
        let prot: SharedProtector = Arc::new(bootfi_transport::NoopProtector);

        // Private loopback IPs must never be recorded as production GFE candidates; public GFE IP is cached per /20.
        gfe_cache
            .gfe
            .record_working_ip(1, blocked_vip_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(gfe_cache.gfe.cached_ip(1, blocked_vip_ip), None);
        gfe_cache
            .gfe
            .record_working_ip(1, blocked_vip_ip, public_gfe_ip);
        assert_eq!(
            gfe_cache.gfe.cached_ip(1, blocked_vip_ip),
            Some(public_gfe_ip)
        );

        assert!(!is_google_gfe_eligible_host(
            "rr1---sn-test.googlevideo.com"
        ));
        assert!(!is_google_gfe_eligible_host("example.com"));
        assert!(is_google_gfe_eligible_host("youtubei.googleapis.com"));

        // Unreachable port + non-GFE hosts (`googlevideo.com` / `example.com`) fail without GFE lookup.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let closed_port = closed_listener.local_addr()?.port();
        drop(closed_listener);
        let closed_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), closed_port);
        for host in ["rr1---sn-test.googlevideo.com", "example.com"] {
            let res = connect_tcp_with_fallbacks_inner(
                closed_sa,
                Duration::from_millis(150),
                &prot,
                None,
                None,
                false,
                Some(host),
                &gfe_cache,
                1,
                closed_port,
            )
            .await;
            assert!(res.is_err());
        }

        // Eligible host on reachable address connects normally without touching GFE fallback.
        let accept_task = tokio::spawn(async move { listener.accept().await });
        let _stream = connect_tcp_with_fallbacks_inner(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), local_port),
            Duration::from_millis(300),
            &prot,
            None,
            None,
            false,
            Some("youtubei.googleapis.com"),
            &gfe_cache,
            1,
            local_port,
        )
        .await?;
        assert!(accept_task.await?.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn wa_vip_fallback_connects_to_cached_ip_for_mmg_and_skips_chat_and_regional_media(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let local_port = listener.local_addr()?.port();
        let blocked_wa_vip = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
        let working_wa_vip = IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32));
        let vip_failover = RuntimeVipFailover::default();
        let prot: SharedProtector = Arc::new(bootfi_transport::NoopProtector);

        vip_failover.wa.record_working_ip(
            1,
            blocked_wa_vip,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        );
        assert_eq!(vip_failover.wa.cached_ip(1, blocked_wa_vip), None);
        vip_failover
            .wa
            .record_working_ip(1, blocked_wa_vip, working_wa_vip);
        assert_eq!(
            vip_failover.wa.cached_ip(1, blocked_wa_vip),
            Some(working_wa_vip)
        );

        assert!(is_whatsapp_mmx_eligible_host("mmg.whatsapp.net"));
        assert!(is_whatsapp_mmx_eligible_host("www.whatsapp.com"));
        assert!(!is_whatsapp_mmx_eligible_host("e1.whatsapp.net"));
        assert!(!is_whatsapp_mmx_eligible_host("g.whatsapp.net"));
        assert!(!is_whatsapp_mmx_eligible_host("chat.cdn.whatsapp.net"));
        assert!(!is_whatsapp_mmx_eligible_host(
            "media-arn2-1.cdn.whatsapp.net"
        ));
        assert!(!is_whatsapp_mmx_eligible_host(
            "media.fhel3-1.fna.whatsapp.net"
        ));

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let closed_port = closed_listener.local_addr()?.port();
        drop(closed_listener);
        let closed_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), closed_port);
        for host in [
            "e1.whatsapp.net",
            "chat.cdn.whatsapp.net",
            "media.fhel3-1.fna.whatsapp.net",
        ] {
            let res = connect_tcp_with_fallbacks_inner(
                closed_sa,
                Duration::from_millis(150),
                &prot,
                None,
                None,
                false,
                Some(host),
                &vip_failover,
                1,
                closed_port,
            )
            .await;
            assert!(res.is_err());
        }

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let _stream = connect_tcp_with_fallbacks_inner(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), local_port),
            Duration::from_millis(300),
            &prot,
            None,
            None,
            false,
            Some("mmg.whatsapp.net"),
            &vip_failover,
            1,
            local_port,
        )
        .await?;
        assert!(accept_task.await?.is_ok());
        Ok(())
    }

    #[test]
    fn classify_flow_service_maps_sni_dc_ip_and_packages() {
        assert_eq!(
            classify_flow_service(
                Some("mmg.whatsapp.net"),
                IpAddr::V4(Ipv4Addr::new(157, 240, 1, 54)),
                None,
                None,
            ),
            Some("whatsapp")
        );
        assert_eq!(
            classify_flow_service(
                None,
                IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)),
                None,
                None,
            ),
            Some("telegram")
        );
        assert_eq!(
            classify_flow_service(
                None,
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                Some("com.whatsapp"),
                None,
            ),
            Some("whatsapp")
        );
        assert_eq!(
            classify_flow_service(
                None,
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                Some("com.google.android.youtube"),
                None,
            ),
            Some("youtube")
        );
        assert_eq!(
            classify_flow_service(
                Some("example.com"),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                Some("com.android.chrome"),
                None,
            ),
            None
        );
    }

    #[test]
    fn service_runtime_health_tracks_stalls_and_fallbacks_without_wiping_failures() {
        let mut health = BTreeMap::new();

        // Explicit fallback succeeded after raw_oob failed: records fallback_count & last_failed_strategy
        // WITHOUT incrementing success_count or wiping consecutive_failures.
        apply_service_health_update(
            &mut health,
            "whatsapp",
            Some("split1_disorder_sni".to_string()),
            Some("raw_oob".to_string()),
            20_000,
            false,
            true,
            None,
        );
        let wa = health.get("whatsapp").cloned().unwrap_or_default();
        assert_eq!(wa.fallback_count, 1);
        assert_eq!(wa.fallback_success_count, 1);
        assert_eq!(wa.success_count, 0);
        assert_eq!(wa.last_failed_strategy.as_deref(), Some("raw_oob"));

        // Mid-stream 16KB stall increments failure_count, stall_count, and consecutive_failures.
        apply_service_health_update(
            &mut health,
            "whatsapp",
            Some("raw_oob".to_string()),
            Some("raw_oob".to_string()),
            16_384,
            true,
            false,
            Some(FailureClass::BlackholeZeroDownstream),
        );
        let wa2 = health.get("whatsapp").cloned().unwrap_or_default();
        assert_eq!(wa2.failure_count, 1);
        assert_eq!(wa2.stall_count, 1);
        assert_eq!(wa2.consecutive_failures, 1);
        assert_eq!(wa2.last_failed_strategy.as_deref(), Some("raw_oob"));

        // Clean YouTube success does NOT touch WhatsApp and updates YouTube cleanly.
        apply_service_health_update(
            &mut health,
            "youtube",
            Some("raw_split".to_string()),
            None,
            64_000,
            false,
            false,
            None,
        );
        let yt = health.get("youtube").cloned().unwrap_or_default();
        assert_eq!(yt.success_count, 1);
        assert_eq!(yt.consecutive_failures, 0);
        assert_eq!(yt.active_strategy.as_deref(), Some("raw_split"));
        assert_eq!(
            health.get("whatsapp").map(|w| w.consecutive_failures),
            Some(1)
        );
    }

    #[test]
    fn service_health_events_throttle_repeated_failures_and_emit_recovery_immediately() {
        let mut h = ServiceRuntimeHealth {
            consecutive_failures: 1,
            ..Default::default()
        };
        assert!(!should_emit_service_health_event(
            0, &h, false, false, 0, true, None, 1_000
        ));

        h.consecutive_failures = 2;
        assert!(should_emit_service_health_event(
            1, &h, false, false, 0, true, None, 2_000
        ));

        h.consecutive_failures = 3;
        assert!(!should_emit_service_health_event(
            2,
            &h,
            false,
            false,
            0,
            true,
            Some(2_000),
            6_999
        ));
        assert!(should_emit_service_health_event(
            2,
            &h,
            false,
            false,
            0,
            true,
            Some(2_000),
            7_000
        ));

        h.consecutive_failures = 0;
        assert!(should_emit_service_health_event(
            3,
            &h,
            false,
            false,
            1_024,
            false,
            Some(7_000),
            7_100
        ));

        let reserve = ServiceRuntimeHealth {
            fallback_success_count: 1,
            ..Default::default()
        };
        assert!(should_emit_service_health_event(
            0, &reserve, false, true, 512, false, None, 10_000
        ));
        assert!(!should_emit_service_health_event(
            0,
            &reserve,
            false,
            true,
            512,
            false,
            Some(10_000),
            12_000
        ));
    }

    #[test]
    fn runtime_vip_failover_stores_cf_clean_edges() {
        let failover = RuntimeVipFailover::default();
        let blocked = IpAddr::V4(Ipv4Addr::new(104, 16, 12, 5));
        let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 67, 0, 1)), 8443);
        failover.cf.record_success(Some(blocked), clean);
        assert_eq!(failover.cf.cached_for_blocked(Some(blocked)), vec![clean]);
    }

    #[tokio::test]
    async fn whatsapp_noise_bypasses_oob_ttl_and_mss_clamping(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut wa_frame = b"WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
        wa_frame.extend_from_slice(&[0x7au8; 32]);
        let expected = wa_frame.clone();
        let (_up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel(4);
        let (tel_tx, mut tel_rx) = mpsc::channel(4);
        let compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Ttl3DisorderOob,
            tcp_mss: Some(88),
            fake_ttl: 3,
            ..LocalCompatProfile::default()
        };
        let client = continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            Some("com.whatsapp".into()),
            Some("whatsapp".into()),
            Some("g.whatsapp.net".into()),
            false,
            QualityProfile::Voice,
            Duration::from_secs(1),
            Instant::now(),
            wa_frame.len() as u64,
            false,
            wa_frame,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            up_rx,
            down_tx,
            Arc::default(),
            tel_tx,
            1,
            1,
            1,
        );
        let server = async {
            let (mut stream, _) = listener.accept().await?;
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, expected);
            let mut resp = vec![0x00, 0x00, 0x40, 0x1a, 0x3e];
            resp.resize(3 + 0x40, 0x33);
            stream.write_all(&resp).await?;
            stream.shutdown().await?;
            Ok::<(), std::io::Error>(())
        };
        let ((), srv_res) = tokio::join!(client, server);
        srv_res?;
        let chunk = down_rx
            .recv()
            .await
            .ok_or("expected Noise ServerHello response")?;
        assert_eq!(&chunk[..4], &[0x00, 0x00, 0x40, 0x1a]);
        let mut saw_direct = false;
        while let Ok(msg) = tel_rx.try_recv() {
            if let TelemetryMsg::ServiceHealthUpdate { strategy_name, .. } = msg {
                assert_eq!(strategy_name.as_deref(), Some("direct"));
                saw_direct = true;
            }
        }
        assert!(saw_direct, "expected whatsapp direct health telemetry");
        Ok(())
    }

    #[tokio::test]
    async fn whatsapp_split_ed_and_wa_noise_handshake_streams_without_deadlock(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let part1 = b"ED\x00\x01\x00\x00\x04edge".to_vec();
        let part2 = b"WA\x06\x03".to_vec();
        let mut part3 = vec![0x00, 0x00, 0x24, 0x12, 0x22, 0x0a, 0x20];
        part3.extend_from_slice(&[0x5au8; 32]);

        let mut expected_handshake = Vec::new();
        expected_handshake.extend_from_slice(&part1);
        expected_handshake.extend_from_slice(&part2);
        expected_handshake.extend_from_slice(&part3);

        let (up_tx, up_rx) = mpsc::channel(8);
        let (down_tx, mut down_rx) = mpsc::channel(8);
        let (tel_tx, _tel_rx) = mpsc::channel(8);
        let compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Ttl3DisorderOob,
            tcp_mss: Some(88),
            fake_ttl: 3,
            ..LocalCompatProfile::default()
        };

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut got = vec![0u8; expected_handshake.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, expected_handshake);

            let mut srv_hello = vec![0x00, 0x00, 0x40, 0x1a, 0x3e];
            srv_hello.resize(3 + 0x40, 0x22);
            stream.write_all(&srv_hello).await?;
            stream.flush().await?;

            // Bidirectional chat message exchange after handshake completes.
            let mut chat_in = [0u8; 9];
            stream.read_exact(&mut chat_in).await?;
            assert_eq!(&chat_in, b"PING_CHAT");
            stream.write_all(b"PONG_CHAT").await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });

        let client_task = tokio::spawn(continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            Some("com.whatsapp".into()),
            Some("whatsapp".into()),
            Some("g.whatsapp.net".into()),
            false,
            QualityProfile::Voice,
            Duration::from_secs(2),
            Instant::now(),
            part1.len() as u64,
            false,
            part1,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            up_rx,
            down_tx,
            Arc::default(),
            tel_tx,
            1,
            1,
            1,
        ));

        tokio::time::sleep(Duration::from_millis(120)).await;
        up_tx.send(part2).await?;
        tokio::time::sleep(Duration::from_millis(120)).await;
        up_tx.send(part3).await?;

        let srv_hello_chunk = tokio::time::timeout(Duration::from_secs(3), down_rx.recv())
            .await?
            .ok_or("expected ServerHello after split ED+WA handshake")?;
        assert_eq!(&srv_hello_chunk[..4], &[0x00, 0x00, 0x40, 0x1a]);

        up_tx.send(b"PING_CHAT".to_vec()).await?;
        up_tx.send(Vec::new()).await?;
        let mut chat_out = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv()).await?
        {
            if chunk.is_empty() {
                break;
            }
            chat_out.extend_from_slice(&chunk);
        }
        assert_eq!(&chat_out, b"PONG_CHAT");

        client_task.await?;
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn whatsapp_port443_binary_without_domain_cache_bypasses_oob_desync(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let non_wa_binary = [0x99u8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00];
        assert!(should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            false,
            None,
            443,
            Some("whatsapp"),
        ));
        assert!(should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            false,
            None,
            5222,
            Some("whatsapp"),
        ));
        assert!(!should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            false,
            None,
            8080,
            Some("whatsapp"),
        ));
        assert!(!should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            true,
            false,
            None,
            443,
            Some("whatsapp"),
        ));
        assert!(!should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            true,
            None,
            443,
            Some("whatsapp"),
        ));
        assert!(!should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            false,
            None,
            443,
            Some("youtube"),
        ));
        assert!(!should_bypass_desync_for_whatsapp_chat(
            &non_wa_binary,
            false,
            false,
            None,
            443,
            None,
        ));
        let ed_payload = b"ED\x00\x01\x00\x00\x04edge".to_vec();
        assert!(should_bypass_desync_for_whatsapp_chat(
            &ed_payload,
            false,
            false,
            None,
            12345,
            None,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        // End-to-end check on ephemeral port using ED header without domain cache.
        let payload = ed_payload;
        let expected = payload.clone();
        let (_up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel(4);
        let (tel_tx, mut tel_rx) = mpsc::channel(4);
        let compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Ttl3DisorderOob,
            tcp_mss: Some(88),
            fake_ttl: 3,
            ..LocalCompatProfile::default()
        };

        let client = continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            Some("com.whatsapp".into()),
            None,
            None,
            false,
            QualityProfile::Voice,
            Duration::from_secs(1),
            Instant::now(),
            payload.len() as u64,
            false,
            payload,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            up_rx,
            down_tx,
            Arc::default(),
            tel_tx,
            1,
            1,
            1,
        );
        let server = async {
            let (mut stream, _) = listener.accept().await?;
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, expected);
            stream.write_all(b"OK_RAW").await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(())
        };
        let ((), srv_res) = tokio::join!(client, server);
        srv_res?;
        let reply = down_rx.recv().await.ok_or("expected server reply")?;
        assert_eq!(&reply, b"OK_RAW");
        let mut saw_direct = false;
        while let Ok(msg) = tel_rx.try_recv() {
            if let TelemetryMsg::ServiceHealthUpdate { strategy_name, .. } = msg {
                assert_eq!(strategy_name.as_deref(), Some("direct"));
                saw_direct = true;
            }
        }
        assert!(
            saw_direct,
            "expected com.whatsapp binary flow to bypass desync via direct path"
        );
        Ok(())
    }

    #[tokio::test]
    async fn auto_mode_single_attempt_multi_write_non_tls_does_not_deadlock(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let part1 = b"GET /test HTTP/1.1\r\n".to_vec();
        let part2 = b"Host: example.com\r\n\r\n".to_vec();
        let mut expected = part1.clone();
        expected.extend_from_slice(&part2);

        let (up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel(4);
        let (tel_tx, _tel_rx) = mpsc::channel(4);
        let compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Auto,
            http_host_mix: false,
            ..LocalCompatProfile::default()
        };

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, expected);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });

        let client_task = tokio::spawn(continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            None,
            None,
            None,
            false,
            QualityProfile::Default,
            Duration::from_secs(2),
            Instant::now(),
            part1.len() as u64,
            false,
            part1,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            up_rx,
            down_tx,
            Arc::default(),
            tel_tx,
            1,
            1,
            1,
        ));

        tokio::time::sleep(Duration::from_millis(80)).await;
        up_tx.send(part2).await?;
        up_tx.send(Vec::new()).await?;

        let started = Instant::now();
        let mut resp = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv()).await?
        {
            if chunk.is_empty() {
                break;
            }
            resp.extend_from_slice(&chunk);
        }
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "should respond immediately without waiting for 1400ms read timeout"
        );
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
        client_task.await?;
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn virtual_tun_dns_non53_port_returns_instant_tcp_rst_without_block_count(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::tun_io::create_channel_tun_pair;
        use smoltcp::wire::{IpAddress, Ipv4Packet, Ipv6Packet, TcpControl, TcpPacket, TcpRepr};

        struct DummyOwner;
        impl OwnerResolver for DummyOwner {
            fn resolve_owner(
                &self,
                _proto: TransportProto,
                _src: SocketAddr,
                _dst: SocketAddr,
            ) -> AppOwner {
                AppOwner::Unknown
            }
        }
        let (engine_tun, client_tun) = create_channel_tun_pair(32);
        let cfg = BootfiSessionConfig {
            tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            tun_dns_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            tun_dns_ipv6: Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2))),
            ..BootfiSessionConfig::default()
        };
        let handle = BootfiSession::start_with_system_clock(
            cfg,
            TunHandle::Channel(engine_tun),
            Arc::new(NoopProtector),
            Arc::new(DummyOwner),
            Arc::new(NoopEventSink),
        );

        // IPv4 TCP SYN -> 198.18.0.2:853 (Android netd Private DNS probe)
        let syn_repr = TcpRepr {
            src_port: 44444,
            dst_port: 853,
            control: TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(100),
            ack_number: None,
            window_len: 65_535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let mut syn_v4 = vec![0u8; 40];
        let src_v4 = Ipv4Addr::new(198, 18, 0, 1);
        let dst_v4 = Ipv4Addr::new(198, 18, 0, 2);
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut syn_v4);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(40);
            ip.set_hop_limit(64);
            ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
            ip.set_src_addr(src_v4);
            ip.set_dst_addr(dst_v4);
            ip.fill_checksum();
        }
        {
            let mut tcp = TcpPacket::new_unchecked(&mut syn_v4[20..]);
            syn_repr.emit(
                &mut tcp,
                &IpAddress::Ipv4(src_v4),
                &IpAddress::Ipv4(dst_v4),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            tcp.fill_checksum(&IpAddress::Ipv4(src_v4), &IpAddress::Ipv4(dst_v4));
        }
        client_tun.send(syn_v4).await?;
        let rst_v4 = tokio::time::timeout(Duration::from_secs(1), client_tun.recv())
            .await?
            .ok_or("expected instant IPv4 TCP RST")?;
        let p4 = parse_ip_packet(&rst_v4).ok_or("invalid IPv4 RST packet")?;
        assert!(p4.tcp.is_some_and(|t| t.rst));
        assert_eq!(p4.src_ip, IpAddr::V4(dst_v4));
        assert_eq!(p4.src_port, 853);

        // IPv6 TCP SYN -> [fd00:b007::2]:853
        let mut syn_v6 = vec![0u8; 60];
        let src_v6 = Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1);
        let dst_v6 = Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2);
        {
            let mut ip6 = Ipv6Packet::new_unchecked(&mut syn_v6);
            ip6.set_version(6);
            ip6.set_payload_len(20);
            ip6.set_next_header(smoltcp::wire::IpProtocol::Tcp);
            ip6.set_hop_limit(64);
            ip6.set_src_addr(src_v6);
            ip6.set_dst_addr(dst_v6);
        }
        {
            let mut tcp = TcpPacket::new_unchecked(&mut syn_v6[40..]);
            syn_repr.emit(
                &mut tcp,
                &IpAddress::Ipv6(src_v6),
                &IpAddress::Ipv6(dst_v6),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            tcp.fill_checksum(&IpAddress::Ipv6(src_v6), &IpAddress::Ipv6(dst_v6));
        }
        client_tun.send(syn_v6).await?;
        let rst_v6 = tokio::time::timeout(Duration::from_secs(1), client_tun.recv())
            .await?
            .ok_or("expected instant IPv6 TCP RST")?;
        let p6 = parse_ip_packet(&rst_v6).ok_or("invalid IPv6 RST packet")?;
        assert!(p6.tcp.is_some_and(|t| t.rst));
        assert_eq!(p6.src_ip, IpAddr::V6(dst_v6));
        assert_eq!(p6.src_port, 853);

        let snap = handle.status().await?;
        assert_eq!(snap.blocked_flows, 0);
        handle.stop(Duration::from_secs(2)).await;
        Ok(())
    }

    #[tokio::test]
    async fn connectivity_check_204_http_probe_bypasses_http_host_mix_and_oob(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let req =
            b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n".to_vec();
        let expected = req.clone();
        let (_up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel(4);
        let (tel_tx, _tel_rx) = mpsc::channel(4);
        let compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Oob,
            http_host_mix: true,
            ..LocalCompatProfile::default()
        };

        let client = continue_local_compat_tcp_with_initial(
            NodeConfig {
                kind: NodeKind::LocalCompat(compat.clone()),
                ..NodeConfig::direct_default()
            },
            compat,
            IpFamily::V4,
            addr,
            None,
            None,
            None,
            false,
            QualityProfile::Default,
            Duration::from_secs(2),
            Instant::now(),
            req.len() as u64,
            false,
            req,
            &[],
            Arc::new(NoopProtector),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            up_rx,
            down_tx,
            Arc::default(),
            tel_tx,
            1,
            1,
            1,
        );
        let server = async {
            let (mut stream, _) = listener.accept().await?;
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).await?;
            assert_eq!(got, expected);
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(())
        };
        let ((), srv_res) = tokio::join!(client, server);
        srv_res?;
        let resp = down_rx.recv().await.ok_or("expected 204 response")?;
        assert!(resp.starts_with(b"HTTP/1.1 204 No Content"));
        Ok(())
    }

    #[tokio::test]
    async fn notify_network_change_identical_state_preserves_live_tcp_flow(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::tun_io::create_channel_tun_pair;
        use smoltcp::wire::{IpAddress, Ipv4Packet, TcpControl, TcpPacket, TcpRepr};

        struct KnownDirectOwner;
        impl OwnerResolver for KnownDirectOwner {
            fn resolve_owner(
                &self,
                _proto: TransportProto,
                _src: SocketAddr,
                _dst: SocketAddr,
            ) -> AppOwner {
                AppOwner::Known {
                    uid: 10042,
                    package_name: "com.test.direct".to_string(),
                }
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target_port = listener.local_addr()?.port();
        let echo_srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await?;
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await?;
            if n > 0 {
                s.write_all(&buf[..n]).await?;
            }
            s.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });

        let (engine_tun, client_tun) = create_channel_tun_pair(64);
        let mapped_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let mut connect_addr_map = HashMap::new();
        connect_addr_map.insert(mapped_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let net = NetworkState {
            generation: 5,
            ..NetworkState::default()
        };
        let cfg = BootfiSessionConfig {
            network: net.clone(),
            connect_addr_map,
            ..BootfiSessionConfig::default()
        };
        let handle = BootfiSession::start_with_system_clock(
            cfg,
            TunHandle::Channel(engine_tun),
            Arc::new(NoopProtector),
            Arc::new(KnownDirectOwner),
            Arc::new(NoopEventSink),
        );

        let src_ip = Ipv4Addr::new(10, 88, 0, 1);
        let dst_ip = Ipv4Addr::new(203, 0, 113, 55);
        let mut syn = vec![0u8; 40];
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut syn);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(40);
            ip.set_hop_limit(64);
            ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
            ip.set_src_addr(src_ip);
            ip.set_dst_addr(dst_ip);
            ip.fill_checksum();
        }
        let syn_repr = TcpRepr {
            src_port: 50001,
            dst_port: target_port,
            control: TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(1000),
            ack_number: None,
            window_len: 65_535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        {
            let mut tcp = TcpPacket::new_unchecked(&mut syn[20..]);
            syn_repr.emit(
                &mut tcp,
                &IpAddress::Ipv4(src_ip),
                &IpAddress::Ipv4(dst_ip),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));
        }
        client_tun.send(syn).await?;
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), client_tun.recv())
            .await?
            .ok_or("expected SYN/ACK")?;
        let parsed_sa = parse_ip_packet(&syn_ack).ok_or("invalid SYN/ACK")?;
        let sa_tcp = parsed_sa.tcp.ok_or("missing TCP header")?;
        assert!(sa_tcp.syn && sa_tcp.ack);

        // Sending identical NetworkState must NOT abort the established flow!
        handle.notify_network_change(net).await?;
        let snap = handle.status().await?;
        assert_eq!(snap.active_flows, 1);

        // Send ACK + payload and expect echo back.
        let payload = b"KEEPALIVE";
        let mut ack_data = vec![0u8; 40 + payload.len()];
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut ack_data);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len((40 + payload.len()) as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
            ip.set_src_addr(src_ip);
            ip.set_dst_addr(dst_ip);
            ip.fill_checksum();
        }
        let data_repr = TcpRepr {
            src_port: 50001,
            dst_port: target_port,
            control: TcpControl::None,
            seq_number: smoltcp::wire::TcpSeqNumber(1001),
            ack_number: Some(smoltcp::wire::TcpSeqNumber(
                sa_tcp.seq.wrapping_add(1) as i32
            )),
            window_len: 65_535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        {
            let mut tcp = TcpPacket::new_unchecked(&mut ack_data[20..]);
            data_repr.emit(
                &mut tcp,
                &IpAddress::Ipv4(src_ip),
                &IpAddress::Ipv4(dst_ip),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));
        }
        client_tun.send(ack_data).await?;

        let mut echoed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(500), client_tun.recv()).await
            {
                if let Some(p) = parse_ip_packet(&pkt) {
                    if p.tcp.is_some_and(|t| t.rst) {
                        panic!("live TCP flow was unexpectedly reset by identical notify_network_change");
                    }
                    if p.payload_offset < p.total_len
                        && &pkt[p.payload_offset..p.total_len] == b"KEEPALIVE"
                    {
                        echoed = true;
                        break;
                    }
                }
            }
        }
        assert!(
            echoed,
            "expected echoed payload after identical notify_network_change"
        );
        handle.stop(Duration::from_secs(2)).await;
        let _ = echo_srv.await;
        Ok(())
    }

    #[tokio::test]
    async fn doh_backup_endpoints_race_in_parallel_when_primary_stalls(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::net::Ipv4Addr;

        async fn spawn_timed_stall_server(
            hit_time: Arc<Mutex<Option<Instant>>>,
            stall: bool,
        ) -> Result<(u16, tokio::task::JoinHandle<()>), TransportError> {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let port = l.local_addr()?.port();
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = l.accept().await else {
                        break;
                    };
                    let mut slot = hit_time.lock();
                    if slot.is_none() {
                        *slot = Some(Instant::now());
                    }
                    drop(slot);
                    tokio::spawn(async move {
                        if stall {
                            let mut buf = [0u8; 64];
                            let _ = s.read(&mut buf).await;
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        } else {
                            drop(s);
                        }
                    });
                }
            });
            Ok((port, h))
        }

        let p_hit = Arc::new(Mutex::new(None));
        let b1_hit = Arc::new(Mutex::new(None));
        let b2_hit = Arc::new(Mutex::new(None));
        let (p_port, p_task) = spawn_timed_stall_server(Arc::clone(&p_hit), true).await?;
        let (b1_port, b1_task) = spawn_timed_stall_server(Arc::clone(&b1_hit), true).await?;
        let (b2_port, b2_task) = spawn_timed_stall_server(Arc::clone(&b2_hit), false).await?;

        let query = build_dns_query(0x55aa, "parallel.test", 1)?;
        let dns_cfg = DnsConfig::DoH {
            url: format!("https://127.0.0.1:{p_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
            fallback_mode: DnsFallbackMode::Balanced,
            backup_doh: vec![
                DnsBackupEndpoint {
                    url: format!("https://127.0.0.1:{b1_port}/dns-query"),
                    bootstrap_ips: vec!["127.0.0.1".to_string()],
                },
                DnsBackupEndpoint {
                    url: format!("https://127.0.0.1:{b2_port}/dns-query"),
                    bootstrap_ips: vec!["127.0.0.1".to_string()],
                },
            ],
            allow_plain_udp_fallback: false,
        };
        let node = NodeConfig::direct_default();
        let started = Instant::now();
        let _ = resolve_dns_over_node_checked(
            &node,
            &dns_cfg,
            &query,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53),
            &SecretBundle::default(),
            Duration::from_millis(500),
            &[],
            1,
            1,
            &DohWinnerCache::default(),
            &Arc::new(Mutex::new(HashMap::new())),
            &AtomicU64::new(1),
            1,
            Arc::new(NoopProtector),
        )
        .await;
        let elapsed = started.elapsed();
        let t1 = b1_hit
            .lock()
            .ok_or("expected backup #1 to be contacted after primary stalled")?;
        let t2 = b2_hit
            .lock()
            .ok_or("expected backup #2 to be contacted in parallel with backup #1")?;
        let delta = if t1 >= t2 { t1 - t2 } else { t2 - t1 };
        assert!(
            delta < Duration::from_millis(200),
            "expected backup DoH endpoints to start in parallel, got delta {delta:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2800),
            "expected bounded parallel DoH failover, got {elapsed:?}"
        );

        // Verify DohWinnerCache 2-strike hysteresis & immediate eviction.
        let winner_cache = DohWinnerCache::default();
        let ep_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p_port);
        winner_cache.set(CachedDohEndpoint {
            net_gen: 1,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: 7,
            addr: ep_addr,
            host: "127.0.0.1".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
        assert!(
            winner_cache.get(1, 1, "local", 7).is_some(),
            "single transient failure must not evict cached DoH winner"
        );
        winner_cache.record_success(1, 1, "local", 7, ep_addr);
        winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
        assert!(winner_cache.get(1, 1, "local", 7).is_some());
        winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
        assert!(
            winner_cache.get(1, 1, "local", 7).is_none(),
            "two consecutive failures must evict cached DoH winner"
        );

        winner_cache.set(CachedDohEndpoint {
            net_gen: 1,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: 7,
            addr: ep_addr,
            host: "127.0.0.1".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        winner_cache.record_failure(1, 1, "local", 7, ep_addr, true);
        assert!(
            winner_cache.get(1, 1, "local", 7).is_none(),
            "immediate eviction (TlsCert/ConnectionRefused) must clear cached winner at once"
        );

        // Verify CleanDoh includes default encrypted backup DoH endpoints.
        let prof = ProfileConfig {
            dns: DnsConfig::PlainUdp {
                servers: vec!["1.1.1.1".to_string()],
            },
            domain_profiles: vec![bootfi_model::DomainProfileConfig {
                id: "pack_base".to_string(),
                name: "Base".to_string(),
                description: String::new(),
                enabled: true,
                builtin: true,
                strategy_chain: Vec::new(),
                rules: vec![bootfi_model::DomainServiceRule {
                    id: "whatsapp".to_string(),
                    label: "WhatsApp".to_string(),
                    enabled: true,
                    domains: vec!["whatsapp.com".to_string()],
                    cidrs: Vec::new(),
                    action: DomainRouteAction::Auto,
                    dns_policy: DomainDnsPolicy::CleanDoh,
                    block_quic_443: false,
                    udp_voice_compat: false,
                    telegram_ws_bridge: false,
                    probes: Vec::new(),
                    resolved_binding: None,
                    resolved_by_host: Default::default(),
                }],
            }],
            ..ProfileConfig::default()
        };
        let (_, plan) = resolve_dns_plan_for_owner_parts(
            &prof,
            &AppOwner::Known {
                uid: 1001,
                package_name: "com.whatsapp".to_string(),
            },
            "www.whatsapp.com",
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            &node,
        );
        match plan {
            DnsOverridePlan::ExplicitDns(cfg) => match cfg.as_ref() {
                DnsConfig::DoH { backup_doh, .. } => {
                    assert_eq!(
                        backup_doh.len(),
                        bootfi_model::default_backup_doh_endpoints().len()
                    );
                    assert!(!backup_doh.is_empty());
                }
                other => panic!("expected DoH config for CleanDoh, got {other:?}"),
            },
            DnsOverridePlan::None => panic!("expected ExplicitDns for CleanDoh over PlainUdp"),
        }

        p_task.abort();
        b1_task.abort();
        b2_task.abort();
        Ok(())
    }

    #[test]
    fn iter1_auto_plan_refills_eligible_non_tlsrec_and_promotes_inband_strategy() {
        let plan = build_auto_attempt_plan(8, true, false);
        assert!(plan.len() >= 8);
        assert_eq!(plan.last(), Some(&(None, None)));
        for (_, strat) in &plan {
            if let Some(s) = strat {
                assert!(!bootfi_transport::strategy_uses_tls_record_split(*s));
            }
        }

        let orch = crate::inband_orchestrator::InBandOrchestrator::new();
        let Some(active) = orch.record_failure(
            "video.example.com",
            crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
            crate::inband_orchestrator::InBandContext {
                protocol: bootfi_model::IrProtocolContext::Tls,
                ..Default::default()
            },
            1000,
        ) else {
            panic!("expected inband active strategy");
        };
        let Some(mapped) = bootfi_transport::parse_desync_strategy_name(&active.legacy_name) else {
            panic!(
                "nano legacy name must map to DesyncStrategy: {}",
                active.legacy_name
            );
        };

        let mut promoted = build_auto_attempt_plan(0, true, true);
        promote_inband_strategy(
            &mut promoted,
            &orch,
            "video.example.com",
            bootfi_model::IrProtocolContext::Tls,
            1500,
            false,
            true,
        );
        assert_eq!(promoted[0].1, Some(mapped));
        assert_eq!(promoted.len(), 9);
        assert_eq!(promoted.last(), Some(&(None, None)));

        let mut direct_promoted = build_auto_attempt_plan(0, true, true);
        direct_promoted.retain(|(_, s)| s.is_some());
        direct_promoted.insert(0, (None, None));
        promote_inband_strategy(
            &mut direct_promoted,
            &orch,
            "video.example.com",
            bootfi_model::IrProtocolContext::Tls,
            1500,
            true,
            true,
        );
        assert_eq!(direct_promoted[0].1, None);
        assert_eq!(direct_promoted[1].1, Some(mapped));
    }

    #[test]
    fn iter1_quic_initial_sni_overrides_stale_shared_cdn_cache_entry() {
        // Pre-encrypted RFC 9001 QUIC v1 Initial packet carrying TLS ClientHello SNI "www.youtube.com".
        const PKT: [u8; 111] = [
            0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
            0x00, 0x00, 0x40, 0x5d, 0x95, 0xab, 0x6c, 0x3a, 0xeb, 0xfb, 0x06, 0x87, 0xc2, 0x8d,
            0xe2, 0xde, 0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xe6,
            0x71, 0x19, 0x95, 0xf1, 0x35, 0x44, 0xf4, 0x4f, 0x15, 0xe3, 0x28, 0xca, 0xd5, 0xea,
            0x5e, 0x45, 0xa6, 0x96, 0x90, 0x2c, 0x24, 0x34, 0x53, 0x9c, 0xf9, 0x46, 0x19, 0x09,
            0xde, 0xc9, 0x92, 0xdc, 0x02, 0x44, 0x60, 0x18, 0xb6, 0x02, 0xce, 0xb1, 0x6d, 0x21,
            0xb1, 0xd0, 0xcf, 0x59, 0x3a, 0xeb, 0xe2, 0x34, 0xe2, 0x46, 0x4a, 0xf5, 0x33, 0xae,
            0xb1, 0x6e, 0xcb, 0xed, 0x31, 0x32, 0x9a, 0x4d, 0xd3, 0x0c, 0xf9, 0xb9, 0x08,
        ];

        let cache = DomainIpCache::default();
        let shared_gfe_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
        cache.insert_single(shared_gfe_ip, "www.google.com", 300, 1000);
        let resolved =
            resolve_flow_domain_for_policy(&cache, TransportProto::Udp, shared_gfe_ip, &PKT, 1001);
        assert_eq!(resolved.as_deref(), Some("www.youtube.com"));
        assert_eq!(
            cache.lookup(shared_gfe_ip, 1002).as_deref(),
            Some("www.youtube.com")
        );
    }

    #[test]
    fn iter3_doh_winner_cache_isolates_distinct_dns_fingerprints() {
        let winner_cache = DohWinnerCache::default();
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443);
        winner_cache.set(CachedDohEndpoint {
            net_gen: 1,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: 7,
            addr: addr_a,
            host: "one.one.one.one".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        winner_cache.set(CachedDohEndpoint {
            net_gen: 1,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: 9,
            addr: addr_b,
            host: "dns.quad9.net".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        assert!(winner_cache.get(1, 1, "local", 7).is_some());
        assert!(winner_cache.get(1, 1, "local", 9).is_some());

        winner_cache.record_failure(1, 1, "local", 7, addr_a, false);
        winner_cache.record_failure(1, 1, "local", 7, addr_a, false);
        assert!(winner_cache.get(1, 1, "local", 7).is_none());
        assert!(winner_cache.get(1, 1, "local", 9).is_some());

        winner_cache.set(CachedDohEndpoint {
            net_gen: 2,
            policy_ver: 1,
            node_id: "local".to_string(),
            dns_fingerprint: 11,
            addr: addr_a,
            host: "one.one.one.one".to_string(),
            path: "/dns-query".to_string(),
            use_desync: false,
            is_backup: false,
            consecutive_failures: 0,
        });
        assert!(winner_cache.get(1, 1, "local", 9).is_none());
        assert!(winner_cache.get(2, 1, "local", 11).is_some());
    }

    #[tokio::test]
    async fn iter3_notify_network_change_clears_stale_dns_status(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::tun_io::create_channel_tun_pair;

        struct KnownDirectOwner;
        impl OwnerResolver for KnownDirectOwner {
            fn resolve_owner(
                &self,
                _proto: TransportProto,
                _src: SocketAddr,
                _dst: SocketAddr,
            ) -> AppOwner {
                AppOwner::Known {
                    uid: 10042,
                    package_name: "com.test.direct".to_string(),
                }
            }
        }

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let closed_port = closed_listener.local_addr()?.port();
        drop(closed_listener);

        let (engine_tun, client_tun) = create_channel_tun_pair(64);
        let profile = ProfileConfig {
            dns: DnsConfig::DoH {
                url: format!("https://127.0.0.1:{closed_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
                fallback_mode: DnsFallbackMode::Strict,
                backup_doh: Vec::new(),
                allow_plain_udp_fallback: false,
            },
            ..ProfileConfig::default()
        };
        let cfg = BootfiSessionConfig {
            profile,
            network: NetworkState {
                generation: 1,
                ..NetworkState::default()
            },
            connect_timeout: Duration::from_millis(300),
            ..BootfiSessionConfig::default()
        };
        let handle = BootfiSession::start_with_system_clock(
            cfg,
            TunHandle::Channel(engine_tun),
            Arc::new(NoopProtector),
            Arc::new(KnownDirectOwner),
            Arc::new(NoopEventSink),
        );

        let query = build_dns_query(0x7777, "status-reset.test", 1)?;
        let Some(dns_pkt) = try_build_ipv4_udp_packet(
            std::net::SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 55111),
            std::net::SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53),
            &query,
        ) else {
            return Err("failed to build DNS packet".into());
        };
        client_tun.send(dns_pkt).await?;

        let mut saw_status = false;
        for _ in 0..40 {
            if handle.status().await?.dns_status.is_some() {
                saw_status = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_status, "expected DNS failure to populate dns_status");

        handle
            .notify_network_change(NetworkState {
                generation: 2,
                ..NetworkState::default()
            })
            .await?;
        assert!(
            handle.status().await?.dns_status.is_none(),
            "notify_network_change must clear stale dns_status"
        );
        handle.stop(Duration::from_secs(2)).await;
        Ok(())
    }
}
