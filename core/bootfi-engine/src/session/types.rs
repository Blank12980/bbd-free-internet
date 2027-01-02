use crate::tun_io::TunHandle;
use bootfi_model::{
    is_private_or_lan_ip, AppOwner, DiagnosticSnapshot, DomainStrategyMethod, EngineEvent,
    FailureClass, FlowKey, IpFamily, NetworkGeneration, NetworkState, NodeConfig, NodeId, NodeKind,
    PolicyVersion, PreviewRouteRequest, PreviewRouteResponse, ProfileConfig, QualityProfile,
    SecretBundle, SessionId, TcpDesyncMode, TransportProto,
};
use bootfi_policy::{normalize_domain, Clock, SystemClock};
use bootfi_transport::{
    resolve_sni_override_mode, CloudflareEdgeFallbackCache, GoogleGfeFallbackCache,
    SharedProtector, WhatsappVipFallbackCache, WireGuardTunnel,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

use super::loop_runner::*;

/// Stage 1.1 session-wide downstream activity monitor used to distinguish a single-flow DPI
/// freeze from a full device/network connectivity loss (e.g. elevator, Wi-Fi drop).
#[derive(Debug, Default)]
pub(super) struct SessionTrafficMonitor {
    next_flow_id: AtomicU64,
    last_any_down_ms: AtomicU64,
    active_flows: Mutex<HashMap<u64, u64>>,
}

pub(super) struct ActiveTrafficFlowGuard {
    monitor: Arc<SessionTrafficMonitor>,
    flow_id: u64,
}

impl ActiveTrafficFlowGuard {
    pub(super) fn record_down(&self, now_ms: u64) {
        self.monitor.record_down(self.flow_id, now_ms);
    }

    pub(super) fn is_network_alive_for_stall(
        &self,
        flow_last_down_ms: u64,
        stall_window_ms: u64,
    ) -> bool {
        self.monitor
            .is_network_alive_for_stall(self.flow_id, flow_last_down_ms, stall_window_ms)
    }
}

impl Drop for ActiveTrafficFlowGuard {
    fn drop(&mut self) {
        self.monitor.active_flows.lock().remove(&self.flow_id);
    }
}

impl SessionTrafficMonitor {
    pub(super) fn register_flow(self: &Arc<Self>, initial_down_ms: u64) -> ActiveTrafficFlowGuard {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut map = self.active_flows.lock();
        if map.len() >= 1024 {
            map.clear();
        }
        map.insert(flow_id, initial_down_ms);
        if initial_down_ms > 0 {
            self.last_any_down_ms
                .fetch_max(initial_down_ms, Ordering::Relaxed);
        }
        ActiveTrafficFlowGuard {
            monitor: Arc::clone(self),
            flow_id,
        }
    }

    pub(super) fn record_down(&self, flow_id: u64, now_ms: u64) {
        self.last_any_down_ms.fetch_max(now_ms, Ordering::Relaxed);
        if let Some(slot) = self.active_flows.lock().get_mut(&flow_id) {
            *slot = now_ms;
        }
    }

    /// Returns `true` when the stall looks isolated to this flow (other flows still receive data,
    /// or no sibling flows were simultaneously active right before the silence). Returns `false`
    /// when sibling recently-active flows went completely silent during the exact same window.
    pub(super) fn is_network_alive_for_stall(
        &self,
        flow_id: u64,
        flow_last_down_ms: u64,
        stall_window_ms: u64,
    ) -> bool {
        let map = self.active_flows.lock();
        let mut sibling_recently_active = false;
        for (&other_id, &other_last_ms) in map.iter() {
            if other_id == flow_id || other_last_ms == 0 {
                continue;
            }
            if other_last_ms > flow_last_down_ms {
                // Another flow received bytes AFTER this flow stalled -> network is alive.
                return true;
            }
            if flow_last_down_ms.saturating_sub(other_last_ms) <= stall_window_ms {
                sibling_recently_active = true;
            }
        }
        !sibling_recently_active
    }
}

#[derive(Debug, Default)]
pub(super) struct RuntimeVipFailover {
    pub(super) gfe: GoogleGfeFallbackCache,
    pub(super) wa: WhatsappVipFallbackCache,
    pub(super) cf: CloudflareEdgeFallbackCache,
    pub(super) allow_ipv6: AtomicBool,
    pub(super) pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    pub(super) inband: Arc<crate::inband_orchestrator::InBandOrchestrator>,
    pub(super) plugin_registry: Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) plugin_attachments:
        Arc<parking_lot::RwLock<Vec<bootfi_model::PluginAttachmentConfig>>>,
    pub(super) site_tracker: Arc<super::site_tracker::SiteActivityTracker>,
    pub(super) traffic_monitor: Arc<SessionTrafficMonitor>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct StackedBindingOverrides {
    pub(super) outer_desync: Option<TcpDesyncMode>,
    pub(super) edge_override: Option<SocketAddr>,
}

pub(super) fn validated_edge_override(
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

pub(super) fn node_configured_port(node: &NodeConfig) -> Option<u16> {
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

pub(super) fn url_port_hint(url: &str) -> Option<u16> {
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

pub(super) fn compute_base_direct_ok(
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

pub(super) const TCP_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const TCP_CHAT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub(super) const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const BLACKHOLE_WATCHDOG_BYTES: u64 = 16_384;
pub(super) const BLACKHOLE_WATCHDOG_SECS: u64 = 10;
pub(super) const WG_FLOW_IDLE_MS: u64 = 180_000;
pub(super) const WG_DNS_NAT_TTL_MS: u64 = 15_000;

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
    /// Unified registry hosting compile-time native Rust plugins and dynamically loaded WASM plugins.
    pub plugin_registry: Arc<bootfi_plugin_host::PluginRegistry>,
    /// Optional dynamic WASM plugin runtime specification loaded on session startup.
    pub plugin_runtime_spec: Option<bootfi_plugin_api::PluginRuntimeSpec>,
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
            plugin_registry: Arc::new(bootfi_plugin_host::PluginRegistry::new()),
            plugin_runtime_spec: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RuntimePowerState {
    pub(super) screen_off: bool,
    pub(super) device_idle: bool,
    pub(super) power_save_os: bool,
}

impl RuntimePowerState {
    pub(super) fn is_sleeping(&self) -> bool {
        self.device_idle || self.screen_off
    }
}

pub(super) enum SessionCmd {
    UpdatePolicy {
        profile: Box<ProfileConfig>,
        secrets: Box<SecretBundle>,
        plugins: Option<bootfi_plugin_api::PluginRuntimeSpec>,
        reply: oneshot::Sender<Result<PolicyVersion, String>>,
    },
    NotifyNetworkChange {
        network: NetworkState,
        reply: oneshot::Sender<()>,
    },
    UpdatePowerState {
        screen_off: bool,
        device_idle: bool,
        power_save_os: bool,
        reply: oneshot::Sender<()>,
    },
    GetStatus(oneshot::Sender<DiagnosticSnapshot>),
    ExportPcap(oneshot::Sender<Option<Vec<u8>>>),
    SetSiteTracking {
        enabled: bool,
        reply: oneshot::Sender<()>,
    },
    DrainSiteVisits(oneshot::Sender<Vec<super::site_tracker::SiteVisitRecord>>),
    PreviewRoute {
        request: Box<PreviewRouteRequest>,
        reply: oneshot::Sender<PreviewRouteResponse>,
    },
    Stop(oneshot::Sender<()>),
}

/// Observations from accepted datagrams only. Interarrival variation is a proxy for
/// jitter, not packet loss (encrypted media does not expose a reliable sequence).
#[derive(Default)]
pub(super) struct UdpTiming {
    pub(super) first_ms: Option<u32>,
    pub(super) last_ms: Option<u32>,
    pub(super) last_gap: Option<u32>,
    pub(super) variation: u64,
    pub(super) samples: u32,
}

impl UdpTiming {
    pub(super) fn observe(&mut self, ms: u32) {
        self.first_ms.get_or_insert(ms);
        if let Some(last) = self.last_ms.replace(ms) {
            let gap = ms.saturating_sub(last);
            if let Some(old) = self.last_gap.replace(gap) {
                self.variation = self.variation.saturating_add(u64::from(old.abs_diff(gap)));
                self.samples = self.samples.saturating_add(1);
            }
        }
    }

    pub(super) fn jitter(&self) -> u32 {
        (self.variation / u64::from(self.samples.max(1))).min(u64::from(u32::MAX)) as u32
    }
}

pub(super) enum TelemetryMsg {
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
    /// Stage 1.1 Level 2: 3 consecutive 12-40 KB boundary stalls without any 64 KB transfer.
    ServiceBoundaryStallSuspected {
        epoch: (NetworkGeneration, PolicyVersion),
        service_category: &'static str,
        strategy_name: Option<String>,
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
        self.update_policy_with_plugins(profile, secrets, None)
            .await
    }

    pub async fn update_policy_with_plugins(
        &self,
        profile: ProfileConfig,
        secrets: SecretBundle,
        plugins: Option<bootfi_plugin_api::PluginRuntimeSpec>,
    ) -> Result<PolicyVersion, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::UpdatePolicy {
                profile: Box::new(profile),
                secrets: Box::new(secrets),
                plugins,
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

    pub async fn notify_power_state(
        &self,
        screen_off: bool,
        device_idle: bool,
        power_save_os: bool,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::UpdatePowerState {
                screen_off,
                device_idle,
                power_save_os,
                reply: tx,
            })
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before power reply".to_string())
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

    pub async fn set_site_tracking_enabled(&self, enabled: bool) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::SetSiteTracking { enabled, reply: tx })
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before site tracking reply".to_string())
    }

    pub async fn drain_site_visits(
        &self,
    ) -> Result<Vec<super::site_tracker::SiteVisitRecord>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCmd::DrainSiteVisits(tx))
            .await
            .map_err(|_| "session command channel closed".to_string())?;
        rx.await
            .map_err(|_| "session dropped before site visits reply".to_string())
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

pub(super) struct ActiveWgEntry {
    pub(super) tunnel_id: u64,
    pub(super) tunnel: Arc<WireGuardTunnel>,
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    pub(super) tx_task: tokio::task::JoinHandle<()>,
    pub(super) rx_task: tokio::task::JoinHandle<()>,
    pub(super) local_ipv4: Option<IpAddr>,
    pub(super) local_ipv6: Option<IpAddr>,
    pub(super) allowed_ips: Vec<String>,
    pub(super) default_tun_v4: IpAddr,
    pub(super) default_tun_v6: IpAddr,
    pub(super) needs_rehandshake_on_wake: bool,
}

impl ActiveWgEntry {
    pub(super) fn shutdown(self) {
        self.tx_task.abort();
        self.rx_task.abort();
    }

    pub(super) fn local_ip_for(&self, family_ip: IpAddr) -> Option<IpAddr> {
        match family_ip {
            IpAddr::V4(_) => self.local_ipv4,
            IpAddr::V6(_) => self.local_ipv6,
        }
    }

    pub(super) fn default_tun_ip_for(&self, family_ip: IpAddr) -> IpAddr {
        match family_ip {
            IpAddr::V4(_) => self.default_tun_v4,
            IpAddr::V6(_) => self.default_tun_v6,
        }
    }
}

pub(super) struct WgFlowMeta {
    pub(super) node_id: NodeId,
    pub(super) app_pkg: String,
    pub(super) tun_client_ip: IpAddr,
    pub(super) orig_dst_ip: Option<IpAddr>,
    pub(super) last_active_ms: u64,
    pub(super) is_bypass: bool,
}

pub(super) struct UdpNatEntry {
    pub(super) nat_id: u64,
    pub(super) node_id: NodeId,
    pub(super) app_pkg: String,
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    pub(super) task: tokio::task::JoinHandle<()>,
    pub(super) is_bypass: bool,
}

#[derive(Clone)]
pub(super) struct TcpFlowMeta {
    pub(super) app_pkg: String,
    pub(super) is_bypass: bool,
}

#[derive(Clone)]
pub(super) struct WgDnsNatEntry {
    pub(super) node_id: NodeId,
    pub(super) target_dns_ip: IpAddr,
    pub(super) orig_dns_ip: IpAddr,
    pub(super) orig_dns_port: u16,
    pub(super) orig_client_ip: IpAddr,
    pub(super) created_ms: u64,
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

pub(super) struct TcpFallbackDialOpts<'a> {
    pub(super) dst_sa: SocketAddr,
    pub(super) attempt_timeout: Duration,
    pub(super) protector: &'a SharedProtector,
    pub(super) tcp_mss: Option<u16>,
    pub(super) tcp_window_clamp: Option<u32>,
    pub(super) is_tg_dc: bool,
    pub(super) sni_host: Option<&'a str>,
    pub(super) gfe_cache: &'a RuntimeVipFailover,
    pub(super) ngen: NetworkGeneration,
}

pub(super) struct LocalCompatFlowArgs {
    pub(super) node: NodeConfig,
    pub(super) compat: bootfi_model::LocalCompatProfile,
    pub(super) eff_family: IpFamily,
    pub(super) dst_sa: SocketAddr,
    pub(super) app_pkg: Option<String>,
    pub(super) resolved_domain: Option<String>,
    pub(super) profile: Option<Arc<ProfileConfig>>,
    pub(super) quality: QualityProfile,
    pub(super) timeout: Duration,
    pub(super) extra_roots: Vec<Vec<u8>>,
    pub(super) protector: SharedProtector,
    pub(super) desync_cache: Arc<bootfi_transport::DesyncStrategyCache>,
    pub(super) tg_ws_cache: Arc<bootfi_transport::TelegramWsFailCache>,
    pub(super) gfe_cache: Arc<RuntimeVipFailover>,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
    pub(super) wake: Arc<tokio::sync::Notify>,
    pub(super) tel_tx: mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) ngen: NetworkGeneration,
    pub(super) pver: PolicyVersion,
}
