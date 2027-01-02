use crate::ip_parse::{
    build_tcp_rst_reply, parse_ip_packet, try_build_ipv4_udp_packet, try_build_ipv6_udp_packet,
    L4Proto,
};
use crate::netstack::TcpUserspaceStack;
use bootfi_model::{
    is_private_or_lan_ip, AppOwner, DecisionAction, DecisionReason, DiagnosticSnapshot,
    DnsRuntimeStatus, EngineEvent, EngineEventKind, EventRingBuffer, FlowKey, IpFamily,
    NetworkState, NodeConfig, NodeId, NodeKind, PolicyVersion, ProfileConfig, SecretBundle,
    ServiceRuntimeHealth, SessionId,
};
use bootfi_policy::{Clock, IngressStormSampler, RouteEngine};
use bootfi_transport::{
    build_dns_error_response, DesyncStrategyCache, DnsCacheKey, DohConnectionPool,
    IsolatedDnsCache, SharedProtector, TelegramWsFailCache,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};

use super::caches::*;
use super::dns_plan::*;
use super::types::*;

pub(super) struct SessionState {
    pub(super) session_id: SessionId,
    pub(super) own_package_name: String,
    pub(super) profile: Arc<ProfileConfig>,
    pub(super) secrets: SecretBundle,
    pub(super) network: NetworkState,
    pub(super) tun_client_ipv4: IpAddr,
    pub(super) tun_dns_ip: IpAddr,
    pub(super) tun_dns_ipv6: Option<IpAddr>,
    pub(super) direct_dns_server: Option<SocketAddr>,
    pub(super) wg_dns_server: Option<SocketAddr>,
    pub(super) max_flows: usize,
    pub(super) connect_timeout: Duration,
    pub(super) tls_extra_roots_pem: Vec<Vec<u8>>,
    pub(super) connect_addr_map: HashMap<IpAddr, IpAddr>,
    pub(super) policy_version: PolicyVersion,
    pub(super) live_context_epoch: Arc<AtomicU64>,
    pub(super) route_engine: RouteEngine,
    pub(super) netstack: TcpUserspaceStack,
    pub(super) netstack_wake: Arc<Notify>,
    pub(super) tcp_flow_meta: HashMap<FlowKey, TcpFlowMeta>,
    pub(super) wg_tunnels: HashMap<NodeId, ActiveWgEntry>,
    pub(super) next_wg_tunnel_id: u64,
    pub(super) wg_flows: HashMap<FlowKey, WgFlowMeta>,
    pub(super) wg_dns_nat: WgDnsNatMap,
    pub(super) udp_nat: HashMap<FlowKey, UdpNatEntry>,
    pub(super) next_udp_nat_id: u64,
    pub(super) dns_cache: Arc<IsolatedDnsCache>,
    pub(super) dns_inflight_refresh: Arc<Mutex<HashSet<DnsCacheKey>>>,
    pub(super) doh_cache: Arc<DohWinnerCache>,
    pub(super) doh_pool: Arc<DohConnectionPool>,
    pub(super) domain_ip_cache: Arc<DomainIpCache>,
    pub(super) dns_status: Arc<Mutex<Option<DnsRuntimeStatus>>>,
    pub(super) desync_cache: Arc<DesyncStrategyCache>,
    pub(super) inband_orchestrator: Arc<crate::inband_orchestrator::InBandOrchestrator>,
    pub(super) pcap_ring: Arc<crate::pcap_ring::PcapRingBuffer>,
    pub(super) site_tracker: Arc<super::site_tracker::SiteActivityTracker>,
    pub(super) tg_ws_cache: Arc<TelegramWsFailCache>,
    pub(super) gfe_cache: Arc<RuntimeVipFailover>,
    pub(super) proxy_pool_caches:
        Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    pub(super) plugin_registry: Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) plugin_attachments:
        Arc<parking_lot::RwLock<Vec<bootfi_model::PluginAttachmentConfig>>>,
    pub(super) plugin_event_tx: mpsc::Sender<bootfi_plugin_api::PluginEventNotice>,
    pub(super) policy_hook_cache: HashMap<PolicyHookCacheKey, PolicyHookCacheEntry>,
    pub(super) next_stream_flow_id: Arc<AtomicU64>,
    pub(super) dns_tasks: tokio::task::JoinSet<()>,
    pub(super) storm_sampler: IngressStormSampler<DecisionReason>,
    pub(super) events: EventRingBuffer,
    pub(super) blocked_flows: u64,
    pub(super) total_up_bytes: u64,
    pub(super) total_down_bytes: u64,
    pub(super) direct_up_bytes: u64,
    pub(super) direct_down_bytes: u64,
    pub(super) local_compat_up_bytes: u64,
    pub(super) local_compat_down_bytes: u64,
    pub(super) tunnel_up_bytes: u64,
    pub(super) tunnel_down_bytes: u64,
    pub(super) direct_established_flows: u64,
    pub(super) local_compat_established_flows: u64,
    pub(super) tunnel_established_flows: u64,
    pub(super) cancelled_flows: u64,
    pub(super) queue_drop_full: u64,
    pub(super) queue_drop_closed: u64,
    pub(super) tun_handle: Arc<crate::tun_io::TunHandle>,
    pub(super) power_state: RuntimePowerState,
    pub(super) dns_failed_flows: Arc<AtomicU64>,
    pub(super) service_health: BTreeMap<String, ServiceRuntimeHealth>,
    pub(super) last_health_event_ms: BTreeMap<String, u64>,
    pub(super) recovery_events_remaining: BTreeMap<String, u8>,
    pub(super) protector: SharedProtector,
    pub(super) owner_resolver: Arc<dyn OwnerResolver>,
    pub(super) event_sink: Arc<dyn EventSink>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) telemetry_tx: mpsc::Sender<TelemetryMsg>,
    pub(super) tun_out_tx: mpsc::Sender<Vec<u8>>,
}

pub(super) fn node_as_wg_config(kind: &NodeKind) -> Option<bootfi_model::WireGuardConfig> {
    match kind {
        NodeKind::WireGuard(wg) => Some(wg.clone()),
        NodeKind::Warp(w) => w.as_wireguard_config(),
        _ => None,
    }
}

impl SessionState {
    pub(super) fn emit_event(&mut self, kind: EngineEventKind) {
        let ev = EngineEvent {
            timestamp_ms: self.clock.now_ms(),
            session_id: self.session_id,
            network_generation: self.network.generation,
            policy_version: self.policy_version,
            kind,
        };
        self.events.push(ev.clone());
        crate::plugin_hooks::try_emit_plugin_event(&self.plugin_event_tx, &ev);
        self.event_sink.on_event(ev);
    }

    pub(super) fn node_by_id(&self, id: &str) -> Option<&NodeConfig> {
        self.profile.nodes.iter().find(|n| n.id == id && n.enabled)
    }

    pub(super) fn is_local_compat_node(&self, node_id: &str) -> bool {
        self.profile
            .nodes
            .iter()
            .any(|n| n.id == node_id && matches!(n.kind, NodeKind::LocalCompat(_)))
    }

    pub(super) fn is_remote_tunnel(&self, node_id: &str) -> bool {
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
                        | NodeKind::Plugin(_)
                )
        })
    }

    pub(super) fn resolve_dns_plan_for_owner(
        &self,
        owner: &AppOwner,
        qname: &str,
        dns_dst_ip: IpAddr,
        default_node: &NodeConfig,
    ) -> (NodeConfig, DnsOverridePlan) {
        resolve_dns_plan_for_owner_parts(&self.profile, owner, qname, dns_dst_ip, default_node)
    }

    pub(super) fn record_queue_drop<T>(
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

    pub(super) fn try_send_tun_out(&mut self, pkt: Vec<u8>) -> bool {
        let res = self.tun_out_tx.try_send(pkt);
        self.record_queue_drop(res)
    }

    pub(super) fn is_tun_dns_ip(&self, ip: IpAddr) -> bool {
        ip == self.tun_dns_ip || self.tun_dns_ipv6 == Some(ip)
    }

    pub(super) fn wg_dns_target_for_sink(&self, sink_ip: IpAddr) -> Option<IpAddr> {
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

    pub(super) fn active_direct_dns(&self, family_ip: IpAddr) -> SocketAddr {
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

    pub(super) fn record_block_event(&mut self, app_id: &str, reason: DecisionReason, pkt: &[u8]) {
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

    pub(super) fn send_udp_reply_to_tun(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) {
        let pkt = match (src, dst) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, payload),
            (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, payload),
            _ => None,
        };
        if let Some(p) = pkt {
            self.try_send_tun_out(p);
        }
    }

    pub(super) fn snapshot(&self) -> DiagnosticSnapshot {
        let search_metrics = self.desync_cache.metrics_snapshot();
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
            local_compat_up_bytes: self.local_compat_up_bytes,
            local_compat_down_bytes: self.local_compat_down_bytes,
            tunnel_up_bytes: self.tunnel_up_bytes,
            tunnel_down_bytes: self.tunnel_down_bytes,
            direct_established_flows: self.direct_established_flows,
            local_compat_established_flows: self.local_compat_established_flows,
            tunnel_established_flows: self.tunnel_established_flows,
            cancelled_flows: self.cancelled_flows,
            queue_drop_full: self.queue_drop_full,
            queue_drop_closed: self.queue_drop_closed,
            queue_drop_tun_rx: self.tun_handle.ingress_drops(),
            dns_failed_flows: self.dns_failed_flows.load(Ordering::Relaxed),
            service_health: self.service_health.clone(),
            false_success_truncated_count: search_metrics.false_success_truncated_count,
            max_handshakes_per_host_10s: search_metrics.max_handshakes_per_host_10s,
            revoked_winners_count: search_metrics.revoked_winners_count,
            last_first_working_answer_ms: search_metrics.last_first_working_answer_ms,
        }
    }

    pub(super) fn effective_tcp_power_params(&self, app_pkg: &str) -> (u64, Option<u64>) {
        use bootfi_model::{AppPowerPolicy, PowerSaveMode};
        let ps = &self.profile.power_settings;
        let policy = ps
            .app_policies
            .get(app_pkg)
            .copied()
            .unwrap_or(AppPowerPolicy::Balanced);
        let timeout_secs = match policy {
            AppPowerPolicy::AlwaysActive => 300,
            AppPowerPolicy::Eco => 35,
            AppPowerPolicy::Balanced => {
                if self.power_state.is_sleeping() || self.power_state.power_save_os {
                    match ps.mode {
                        PowerSaveMode::Performance => 120,
                        PowerSaveMode::Balanced => 90,
                        PowerSaveMode::Eco => 60,
                    }
                } else {
                    match ps.mode {
                        PowerSaveMode::Performance => 180,
                        PowerSaveMode::Balanced => 120,
                        PowerSaveMode::Eco => 75,
                    }
                }
            }
        };
        let keepalive_secs = match policy {
            AppPowerPolicy::AlwaysActive => Some(30),
            AppPowerPolicy::Eco => None,
            AppPowerPolicy::Balanced => {
                if self.power_state.device_idle || ps.mode == PowerSaveMode::Eco {
                    None
                } else if self.power_state.screen_off || ps.mode == PowerSaveMode::Balanced {
                    Some(60)
                } else {
                    Some(30)
                }
            }
        };
        (timeout_secs, keepalive_secs)
    }

    pub(super) fn cleanup_finished_tcp_meta(&mut self) {
        self.tcp_flow_meta.retain(|k, _| self.netstack.has_flow(k));
    }

    pub(super) fn evict_stale_wg_flows(&mut self, now_ms: u64) {
        self.wg_flows
            .retain(|_, meta| now_ms.saturating_sub(meta.last_active_ms) < WG_FLOW_IDLE_MS);
    }
}
