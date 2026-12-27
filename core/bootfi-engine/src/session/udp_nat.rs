use bootfi_model::{
    DecisionReason, FailureClass, FlowKey, IpFamily, NodeConfig, NodeKind, QualityProfile,
    TransportProto,
};
use bootfi_transport::is_quic_443_datagram;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

use super::health_and_policy::*;
use super::state::*;
use super::types::*;
use super::udp_nat_core::*;
use super::udp_nat_tunnels::*;

pub(super) struct OpenUdpNatArgs {
    pub(super) flow_key: FlowKey,
    pub(super) node: NodeConfig,
    pub(super) app_pkg: String,
    pub(super) is_bypass: bool,
    pub(super) client_src: SocketAddr,
    pub(super) tun_dst_sa: SocketAddr,
    pub(super) initial_payload: Vec<u8>,
    pub(super) quality: QualityProfile,
}

impl SessionState {
    pub(super) async fn open_udp_nat(&mut self, args: OpenUdpNatArgs) {
        let OpenUdpNatArgs {
            flow_key,
            node,
            app_pkg,
            is_bypass,
            client_src,
            tun_dst_sa,
            initial_payload,
            quality,
        } = args;
        if let NodeKind::LocalCompat(ref c) = node.kind {
            if c.block_quic_443 && is_quic_443_datagram(tun_dst_sa.port(), &initial_payload) {
                return;
            }
        }
        if self.udp_nat.len() >= self.max_flows {
            self.udp_nat.retain(|_, e| !e.task.is_finished());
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
            if matches!(node.kind, NodeKind::LocalCompat(_)) {
                self.local_compat_up_bytes = self.local_compat_up_bytes.saturating_add(init_len);
            } else if matches!(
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
                    | NodeKind::Plugin(_)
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
        let node_id_entry = node.id.clone();
        let key_for_cleanup = flow_key.clone();
        let roots = self.tls_extra_roots_pem.clone();
        let has_ipv6 = self.network.has_ipv6;
        let allow_os_dns = allow_os_dns_fallback(&self.profile);
        let nat_id = self.next_udp_nat_id;
        let plugin_registry = Arc::clone(&self.plugin_registry);
        let plugin_attachments = self.profile.plugins.clone();
        self.next_udp_nat_id = self.next_udp_nat_id.wrapping_add(1);

        let task = tokio::spawn(async move {
            let family = IpFamily::from_ip(tun_dst_sa.ip());
            let mut up_bytes = 0u64;
            let mut down_bytes = 0u64;
            let mut failure = None;
            let start = Instant::now();
            let mut timing = UdpTiming::default();

            let mut nat_ctx = UdpNatSpawnCtx {
                node: &node,
                node_id: &node_id,
                start,
                outbound_dst_sa,
                tun_dst_sa,
                client_src,
                protector: &protector,
                secrets: &secrets,
                timeout,
                tun_out: &tun_out,
                rx: &mut rx,
                roots: &roots,
                has_ipv6,
                allow_os_dns,
                plugin_registry: &plugin_registry,
                plugin_attachments: &plugin_attachments,
                timing: &mut timing,
                up_bytes: &mut up_bytes,
                down_bytes: &mut down_bytes,
                failure: &mut failure,
            };
            if !run_udp_nat_core(&mut nat_ctx).await {
                run_udp_nat_tunnels(&mut nat_ctx).await;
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
                    &tel_tx,
                    EmitServiceHealthInput {
                        epoch: (ngen, pver),
                        service_category: voice_role,
                        strategy_name: Some(transport.into()),
                        failed_explicit_strategy: None,
                        down_bytes,
                        midstream_stall: false,
                        used_fallback: false,
                        failure: issue,
                    },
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
                node_id: node_id_entry,
                app_pkg,
                tx,
                task,
                is_bypass,
            },
        ) {
            old.task.abort();
        }
    }
}
