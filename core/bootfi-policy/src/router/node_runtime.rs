use super::{RouteQuery, RouteSample, DEFAULT_CAPABILITY_TTL_MS, HYSTERESIS_WINDOW_LEN};
use bootfi_model::{
    CapabilitySet, CapabilityState, IpFamily, NodeConfig, NodeHealthState, NodeKind,
    QualityProfile, TransportProto,
};
use std::collections::VecDeque;

#[derive(Debug, Clone)]
pub(super) struct NodeRuntime {
    pub(super) kind: NodeKind,
    pub(super) is_direct: bool,
    pub(super) is_local_only: bool,
    pub(super) health: NodeHealthState,
    pub(super) capabilities: CapabilityState,
    pub(super) consecutive_failures: u32,
    pub(super) success_count: u64,
    pub(super) failure_count: u64,
    pub(super) last_rtt_ms: Option<u32>,
    pub(super) last_failure_window_start_ms: Option<u64>,
    pub(super) escalated_once: bool,
    pub(super) in_flight_probe: bool,
    pub(super) recent_samples: VecDeque<RouteSample>,
    pub(super) voice_silence: [(u8, u64); 2],
    pub(super) voice_samples: [VecDeque<RouteSample>; 2],
}

pub(super) fn node_tier(rt: &NodeRuntime) -> u8 {
    if !rt.is_local_only {
        2
    } else if !rt.is_direct {
        1
    } else {
        0
    }
}

pub(super) fn is_l3_wg_kind(kind: &NodeKind) -> bool {
    matches!(kind, NodeKind::WireGuard(_))
        || matches!(kind, NodeKind::Warp(w) if w.mode == bootfi_model::WarpMode::WireGuardAwg)
}

impl NodeRuntime {
    pub(super) fn from_config(cfg: &NodeConfig) -> Self {
        let declared = match &cfg.kind {
            NodeKind::Direct | NodeKind::LocalCompat(_) => CapabilitySet {
                tcp: true,
                udp: true,
                ipv4: true,
                ipv6: true,
                encrypted_to_node: false,
                remote_dns: false,
            },
            NodeKind::WireGuard(wg) => CapabilitySet {
                tcp: true,
                udp: true,
                ipv4: wg.local_ipv4.is_some(),
                ipv6: wg.local_ipv6.is_some(),
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::Socks5(s5) => CapabilitySet {
                tcp: true,
                udp: s5.udp_associate,
                ipv4: true,
                ipv6: s5.allow_ipv6,
                encrypted_to_node: false,
                remote_dns: s5.remote_dns,
            },
            NodeKind::HttpProxy(hp) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: hp.allow_ipv6,
                encrypted_to_node: false,
                remote_dns: true,
            },
            NodeKind::HttpsProxy(hsp) => CapabilitySet {
                tcp: true,
                udp: hsp.connect_udp,
                ipv4: true,
                ipv6: hsp.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::WssRelay(wr) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: wr.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::XhttpRelay(xr) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: xr.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::XdriveRelay(xd) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: xd.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: false,
            },
            NodeKind::WasmTransport(wt) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: wt.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::ProxyPool(pp) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: pp.allow_ipv6,
                encrypted_to_node: !matches!(
                    pp.pool_kind,
                    bootfi_model::ProxyPoolKind::HttpProxyList
                ),
                remote_dns: true,
            },
            NodeKind::DnsTunnel(dt) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: dt.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::Vless(v) => CapabilitySet {
                tcp: true,
                udp: v.udp_enabled,
                ipv4: true,
                ipv6: v.allow_ipv6,
                encrypted_to_node: v.tls
                    || v.reality_public_key_b64
                        .as_deref()
                        .is_some_and(|k| !k.trim().is_empty()),
                remote_dns: true,
            },
            NodeKind::Hysteria2(h2) => CapabilitySet {
                tcp: true,
                udp: h2.udp_enabled,
                ipv4: true,
                ipv6: h2.allow_ipv6,
                encrypted_to_node: !h2.insecure
                    || h2
                        .pin_sha256_hex
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty()),
                remote_dns: true,
            },
            NodeKind::Warp(w) => CapabilitySet {
                tcp: w.mode == bootfi_model::WarpMode::WireGuardAwg,
                udp: w.udp_enabled,
                ipv4: w.local_ipv4.is_some() || w.mode == bootfi_model::WarpMode::MasqueH3,
                ipv6: match w.mode {
                    bootfi_model::WarpMode::WireGuardAwg => w.local_ipv6.is_some(),
                    bootfi_model::WarpMode::MasqueH3 => w.allow_ipv6,
                },
                encrypted_to_node: w.mode == bootfi_model::WarpMode::WireGuardAwg,
                remote_dns: w.mode == bootfi_model::WarpMode::WireGuardAwg || w.udp_enabled,
            },
            NodeKind::TrustTunnel(tt) => CapabilitySet {
                tcp: true,
                udp: tt.udp_enabled,
                ipv4: true,
                ipv6: tt.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::AnyTls(at) => CapabilitySet {
                tcp: true,
                udp: at.udp_enabled,
                ipv4: true,
                ipv6: at.allow_ipv6,
                encrypted_to_node: true,
                remote_dns: true,
            },
            NodeKind::TurnRelay(tr) => CapabilitySet {
                tcp: false,
                udp: true,
                ipv4: true,
                ipv6: tr.allow_ipv6,
                encrypted_to_node: matches!(tr.transport, bootfi_model::TurnTransport::Tls),
                remote_dns: false,
            },
            NodeKind::WebRtcSfu(sfu) => CapabilitySet {
                tcp: true,
                udp: false,
                ipv4: true,
                ipv6: sfu.allow_ipv6,
                encrypted_to_node: sfu
                    .peer_pubkey_hex
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
                remote_dns: true,
            },
            NodeKind::Plugin(p) => CapabilitySet {
                tcp: p.supports_tcp,
                udp: p.supports_udp,
                ipv4: true,
                ipv6: p.allow_ipv6,
                encrypted_to_node: false,
                remote_dns: p.remote_dns,
            },
        };
        Self {
            kind: cfg.kind.clone(),
            is_direct: matches!(cfg.kind, NodeKind::Direct),
            is_local_only: matches!(cfg.kind, NodeKind::Direct | NodeKind::LocalCompat(_)),
            health: NodeHealthState::Unknown,
            capabilities: CapabilityState {
                declared,
                verified: None,
                verified_at_ms: None,
                ttl_ms: DEFAULT_CAPABILITY_TTL_MS,
            },
            consecutive_failures: 0,
            success_count: 0,
            failure_count: 0,
            last_rtt_ms: None,
            last_failure_window_start_ms: None,
            escalated_once: false,
            in_flight_probe: false,
            recent_samples: VecDeque::with_capacity(HYSTERESIS_WINDOW_LEN * 2),
            voice_silence: Default::default(),
            voice_samples: Default::default(),
        }
    }

    fn score_slice(slice: &[&RouteSample], quality: QualityProfile) -> u64 {
        let n = slice.len().max(1) as u64;
        let avg_latency: u64 = slice.iter().map(|s| u64::from(s.latency_ms)).sum::<u64>() / n;
        let avg_jitter: u64 = slice.iter().map(|s| u64::from(s.jitter_ms)).sum::<u64>() / n;
        let avg_tput: u64 = slice
            .iter()
            .map(|s| u64::from(s.throughput_kbps.max(1)))
            .sum::<u64>()
            / n;

        // Lower score is always better.
        match quality {
            QualityProfile::Default | QualityProfile::Saver => avg_latency.max(1),
            QualityProfile::Voice => (avg_jitter * 2 + avg_latency).max(1),
            QualityProfile::Video | QualityProfile::Files => (1_000_000 / avg_tput.max(1)).max(1),
        }
    }

    fn samples(&self, query: &RouteQuery<'_>) -> &VecDeque<RouteSample> {
        if query.proto == TransportProto::Udp && query.quality == QualityProfile::Voice {
            &self.voice_samples[usize::from(query.requested_family == IpFamily::V6)]
        } else {
            &self.recent_samples
        }
    }

    pub(super) fn metric_for(&self, query: &RouteQuery<'_>) -> Option<u64> {
        let quality = query.quality;
        if self.samples(query).len() < HYSTERESIS_WINDOW_LEN {
            return None;
        }
        let all: Vec<&RouteSample> = self.samples(query).iter().collect();
        Some(Self::score_slice(&all, quality))
    }

    pub(super) fn two_window_metrics(&self, query: &RouteQuery<'_>) -> Option<(u64, u64)> {
        let quality = query.quality;
        if self.samples(query).len() < HYSTERESIS_WINDOW_LEN * 2 {
            return None;
        }
        let all: Vec<&RouteSample> = self.samples(query).iter().collect();
        let w1 = Self::score_slice(&all[..HYSTERESIS_WINDOW_LEN], quality);
        let w2 = Self::score_slice(
            &all[HYSTERESIS_WINDOW_LEN..HYSTERESIS_WINDOW_LEN * 2],
            quality,
        );
        Some((w1, w2))
    }
}
