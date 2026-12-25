use bootfi_model::{
    CapabilitySet, CapabilityState, DecisionAction, DecisionReason, FailureClass, IpFamily,
    NetworkGeneration, NodeConfig, NodeHealthState, NodeId, NodeKind, NodeStatusSnapshot,
    PolicyVersion, QualityProfile, SessionId, TransportProto,
};
use std::collections::{BTreeMap, VecDeque};

const FAILURE_COALESCE_WINDOW_MS: u64 = 2_000;
const COOLDOWN_SHORT_MS: u64 = 30_000;
const COOLDOWN_LONG_MS: u64 = 300_000;
const BLACKHOLE_THRESHOLD_BYTES: u64 = 16_384;
const HYSTERESIS_WINDOW_LEN: usize = 5;
const HYSTERESIS_IMPROVEMENT_NUM: u64 = 85; // 15% improvement threshold
const HYSTERESIS_IMPROVEMENT_DEN: u64 = 100;
const DEFAULT_CAPABILITY_TTL_MS: u64 = 600_000;

#[derive(Debug, Clone, Copy)]
pub struct RouteSample {
    pub success: bool,
    pub latency_ms: u32,
    pub jitter_ms: u32,
    pub throughput_kbps: u32,
}

#[derive(Debug, Clone)]
struct NodeRuntime {
    kind: NodeKind,
    is_direct: bool,
    is_local_only: bool,
    health: NodeHealthState,
    capabilities: CapabilityState,
    consecutive_failures: u32,
    success_count: u64,
    failure_count: u64,
    last_rtt_ms: Option<u32>,
    last_failure_window_start_ms: Option<u64>,
    escalated_once: bool,
    in_flight_probe: bool,
    recent_samples: VecDeque<RouteSample>,
    voice_silence: [(u8, u64); 2],
    voice_samples: [VecDeque<RouteSample>; 2],
}

fn node_tier(rt: &NodeRuntime) -> u8 {
    if !rt.is_local_only {
        2
    } else if !rt.is_direct {
        1
    } else {
        0
    }
}

fn is_l3_wg_kind(kind: &NodeKind) -> bool {
    matches!(kind, NodeKind::WireGuard(_))
        || matches!(kind, NodeKind::Warp(w) if w.mode == bootfi_model::WarpMode::WireGuardAwg)
}

impl NodeRuntime {
    fn from_config(cfg: &NodeConfig) -> Self {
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
                encrypted_to_node: true,
                remote_dns: true,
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

    fn metric_for(&self, query: &RouteQuery<'_>) -> Option<u64> {
        let quality = query.quality;
        if self.samples(query).len() < HYSTERESIS_WINDOW_LEN {
            return None;
        }
        let all: Vec<&RouteSample> = self.samples(query).iter().collect();
        Some(Self::score_slice(&all, quality))
    }

    fn two_window_metrics(&self, query: &RouteQuery<'_>) -> Option<(u64, u64)> {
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

/// Parameters for selecting a route for a flow.
#[derive(Debug, Clone)]
pub struct RouteQuery<'a> {
    pub candidates: &'a [NodeId],
    pub proto: TransportProto,
    pub requested_family: IpFamily,
    pub quality: QualityProfile,
    pub auto_routing: bool,
    pub allow_v6_to_v4_fallback: bool,
    pub now_ms: u64,
}

/// Parameters for recording a connection or probe outcome.
#[derive(Debug, Clone)]
pub struct RouteOutcome<'a> {
    pub node_id: &'a str,
    pub session_id: SessionId,
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub proto: TransportProto,
    pub family: IpFamily,
    pub quality: QualityProfile,
    pub sample: Option<RouteSample>,
    pub failure: Option<FailureClass>,
    pub now_ms: u64,
}

/// Parameters for zero-downstream blackhole tracking on a completed or stalled flow.
#[derive(Debug, Clone)]
pub struct FlowTransferStats<'a> {
    pub node_id: &'a str,
    pub session_id: SessionId,
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub is_one_way: bool,
    pub now_ms: u64,
}

/// Result of route selection for an individual flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelection {
    pub action: DecisionAction,
    pub reason: DecisionReason,
    pub effective_family: IpFamily,
}

/// Stateful route selector tracking health, cooldowns, singleflight probes, and blackholes.
#[derive(Debug)]
pub struct RouteEngine {
    session_id: SessionId,
    network_generation: NetworkGeneration,
    policy_version: PolicyVersion,
    nodes: BTreeMap<NodeId, NodeRuntime>,
    last_good: BTreeMap<(QualityProfile, TransportProto, IpFamily), NodeId>,
}

impl RouteEngine {
    pub fn new(
        session_id: SessionId,
        network_generation: NetworkGeneration,
        policy_version: PolicyVersion,
        configs: &[NodeConfig],
    ) -> Self {
        let mut nodes = BTreeMap::new();
        for cfg in configs {
            if cfg.enabled {
                nodes.insert(cfg.id.clone(), NodeRuntime::from_config(cfg));
            }
        }
        Self {
            session_id,
            network_generation,
            policy_version,
            nodes,
            last_good: BTreeMap::new(),
        }
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn network_generation(&self) -> NetworkGeneration {
        self.network_generation
    }

    pub fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    /// Updates node map on policy change while preserving fresh health info for surviving unchanged nodes.
    pub fn update_policy(&mut self, new_policy_version: PolicyVersion, configs: &[NodeConfig]) {
        self.update_policy_with_changed_nodes(
            new_policy_version,
            configs,
            &std::collections::BTreeSet::new(),
        );
    }

    /// Updates node map on policy change, resetting health/verified state when a node's config changed
    /// or its id appears in `reset_node_ids` (e.g. rotated secret).
    pub fn update_policy_with_changed_nodes(
        &mut self,
        new_policy_version: PolicyVersion,
        configs: &[NodeConfig],
        reset_node_ids: &std::collections::BTreeSet<NodeId>,
    ) {
        self.policy_version = new_policy_version;
        let mut kind_changed = std::collections::BTreeSet::new();
        let mut next = BTreeMap::new();
        for cfg in configs {
            if !cfg.enabled {
                continue;
            }
            let mut runtime = NodeRuntime::from_config(cfg);
            if let Some(prev) = self.nodes.get(&cfg.id) {
                if prev.kind != cfg.kind {
                    kind_changed.insert(cfg.id.clone());
                } else if !reset_node_ids.contains(&cfg.id) {
                    runtime.health = prev.health;
                    runtime.capabilities.verified = prev.capabilities.verified.clone();
                    runtime.capabilities.verified_at_ms = prev.capabilities.verified_at_ms;
                    runtime.consecutive_failures = prev.consecutive_failures;
                    runtime.last_failure_window_start_ms = prev.last_failure_window_start_ms;
                    runtime.escalated_once = prev.escalated_once;
                    runtime.in_flight_probe = prev.in_flight_probe;
                    runtime.success_count = prev.success_count;
                    runtime.failure_count = prev.failure_count;
                    runtime.last_rtt_ms = prev.last_rtt_ms;
                    runtime.recent_samples = prev.recent_samples.clone();
                    runtime.voice_silence = prev.voice_silence;
                    runtime.voice_samples = prev.voice_samples.clone();
                }
            }
            next.insert(cfg.id.clone(), runtime);
        }
        self.nodes = next;
        self.last_good.retain(|_, node_id| {
            self.nodes.contains_key(node_id)
                && !reset_node_ids.contains(node_id)
                && !kind_changed.contains(node_id)
        });
    }

    /// Resets transient network-dependent health on physical network change.
    pub fn notify_network_change(&mut self, new_generation: NetworkGeneration) {
        self.network_generation = new_generation;
        self.last_good.clear();
        for runtime in self.nodes.values_mut() {
            runtime.in_flight_probe = false;
            runtime.capabilities.verified = None;
            runtime.capabilities.verified_at_ms = None;
            runtime.recent_samples.clear();
            runtime.voice_silence = Default::default();
            runtime.voice_samples = Default::default();
            runtime.last_failure_window_start_ms = None;
            if !matches!(runtime.health, NodeHealthState::NeedsFix { .. }) {
                runtime.health = NodeHealthState::Unknown;
                runtime.consecutive_failures = 0;
                runtime.escalated_once = false;
            }
        }
    }

    /// Singleflight probe reservation so concurrent requests share one check per node.
    pub fn try_reserve_probe(
        &mut self,
        node_id: &str,
        session_id: SessionId,
        net_gen: NetworkGeneration,
    ) -> bool {
        if session_id != self.session_id || net_gen != self.network_generation {
            return false;
        }
        let Some(rt) = self.nodes.get_mut(node_id) else {
            return false;
        };
        if rt.in_flight_probe || matches!(rt.health, NodeHealthState::NeedsFix { .. }) {
            return false;
        }
        rt.in_flight_probe = true;
        true
    }

    pub fn release_probe(&mut self, node_id: &str) {
        if let Some(rt) = self.nodes.get_mut(node_id) {
            rt.in_flight_probe = false;
        }
    }

    pub fn node_health(&self, node_id: &str) -> Option<NodeHealthState> {
        self.nodes.get(node_id).map(|rt| rt.health)
    }

    /// Returns all currently eligible `(NodeId, effective IpFamily)` candidates ordered by priority,
    /// with the selected primary candidate first so callers can perform bounded pre-data failover.
    pub fn select_route_with_fallbacks(
        &mut self,
        query: &RouteQuery<'_>,
    ) -> (RouteSelection, Vec<(NodeId, IpFamily)>) {
        let primary = self.select_route(query);
        let DecisionAction::Allow {
            node_id: ref primary_id,
        } = primary.action
        else {
            return (primary, Vec::new());
        };
        let mut ordered = vec![(primary_id.clone(), primary.effective_family)];
        if !query.auto_routing {
            return (primary, ordered);
        }
        let candidates = query.candidates;
        let proto = query.proto;
        let requested_family = query.requested_family;
        let quality = query.quality;
        let allow_v6_to_v4_fallback = query.allow_v6_to_v4_fallback;
        let now_ms = query.now_ms;

        let mut raw_fallbacks: Vec<(NodeId, IpFamily)> = Vec::new();
        for id in candidates {
            if id == primary_id {
                continue;
            }
            let Some(rt) = self.nodes.get(id) else {
                continue;
            };
            match rt.health {
                NodeHealthState::NeedsFix { .. } => continue,
                NodeHealthState::Cooldown { until_ms } if now_ms < until_ms => continue,
                _ => {}
            }
            let caps = rt.capabilities.effective(now_ms);
            if (proto == TransportProto::Tcp && !caps.tcp)
                || (proto == TransportProto::Udp && !caps.udp)
            {
                continue;
            }
            let fam = match requested_family {
                IpFamily::V4 if caps.ipv4 => IpFamily::V4,
                IpFamily::V6 if caps.ipv6 => IpFamily::V6,
                IpFamily::V6
                    if allow_v6_to_v4_fallback && caps.ipv4 && !is_l3_wg_kind(&rt.kind) =>
                {
                    IpFamily::V4
                }
                _ => continue,
            };
            raw_fallbacks.push((id.clone(), fam));
        }

        if proto == TransportProto::Udp && quality == QualityProfile::Voice {
            let fam_idx = usize::from(requested_family == IpFamily::V6);
            let has_non_direct = !self.nodes.get(primary_id).is_some_and(|rt| rt.is_direct)
                || raw_fallbacks
                    .iter()
                    .any(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_direct));
            if has_non_direct {
                raw_fallbacks.retain(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_direct));
            }
            let not_silenced = |id: &NodeId| {
                self.nodes.get(id).is_some_and(|rt| {
                    let (misses, until) = rt.voice_silence[fam_idx];
                    misses < 2 || now_ms >= until
                })
            };
            if not_silenced(primary_id) || raw_fallbacks.iter().any(|(id, _)| not_silenced(id)) {
                raw_fallbacks.retain(|(id, _)| not_silenced(id));
            }
        }

        let mut fallbacks: Vec<(u8, bool, NodeId, IpFamily)> = raw_fallbacks
            .into_iter()
            .filter_map(|(id, fam)| {
                let rt = self.nodes.get(&id)?;
                Some((
                    node_tier(rt),
                    rt.health == NodeHealthState::Healthy,
                    id,
                    fam,
                ))
            })
            .collect();
        fallbacks.sort_by_key(|b| std::cmp::Reverse((b.0, b.1)));
        for (_, _, id, fam) in fallbacks {
            ordered.push((id, fam));
        }
        (primary, ordered)
    }

    /// Side-effect-free route selection used by read-only `PreviewRoute` queries (D9/B05).
    pub fn select_route_readonly(&self, query: &RouteQuery<'_>) -> RouteSelection {
        self.compute_route_selection(query).0
    }

    /// Selects the ordered route for `query.candidates`, checking protocol/family capabilities,
    /// cooldowns, and hysteresis stability.
    pub fn select_route(&mut self, query: &RouteQuery<'_>) -> RouteSelection {
        let (selection, maybe_update) = self.compute_route_selection(query);
        if let Some((key, better_id)) = maybe_update {
            self.last_good.insert(key, better_id);
        }
        selection
    }

    #[allow(clippy::type_complexity)]
    fn compute_route_selection(
        &self,
        query: &RouteQuery<'_>,
    ) -> (
        RouteSelection,
        Option<((QualityProfile, TransportProto, IpFamily), NodeId)>,
    ) {
        let candidates = query.candidates;
        let proto = query.proto;
        let requested_family = query.requested_family;
        let quality = query.quality;
        let auto_routing = query.auto_routing;
        let allow_v6_to_v4_fallback = query.allow_v6_to_v4_fallback;
        let now_ms = query.now_ms;
        let mut saw_udp_reject = false;
        let mut saw_ipv6_reject = false;
        let mut saw_needs_fix: Option<FailureClass> = None;

        let mut eligible: Vec<(NodeId, IpFamily)> = Vec::new();
        for id in candidates {
            let Some(rt) = self.nodes.get(id) else {
                continue;
            };
            match rt.health {
                NodeHealthState::NeedsFix { reason } => {
                    saw_needs_fix = Some(reason);
                    continue;
                }
                NodeHealthState::Cooldown { until_ms } if now_ms < until_ms => {
                    continue;
                }
                _ => {}
            }

            let caps = rt.capabilities.effective(now_ms);
            if proto == TransportProto::Tcp && !caps.tcp {
                continue;
            }
            if proto == TransportProto::Udp && !caps.udp {
                saw_udp_reject = true;
                continue;
            }

            let effective_family = match requested_family {
                IpFamily::V4 if caps.ipv4 => IpFamily::V4,
                IpFamily::V6 if caps.ipv6 => IpFamily::V6,
                IpFamily::V6
                    if allow_v6_to_v4_fallback && caps.ipv4 && !is_l3_wg_kind(&rt.kind) =>
                {
                    IpFamily::V4
                }
                IpFamily::V6 => {
                    saw_ipv6_reject = true;
                    continue;
                }
                IpFamily::V4 => continue,
            };

            eligible.push((id.clone(), effective_family));
        }

        if eligible.is_empty() {
            let reason = if let Some(fc) = saw_needs_fix {
                match fc {
                    FailureClass::TlsCert => DecisionReason::TlsCertError,
                    _ => DecisionReason::AuthNeedsFix,
                }
            } else if saw_udp_reject {
                DecisionReason::NoUdpSupportOnRoute
            } else if saw_ipv6_reject {
                DecisionReason::NoIpv6SupportOnRoute
            } else {
                DecisionReason::MandatoryNodeUnavailable
            };
            return (
                RouteSelection {
                    action: DecisionAction::Block,
                    reason,
                    effective_family: requested_family,
                },
                None,
            );
        }

        if !auto_routing {
            let (chosen, fam) = eligible[0].clone();
            return (
                RouteSelection {
                    action: DecisionAction::Allow { node_id: chosen },
                    reason: DecisionReason::ManualNodeSelected,
                    effective_family: fam,
                },
                None,
            );
        }

        let has_non_direct = eligible
            .iter()
            .any(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_direct));

        // Voice discovery may receive no response on a working TCP node. After two
        // separate silent flows prefer another eligible path, never introducing Direct.
        if proto == TransportProto::Udp && quality == QualityProfile::Voice {
            let fam_idx = usize::from(requested_family == IpFamily::V6);
            let usable = |(id, _): &(NodeId, IpFamily)| {
                let rt = &self.nodes[id];
                let (misses, until) = rt.voice_silence[fam_idx];
                !(has_non_direct && rt.is_direct) && (misses < 2 || now_ms >= until)
            };
            if eligible.iter().any(usable) {
                eligible.retain(usable);
            }
        }

        let has_non_direct = eligible
            .iter()
            .any(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_direct));
        let has_external_node = eligible
            .iter()
            .any(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_local_only));

        // Prefer previously working route unless a challenger achieves >=15% improvement over two windows.
        // Never allow a Direct or LocalCompat node in last_good to hijack traffic when a higher-tier node is eligible.
        let key = (quality, proto, requested_family);
        if let Some(prev_id) = self.last_good.get(&key) {
            let prev_is_direct = self.nodes.get(prev_id).is_some_and(|rt| rt.is_direct);
            let prev_is_local_only = self.nodes.get(prev_id).is_some_and(|rt| rt.is_local_only);
            let prev_tier_disallowed =
                (has_external_node && prev_is_local_only) || (has_non_direct && prev_is_direct);
            if !prev_tier_disallowed {
                if let Some((_, prev_fam)) = eligible.iter().find(|(id, _)| id == prev_id) {
                    let prev_score = self.nodes.get(prev_id).and_then(|rt| rt.metric_for(query));

                    if let Some(base) = prev_score {
                        let challenger = eligible.iter().find(|(id, _)| {
                            if id == prev_id {
                                return false;
                            }
                            let c_is_direct = self.nodes.get(id).is_some_and(|rt| rt.is_direct);
                            let c_is_local_only =
                                self.nodes.get(id).is_some_and(|rt| rt.is_local_only);
                            if (has_external_node && c_is_local_only)
                                || (has_non_direct && c_is_direct)
                            {
                                return false;
                            }
                            if let Some((w1, w2)) = self
                                .nodes
                                .get(id)
                                .and_then(|rt| rt.two_window_metrics(query))
                            {
                                let thresh = base.saturating_mul(HYSTERESIS_IMPROVEMENT_NUM);
                                w1.saturating_mul(HYSTERESIS_IMPROVEMENT_DEN) <= thresh
                                    && w2.saturating_mul(HYSTERESIS_IMPROVEMENT_DEN) <= thresh
                            } else {
                                false
                            }
                        });
                        if let Some((better_id, better_fam)) = challenger {
                            let better_id = better_id.clone();
                            let better_fam = *better_fam;
                            return (
                                RouteSelection {
                                    action: DecisionAction::Allow {
                                        node_id: better_id.clone(),
                                    },
                                    reason: DecisionReason::AutoQualityWinner,
                                    effective_family: better_fam,
                                },
                                Some((key, better_id)),
                            );
                        }
                    }

                    return (
                        RouteSelection {
                            action: DecisionAction::Allow {
                                node_id: prev_id.clone(),
                            },
                            reason: DecisionReason::AutoVerifiedPreferred,
                            effective_family: *prev_fam,
                        },
                        None,
                    );
                }
            }
        }

        // Prefer any healthy route before an Unknown route, prioritizing external > LocalCompat > Direct.
        let pool: Vec<(NodeId, IpFamily)> = if has_external_node {
            eligible
                .iter()
                .filter(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_local_only))
                .cloned()
                .collect()
        } else if has_non_direct {
            eligible
                .iter()
                .filter(|(id, _)| !self.nodes.get(id).is_some_and(|rt| rt.is_direct))
                .cloned()
                .collect()
        } else {
            eligible
        };
        let best = pool
            .iter()
            .find(|(id, _)| {
                self.nodes
                    .get(id)
                    .is_some_and(|rt| rt.health == NodeHealthState::Healthy)
            })
            .cloned()
            .unwrap_or_else(|| pool[0].clone());

        (
            RouteSelection {
                action: DecisionAction::Allow { node_id: best.0 },
                reason: DecisionReason::AutoVerifiedPreferred,
                effective_family: best.1,
            },
            None,
        )
    }

    /// Records a connection/probe outcome; ignores stale events from older sessions/generations.
    pub fn record_outcome(&mut self, outcome: &RouteOutcome<'_>) -> bool {
        self.record_outcome_with_health(outcome).0
    }

    /// Records a connection/probe outcome and returns `(applied, changed_health_state)`.
    pub fn record_outcome_with_health(
        &mut self,
        outcome: &RouteOutcome<'_>,
    ) -> (bool, Option<NodeHealthState>) {
        let node_id = outcome.node_id;
        let session_id = outcome.session_id;
        let net_gen = outcome.net_gen;
        let policy_ver = outcome.policy_ver;
        let proto = outcome.proto;
        let family = outcome.family;
        let quality = outcome.quality;
        let sample = outcome.sample;
        let failure = outcome.failure;
        let now_ms = outcome.now_ms;
        if session_id != self.session_id
            || net_gen != self.network_generation
            || policy_ver != self.policy_version
        {
            return (false, None);
        }
        let Some(rt) = self.nodes.get_mut(node_id) else {
            return (false, None);
        };
        let prev_health = rt.health;
        rt.in_flight_probe = false;
        let voice = proto == TransportProto::Udp && quality == QualityProfile::Voice;
        let index = usize::from(family == IpFamily::V6);
        if proto == TransportProto::Udp && failure.is_none() && sample.is_none() {
            if voice {
                let (count, until) = rt.voice_silence[index];
                let count = if now_ms < until {
                    count.saturating_add(1)
                } else {
                    1
                };
                rt.voice_silence[index] = (count, now_ms.saturating_add(COOLDOWN_SHORT_MS));
            }
            return (true, None);
        }

        let mut update_last_good = false;
        let mut evict_last_good = false;
        match failure {
            None => {
                if !matches!(rt.health, NodeHealthState::NeedsFix { .. }) {
                    rt.health = NodeHealthState::Healthy;
                }
                rt.consecutive_failures = 0;
                rt.escalated_once = false;
                rt.last_failure_window_start_ms = None;
                rt.success_count = rt.success_count.saturating_add(1);
                if let Some(s) = sample {
                    rt.last_rtt_ms = Some(s.latency_ms);
                    let samples = if voice {
                        rt.voice_silence[index] = (0, 0);
                        &mut rt.voice_samples[index]
                    } else {
                        &mut rt.recent_samples
                    };
                    if samples.len() == HYSTERESIS_WINDOW_LEN * 2 {
                        samples.pop_front();
                    }
                    samples.push_back(s);
                }
                if !matches!(rt.health, NodeHealthState::NeedsFix { .. }) {
                    update_last_good = true;
                }
            }
            Some(fc) if fc.is_neutral_to_node() => {
                // Client cancellation, policy block, or local network drop never penalizes a node.
            }
            Some(fc) if fc.requires_user_fix() => {
                rt.failure_count = rt.failure_count.saturating_add(1);
                rt.health = NodeHealthState::NeedsFix { reason: fc };
                evict_last_good = true;
            }
            Some(_) => {
                rt.failure_count = rt.failure_count.saturating_add(1);
                if !rt.is_local_only && !matches!(rt.health, NodeHealthState::NeedsFix { .. }) {
                    let in_same_window = rt.last_failure_window_start_ms.is_some_and(|start| {
                        now_ms.saturating_sub(start) < FAILURE_COALESCE_WINDOW_MS
                    });

                    if !in_same_window {
                        rt.last_failure_window_start_ms = Some(now_ms);
                        rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
                        let in_active_cooldown = matches!(
                            rt.health,
                            NodeHealthState::Cooldown { until_ms } if now_ms < until_ms
                        );
                        if !in_active_cooldown && rt.consecutive_failures >= 3 {
                            let duration = if rt.escalated_once {
                                COOLDOWN_LONG_MS
                            } else {
                                rt.escalated_once = true;
                                COOLDOWN_SHORT_MS
                            };
                            rt.health = NodeHealthState::Cooldown {
                                until_ms: now_ms.saturating_add(duration),
                            };
                            evict_last_good = true;
                        }
                    }
                }
            }
        }
        let changed = (rt.health != prev_health).then_some(rt.health);
        if evict_last_good {
            self.last_good.retain(|_, id| id != node_id);
        }
        if update_last_good {
            let key = (quality, proto, family);
            let cur_tier = self.nodes.get(node_id).map_or(0, node_tier);
            let keep_incumbent = self.last_good.get(&key).is_some_and(|prev_id| {
                prev_id != node_id
                    && self.nodes.get(prev_id).is_some_and(|prev| {
                        prev.health == NodeHealthState::Healthy && node_tier(prev) >= cur_tier
                    })
            });
            if !keep_incumbent {
                self.last_good.insert(key, node_id.to_string());
            }
        }
        (true, changed)
    }

    /// Records verified transport capabilities from an active probe or successful session.
    pub fn record_verified_capabilities(
        &mut self,
        node_id: &str,
        session_id: SessionId,
        net_gen: NetworkGeneration,
        caps: CapabilitySet,
        now_ms: u64,
    ) -> bool {
        if session_id != self.session_id || net_gen != self.network_generation {
            return false;
        }
        let Some(rt) = self.nodes.get_mut(node_id) else {
            return false;
        };
        rt.capabilities.verified = Some(caps);
        rt.capabilities.verified_at_ms = Some(now_ms);
        true
    }

    /// Detects silent blackholes where outbound data flows (`>= 16 KiB`) with zero downstream bytes.
    pub fn record_flow_transfer(&mut self, stats: &FlowTransferStats<'_>) -> bool {
        self.record_flow_transfer_with_health(stats).0
    }

    pub fn record_flow_transfer_with_health(
        &mut self,
        stats: &FlowTransferStats<'_>,
    ) -> (bool, Option<NodeHealthState>) {
        let node_id = stats.node_id;
        let session_id = stats.session_id;
        let net_gen = stats.net_gen;
        let policy_ver = stats.policy_ver;
        let up_bytes = stats.up_bytes;
        let down_bytes = stats.down_bytes;
        let is_one_way = stats.is_one_way;
        let now_ms = stats.now_ms;
        if session_id != self.session_id
            || net_gen != self.network_generation
            || policy_ver != self.policy_version
        {
            return (false, None);
        }
        if !is_one_way && up_bytes >= BLACKHOLE_THRESHOLD_BYTES && down_bytes == 0 {
            let mut found = false;
            let mut evict_last_good = false;
            let mut changed = None;
            if let Some(rt) = self.nodes.get_mut(node_id) {
                found = true;
                rt.failure_count = rt.failure_count.saturating_add(1);
                if rt.is_local_only || matches!(rt.health, NodeHealthState::NeedsFix { .. }) {
                    return (true, None);
                }
                if matches!(
                    rt.health,
                    NodeHealthState::Cooldown { until_ms } if now_ms < until_ms
                ) {
                    return (true, None);
                }
                let prev = rt.health;
                rt.consecutive_failures = rt.consecutive_failures.saturating_add(1);
                let duration = if rt.escalated_once {
                    COOLDOWN_LONG_MS
                } else {
                    rt.escalated_once = true;
                    COOLDOWN_SHORT_MS
                };
                rt.health = NodeHealthState::Cooldown {
                    until_ms: now_ms.saturating_add(duration),
                };
                changed = (rt.health != prev).then_some(rt.health);
                evict_last_good = true;
            }
            if found {
                if evict_last_good {
                    self.last_good.retain(|_, id| id != node_id);
                }
                return (true, changed);
            }
        }
        (false, None)
    }

    pub fn snapshot(&self) -> BTreeMap<NodeId, NodeStatusSnapshot> {
        self.nodes
            .iter()
            .map(|(id, rt)| {
                (
                    id.clone(),
                    NodeStatusSnapshot {
                        node_id: id.clone(),
                        health: rt.health,
                        capabilities: rt.capabilities.clone(),
                        consecutive_failures: rt.consecutive_failures,
                        success_count: rt.success_count,
                        failure_count: rt.failure_count,
                        last_rtt_ms: rt.last_rtt_ms,
                    },
                )
            })
            .collect()
    }
}
