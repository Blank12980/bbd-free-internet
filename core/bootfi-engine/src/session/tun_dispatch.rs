use crate::ip_parse::{
    build_icmp_port_unreachable, build_icmp_ptb, build_tcp_rst_reply, is_ip_in_cidrs,
    parse_ip_packet, rewrite_packet_ip, L4Proto,
};
use bootfi_model::{
    AppOwner, DecisionAction, DecisionReason, DomainRouteAction, DomainStrategyMethod,
    EngineEventKind, LocalCompatProfile, NodeConfig, NodeHealthState, NodeKind, QualityProfile,
    RulePrecedenceMode, TransportProto,
};
use bootfi_policy::{
    evaluate_policy, resolve_precedence_for_flow, FlowContext, PolicyDecision, PrecedenceWinner,
    RouteQuery,
};
use bootfi_transport::is_quic_443_datagram;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::caches::*;
use super::health_and_policy::*;
use super::state::*;
use super::tcp_domain::DomainFlowArgs;
use super::tcp_upstream::TcpBridgeArgs;
use super::types::*;
use super::udp_nat::OpenUdpNatArgs;

impl SessionState {
    pub(super) async fn handle_tun_packet(&mut self, mut pkt: Vec<u8>) {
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
        let plugin_domain_hint =
            if !self.plugin_registry.is_empty() && !self.profile.plugins.is_empty() {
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
        let (decision, plugin_strategy_hint) =
            if !self.plugin_registry.is_empty() && !self.profile.plugins.is_empty() {
                let cache_key = (
                    app_label.clone(),
                    plugin_domain_hint.clone(),
                    parsed.dst_ip,
                    parsed.dst_port,
                    flow_key.proto,
                    self.network.generation,
                    self.policy_version,
                );
                let cached = self.policy_hook_cache.get(&cache_key).and_then(|e| {
                    (now_ms.saturating_sub(e.created_ms) <= POLICY_HOOK_CACHE_TTL_MS)
                        .then(|| (e.decision.clone(), e.strategy_hint.clone()))
                });
                if let Some(hit) = cached {
                    hit
                } else {
                    let res = crate::plugin_hooks::evaluate_plugin_policy_hooks(
                        &self.plugin_registry,
                        crate::plugin_hooks::PluginPolicyHookInput {
                            profile: &self.profile,
                            owner: &owner,
                            domain: plugin_domain_hint.as_deref(),
                            dst_ip: parsed.dst_ip,
                            dst_port: parsed.dst_port,
                            proto: flow_key.proto,
                            network: &self.network,
                            decision,
                        },
                    )
                    .await;
                    if self.policy_hook_cache.len() >= POLICY_HOOK_CACHE_CAP {
                        self.policy_hook_cache.retain(|_, v| {
                            now_ms.saturating_sub(v.created_ms) <= POLICY_HOOK_CACHE_TTL_MS
                        });
                        if self.policy_hook_cache.len() >= POLICY_HOOK_CACHE_CAP {
                            let drop_keys: Vec<_> = self
                                .policy_hook_cache
                                .keys()
                                .take(POLICY_HOOK_CACHE_CAP / 4)
                                .cloned()
                                .collect();
                            for k in drop_keys {
                                self.policy_hook_cache.remove(&k);
                            }
                        }
                    }
                    self.policy_hook_cache.insert(
                        cache_key,
                        PolicyHookCacheEntry {
                            decision: res.0.clone(),
                            strategy_hint: res.1.clone(),
                            created_ms: now_ms,
                        },
                    );
                    res
                }
            } else {
                (decision, None)
            };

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
            if self.site_tracker.is_enabled() {
                if let Some((_, qname, _)) = bootfi_transport::parse_dns_question(&query_bytes) {
                    let pkg_opt = match &owner {
                        AppOwner::Known { package_name, .. } => Some(package_name.as_str()),
                        _ => None,
                    };
                    self.site_tracker
                        .record_visit(&qname, pkg_opt, "dns", now_ms);
                }
            }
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
            if self.site_tracker.is_enabled() {
                if let Some(sni) = bootfi_transport::extract_quic_initial_sni(&payload) {
                    let pkg_opt = match &owner {
                        AppOwner::Known { package_name, .. } => Some(package_name.as_str()),
                        _ => None,
                    };
                    self.site_tracker
                        .record_visit(&sni, pkg_opt, "quic_sni", now_ms);
                }
            }
            if let NodeKind::LocalCompat(ref c) = effective_node_cfg.kind {
                if c.block_quic_443 && is_quic_443_datagram(dst_sa.port(), &payload) {
                    if let Some(icmp) = build_icmp_port_unreachable(&pkt) {
                        self.try_send_tun_out(icmp);
                    }
                    return;
                }
            }
            self.open_udp_nat(OpenUdpNatArgs {
                flow_key,
                node: effective_node_cfg,
                app_pkg: app_label,
                is_bypass,
                client_src: src_sa,
                tun_dst_sa: dst_sa,
                initial_payload: payload,
                quality,
            })
            .await;
            return;
        }

        // 4d. TCP via smoltcp -> Domain-aware or standard upstream bridge.
        let (tcp_timeout_secs, tcp_keepalive_secs) = self.effective_tcp_power_params(&app_label);
        let Some((to_up_rx, from_up_tx)) = self.netstack.open_flow_with_quality(
            flow_key.clone(),
            effective_node_id.clone(),
            tcp_timeout_secs,
            tcp_keepalive_secs,
            quality,
        ) else {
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
        if let Some(hint_mode) = plugin_strategy_hint
            .as_deref()
            .and_then(parse_plugin_desync_mode)
        {
            for (cfg, _) in &mut candidate_configs {
                if let NodeKind::LocalCompat(ref mut c) = cfg.kind {
                    c.desync_mode = hint_mode;
                }
            }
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
            self.spawn_domain_aware_tcp_flow(DomainFlowArgs {
                flow_key,
                owner,
                cached_domain,
                candidates: candidate_configs,
                quality,
                to_upstream_rx: to_up_rx,
                from_upstream_tx: from_up_tx,
                now_ms,
            });
        } else {
            self.spawn_tcp_upstream_bridge(TcpBridgeArgs {
                flow_key,
                app_pkg: owner_pkg,
                cached_domain,
                candidates: candidate_configs,
                quality,
                to_upstream_rx: to_up_rx,
                from_upstream_tx: from_up_tx,
            });
        }
    }
}
