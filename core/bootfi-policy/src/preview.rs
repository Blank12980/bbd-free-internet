use crate::{
    apply_plugin_policy_advisory, describe_domain_effective_dns_with_binding, evaluate_policy,
    resolve_precedence_for_flow, FlowContext, PolicyDecision, PrecedenceWinner, RouteEngine,
    RouteQuery,
};
use bootfi_model::{
    AppOwner, CaptivePortalPolicy, DecisionAction, DecisionReason, DnsConfig, DomainRouteAction,
    FlowKey, IpFamily, NetworkState, NodeHealthState, NodeKind, PolicyVersion,
    PreviewDestinationKind, PreviewOwnerKind, PreviewRouteRequest, PreviewRouteResponse,
    PreviewScopeStatus, ProfileConfig, ScopeConfig, SUPPORTED_PREVIEW_SCHEMA_VERSION,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn reason_code(reason: DecisionReason) -> &'static str {
    match reason {
        DecisionReason::DirectAllowed => "direct_allowed",
        DecisionReason::LocalCompatSelected => "local_compat_selected",
        DecisionReason::ManualNodeSelected => "manual_node_selected",
        DecisionReason::AutoVerifiedPreferred => "auto_verified_preferred",
        DecisionReason::AutoQualityWinner => "auto_quality_winner",
        DecisionReason::MandatoryTunnelRequired => "mandatory_tunnel_required",
        DecisionReason::MandatoryNodeUnavailable => "mandatory_node_unavailable",
        DecisionReason::StrictKillSwitchNoPath => "strict_kill_switch_no_path",
        DecisionReason::ExplicitAppBlock => "explicit_app_block",
        DecisionReason::UnknownOwnerFailClosed => "unknown_owner_fail_closed",
        DecisionReason::CaptivePortalBlocked => "captive_portal_blocked",
        DecisionReason::CaptivePortalBypass => "captive_portal_bypass",
        DecisionReason::LanBlockedByPolicy => "lan_blocked_by_policy",
        DecisionReason::PrivateDnsConflict => "private_dns_conflict",
        DecisionReason::NoIpv6SupportOnRoute => "no_ipv6_support_on_route",
        DecisionReason::NoUdpSupportOnRoute => "no_udp_support_on_route",
        DecisionReason::AuthNeedsFix => "auth_needs_fix",
        DecisionReason::TlsCertError => "tls_cert_error",
        DecisionReason::BlackholeDetected => "blackhole_detected",
        DecisionReason::ResourceLimitExceeded => "resource_limit_exceeded",
        DecisionReason::PluginBlocked => "plugin_blocked",
        DecisionReason::PluginRoutePreferred => "plugin_route_preferred",
    }
}

fn scope_status_for(
    owner: &PreviewOwnerKind,
    profile: &ProfileConfig,
    own_pkg: &str,
) -> PreviewScopeStatus {
    match owner {
        PreviewOwnerKind::UnknownUid => match &profile.scope {
            ScopeConfig::AllowList { packages } if packages.is_empty() => {
                PreviewScopeStatus::EmptyAllowListInvalid
            }
            _ => PreviewScopeStatus::CapturedByVpn,
        },
        PreviewOwnerKind::KnownApp {
            package_name,
            installed,
        } => {
            if !own_pkg.is_empty() && package_name == own_pkg {
                return PreviewScopeStatus::OwnPackageExcluded;
            }
            if !*installed {
                return PreviewScopeStatus::PackageNotInstalled;
            }
            match &profile.scope {
                ScopeConfig::AllApps => PreviewScopeStatus::CapturedByVpn,
                ScopeConfig::DenyList { packages } => {
                    if packages.contains(package_name) {
                        PreviewScopeStatus::ExcludedByScope
                    } else {
                        PreviewScopeStatus::CapturedByVpn
                    }
                }
                ScopeConfig::AllowList { packages } => {
                    if packages.is_empty() {
                        PreviewScopeStatus::EmptyAllowListInvalid
                    } else if packages.contains(package_name) {
                        PreviewScopeStatus::CapturedByVpn
                    } else {
                        PreviewScopeStatus::ExcludedByScope
                    }
                }
            }
        }
    }
}

fn synthetic_flow_and_ctx(req: &PreviewRouteRequest) -> (FlowKey, FlowContext, IpFamily) {
    let default_port = match req.destination {
        PreviewDestinationKind::VirtualDns => 53,
        _ => 443,
    };
    let port = req.dst_port.unwrap_or(default_port);
    let (src_ip, dst_ip, fam, is_tun_dns) = match req.destination {
        PreviewDestinationKind::PublicV4 => (
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpFamily::V4,
            false,
        ),
        PreviewDestinationKind::PublicV6 => (
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x2800, 0x0220, 1, 0x0248, 0x1893, 0x25c8, 0x1946,
            )),
            IpFamily::V6,
            false,
        ),
        PreviewDestinationKind::LanV4 => (
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpFamily::V4,
            false,
        ),
        PreviewDestinationKind::LanV6 => (
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            IpFamily::V6,
            false,
        ),
        PreviewDestinationKind::VirtualDns => (
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            IpFamily::V4,
            true,
        ),
    };
    (
        FlowKey {
            proto: req.proto,
            src_ip,
            src_port: 50000,
            dst_ip,
            dst_port: port,
        },
        FlowContext { is_tun_dns },
        fam,
    )
}

/// Evaluates `PreviewRouteRequest` cleanly using a read-only reference to `RouteEngine` and `ProfileConfig`.
/// Never creates sockets, accesses secrets, reserves probes, or mutates router state (`B05`, `D9`).
pub fn preview_route_with_engine(
    req: &PreviewRouteRequest,
    profile: &ProfileConfig,
    route_engine: &RouteEngine,
    policy_version: PolicyVersion,
    network: &NetworkState,
    from_live_session: bool,
) -> PreviewRouteResponse {
    preview_route_with_engine_and_advisories(
        req,
        profile,
        route_engine,
        policy_version,
        network,
        from_live_session,
        &[],
    )
}

/// Evaluates `PreviewRouteRequest` with optional live `PolicyHook` plugin advisories.
pub fn preview_route_with_engine_and_advisories(
    req: &PreviewRouteRequest,
    profile: &ProfileConfig,
    route_engine: &RouteEngine,
    policy_version: PolicyVersion,
    network: &NetworkState,
    from_live_session: bool,
    plugin_advisories: &[bootfi_plugin_api::PluginPolicyResponse],
) -> PreviewRouteResponse {
    if req.preview_schema_version != SUPPORTED_PREVIEW_SCHEMA_VERSION {
        return PreviewRouteResponse {
            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
            ok: false,
            error: Some(format!(
                "unsupported_preview_schema_version:{}",
                req.preview_schema_version
            )),
            scope_status: PreviewScopeStatus::CapturedByVpn,
            policy_decision: "unavailable".to_string(),
            eligible_node_ids: Vec::new(),
            selected_node_id: None,
            reason_code: "unsupported_preview_schema".to_string(),
            evidence: "none".to_string(),
            policy_version,
            network_generation: network.generation,
            profile_revision: profile.revision,
            limitations: vec!["unsupported_preview_schema".to_string()],
            matched_profile_id: None,
            matched_rule_id: None,
            effective_dns: None,
            precedence_winner: None,
        };
    }

    let scope_status = scope_status_for(&req.owner, profile, &req.own_package_name);
    let mut limitations = Vec::new();
    if scope_status != PreviewScopeStatus::CapturedByVpn {
        let reason_str = match scope_status {
            PreviewScopeStatus::OwnPackageExcluded => "own_package_excluded",
            PreviewScopeStatus::ExcludedByScope => {
                limitations.push("android_scope_excludes_app".to_string());
                "excluded_by_scope"
            }
            PreviewScopeStatus::PackageNotInstalled => {
                limitations.push("package_not_installed_android".to_string());
                "package_not_installed"
            }
            PreviewScopeStatus::EmptyAllowListInvalid => {
                limitations.push("empty_allow_list_blocks_vpn_start".to_string());
                "empty_allow_list"
            }
            PreviewScopeStatus::CapturedByVpn => "captured",
        };
        return PreviewRouteResponse {
            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
            ok: true,
            error: None,
            scope_status,
            policy_decision: if scope_status == PreviewScopeStatus::EmptyAllowListInvalid {
                "invalid_scope".to_string()
            } else {
                "bypass_outside_vpn".to_string()
            },
            eligible_node_ids: Vec::new(),
            selected_node_id: None,
            reason_code: reason_str.to_string(),
            evidence: "android_scope_metadata".to_string(),
            policy_version,
            network_generation: network.generation,
            profile_revision: profile.revision,
            limitations,
            matched_profile_id: None,
            matched_rule_id: None,
            effective_dns: None,
            precedence_winner: None,
        };
    }

    if !network.has_ipv4 && !network.has_ipv6 {
        limitations.push("base_network_lost".to_string());
    }
    if network.private_dns_mode == bootfi_model::SystemPrivateDnsMode::Strict {
        limitations.push("android_private_dns_strict_bypasses_app_tunnel".to_string());
    }

    let owner = match &req.owner {
        PreviewOwnerKind::KnownApp { package_name, .. } => AppOwner::Known {
            uid: 10000,
            package_name: package_name.clone(),
        },
        PreviewOwnerKind::UnknownUid => AppOwner::Unknown,
    };
    let (flow, ctx, fam) = synthetic_flow_and_ctx(req);

    // Run mandatory policy/guard evaluation first so LAN, IPv6, captive-portal, explicit block,
    // and UnknownOwnerFailClosed cannot be masked by a DomainProfile shortcut.
    if let PolicyDecision::Block { reason } =
        evaluate_policy(profile, &flow, &owner, network, ctx, req.now_ms)
    {
        return PreviewRouteResponse {
            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
            ok: true,
            error: None,
            scope_status,
            policy_decision: "block".to_string(),
            eligible_node_ids: Vec::new(),
            selected_node_id: None,
            reason_code: reason_code(reason).to_string(),
            evidence: if from_live_session {
                "session_policy".to_string()
            } else {
                "policy_only_not_observed".to_string()
            },
            policy_version,
            network_generation: network.generation,
            profile_revision: profile.revision,
            limitations,
            matched_profile_id: None,
            matched_rule_id: None,
            effective_dns: None,
            precedence_winner: Some("safety_block".to_string()),
        };
    }

    let captive_bypass_active = network.captive_portal
        && matches!(
            profile.captive_portal_policy,
            CaptivePortalPolicy::TemporaryBypass { expires_at_ms } if req.now_ms < expires_at_ms
        );
    if !captive_bypass_active {
        let effective_rule = match &owner {
            AppOwner::Known { package_name, .. } => profile
                .app_rules
                .get(package_name)
                .unwrap_or(&profile.default_rule),
            _ => &profile.default_rule,
        };
        let winner =
            resolve_precedence_for_flow(profile, &owner, req.domain.as_deref(), flow.dst_ip);
        match winner {
            PrecedenceWinner::DomainProfile(dm) => {
                let eff_dns = describe_domain_effective_dns_with_binding(dm.rule, dm.binding);
                let target_node_id: Option<String> = match &dm.rule.action {
                    DomainRouteAction::Node { node_id } => Some(node_id.clone()),
                    DomainRouteAction::Auto => dm.binding.and_then(|rb| rb.proxy_node_id.clone()),
                    _ => None,
                };
                if let Some(ref nid) = target_node_id {
                    let cands = vec![nid.clone()];
                    let sel = route_engine.select_route_readonly(&RouteQuery {
                        candidates: &cands,
                        proto: flow.proto,
                        requested_family: fam,
                        quality: effective_rule.quality,
                        auto_routing: profile.auto_routing,
                        allow_v6_to_v4_fallback: true,
                        now_ms: req.now_ms,
                    });
                    if sel.action == DecisionAction::Block {
                        return PreviewRouteResponse {
                            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                            ok: true,
                            error: None,
                            scope_status,
                            policy_decision: "block".to_string(),
                            eligible_node_ids: cands,
                            selected_node_id: None,
                            reason_code: reason_code(sel.reason).to_string(),
                            evidence: if from_live_session {
                                "session_health_snapshot".to_string()
                            } else {
                                "domain_policy_only".to_string()
                            },
                            policy_version,
                            network_generation: network.generation,
                            profile_revision: profile.revision,
                            limitations,
                            matched_profile_id: Some(dm.profile_id.to_string()),
                            matched_rule_id: Some(dm.rule.id.clone()),
                            effective_dns: Some(eff_dns),
                            precedence_winner: Some("domain_profile".to_string()),
                        };
                    }
                }
                let (decision_str, selected, reason_str) = match &dm.rule.action {
                    DomainRouteAction::Block => {
                        ("block".to_string(), None, "domain_rule_blocked".to_string())
                    }
                    DomainRouteAction::Node { node_id } => (
                        "allow".to_string(),
                        Some(node_id.clone()),
                        "domain_node_selected".to_string(),
                    ),
                    DomainRouteAction::Direct => {
                        let direct_id = profile
                            .nodes
                            .iter()
                            .filter(|n| n.enabled && matches!(n.kind, NodeKind::Direct))
                            .min_by_key(|n| n.priority)
                            .map(|n| n.id.clone())
                            .unwrap_or_else(|| "direct".to_string());
                        (
                            "allow".to_string(),
                            Some(direct_id),
                            "domain_direct".to_string(),
                        )
                    }
                    DomainRouteAction::DpiDesync { .. } => {
                        let compat_id = profile
                            .nodes
                            .iter()
                            .filter(|n| n.enabled && matches!(n.kind, NodeKind::LocalCompat(_)))
                            .min_by_key(|n| n.priority)
                            .map(|n| n.id.clone())
                            .unwrap_or_else(|| "local_compat".to_string());
                        (
                            "allow".to_string(),
                            Some(compat_id),
                            "domain_dpi_desync".to_string(),
                        )
                    }
                    DomainRouteAction::SmartDns { .. } => (
                        "allow".to_string(),
                        Some("smart_dns".to_string()),
                        "domain_smart_dns".to_string(),
                    ),
                    DomainRouteAction::Auto => {
                        let sel = dm
                            .binding
                            .and_then(|rb| {
                                rb.proxy_node_id.clone().or_else(|| {
                                    rb.smart_dns_id.as_ref().map(|id| format!("smart_dns:{id}"))
                                })
                            })
                            .unwrap_or_else(|| "auto_domain".to_string());
                        (
                            "allow".to_string(),
                            Some(sel),
                            "domain_auto_profile".to_string(),
                        )
                    }
                };
                return PreviewRouteResponse {
                    preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                    ok: true,
                    error: None,
                    scope_status,
                    policy_decision: decision_str,
                    eligible_node_ids: selected.clone().into_iter().collect(),
                    selected_node_id: selected,
                    reason_code: reason_str,
                    evidence: if from_live_session {
                        "session_domain_policy".to_string()
                    } else {
                        "domain_policy_only".to_string()
                    },
                    policy_version,
                    network_generation: network.generation,
                    profile_revision: profile.revision,
                    limitations,
                    matched_profile_id: Some(dm.profile_id.to_string()),
                    matched_rule_id: Some(dm.rule.id.clone()),
                    effective_dns: Some(eff_dns),
                    precedence_winner: Some("domain_profile".to_string()),
                };
            }
            PrecedenceWinner::AppRule { rule, .. } => {
                let dns_label =
                    format_dns_label(rule.dns_override.as_ref().unwrap_or(&profile.dns));
                let mut base = preview_from_policy(PolicyPreviewCtx {
                    profile,
                    owner: &owner,
                    flow: &flow,
                    ctx,
                    fam,
                    scope_status,
                    route_engine,
                    policy_version,
                    network,
                    from_live_session,
                    now_ms: req.now_ms,
                    limitations,
                    plugin_advisories,
                });
                base.effective_dns = Some(dns_label);
                base.precedence_winner = Some("app_rule".to_string());
                return base;
            }
            PrecedenceWinner::SafetyBlock(reason) => {
                return PreviewRouteResponse {
                    preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                    ok: true,
                    error: None,
                    scope_status,
                    policy_decision: "block".to_string(),
                    eligible_node_ids: Vec::new(),
                    selected_node_id: None,
                    reason_code: reason_code(reason).to_string(),
                    evidence: "safety_block".to_string(),
                    policy_version,
                    network_generation: network.generation,
                    profile_revision: profile.revision,
                    limitations,
                    matched_profile_id: None,
                    matched_rule_id: None,
                    effective_dns: None,
                    precedence_winner: Some("safety_block".to_string()),
                };
            }
            PrecedenceWinner::DefaultRule(_) => {}
        }
    }

    let mut resp = preview_from_policy(PolicyPreviewCtx {
        profile,
        owner: &owner,
        flow: &flow,
        ctx,
        fam,
        scope_status,
        route_engine,
        policy_version,
        network,
        from_live_session,
        now_ms: req.now_ms,
        limitations,
        plugin_advisories,
    });
    resp.effective_dns = Some(format_dns_label(&profile.dns));
    resp.precedence_winner = Some("default_rule".to_string());
    resp
}

fn format_dns_label(dns: &DnsConfig) -> String {
    match dns {
        DnsConfig::SystemTunnel => "system_tunnel".to_string(),
        DnsConfig::DoH { url, .. } => format!("doh:{url}"),
        DnsConfig::DoT { host, port, .. } => format!("dot:{host}:{port}"),
        DnsConfig::PlainUdp { servers } => format!("udp:{}", servers.join(",")),
    }
}

struct PolicyPreviewCtx<'a> {
    profile: &'a ProfileConfig,
    owner: &'a AppOwner,
    flow: &'a FlowKey,
    ctx: FlowContext,
    fam: IpFamily,
    scope_status: PreviewScopeStatus,
    route_engine: &'a RouteEngine,
    policy_version: PolicyVersion,
    network: &'a NetworkState,
    from_live_session: bool,
    now_ms: u64,
    limitations: Vec<String>,
    plugin_advisories: &'a [bootfi_plugin_api::PluginPolicyResponse],
}

fn preview_from_policy(p: PolicyPreviewCtx<'_>) -> PreviewRouteResponse {
    let PolicyPreviewCtx {
        profile,
        owner,
        flow,
        ctx,
        fam,
        scope_status,
        route_engine,
        policy_version,
        network,
        from_live_session,
        now_ms,
        mut limitations,
        plugin_advisories,
    } = p;
    let mut pol = evaluate_policy(profile, flow, owner, network, ctx, now_ms);
    if !plugin_advisories.is_empty() {
        for adv in plugin_advisories {
            let (next_pol, _hint) = apply_plugin_policy_advisory(pol, adv);
            pol = next_pol;
            if matches!(pol, PolicyDecision::Block { .. }) {
                break;
            }
        }
    } else if profile.plugins.iter().any(|p| {
        p.enabled
            && p.enabled_hooks
                .contains(&bootfi_plugin_api::PluginHookKind::PolicyHook)
    }) {
        limitations.push("policy_hook_plugins_not_evaluated".to_string());
    }

    match pol {
        PolicyDecision::Block { reason } => PreviewRouteResponse {
            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
            ok: true,
            error: None,
            scope_status,
            policy_decision: "block".to_string(),
            eligible_node_ids: Vec::new(),
            selected_node_id: None,
            reason_code: reason_code(reason).to_string(),
            evidence: if from_live_session {
                "session_policy".to_string()
            } else {
                "policy_only_not_observed".to_string()
            },
            policy_version,
            network_generation: network.generation,
            profile_revision: profile.revision,
            limitations,
            matched_profile_id: None,
            matched_rule_id: None,
            effective_dns: None,
            precedence_winner: None,
        },
        PolicyDecision::AllowCandidates {
            candidates,
            quality,
            primary_reason: _,
            private_dns_conflict,
        } => {
            if private_dns_conflict {
                limitations.push("private_dns_conflict".to_string());
            }
            let only_l3_wg = candidates.len() == 1
                && profile.nodes.iter().any(|n| {
                    n.id == candidates[0]
                        && (matches!(n.kind, NodeKind::WireGuard(_))
                            || matches!(&n.kind, NodeKind::Warp(w) if w.mode == bootfi_model::WarpMode::WireGuardAwg))
                });
            let sel = route_engine.select_route_readonly(&RouteQuery {
                candidates: &candidates,
                proto: flow.proto,
                requested_family: fam,
                quality,
                auto_routing: profile.auto_routing,
                allow_v6_to_v4_fallback: !(fam == IpFamily::V6 && only_l3_wg),
                now_ms,
            });
            match sel.action {
                DecisionAction::Allow { node_id } => {
                    let health = route_engine.node_health(&node_id);
                    let evidence = if !from_live_session {
                        limitations.push("availability_not_verified".to_string());
                        "policy_only_not_observed"
                    } else if matches!(health, Some(NodeHealthState::Healthy)) {
                        "session_health_snapshot"
                    } else {
                        limitations.push("availability_not_verified".to_string());
                        "policy_only_not_observed"
                    };
                    PreviewRouteResponse {
                        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                        ok: true,
                        error: None,
                        scope_status,
                        policy_decision: "allow".to_string(),
                        eligible_node_ids: candidates,
                        selected_node_id: Some(node_id),
                        reason_code: reason_code(sel.reason).to_string(),
                        evidence: evidence.to_string(),
                        policy_version,
                        network_generation: network.generation,
                        profile_revision: profile.revision,
                        limitations,
                        matched_profile_id: None,
                        matched_rule_id: None,
                        effective_dns: None,
                        precedence_winner: None,
                    }
                }
                DecisionAction::Block => PreviewRouteResponse {
                    preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                    ok: true,
                    error: None,
                    scope_status,
                    policy_decision: "block".to_string(),
                    eligible_node_ids: candidates,
                    selected_node_id: None,
                    reason_code: reason_code(sel.reason).to_string(),
                    evidence: if from_live_session {
                        "session_health_snapshot".to_string()
                    } else {
                        "policy_only_not_observed".to_string()
                    },
                    policy_version,
                    network_generation: network.generation,
                    profile_revision: profile.revision,
                    limitations,
                    matched_profile_id: None,
                    matched_rule_id: None,
                    effective_dns: None,
                    precedence_winner: None,
                },
            }
        }
    }
}

/// Evaluates `PreviewRouteRequest` against a static/draft `ProfileConfig` without an active session.
pub fn preview_route_static(
    req: &PreviewRouteRequest,
    profile: &ProfileConfig,
) -> PreviewRouteResponse {
    let ephemeral = RouteEngine::new(0, req.network.generation, 0, &profile.nodes);
    preview_route_with_engine(req, profile, &ephemeral, 0, &req.network, false)
}
