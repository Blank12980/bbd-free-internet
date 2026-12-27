use super::{tcp_flow, wg_node};
use bootfi_model::*;
use bootfi_policy::*;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn router_never_lets_healthy_direct_hijack_local_compat_or_put_it_in_cooldown() {
    let compat_video = NodeConfig {
        id: "compat_video".to_string(),
        name: "YouTube Compat".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::LocalCompat(LocalCompatProfile {
            block_quic_443: true,
            ..Default::default()
        }),
    };
    let direct = NodeConfig::direct_default();
    let mut engine = RouteEngine::new(1, 1, 1, &[compat_video, direct]);

    // Warm "direct" into Healthy + last_good using Video quality (exact collision with YouTube rule!).
    for _ in 0..6 {
        engine.record_outcome(&RouteOutcome {
            node_id: "direct",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Video,
            sample: Some(RouteSample {
                success: true,
                latency_ms: 12,
                jitter_ms: 1,
                throughput_kbps: 50_000,
            }),
            failure: None,
            now_ms: 1_000,
        });
    }
    assert_eq!(engine.node_health("direct"), Some(NodeHealthState::Healthy));
    assert_eq!(
        engine.node_health("compat_video"),
        Some(NodeHealthState::Unknown)
    );

    let candidates = vec!["compat_video".to_string(), "direct".to_string()];
    let sel = engine.select_route(&RouteQuery {
        candidates: &candidates,
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Video,
        auto_routing: true,
        allow_v6_to_v4_fallback: true,
        now_ms: 2_000,
    });
    assert_eq!(
        sel.action,
        DecisionAction::Allow {
            node_id: "compat_video".to_string()
        }
    );

    // 5 consecutive transient failures + a zero-downstream blackhole must NEVER put LocalCompat in Cooldown.
    for i in 0..5u64 {
        engine.record_outcome(&RouteOutcome {
            node_id: "compat_video",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Video,
            sample: None,
            failure: Some(FailureClass::Network),
            now_ms: 3_000 + i * 3_000,
        });
    }
    engine.record_flow_transfer(&FlowTransferStats {
        node_id: "compat_video",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        up_bytes: 32_768,
        down_bytes: 0,
        is_one_way: false,
        now_ms: 20_000,
    });
    let snap = engine.snapshot();
    assert!(!matches!(
        snap["compat_video"].health,
        NodeHealthState::Cooldown { .. }
    ));
    assert!(snap["compat_video"].failure_count >= 5);

    let sel_after = engine.select_route(&RouteQuery {
        candidates: &candidates,
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Video,
        auto_routing: true,
        allow_v6_to_v4_fallback: true,
        now_ms: 20_500,
    });
    assert_eq!(
        sel_after.action,
        DecisionAction::Allow {
            node_id: "compat_video".to_string()
        }
    );
}

#[test]
fn policy_allows_tun_dns_and_auto_unknown_udp_while_strict_selective_fail_closed() {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::AutoDirectAllowed,
        default_rule: AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
        nodes: vec![
            NodeConfig {
                id: "compat_video".to_string(),
                name: "YouTube Compat".to_string(),
                enabled: true,
                priority: 10,
                kind: NodeKind::LocalCompat(LocalCompatProfile {
                    block_quic_443: true,
                    ..Default::default()
                }),
            },
            NodeConfig {
                id: "compat_discord".to_string(),
                name: "Discord Voice".to_string(),
                enabled: true,
                priority: 20,
                kind: NodeKind::LocalCompat(LocalCompatProfile {
                    udp_voice_compat: true,
                    ..Default::default()
                }),
            },
            wg_node("wg1", 50, false),
            NodeConfig::direct_default(),
        ],
        ..Default::default()
    };
    let net = NetworkState::default();

    let tun_dns = FlowKey {
        proto: TransportProto::Udp,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        src_port: 41000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        dst_port: 53,
    };
    // Unknown UID targeting virtual TUN DNS under AutoDirectAllowed -> allowed via DirectOnly default rule.
    let auto_dns = evaluate_policy(
        &profile,
        &tun_dns,
        &AppOwner::Unknown,
        &net,
        FlowContext { is_tun_dns: true },
        1_000,
    );
    assert_eq!(
        auto_dns,
        PolicyDecision::AllowCandidates {
            candidates: vec!["direct".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::DirectAllowed,
            private_dns_conflict: false,
        }
    );

    // Unknown UDP:443 under AutoDirectAllowed -> routes to compat_video (QUIC:443 compat/block).
    let udp_443 = FlowKey {
        proto: TransportProto::Udp,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        src_port: 41001,
        dst_ip: IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14)),
        dst_port: 443,
    };
    let dec_443 = evaluate_policy(
        &profile,
        &udp_443,
        &AppOwner::Unknown,
        &net,
        FlowContext::default(),
        1_000,
    );
    assert_eq!(
        dec_443,
        PolicyDecision::AllowCandidates {
            candidates: vec!["compat_video".to_string()],
            quality: QualityProfile::Video,
            primary_reason: DecisionReason::LocalCompatSelected,
            private_dns_conflict: false,
        }
    );

    // Unknown non-443 UDP (voice/STUN) under AutoDirectAllowed -> routes to compat_discord.
    let udp_voice = FlowKey {
        proto: TransportProto::Udp,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        src_port: 41002,
        dst_ip: IpAddr::V4(Ipv4Addr::new(66, 22, 200, 1)),
        dst_port: 50005,
    };
    let dec_voice = evaluate_policy(
        &profile,
        &udp_voice,
        &AppOwner::Unknown,
        &net,
        FlowContext::default(),
        1_000,
    );
    assert_eq!(
        dec_voice,
        PolicyDecision::AllowCandidates {
            candidates: vec!["compat_discord".to_string()],
            quality: QualityProfile::Voice,
            primary_reason: DecisionReason::LocalCompatSelected,
            private_dns_conflict: false,
        }
    );

    // Under Selective or Strict KillSwitch:
    // - Unknown non-DNS remains strictly fail-closed (S13)!
    // - Unknown TUN DNS in Strict with MandatoryTunnel default routes ONLY via wg1 (zero direct leak)!
    profile.kill_switch = KillSwitchMode::Selective;
    assert_eq!(
        evaluate_policy(
            &profile,
            &udp_443,
            &AppOwner::Unknown,
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::UnknownOwnerFailClosed
        }
    );

    profile.kill_switch = KillSwitchMode::Strict;
    profile.default_rule = AppRule {
        kind: AppRuleKind::MandatoryTunnel,
        quality: QualityProfile::Default,
        allow_direct: false,
        allowed_nodes: Vec::new(),
        dns_override: None,
    };
    assert_eq!(
        evaluate_policy(
            &profile,
            &udp_443,
            &AppOwner::Unknown,
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::UnknownOwnerFailClosed
        }
    );
    // Unknown UID under Strict remains strictly fail-closed (even for TUN DNS, S13/S10).
    assert_eq!(
        evaluate_policy(
            &profile,
            &tun_dns,
            &AppOwner::Unknown,
            &net,
            FlowContext { is_tun_dns: true },
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::UnknownOwnerFailClosed
        }
    );
    // Known Android netd / resolved UID targeting TUN DNS under Strict routes strictly via wg1.
    assert_eq!(
        evaluate_policy(
            &profile,
            &tun_dns,
            &AppOwner::Known {
                uid: 1051,
                package_name: "uid:1051".to_string(),
            },
            &net,
            FlowContext { is_tun_dns: true },
            1_000,
        ),
        PolicyDecision::AllowCandidates {
            candidates: vec!["wg1".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::MandatoryTunnelRequired,
            private_dns_conflict: false,
        }
    );
}

#[test]
fn t05_d4_priority_order_blocks_explicit_app_and_prevents_mandatory_lan_escape() {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        lan_policy: LanPolicy::AllowPrivateSubnets,
        ..Default::default()
    };
    profile.nodes.push(wg_node("wg1", 10, false));
    profile.app_rules.insert(
        "com.blocked.app".to_string(),
        AppRule {
            kind: AppRuleKind::Blocked,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.strict.work".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".to_string()],
            dns_override: None,
        },
    );

    let net = NetworkState::default();
    let lan_flow = tcp_flow(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 443);

    // D4: Explicit BLOCKED beats AllowPrivateSubnets on LAN.
    assert_eq!(
        evaluate_policy(
            &profile,
            &lan_flow,
            &AppOwner::Known {
                uid: 10020,
                package_name: "com.blocked.app".to_string(),
            },
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::ExplicitAppBlock
        }
    );

    // D4: MandatoryTunnel app stays inside wg1 even on LAN when AllowPrivateSubnets is enabled.
    assert_eq!(
        evaluate_policy(
            &profile,
            &lan_flow,
            &AppOwner::Known {
                uid: 10021,
                package_name: "com.strict.work".to_string(),
            },
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::AllowCandidates {
            candidates: vec!["wg1".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::MandatoryTunnelRequired,
            private_dns_conflict: false,
        }
    );

    // D4: Unknown UID in Selective stays fail-closed even for LAN traffic.
    assert_eq!(
        evaluate_policy(
            &profile,
            &lan_flow,
            &AppOwner::Unknown,
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::UnknownOwnerFailClosed
        }
    );
}

#[test]
fn t05_preview_route_is_readonly_and_matches_engine() {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        lan_policy: LanPolicy::AllowPrivateSubnets,
        scope: ScopeConfig::DenyList {
            packages: ["com.bypassed".to_string()].into_iter().collect(),
        },
        revision: 7,
        ..Default::default()
    };
    profile.nodes.push(wg_node("wg1", 10, false));
    profile.app_rules.insert(
        "com.blocked.app".to_string(),
        AppRule {
            kind: AppRuleKind::Blocked,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );

    let mut engine = RouteEngine::new(5, 3, 2, &profile.nodes);
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 5,
        net_gen: 3,
        policy_ver: 2,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: Some(RouteSample {
            success: true,
            latency_ms: 20,
            jitter_ms: 1,
            throughput_kbps: 20_000,
        }),
        failure: None,
        now_ms: 1_000,
    });
    let before_snap = engine.snapshot();
    let net = NetworkState {
        generation: 3,
        ..Default::default()
    };

    // Repeated previews must not mutate RouteEngine state (D9).
    for _ in 0..20 {
        let req_unknown = PreviewRouteRequest {
            preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
            source: PreviewSource::ActiveSession,
            own_package_name: "org.bootfi.android".to_string(),
            owner: PreviewOwnerKind::UnknownUid,
            proto: TransportProto::Udp,
            destination: PreviewDestinationKind::PublicV4,
            dst_port: Some(443),
            now_ms: 1_500,
            profile: None,
            network: net.clone(),
            domain: None,
        };
        let resp_unknown =
            preview_route_with_engine(&req_unknown, &profile, &engine, 2, &net, true);
        assert_eq!(resp_unknown.policy_decision, "block");
        assert_eq!(resp_unknown.reason_code, "unknown_owner_fail_closed");

        let req_blocked_lan = PreviewRouteRequest {
            owner: PreviewOwnerKind::KnownApp {
                package_name: "com.blocked.app".to_string(),
                installed: true,
            },
            proto: TransportProto::Tcp,
            destination: PreviewDestinationKind::LanV4,
            ..req_unknown.clone()
        };
        let resp_blocked =
            preview_route_with_engine(&req_blocked_lan, &profile, &engine, 2, &net, true);
        assert_eq!(resp_blocked.policy_decision, "block");
        assert_eq!(resp_blocked.reason_code, "explicit_app_block");
    }
    assert_eq!(before_snap, engine.snapshot());

    // Excluded by Android DenyList must explicitly state bypass_outside_vpn (never claim Rust blocks it).
    let excluded_req = PreviewRouteRequest {
        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::DraftProfile,
        own_package_name: "org.bootfi.android".to_string(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.bypassed".to_string(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1_500,
        profile: Some(profile.clone()),
        network: net.clone(),
        domain: None,
    };
    let excluded_resp = preview_route_static(&excluded_req, &profile);
    assert_eq!(
        excluded_resp.scope_status,
        PreviewScopeStatus::ExcludedByScope
    );
    assert_eq!(excluded_resp.policy_decision, "bypass_outside_vpn");
    assert_eq!(excluded_resp.evidence, "android_scope_metadata");

    // Unsupported schema version returns structured unavailability.
    let bad_schema = PreviewRouteRequest {
        preview_schema_version: 99,
        ..excluded_req
    };
    let bad_resp = preview_route_static(&bad_schema, &profile);
    assert!(!bad_resp.ok);
    assert_eq!(bad_resp.reason_code, "unsupported_preview_schema");
}

#[test]
fn stacked_domain_profiles_respect_order_and_rule_precedence_toggle() {
    let mut prof = ProfileConfig {
        kill_switch: KillSwitchMode::AutoDirectAllowed,
        rule_precedence: RulePrecedenceMode::AppRulesFirst,
        nodes: vec![wg_node("wg1", 10, false), NodeConfig::direct_default()],
        domain_profiles: vec![
            DomainProfileConfig {
                id: "pack_top".to_string(),
                name: "Top Profile".to_string(),
                description: String::new(),
                enabled: true,
                builtin: false,
                strategy_chain: Vec::new(),
                rules: vec![DomainServiceRule {
                    id: "openai_top".to_string(),
                    label: "ChatGPT Top".to_string(),
                    enabled: true,
                    domains: vec!["chatgpt.com".to_string(), "openai.com".to_string()],
                    cidrs: Vec::new(),
                    action: DomainRouteAction::Node {
                        node_id: "wg1".to_string(),
                    },
                    dns_policy: DomainDnsPolicy::CleanDoh,
                    block_quic_443: false,
                    udp_voice_compat: false,
                    telegram_ws_bridge: false,
                    probes: Vec::new(),
                    resolved_binding: None,
                    resolved_by_host: Default::default(),
                }],
            },
            DomainProfileConfig {
                id: "pack_ai".to_string(),
                name: "AI Services".to_string(),
                description: String::new(),
                enabled: true,
                builtin: true,
                strategy_chain: Vec::new(),
                rules: vec![DomainServiceRule {
                    id: "openai_ai".to_string(),
                    label: "ChatGPT AI".to_string(),
                    enabled: true,
                    domains: vec!["chatgpt.com".to_string(), "claude.ai".to_string()],
                    cidrs: Vec::new(),
                    action: DomainRouteAction::SmartDns {
                        provider_id: Some("dns_ai_ru".to_string()),
                        desync_mode: None,
                    },
                    dns_policy: DomainDnsPolicy::SmartDns {
                        provider_id: Some("dns_ai_ru".to_string()),
                    },
                    block_quic_443: false,
                    udp_voice_compat: false,
                    telegram_ws_bridge: false,
                    probes: Vec::new(),
                    resolved_binding: None,
                    resolved_by_host: Default::default(),
                }],
            },
        ],
        ..Default::default()
    };

    // Profile #0 beats Profile #1 for sub.chatgpt.com, while claude.ai falls through to Profile #1.
    prof.domain_profiles[0].rules[0].resolved_by_host.insert(
        "sub.chatgpt.com".into(),
        ResolvedDomainStrategy {
            method: DomainStrategyMethod::DpiDesync,
            desync_mode: Some(TcpDesyncMode::EarlyTwo),
            ..Default::default()
        },
    );
    let m1 = match_domain_in_profiles(&prof.domain_profiles, "Sub.ChatGPT.com.");
    assert_eq!(
        m1.as_ref()
            .and_then(|dm| dm.binding)
            .and_then(|rb| rb.desync_mode),
        Some(TcpDesyncMode::EarlyTwo)
    );
    assert!(
        match_domain_in_profiles(&prof.domain_profiles, "chatgpt.com")
            .and_then(|dm| dm.binding)
            .is_none()
    );
    assert_eq!(m1.as_ref().map(|m| m.profile_id), Some("pack_top"));
    let m2 = match_domain_in_profiles(&prof.domain_profiles, "claude.ai");
    assert_eq!(m2.as_ref().map(|m| m.profile_id), Some("pack_ai"));

    // Move pack_ai above pack_top -> pack_ai wins for chatgpt.com!
    prof.domain_profiles.swap(0, 1);
    let m1_swapped = match_domain_in_profiles(&prof.domain_profiles, "chatgpt.com");
    assert_eq!(m1_swapped.as_ref().map(|m| m.profile_id), Some("pack_ai"));

    // Manual AppRule beats DomainProfile under AppRulesFirst.
    prof.app_rules.insert(
        "com.android.chrome".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: Some(DnsConfig::PlainUdp {
                servers: vec!["1.1.1.1".to_string()],
            }),
        },
    );
    let chrome = AppOwner::Known {
        uid: 10123,
        package_name: "com.android.chrome".to_string(),
    };
    let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47));
    assert!(matches!(
        resolve_precedence_for_flow(&prof, &chrome, Some("chatgpt.com"), ip),
        PrecedenceWinner::AppRule { .. }
    ));

    // Switch to DomainProfilesFirst -> DomainProfile wins over non-Blocked AppRule.
    prof.rule_precedence = RulePrecedenceMode::DomainProfilesFirst;
    assert!(matches!(
        resolve_precedence_for_flow(&prof, &chrome, Some("chatgpt.com"), ip),
        PrecedenceWinner::DomainProfile(dm) if dm.profile_id == "pack_ai"
    ));

    // Explicit AppRuleKind::Blocked ALWAYS stays blocked even under DomainProfilesFirst.
    prof.app_rules.insert(
        "com.blocked.browser".to_string(),
        AppRule {
            kind: AppRuleKind::Blocked,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );
    let blocked_app = AppOwner::Known {
        uid: 10124,
        package_name: "com.blocked.browser".to_string(),
    };
    assert!(matches!(
        resolve_precedence_for_flow(&prof, &blocked_app, Some("chatgpt.com"), ip),
        PrecedenceWinner::SafetyBlock(DecisionReason::ExplicitAppBlock)
    ));

    // PreviewRouteRequest with domain accurately reports matched_profile_id & effective_dns.
    let preview_req = PreviewRouteRequest {
        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::DraftProfile,
        own_package_name: "org.bootfi.android".to_string(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.android.chrome".to_string(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1_000,
        profile: Some(prof.clone()),
        network: NetworkState::default(),
        domain: Some("chatgpt.com".to_string()),
    };
    let preview_resp = preview_route_static(&preview_req, &prof);
    assert_eq!(preview_resp.matched_profile_id.as_deref(), Some("pack_ai"));
    assert_eq!(preview_resp.matched_rule_id.as_deref(), Some("openai_ai"));
    assert_eq!(
        preview_resp.effective_dns.as_deref(),
        Some("smart_dns:dns_ai_ru")
    );
    assert_eq!(
        preview_resp.precedence_winner.as_deref(),
        Some("domain_profile")
    );
}
