use super::{https_proxy_node, wg_node};
use bootfi_model::*;
use bootfi_policy::*;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn update_policy_preserves_failure_window_escalation_and_in_flight_probe() {
    let clock = MockClock::new(10_000);
    let nodes = vec![wg_node("wg1", 10, false)];
    let mut engine = RouteEngine::new(1, 1, 1, &nodes);

    // 1. Trigger 3 failures in distinct 2s windows -> 30s cooldown with escalated_once = false.
    for _ in 0..3 {
        clock.advance_ms(3_000);
        engine.record_outcome(&RouteOutcome {
            node_id: "wg1",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Default,
            sample: None,
            failure: Some(FailureClass::Network),
            now_ms: clock.now_ms(),
        });
    }
    assert!(engine.try_reserve_probe("wg1", 1, 1));

    // 2. Policy update preserves escalated_once, failure window, and singleflight probe reservation.
    engine.update_policy(2, &nodes);
    assert!(!engine.try_reserve_probe("wg1", 1, 1));

    // Cooldown ends -> next single failure escalates immediately to 300s because escalated_once survived update_policy,
    // and failures inside the preserved 2s window coalesce instead of starting a fresh window.
    clock.advance_ms(31_000);
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 2,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: Some(FailureClass::Network),
        now_ms: clock.now_ms(),
    });
    let snap = engine.snapshot();
    match snap["wg1"].health {
        NodeHealthState::Cooldown { until_ms, .. } => {
            assert_eq!(until_ms - clock.now_ms(), 300_000);
        }
        other => panic!("expected escalated 300s cooldown, got {other:?}"),
    }

    // Update policy mid-window, then verify another failure within 2s still coalesces!
    engine.update_policy(3, &nodes);
    let prev_failures = engine.snapshot()["wg1"].consecutive_failures;
    clock.advance_ms(200);
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 3,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: Some(FailureClass::Network),
        now_ms: clock.now_ms(),
    });
    assert_eq!(engine.snapshot()["wg1"].consecutive_failures, prev_failures);
}

#[test]
fn unanswered_voice_flows_are_not_success_and_use_only_approved_udp_reserves() {
    let mut proxy = https_proxy_node("udp-proxy", 1);
    let NodeKind::HttpsProxy(ref mut settings) = proxy.kind else {
        panic!("expected HTTPS")
    };
    settings.connect_udp = true;
    let nodes = [proxy, wg_node("backup", 2, false)];
    let mut policy = RouteEngine::new(3, 4, 5, &nodes);
    let permitted = ["udp-proxy".to_string(), "backup".to_string()];
    let query = RouteQuery {
        candidates: &permitted,
        proto: TransportProto::Udp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Voice,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: 10_000,
    };
    let first = DecisionAction::Allow {
        node_id: permitted[0].clone(),
    };
    assert_eq!(policy.select_route(&query).action, first);
    for now_ms in [3_000, 7_000] {
        policy.record_outcome(&RouteOutcome {
            node_id: &permitted[0],
            session_id: 3,
            net_gen: 4,
            policy_ver: 5,
            proto: TransportProto::Udp,
            family: IpFamily::V4,
            quality: QualityProfile::Voice,
            sample: None,
            failure: None,
            now_ms,
        });
    }
    assert_eq!(policy.snapshot()["udp-proxy"].success_count, 0);
    assert_eq!(
        policy.select_route(&query).action,
        DecisionAction::Allow {
            node_id: permitted[1].clone()
        }
    );
    assert_eq!(
        policy
            .select_route(&RouteQuery {
                proto: TransportProto::Tcp,
                ..query
            })
            .action,
        first
    );
    assert_eq!(
        policy
            .select_route(&RouteQuery {
                auto_routing: false,
                ..query
            })
            .action,
        first
    );
    assert_eq!(
        policy
            .select_route(&RouteQuery {
                candidates: &permitted[..1],
                ..query
            })
            .action,
        first
    );
    assert_eq!(
        policy
            .select_route(&RouteQuery {
                now_ms: 100_000,
                ..query
            })
            .action,
        first
    );
    policy.notify_network_change(7);
    assert_eq!(policy.select_route(&query).action, first);
}

#[test]
fn bug_wave1_policy_router_preview_clock_regressions() {
    // BUG-029: DomainProfilesFirst must not bypass MandatoryNode / MandatoryTunnel / default Blocked.
    let mut prof = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        rule_precedence: RulePrecedenceMode::DomainProfilesFirst,
        nodes: vec![
            NodeConfig::direct_default(),
            wg_node("wg1", 10, false),
            wg_node("wg2", 20, false),
        ],
        domain_profiles: vec![DomainProfileConfig {
            id: "dp".into(),
            name: "DP".into(),
            description: String::new(),
            enabled: true,
            builtin: false,
            strategy_chain: vec![],
            rules: vec![DomainServiceRule {
                id: "r_direct".into(),
                label: "Direct".into(),
                enabled: true,
                domains: vec!["example.com".into()],
                cidrs: vec![],
                action: DomainRouteAction::Direct,
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: vec![],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        }],
        ..Default::default()
    };
    prof.app_rules.insert(
        "com.strict".into(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".into()],
            dns_override: None,
        },
    );
    let owner = AppOwner::Known {
        uid: 10050,
        package_name: "com.strict".into(),
    };
    let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    assert!(matches!(
        resolve_precedence_for_flow(&prof, &owner, Some("example.com"), ip),
        PrecedenceWinner::AppRule { .. }
    ));

    // default_rule = Blocked blocks even when no explicit app rule exists.
    prof.default_rule.kind = AppRuleKind::Blocked;
    let other_owner = AppOwner::Known {
        uid: 10051,
        package_name: "com.other".into(),
    };
    assert!(matches!(
        resolve_precedence_for_flow(&prof, &other_owner, Some("example.com"), ip),
        PrecedenceWinner::SafetyBlock(DecisionReason::ExplicitAppBlock)
    ));

    // BUG-035: Unknown UDP DNS port 53 must not be hijacked into LocalCompat.
    let mut compat_prof = ProfileConfig {
        kill_switch: KillSwitchMode::AutoDirectAllowed,
        ..Default::default()
    };
    compat_prof.nodes.push(NodeConfig {
        id: "lc".into(),
        name: "LC".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::LocalCompat(LocalCompatProfile {
            udp_voice_compat: true,
            ..Default::default()
        }),
    });
    let dns_53 = FlowKey {
        proto: TransportProto::Udp,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        src_port: 50000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        dst_port: 53,
    };
    let dec = evaluate_policy(
        &compat_prof,
        &dns_53,
        &AppOwner::Unknown,
        &NetworkState::default(),
        FlowContext::default(),
        1000,
    );
    if let PolicyDecision::AllowCandidates { primary_reason, .. } = dec {
        assert_ne!(primary_reason, DecisionReason::LocalCompatSelected);
    }

    // BUG-055: NeedsFix is never cleared by Healthy or overwritten by Cooldown/blackhole.
    let nodes = vec![wg_node("wg1", 10, false)];
    let mut engine = RouteEngine::new(1, 1, 1, &nodes);
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: Some(FailureClass::Auth),
        now_ms: 1000,
    });
    assert_eq!(
        engine.node_health("wg1"),
        Some(NodeHealthState::NeedsFix {
            reason: FailureClass::Auth
        })
    );
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: None,
        now_ms: 2000,
    });
    assert_eq!(
        engine.node_health("wg1"),
        Some(NodeHealthState::NeedsFix {
            reason: FailureClass::Auth
        })
    );
    engine.record_flow_transfer(&FlowTransferStats {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        up_bytes: 32_768,
        down_bytes: 0,
        is_one_way: false,
        now_ms: 3000,
    });
    assert_eq!(
        engine.node_health("wg1"),
        Some(NodeHealthState::NeedsFix {
            reason: FailureClass::Auth
        })
    );
    let mut reset = std::collections::BTreeSet::new();
    reset.insert("wg1".to_string());
    engine.update_policy_with_changed_nodes(2, &nodes, &reset);
    assert_eq!(engine.node_health("wg1"), Some(NodeHealthState::Unknown));

    // BUG-056: preview_route_with_engine checks NeedsFix even for DomainRouteAction::Node.
    let mut prev_prof = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        nodes: vec![wg_node("wg1", 10, false)],
        domain_profiles: vec![DomainProfileConfig {
            id: "dp".into(),
            name: "DP".into(),
            description: String::new(),
            enabled: true,
            builtin: false,
            strategy_chain: vec![],
            rules: vec![DomainServiceRule {
                id: "r_wg1".into(),
                label: "WG1".into(),
                enabled: true,
                domains: vec!["example.com".into()],
                cidrs: vec![],
                action: DomainRouteAction::Node {
                    node_id: "wg1".into(),
                },
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: vec![],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        }],
        ..Default::default()
    };
    prev_prof.nodes[0].enabled = false;
    let req = PreviewRouteRequest {
        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::DraftProfile,
        own_package_name: "org.bootfi.android".into(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.app".into(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1000,
        profile: Some(prev_prof.clone()),
        network: NetworkState::default(),
        domain: Some("example.com".into()),
    };
    let resp = preview_route_static(&req, &prev_prof);
    assert_eq!(resp.policy_decision, "block");

    // BUG-071: SystemClock is monotonic.
    let c = SystemClock;
    let t1 = c.now_ms();
    let t2 = c.now_ms();
    assert!(t2 >= t1);
}

#[test]
fn regression_udp_unsupported_is_neutral_and_mandatory_compat_under_selective() {
    assert!(FailureClass::UdpUnsupported.is_neutral_to_node());

    let compat = NodeConfig {
        id: "compat_main".into(),
        name: "Compat".into(),
        kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
        enabled: true,
        priority: 10,
    };
    let wg = wg_node("wg1", 20, false);
    let flow = FlowKey {
        proto: TransportProto::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        src_port: 50000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        dst_port: 443,
    };
    let profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        nodes: vec![compat, wg],
        default_rule: AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["compat_main".into()],
            dns_override: None,
        },
        ..Default::default()
    };
    let owner = AppOwner::Known {
        uid: 10050,
        package_name: "com.app".into(),
    };
    let dec = evaluate_policy(
        &profile,
        &flow,
        &owner,
        &NetworkState::default(),
        FlowContext::default(),
        1000,
    );
    match dec {
        PolicyDecision::AllowCandidates { candidates, .. } => {
            assert_eq!(candidates, vec!["compat_main".to_string()]);
        }
        other => panic!("expected MandatoryNode(compat_main), got {other:?}"),
    }

    // AppRuleKind::Auto with !allow_direct and non-empty allowed_nodes enforces allowed_nodes.
    let auto_profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        nodes: vec![wg_node("wg1", 10, false), wg_node("wg2", 20, false)],
        default_rule: AppRule {
            kind: AppRuleKind::Auto,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg2".into()],
            dns_override: None,
        },
        ..Default::default()
    };
    let auto_dec = evaluate_policy(
        &auto_profile,
        &flow,
        &owner,
        &NetworkState::default(),
        FlowContext::default(),
        1000,
    );
    match auto_dec {
        PolicyDecision::AllowCandidates { candidates, .. } => {
            assert_eq!(candidates, vec!["wg2".to_string()]);
        }
        other => panic!("expected only wg2, got {other:?}"),
    }
}

#[test]
fn regression_preview_skips_domain_profiles_during_captive_temp_bypass() {
    let profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        captive_portal_policy: CaptivePortalPolicy::TemporaryBypass {
            expires_at_ms: 5_000,
        },
        nodes: vec![
            wg_node("wg1", 10, false),
            NodeConfig {
                id: "direct".into(),
                name: "Direct".into(),
                enabled: true,
                priority: 100,
                kind: NodeKind::Direct,
            },
        ],
        domain_profiles: vec![DomainProfileConfig {
            id: "dp".into(),
            name: "DP".into(),
            description: String::new(),
            enabled: true,
            builtin: false,
            strategy_chain: vec![],
            rules: vec![DomainServiceRule {
                id: "blocked_svc".into(),
                label: "Blocked".into(),
                enabled: true,
                domains: vec!["blocked.example".into()],
                cidrs: vec![],
                action: DomainRouteAction::Block,
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: vec![],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        }],
        ..Default::default()
    };
    let req = PreviewRouteRequest {
        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::DraftProfile,
        own_package_name: "org.bootfi.android".into(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.app".into(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1_000,
        profile: Some(profile.clone()),
        network: NetworkState {
            captive_portal: true,
            ..Default::default()
        },
        domain: Some("blocked.example".into()),
    };
    let resp = preview_route_static(&req, &profile);
    assert_ne!(resp.policy_decision, "block");
}

#[test]
fn regression_local_compat_never_hijacks_external_tunnel_and_cooldown_does_not_double_escalate() {
    let wg = wg_node("wg1", 10, false);
    let compat = NodeConfig {
        id: "compat_main".to_string(),
        name: "LocalCompat".to_string(),
        priority: 50,
        enabled: true,
        kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
    };
    let direct = NodeConfig {
        id: "direct".to_string(),
        name: "Direct".to_string(),
        priority: 100,
        enabled: true,
        kind: NodeKind::Direct,
    };
    let nodes = vec![wg, compat, direct];
    let mut engine = RouteEngine::new(1, 1, 1, &nodes);

    // Warm LocalCompat into Healthy + last_good for (Default, Tcp, V4).
    engine.record_outcome(&RouteOutcome {
        node_id: "compat_main",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: Some(RouteSample {
            success: true,
            latency_ms: 15,
            jitter_ms: 1,
            throughput_kbps: 4000,
        }),
        failure: None,
        now_ms: 100,
    });

    let candidates = vec![
        "wg1".to_string(),
        "compat_main".to_string(),
        "direct".to_string(),
    ];
    let sel = engine.select_route(&RouteQuery {
        candidates: &candidates,
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: 200,
    });
    assert_eq!(
        sel.action,
        DecisionAction::Allow {
            node_id: "wg1".to_string()
        }
    );

    // 3rd failure window: two failures 50ms apart must stay at 30s cooldown, NOT jump to 300s.
    for t in [1_000u64, 4_000, 7_000, 7_050] {
        engine.record_outcome(&RouteOutcome {
            node_id: "wg1",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Default,
            sample: None,
            failure: Some(FailureClass::Network),
            now_ms: t,
        });
    }
    match engine.node_health("wg1") {
        Some(NodeHealthState::Cooldown { until_ms }) => {
            assert_eq!(until_ms, 7_000 + 30_000);
        }
        other => panic!("expected 30s cooldown, got {other:?}"),
    }
}
