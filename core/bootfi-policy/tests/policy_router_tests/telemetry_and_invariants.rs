use super::wg_node;
use bootfi_model::*;
use bootfi_policy::*;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn iter2_keep_incumbent_tier_and_l3_wg_v6_fallback_guard() {
    let wg_v4 = NodeConfig {
        id: "wg_v4".into(),
        name: "WG IPv4".into(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "198.51.100.1".into(),
            endpoint_port: 51820,
            local_ipv4: Some("10.0.0.2/32".into()),
            local_ipv6: None,
            peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            private_key_ref: "k".into(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".into()],
            keepalive_secs: Some(25),
            mtu: 1280,
            obfuscation: None,
        }),
    };
    let compat = NodeConfig {
        id: "compat".into(),
        name: "Compat".into(),
        enabled: true,
        priority: 50,
        kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
    };
    let direct = NodeConfig {
        id: "direct".into(),
        name: "Direct".into(),
        enabled: true,
        priority: 100,
        kind: NodeKind::Direct,
    };
    let mut engine = RouteEngine::new(1, 1, 1, &[wg_v4, compat, direct]);

    // Warm LocalCompat so it becomes healthy incumbent before WG is warmed.
    engine.record_outcome(&RouteOutcome {
        node_id: "compat",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: Some(RouteSample {
            success: true,
            latency_ms: 12,
            jitter_ms: 1,
            throughput_kbps: 5000,
        }),
        failure: None,
        now_ms: 100,
    });
    engine.record_outcome(&RouteOutcome {
        node_id: "wg_v4",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: Some(RouteSample {
            success: true,
            latency_ms: 35,
            jitter_ms: 2,
            throughput_kbps: 3000,
        }),
        failure: None,
        now_ms: 110,
    });

    // External tier (wg_v4) must still outrank LocalCompat even when compat was faster.
    let sel = engine.select_route(&RouteQuery {
        candidates: &["wg_v4".into(), "compat".into(), "direct".into()],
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
            node_id: "wg_v4".into()
        }
    );

    // IPv6 query with allow_v6_to_v4_fallback=true must NOT fall back to IPv4-only L3 WireGuard.
    let sel_v6 = engine.select_route(&RouteQuery {
        candidates: &["wg_v4".into()],
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V6,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: true,
        now_ms: 250,
    });
    assert!(matches!(sel_v6.action, DecisionAction::Block));
}

#[test]
fn iter3_select_route_with_fallbacks_prefers_external_over_local_compat_and_direct() {
    let wg1 = wg_node("wg1", 10, false);
    let wg2 = wg_node("wg2", 20, false);
    let compat = NodeConfig {
        id: "compat".into(),
        name: "Local Compat".into(),
        enabled: true,
        priority: 5,
        kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
    };
    let direct = NodeConfig::direct_default();
    let mut engine = RouteEngine::new(1, 1, 1, &[wg1, wg2, compat, direct]);

    // Put direct and compat into Healthy, while wg2 is Unknown/Healthy external tunnel.
    for nid in ["direct", "compat", "wg2"] {
        engine.record_outcome(&RouteOutcome {
            node_id: nid,
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Default,
            sample: Some(RouteSample {
                success: true,
                latency_ms: if nid == "wg2" { 40 } else { 10 },
                jitter_ms: 1,
                throughput_kbps: 5000,
            }),
            failure: None,
            now_ms: 100,
        });
    }
    let (sel, fallbacks) = engine.select_route_with_fallbacks(&RouteQuery {
        candidates: &["wg1".into(), "direct".into(), "compat".into(), "wg2".into()],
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
            node_id: "wg2".into()
        }
    );
    let wg2_pos = fallbacks.iter().position(|(id, _)| id == "wg2");
    let compat_pos = fallbacks.iter().position(|(id, _)| id == "compat");
    let direct_pos = fallbacks.iter().position(|(id, _)| id == "direct");
    assert!(wg2_pos < compat_pos && compat_pos < direct_pos);
}

#[test]
fn iter3_select_route_with_fallbacks_respects_manual_mode_and_voice_silence() {
    let ext1 = wg_node("ext1", 10, false);
    let ext2 = wg_node("ext2", 20, false);
    let direct = NodeConfig::direct_default();
    let mut engine = RouteEngine::new(1, 1, 1, &[ext1, ext2, direct]);

    let (manual_sel, manual_fallbacks) = engine.select_route_with_fallbacks(&RouteQuery {
        candidates: &["ext1".into(), "ext2".into(), "direct".into()],
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Default,
        auto_routing: false,
        allow_v6_to_v4_fallback: false,
        now_ms: 100,
    });
    assert_eq!(
        manual_sel.action,
        DecisionAction::Allow {
            node_id: "ext1".into()
        }
    );
    assert_eq!(manual_fallbacks, vec![("ext1".into(), IpFamily::V4)]);

    for ts in [200u64, 300u64] {
        engine.record_outcome(&RouteOutcome {
            node_id: "ext1",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Udp,
            family: IpFamily::V4,
            quality: QualityProfile::Voice,
            sample: None,
            failure: None,
            now_ms: ts,
        });
    }

    let (voice_sel, voice_fallbacks) = engine.select_route_with_fallbacks(&RouteQuery {
        candidates: &["ext1".into(), "ext2".into(), "direct".into()],
        proto: TransportProto::Udp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Voice,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: 400,
    });
    assert_eq!(
        voice_sel.action,
        DecisionAction::Allow {
            node_id: "ext2".into()
        }
    );
    assert_eq!(voice_fallbacks, vec![("ext2".into(), IpFamily::V4)]);
}

#[test]
fn iter3_cooldown_evicts_last_good_and_blackhole_escalates_without_shortening_long_cooldown() {
    let wg1 = wg_node("wg1", 10, false);
    let wg2 = wg_node("wg2", 20, false);
    let mut engine = RouteEngine::new(1, 1, 1, &[wg1, wg2]);

    for nid in ["wg1", "wg2"] {
        engine.record_outcome(&RouteOutcome {
            node_id: nid,
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Default,
            sample: Some(RouteSample {
                success: true,
                latency_ms: 20,
                jitter_ms: 2,
                throughput_kbps: 5000,
            }),
            failure: None,
            now_ms: 1_000,
        });
    }

    // Put wg1 (last_good) into cooldown via 3 coalesced-window failures.
    for ts in [2_000u64, 5_000u64, 8_000u64] {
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
            now_ms: ts,
        });
    }
    assert!(matches!(
        engine.node_health("wg1"),
        Some(NodeHealthState::Cooldown { until_ms: 38_000 })
    ));

    // After wg1 cooldown expires, wg2 (still Healthy) must win instead of stale last_good wg1.
    let sel = engine.select_route(&RouteQuery {
        candidates: &["wg1".into(), "wg2".into()],
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: 40_000,
    });
    assert_eq!(
        sel.action,
        DecisionAction::Allow {
            node_id: "wg2".into()
        }
    );

    // Blackhole escalation on wg2: 30s -> 300s, and another blackhole inside 300s must not shorten it.
    let (bh1, h1) = engine.record_flow_transfer_with_health(&FlowTransferStats {
        node_id: "wg2",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        up_bytes: 20_000,
        down_bytes: 0,
        is_one_way: false,
        now_ms: 50_000,
    });
    assert!(bh1);
    assert_eq!(h1, Some(NodeHealthState::Cooldown { until_ms: 80_000 }));

    let (bh2, h2) = engine.record_flow_transfer_with_health(&FlowTransferStats {
        node_id: "wg2",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        up_bytes: 20_000,
        down_bytes: 0,
        is_one_way: false,
        now_ms: 85_000,
    });
    assert!(bh2);
    assert_eq!(h2, Some(NodeHealthState::Cooldown { until_ms: 385_000 }));

    let (bh3, h3) = engine.record_flow_transfer_with_health(&FlowTransferStats {
        node_id: "wg2",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        up_bytes: 20_000,
        down_bytes: 0,
        is_one_way: false,
        now_ms: 90_000,
    });
    assert!(bh3);
    assert_eq!(h3, None);
    assert_eq!(
        engine.node_health("wg2"),
        Some(NodeHealthState::Cooldown { until_ms: 385_000 })
    );
}

#[test]
fn clock_sampler_domain_dns_and_plugin_advisory_invariants() {
    // SystemClock & MockClock
    let sys = SystemClock;
    let t1 = sys.now_ms();
    assert!(t1 > 0);
    assert!(sys.now_ms() >= t1);
    let mock = MockClock::new(100);
    assert_eq!(mock.now_ms(), 100);
    mock.advance_ms(50);
    assert_eq!(mock.now_ms(), 150);
    mock.set_ms(999);
    assert_eq!(mock.now_ms(), 999);

    // IngressStormSampler count & reset
    let mut sampler = IngressStormSampler::new();
    assert_eq!(sampler.count(&"k"), 0);
    assert_eq!(sampler.record("k"), (true, 1));
    assert_eq!(sampler.record("k"), (true, 2));
    assert_eq!(sampler.record("k"), (false, 3));
    assert_eq!(sampler.record("k"), (true, 4));
    assert_eq!(sampler.count(&"k"), 4);
    sampler.reset();
    assert_eq!(sampler.count(&"k"), 0);

    // domain_policy helpers
    assert_eq!(normalize_domain("  *.Sub.Example.ORG. "), "sub.example.org");
    assert!(domain_matches_pattern("a.b.example.org", "*.example.org"));
    assert!(domain_matches_pattern("example.org", "example.org"));
    assert!(!domain_matches_pattern("badexample.org", "example.org"));
    assert!(!domain_matches_pattern("", "example.org"));

    let profiles = vec![DomainProfileConfig {
        id: "dp1".into(),
        name: "Test".into(),
        description: String::new(),
        enabled: true,
        builtin: false,
        strategy_chain: Vec::new(),
        rules: vec![DomainServiceRule {
            id: "r1".into(),
            label: "Svc".into(),
            enabled: true,
            domains: vec!["*.svc.example".into()],
            cidrs: vec!["203.0.113.0/24".into()],
            action: DomainRouteAction::Direct,
            dns_policy: DomainDnsPolicy::Auto,
            block_quic_443: false,
            udp_voice_compat: false,
            telegram_ws_bridge: false,
            probes: Vec::new(),
            resolved_binding: None,
            resolved_by_host: Default::default(),
        }],
    }];
    assert!(match_domain_in_profiles(&profiles, "api.svc.example").is_some());
    assert!(match_domain_in_profiles(&profiles, "other.example").is_none());
    assert!(match_ip_in_profiles(&profiles, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))).is_some());
    assert!(match_ip_in_profiles(
        &profiles,
        IpAddr::V6(
            "::ffff:203.0.113.5"
                .parse()
                .unwrap_or_else(|e| panic!("ip: {e}"))
        )
    )
    .is_some());
    assert!(match_ip_in_profiles(&profiles, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))).is_none());

    let mut rule = profiles[0].rules[0].clone();
    assert_eq!(describe_domain_effective_dns(&rule), "clean_doh");
    rule.dns_policy = DomainDnsPolicy::CleanDoh;
    assert_eq!(describe_domain_effective_dns(&rule), "clean_doh");
    rule.dns_policy = DomainDnsPolicy::SmartDns { provider_id: None };
    assert_eq!(describe_domain_effective_dns(&rule), "smart_dns:auto");
    rule.dns_policy = DomainDnsPolicy::SmartDns {
        provider_id: Some("dns1".into()),
    };
    assert_eq!(describe_domain_effective_dns(&rule), "smart_dns:dns1");
    rule.dns_policy = DomainDnsPolicy::CustomDoh {
        url: "https://1.1.1.1/dns-query".into(),
        bootstrap_ips: Vec::new(),
    };
    assert_eq!(
        describe_domain_effective_dns(&rule),
        "doh:https://1.1.1.1/dns-query"
    );
    rule.dns_policy = DomainDnsPolicy::CustomDot {
        host: "dns.quad9.net".into(),
        port: 853,
        bootstrap_ips: Vec::new(),
    };
    assert_eq!(
        describe_domain_effective_dns(&rule),
        "dot:dns.quad9.net:853"
    );
    rule.dns_policy = DomainDnsPolicy::SystemTunnel;
    assert_eq!(describe_domain_effective_dns(&rule), "system_tunnel");

    // apply_plugin_policy_advisory safety invariants
    let block = PolicyDecision::Block {
        reason: DecisionReason::StrictKillSwitchNoPath,
    };
    let (b_out, _) = apply_plugin_policy_advisory(
        block.clone(),
        &bootfi_plugin_api::PluginPolicyResponse::PreferNode {
            node_id: "direct".into(),
            reason: None,
        },
    );
    assert_eq!(b_out, block);

    let allow = PolicyDecision::AllowCandidates {
        candidates: vec!["wg1".into(), "wg2".into()],
        quality: QualityProfile::Default,
        primary_reason: DecisionReason::MandatoryTunnelRequired,
        private_dns_conflict: false,
    };
    // Plugin cannot inject node outside approved candidates
    let (unapproved, _) = apply_plugin_policy_advisory(
        allow.clone(),
        &bootfi_plugin_api::PluginPolicyResponse::PreferNode {
            node_id: "direct".into(),
            reason: None,
        },
    );
    assert!(matches!(
        unapproved,
        PolicyDecision::AllowCandidates { ref candidates, .. } if candidates == &vec!["wg1".to_string(), "wg2".to_string()]
    ));
    // Valid PreferNode reorders candidate to front
    let (reordered, _) = apply_plugin_policy_advisory(
        allow.clone(),
        &bootfi_plugin_api::PluginPolicyResponse::PreferNode {
            node_id: "wg2".into(),
            reason: None,
        },
    );
    assert!(matches!(
        reordered,
        PolicyDecision::AllowCandidates { ref candidates, primary_reason: DecisionReason::PluginRoutePreferred, .. }
            if candidates == &vec!["wg2".to_string(), "wg1".to_string()]
    ));
    // Classify adjusts quality & returns strategy hint
    let (classified, hint) = apply_plugin_policy_advisory(
        allow.clone(),
        &bootfi_plugin_api::PluginPolicyResponse::Classify {
            tag: Some("stream".into()),
            quality_hint: Some("video".into()),
            strategy_hint: Some("early_two".into()),
        },
    );
    assert!(matches!(
        classified,
        PolicyDecision::AllowCandidates {
            quality: QualityProfile::Video,
            ..
        }
    ));
    assert_eq!(hint.as_deref(), Some("early_two"));
    // Pass & Block
    let (passed, _) = apply_plugin_policy_advisory(
        allow.clone(),
        &bootfi_plugin_api::PluginPolicyResponse::Pass,
    );
    assert_eq!(passed, allow);
    let (tightened, _) = apply_plugin_policy_advisory(
        allow,
        &bootfi_plugin_api::PluginPolicyResponse::Block { reason: None },
    );
    assert_eq!(
        tightened,
        PolicyDecision::Block {
            reason: DecisionReason::PluginBlocked
        }
    );

    // Static preview sanity check
    let mut prof = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        ..Default::default()
    };
    prof.nodes.push(wg_node("wg1", 1, false));
    let req = PreviewRouteRequest {
        preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::ActiveSession,
        own_package_name: "org.bootfi.android".into(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.example.app".into(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1_500,
        profile: None,
        network: NetworkState::default(),
        domain: Some("api.example.org".into()),
    };
    let resp = preview_route_static(&req, &prof);
    assert!(resp.policy_decision != "error");
}
