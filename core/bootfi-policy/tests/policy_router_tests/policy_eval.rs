use super::{https_proxy_node, tcp_flow, wg_node};
use bootfi_model::*;
use bootfi_policy::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn policy_intersects_mandatory_tunnel_and_rejects_unknown_uid() {
    let mut profile = ProfileConfig::default();
    profile.nodes.push(https_proxy_node("hsp1", 5));
    profile.nodes.push(wg_node("wg1", 10, false));
    profile.app_rules.insert(
        "com.work.app".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );

    let flow = tcp_flow(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let net = NetworkState::default();

    // Even though hsp1 has higher priority (5), MandatoryTunnel excludes proxy & direct.
    let decision = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10002,
            package_name: "com.work.app".to_string(),
        },
        &net,
        FlowContext::default(),
        1_000,
    );
    assert_eq!(
        decision,
        PolicyDecision::AllowCandidates {
            candidates: vec!["wg1".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::MandatoryTunnelRequired,
            private_dns_conflict: false,
        }
    );

    // Unknown UID must fail-closed (S13).
    let unknown_decision = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Unknown,
        &net,
        FlowContext::default(),
        1_000,
    );
    assert_eq!(
        unknown_decision,
        PolicyDecision::Block {
            reason: DecisionReason::UnknownOwnerFailClosed
        }
    );
}

#[test]
fn policy_enforces_captive_portal_lan_and_private_dns_conflict() {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Strict,
        ..Default::default()
    };
    profile.nodes.push(wg_node("wg1", 10, false));

    let lan_flow = tcp_flow(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80);
    let net = NetworkState::default();
    assert_eq!(
        evaluate_policy(
            &profile,
            &lan_flow,
            &AppOwner::Known {
                uid: 10001,
                package_name: "com.browser".to_string()
            },
            &net,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::LanBlockedByPolicy
        }
    );

    // TUN virtual DNS query must NOT be treated as blocked LAN.
    let tun_dns = FlowKey {
        proto: TransportProto::Udp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        src_port: 44444,
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
        dst_port: 53,
    };
    let mut net_pdns = NetworkState {
        private_dns_mode: SystemPrivateDnsMode::Strict,
        ..Default::default()
    };
    let _ = &mut net_pdns;
    assert_eq!(
        evaluate_policy(
            &profile,
            &tun_dns,
            &AppOwner::Known {
                uid: 10001,
                package_name: "com.browser".to_string()
            },
            &net_pdns,
            FlowContext { is_tun_dns: true },
            1_000,
        ),
        PolicyDecision::AllowCandidates {
            candidates: vec!["wg1".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::AutoVerifiedPreferred,
            private_dns_conflict: true,
        }
    );

    // Captive portal blocks strict traffic until explicit temporary action.
    let net_portal = NetworkState {
        captive_portal: true,
        ..Default::default()
    };
    let ext_flow = tcp_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    assert_eq!(
        evaluate_policy(
            &profile,
            &ext_flow,
            &AppOwner::Known {
                uid: 10001,
                package_name: "com.browser".to_string()
            },
            &net_portal,
            FlowContext::default(),
            1_000,
        ),
        PolicyDecision::Block {
            reason: DecisionReason::CaptivePortalBlocked
        }
    );
}

#[test]
fn router_coalesces_concurrent_failures_and_escalates_cooldown() {
    let clock = MockClock::new(10_000);
    let nodes = vec![wg_node("wg1", 10, false)];
    let mut engine = RouteEngine::new(1, 1, 1, &nodes);

    // 10 concurrent failures within 2s coalesce window must count as only 1 consecutive failure.
    for offset in 0..10 {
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
            now_ms: clock.now_ms() + offset * 50,
        });
    }
    let snap1 = engine.snapshot();
    assert_eq!(snap1["wg1"].consecutive_failures, 1);
    assert_eq!(snap1["wg1"].health, NodeHealthState::Unknown);

    // Window 2 & Window 3 reach 3 consecutive failures -> 30s cooldown.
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

    let snap3 = engine.snapshot();
    assert_eq!(snap3["wg1"].consecutive_failures, 3);
    assert!(matches!(
        snap3["wg1"].health,
        NodeHealthState::Cooldown { .. }
    ));

    // While in cooldown, selection blocks.
    let sel = engine.select_route(&RouteQuery {
        candidates: &["wg1".to_string()],
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: clock.now_ms() + 5_000,
    });
    assert_eq!(sel.action, DecisionAction::Block);

    // Neutral failure (ClientCancelled) never penalizes a healthy node.
    clock.advance_ms(35_000);
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: Some(RouteSample {
            success: true,
            latency_ms: 25,
            jitter_ms: 2,
            throughput_kbps: 10_000,
        }),
        failure: None,
        now_ms: clock.now_ms(),
    });
    engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 1,
        net_gen: 1,
        policy_ver: 1,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: Some(FailureClass::ClientCancelled),
        now_ms: clock.now_ms(),
    });
    assert_eq!(engine.snapshot()["wg1"].health, NodeHealthState::Healthy);
}

#[test]
fn router_rejects_stale_events_and_detects_blackhole() {
    let clock = MockClock::new(1_000);
    let nodes = vec![wg_node("wg1", 10, false), https_proxy_node("hsp1", 20)];
    let mut engine = RouteEngine::new(7, 2, 3, &nodes);

    // Stale network generation (1 vs 2) must be ignored.
    let applied = engine.record_outcome(&RouteOutcome {
        node_id: "wg1",
        session_id: 7,
        net_gen: 1,
        policy_ver: 3,
        proto: TransportProto::Tcp,
        family: IpFamily::V4,
        quality: QualityProfile::Default,
        sample: None,
        failure: Some(FailureClass::TlsCert),
        now_ms: clock.now_ms(),
    });
    assert!(!applied);
    assert_eq!(engine.snapshot()["wg1"].health, NodeHealthState::Unknown);

    // Blackhole detection (>= 16 KiB up, 0 down) puts wg1 on cooldown.
    let bh = engine.record_flow_transfer(&FlowTransferStats {
        node_id: "wg1",
        session_id: 7,
        net_gen: 2,
        policy_ver: 3,
        up_bytes: 20_000,
        down_bytes: 0,
        is_one_way: false,
        now_ms: clock.now_ms(),
    });
    assert!(bh);
    assert!(matches!(
        engine.snapshot()["wg1"].health,
        NodeHealthState::Cooldown { .. }
    ));

    // Intra-route IPv6 -> IPv4 fallback works when allowed; UDP on HTTPS proxy still blocked.
    let sel_v4 = engine.select_route(&RouteQuery {
        candidates: &["hsp1".to_string()],
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V6,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: true,
        now_ms: clock.now_ms(),
    });
    assert_eq!(
        sel_v4.action,
        DecisionAction::Allow {
            node_id: "hsp1".to_string()
        }
    );
    assert_eq!(sel_v4.effective_family, IpFamily::V4);

    let sel_udp = engine.select_route(&RouteQuery {
        candidates: &["hsp1".to_string()],
        proto: TransportProto::Udp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Voice,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: clock.now_ms(),
    });
    assert_eq!(sel_udp.action, DecisionAction::Block);
    assert_eq!(sel_udp.reason, DecisionReason::NoUdpSupportOnRoute);

    let mut proxy = https_proxy_node("hsp1", 20);
    let NodeKind::HttpsProxy(ref mut config) = proxy.kind else {
        panic!("expected HTTPS")
    };
    config.connect_udp = true;
    let enabled = RouteEngine::new(7, 2, 3, &[proxy]).select_route(&RouteQuery {
        candidates: &["hsp1".to_string()],
        proto: TransportProto::Udp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Voice,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: clock.now_ms(),
    });
    assert_eq!(
        enabled.action,
        DecisionAction::Allow {
            node_id: "hsp1".to_string()
        }
    );

    // Check unused IPv6 import is exercised cleanly.
    let _v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
}

#[test]
fn log_sampler_uses_power_of_two_logarithmic_emission() {
    let mut sampler = IngressStormSampler::new();
    let mut emitted = Vec::new();
    for i in 1..=16u64 {
        let (should_log, count) = sampler.record(DecisionReason::StrictKillSwitchNoPath);
        assert_eq!(count, i);
        if should_log {
            emitted.push(i);
        }
    }
    assert_eq!(emitted, vec![1, 2, 4, 8, 16]);
}

#[test]
fn captive_portal_temporary_bypass_allows_direct_until_expiry() {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Strict,
        captive_portal_policy: CaptivePortalPolicy::TemporaryBypass {
            expires_at_ms: 20_000,
        },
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

    let net_portal = NetworkState {
        captive_portal: true,
        ..Default::default()
    };
    let flow = tcp_flow(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 80);

    // Before expiry: CaptivePortalBypass directs allowed apps to Direct even under Strict Kill Switch.
    let active_decision = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10001,
            package_name: "com.browser".to_string(),
        },
        &net_portal,
        FlowContext::default(),
        10_000,
    );
    assert_eq!(
        active_decision,
        PolicyDecision::AllowCandidates {
            candidates: vec!["direct".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::CaptivePortalBypass,
            private_dns_conflict: false,
        }
    );

    // Explicitly blocked apps stay blocked during bypass.
    let blocked_decision = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10002,
            package_name: "com.blocked.app".to_string(),
        },
        &net_portal,
        FlowContext::default(),
        10_000,
    );
    assert_eq!(
        blocked_decision,
        PolicyDecision::Block {
            reason: DecisionReason::ExplicitAppBlock
        }
    );

    // After expiry: fail closed again.
    let expired_decision = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10001,
            package_name: "com.browser".to_string(),
        },
        &net_portal,
        FlowContext::default(),
        25_000,
    );
    assert_eq!(
        expired_decision,
        PolicyDecision::Block {
            reason: DecisionReason::CaptivePortalBlocked
        }
    );
}

#[test]
fn router_hysteresis_requires_two_windows_before_switching_winner() {
    let n1 = wg_node("wg1", 10, false);
    let n2 = wg_node("wg2", 20, false);
    let mut engine = RouteEngine::new(1, 1, 1, &[n1, n2]);
    let candidates = vec!["wg1".to_string(), "wg2".to_string()];

    // Establish wg1 as last_good with 5 baseline 100ms samples.
    for _ in 0..5 {
        engine.record_outcome(&RouteOutcome {
            node_id: "wg1",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V4,
            quality: QualityProfile::Default,
            sample: Some(RouteSample {
                success: true,
                latency_ms: 100,
                jitter_ms: 2,
                throughput_kbps: 5000,
            }),
            failure: None,
            now_ms: 1_000,
        });
    }

    // 5 fast samples on wg2 (only 1 window) -> must NOT switch away from wg1 yet.
    for _ in 0..5 {
        let mut e2 = RouteEngine::new(1, 1, 1, &[]);
        let _ = &mut e2;
        engine.record_outcome(&RouteOutcome {
            node_id: "wg2",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V6, // keep wg1 in last_good for V4
            quality: QualityProfile::Default,
            sample: Some(RouteSample {
                success: true,
                latency_ms: 20,
                jitter_ms: 1,
                throughput_kbps: 9000,
            }),
            failure: None,
            now_ms: 2_000,
        });
    }
    let q = RouteQuery {
        candidates: &candidates,
        proto: TransportProto::Tcp,
        requested_family: IpFamily::V4,
        quality: QualityProfile::Default,
        auto_routing: true,
        allow_v6_to_v4_fallback: false,
        now_ms: 2_500,
    };
    assert_eq!(
        engine.select_route(&q).action,
        DecisionAction::Allow {
            node_id: "wg1".to_string()
        }
    );

    // 5 more fast samples on wg2 (completes 2 consecutive windows) -> now switches to wg2.
    for _ in 0..5 {
        engine.record_outcome(&RouteOutcome {
            node_id: "wg2",
            session_id: 1,
            net_gen: 1,
            policy_ver: 1,
            proto: TransportProto::Tcp,
            family: IpFamily::V6,
            quality: QualityProfile::Default,
            sample: Some(RouteSample {
                success: true,
                latency_ms: 20,
                jitter_ms: 1,
                throughput_kbps: 9000,
            }),
            failure: None,
            now_ms: 3_000,
        });
    }
    let switched = engine.select_route(&q);
    assert_eq!(
        switched.action,
        DecisionAction::Allow {
            node_id: "wg2".to_string()
        }
    );
    assert_eq!(switched.reason, DecisionReason::AutoQualityWinner);
}

#[test]
fn policy_separates_direct_only_and_service_specific_local_compat_nodes() {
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
                id: "compat_messengers".to_string(),
                name: "Messengers Compat".to_string(),
                enabled: true,
                priority: 20,
                kind: NodeKind::LocalCompat(LocalCompatProfile {
                    udp_voice_compat: true,
                    ..Default::default()
                }),
            },
            NodeConfig::direct_default(),
        ],
        ..Default::default()
    };
    profile.app_rules.insert(
        "com.google.android.youtube".to_string(),
        AppRule {
            kind: AppRuleKind::Auto,
            quality: QualityProfile::Video,
            allow_direct: true,
            allowed_nodes: vec!["compat_video".to_string()],
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "org.telegram.messenger".to_string(),
        AppRule {
            kind: AppRuleKind::Auto,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: vec!["compat_messengers".to_string()],
            dns_override: None,
        },
    );

    let flow = FlowKey {
        proto: TransportProto::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        src_port: 40000,
        dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        dst_port: 443,
    };
    let net = NetworkState::default();
    let ctx = FlowContext::default();

    // Banking / unspecified app defaults to DirectOnly -> strictly ["direct"] without LocalCompat.
    let bank_dec = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10101,
            package_name: "ru.sberbankmobile".to_string(),
        },
        &net,
        ctx,
        1_000,
    );
    assert_eq!(
        bank_dec,
        PolicyDecision::AllowCandidates {
            candidates: vec!["direct".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::DirectAllowed,
            private_dns_conflict: false,
        }
    );

    // YouTube gets ONLY ["compat_video", "direct"], never compat_messengers.
    let yt_dec = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10102,
            package_name: "com.google.android.youtube".to_string(),
        },
        &net,
        ctx,
        1_000,
    );
    assert_eq!(
        yt_dec,
        PolicyDecision::AllowCandidates {
            candidates: vec!["compat_video".to_string(), "direct".to_string()],
            quality: QualityProfile::Video,
            primary_reason: DecisionReason::AutoVerifiedPreferred,
            private_dns_conflict: false,
        }
    );

    // Telegram gets ONLY ["compat_messengers", "direct"], never compat_video.
    let tg_dec = evaluate_policy(
        &profile,
        &flow,
        &AppOwner::Known {
            uid: 10103,
            package_name: "org.telegram.messenger".to_string(),
        },
        &net,
        ctx,
        1_000,
    );
    assert_eq!(
        tg_dec,
        PolicyDecision::AllowCandidates {
            candidates: vec!["compat_messengers".to_string(), "direct".to_string()],
            quality: QualityProfile::Default,
            primary_reason: DecisionReason::AutoVerifiedPreferred,
            private_dns_conflict: false,
        }
    );
}
