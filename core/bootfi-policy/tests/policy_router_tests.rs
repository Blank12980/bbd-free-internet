use bootfi_model::*;
use bootfi_policy::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn wg_node(id: &str, priority: u32, with_v6: bool) -> NodeConfig {
    NodeConfig {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "wg.example.com".to_string(),
            endpoint_port: 51820,
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: if with_v6 {
                Some("fd00::2/128".to_string())
            } else {
                None
            },
            peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            private_key_ref: "wg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: Some(25),
            mtu: 1280,
            obfuscation: None,
        }),
    }
}

fn https_proxy_node(id: &str, priority: u32) -> NodeConfig {
    NodeConfig {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        kind: NodeKind::HttpsProxy(HttpsProxyConfig {
            host: "proxy.example.com".to_string(),
            port: 443,
            sni_override: None,
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_classical_curves_fallback: true,
            connect_udp: false,
        }),
    }
}

fn tcp_flow(dst: IpAddr, port: u16) -> FlowKey {
    FlowKey {
        proto: TransportProto::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        src_port: 50000,
        dst_ip: dst,
        dst_port: port,
    }
}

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
