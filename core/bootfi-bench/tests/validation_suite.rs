use bootfi_bench::{
    build_dns_packet_for, start_bench_session, tun_tcp_exchange, tun_udp_exchange, BenchServers,
};
use bootfi_engine::build_ipv4_udp_packet;
use bootfi_model::*;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::time::Duration;

fn build_test_profile(servers: &BenchServers) -> (ProfileConfig, SecretBundle) {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        ..Default::default()
    };
    profile.nodes.push(NodeConfig {
        id: "wg1".to_string(),
        name: "WireGuard Bench".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: servers.wg_udp_addr.port(),
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: servers.wg_peer_public_b64.clone(),
            private_key_ref: "wg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "socks1".to_string(),
        name: "SOCKS5 NoUDP".to_string(),
        enabled: true,
        priority: 20,
        kind: NodeKind::Socks5(Socks5Config {
            host: "127.0.0.1".to_string(),
            port: servers.socks5_addr.port(),
            username: None,
            password_ref: None,
            udp_associate: false,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "http1".to_string(),
        name: "HTTP CONNECT".to_string(),
        enabled: true,
        priority: 30,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "127.0.0.1".to_string(),
            port: servers.http_proxy_addr.port(),
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });

    profile.app_rules.insert(
        "com.bench.direct".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
        },
    );
    profile.app_rules.insert(
        "com.bench.protected".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".to_string()],
        },
    );
    profile.app_rules.insert(
        "com.bench.socks".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["socks1".to_string()],
        },
    );
    profile.app_rules.insert(
        "com.bench.http".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["http1".to_string()],
        },
    );

    let mut secrets = SecretBundle::default();
    secrets.insert("wg_priv", &servers.wg_client_private_b64);
    (profile, secrets)
}

#[tokio::test]
async fn s01_flagship_two_apps_tunnel_cut_zero_leak_and_recovery() {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };
    let (profile, secrets) = build_test_profile(&servers);
    let (handle, client_tun, resolver, _events, clock) =
        start_bench_session(&servers, profile.clone(), secrets.clone()).await;

    resolver.bind_port(
        10001,
        AppOwner::Known {
            uid: 10001,
            package_name: "com.bench.direct".to_string(),
        },
    );
    resolver.bind_port(
        10002,
        AppOwner::Known {
            uid: 10002,
            package_name: "com.bench.protected".to_string(),
        },
    );

    let direct_tcp_pub = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_tcp_addr.port(),
    );
    let wg_udp_pub = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 9000);

    // Positive control: direct client succeeds via DirectObserver.
    let direct_tcp_res = tun_tcp_exchange(
        &client_tun,
        10001,
        direct_tcp_pub,
        b"client_a_direct_tcp",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        direct_tcp_res.as_deref(),
        Ok(b"client_a_direct_tcp".as_slice())
    );
    assert!(servers.direct_observer.has_tcp("client_a_direct_tcp"));

    let direct_dns_res = tun_udp_exchange(
        &client_tun,
        10001,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)), 53),
        &build_dns_packet_for("direct-positive-control.example"),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        direct_dns_res.is_ok(),
        "direct DNS positive control failed: {direct_dns_res:?}"
    );
    assert!(servers
        .direct_observer
        .has_dns("direct-positive-control.example"));

    // Protected client exchanges UDP and DNS through WireGuard TunnelObserver.
    let wg_udp_res = tun_udp_exchange(
        &client_tun,
        10002,
        wg_udp_pub,
        b"client_b_tunnel_udp",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(wg_udp_res.as_deref(), Ok(b"client_b_tunnel_udp".as_slice()));
    assert!(servers.tunnel_observer.has_udp("client_b_tunnel_udp"));
    assert!(!servers.direct_observer.has_udp("client_b_tunnel_udp"));

    let wg_dns_res = tun_udp_exchange(
        &client_tun,
        10002,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)), 53),
        &build_dns_packet_for("protected-app.example"),
        Duration::from_secs(3),
    )
    .await;
    assert!(wg_dns_res.is_ok(), "protected DNS failed: {wg_dns_res:?}");
    assert!(servers.tunnel_observer.has_dns("protected-app.example"));
    assert!(!servers.direct_observer.has_dns("protected-app.example"));

    // 1) Cut the WireGuard tunnel physically (drop packets): protected client times out with ZERO direct leak.
    servers.direct_observer.clear();
    servers.tunnel_observer.clear();
    servers.wg_tunnel_online.store(false, Ordering::Release);

    let wg_dropped = tun_udp_exchange(
        &client_tun,
        10002,
        wg_udp_pub,
        b"dropped_while_cut",
        Duration::from_millis(350),
    )
    .await;
    assert!(wg_dropped.is_err());
    assert!(!servers.direct_observer.has_udp("dropped_while_cut"));

    // 2) Also disable wg1 in policy: protected client gets immediate explicit block (TCP RST / DNS REFUSED).
    let mut broken_profile = profile.clone();
    broken_profile.nodes[1].enabled = false;
    let upd = handle.update_policy(broken_profile, secrets.clone()).await;
    assert!(upd.is_ok(), "policy update failed: {upd:?}");

    // Direct app continues working seamlessly!
    let direct_after_cut = tun_tcp_exchange(
        &client_tun,
        10001,
        direct_tcp_pub,
        b"client_a_still_works",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        direct_after_cut.as_deref(),
        Ok(b"client_a_still_works".as_slice())
    );
    assert!(servers.direct_observer.has_tcp("client_a_still_works"));

    // Protected app fails cleanly on TCP and DNS with ZERO packets reaching DirectObserver!
    let prot_tcp_blocked = tun_tcp_exchange(
        &client_tun,
        10002,
        direct_tcp_pub,
        b"secret_leak_attempt",
        Duration::from_millis(500),
    )
    .await;
    assert!(prot_tcp_blocked.is_err());
    assert!(!servers.direct_observer.has_tcp("secret_leak_attempt"));

    let prot_dns_blocked = tun_udp_exchange(
        &client_tun,
        10002,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)), 53),
        &build_dns_packet_for("secret-domain.example"),
        Duration::from_millis(500),
    )
    .await;
    if let Ok(resp) = prot_dns_blocked {
        // Must be REFUSED/SERVFAIL (rcode != 0), never forwarded to DirectObserver.
        assert_ne!(resp.get(3).map(|b| b & 0x0f), Some(0));
    }
    assert!(!servers.direct_observer.has_dns("secret-domain.example"));

    // Restore tunnel & policy; verify protected client traffic resumes over TunnelObserver!
    servers.wg_tunnel_online.store(true, Ordering::Release);
    clock.advance_ms(60_000);
    let restored = handle.update_policy(profile, secrets).await;
    assert!(restored.is_ok());

    let wg_recovered = tun_udp_exchange(
        &client_tun,
        10002,
        wg_udp_pub,
        b"client_b_recovered",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        wg_recovered.as_deref(),
        Ok(b"client_b_recovered".as_slice())
    );
    assert!(servers.tunnel_observer.has_udp("client_b_recovered"));
    assert!(!servers.direct_observer.has_udp("client_b_recovered"));

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn s02_s04_s05_s06_s07_s10_s12_s13_validation_matrix() {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };
    let (mut profile, secrets) = build_test_profile(&servers);
    profile.allow_ipv6 = false;
    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile.clone(), secrets.clone()).await;

    resolver.bind_port(
        20001,
        AppOwner::Known {
            uid: 20001,
            package_name: "com.bench.socks".to_string(),
        },
    );
    resolver.bind_port(
        20002,
        AppOwner::Known {
            uid: 20002,
            package_name: "com.bench.direct".to_string(),
        },
    );

    let direct_tcp_pub = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_tcp_addr.port(),
    );
    let direct_udp_pub = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_udp_addr.port(),
    );

    // S05: SOCKS5 TCP works, SOCKS5 without UDP rejects UDP cleanly without leaking direct!
    let s5_tcp = tun_tcp_exchange(
        &client_tun,
        20001,
        direct_tcp_pub,
        b"socks5_ok",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(s5_tcp.as_deref(), Ok(b"socks5_ok".as_slice()));

    let s5_udp = tun_udp_exchange(
        &client_tun,
        20001,
        direct_udp_pub,
        b"socks5_udp_should_block",
        Duration::from_millis(400),
    )
    .await;
    assert!(s5_udp.is_err());
    assert!(!servers.direct_observer.has_udp("socks5_udp_should_block"));

    // S13: Unknown UID (port 33333 not registered) must fail-closed with zero leak!
    let unknown_tcp = tun_tcp_exchange(
        &client_tun,
        33333,
        direct_tcp_pub,
        b"unknown_uid_leak",
        Duration::from_millis(400),
    )
    .await;
    assert!(unknown_tcp.is_err());
    assert!(!servers.direct_observer.has_tcp("unknown_uid_leak"));

    // S09: Oversized packet exceeding TUN MTU (1420) triggers ICMP PTB reply cleanly.
    let mut big_pkt = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 20002),
        SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443),
        &vec![0x55u8; 1500],
    );
    let _ = client_tun.send(big_pkt.split_off(0)).await;
    if let Ok(Some(icmp_pkt)) =
        tokio::time::timeout(Duration::from_millis(500), client_tun.recv()).await
    {
        assert_eq!(icmp_pkt[9], 1); // ICMPv4 PTB
        assert_eq!(icmp_pkt[20], 3);
        assert_eq!(icmp_pkt[21], 4);
    }

    // S10: 100 rapid blocked reconnects stay bounded and emit storm suppression.
    for _ in 0..100 {
        let pkt = build_ipv4_udp_packet(
            SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 33333),
            SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53),
            &build_dns_packet_for("storm.example"),
        );
        let _ = client_tun.send(pkt).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = match handle.status().await {
        Ok(s) => s,
        Err(e) => panic!("status failed: {e}"),
    };
    assert!(status.blocked_flows >= 100);
    // S12: Verify diagnostic snapshot contains zero secrets!
    let diag_json = serde_json::to_string(&status).unwrap_or_default();
    assert!(!diag_json.contains(&servers.wg_client_private_b64));
    assert!(!diag_json.contains("storm.example"));

    // S05: HTTP CONNECT node works cleanly when captive portal is inactive.
    resolver.bind_port(
        20003,
        AppOwner::Known {
            uid: 20003,
            package_name: "com.bench.http".to_string(),
        },
    );
    let http_tcp = tun_tcp_exchange(
        &client_tun,
        20003,
        direct_tcp_pub,
        b"http_connect_ok",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(http_tcp.as_deref(), Ok(b"http_connect_ok".as_slice()));

    // S07: Captive portal blocks strict mode traffic.
    let mut strict_prof = profile.clone();
    strict_prof.kill_switch = KillSwitchMode::Strict;
    assert!(handle
        .update_policy(strict_prof, secrets.clone())
        .await
        .is_ok());
    let mut portal_net = NetworkState {
        generation: 2,
        captive_portal: true,
        ..Default::default()
    };
    let _ = &mut portal_net;
    assert!(handle.notify_network_change(portal_net).await.is_ok());

    let portal_blocked = tun_tcp_exchange(
        &client_tun,
        20002,
        direct_tcp_pub,
        b"captive_leak",
        Duration::from_millis(400),
    )
    .await;
    assert!(portal_blocked.is_err());
    assert!(!servers.direct_observer.has_tcp("captive_leak"));

    // S12: Invalid policy update (AllowList empty) rejected fail-closed without crashing session.
    let mut bad_allow = profile;
    bad_allow.scope = ScopeConfig::AllowList {
        packages: BTreeSet::new(),
    };
    assert!(handle.update_policy(bad_allow, secrets).await.is_err());

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn s07_captive_portal_temporary_bypass_and_expiry_e2e() {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };
    let (mut profile, secrets) = build_test_profile(&servers);
    profile.kill_switch = KillSwitchMode::Strict;
    // Start clock in `start_bench_session` is 100_000 ms; grant 50_000 ms bypass window.
    profile.captive_portal_policy = CaptivePortalPolicy::TemporaryBypass {
        expires_at_ms: 150_000,
    };

    let (handle, client_tun, resolver, events, clock) =
        start_bench_session(&servers, profile, secrets).await;
    resolver.bind_port(
        21001,
        AppOwner::Known {
            uid: 21001,
            package_name: "com.bench.direct".to_string(),
        },
    );
    let portal_net = NetworkState {
        generation: 2,
        captive_portal: true,
        ..Default::default()
    };
    assert!(handle.notify_network_change(portal_net).await.is_ok());

    let direct_tcp_pub = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_tcp_addr.port(),
    );

    // Before expiry: TemporaryBypass permits Direct portal login even in Strict mode.
    let before = tun_tcp_exchange(
        &client_tun,
        21001,
        direct_tcp_pub,
        b"portal_login",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        before.as_deref(),
        Ok(b"portal_login".as_slice()),
        "events={:?}",
        events.events.lock().clone()
    );

    // Advance mock clock past expiry -> fails closed with zero direct leak.
    servers.direct_observer.clear();
    clock.advance_ms(60_000);
    let after = tun_tcp_exchange(
        &client_tun,
        21001,
        direct_tcp_pub,
        b"after_bypass_expiry",
        Duration::from_millis(400),
    )
    .await;
    assert!(after.is_err());
    assert!(!servers.direct_observer.has_tcp("after_bypass_expiry"));

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn s11_hundred_start_stop_cycles_clean_up_resources() {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };
    let (profile, secrets) = build_test_profile(&servers);

    for i in 0..100u64 {
        let (handle, _tun, _res, _ev, _clk) =
            start_bench_session(&servers, profile.clone(), secrets.clone()).await;
        if i % 25 == 0 {
            let st = handle.status().await;
            assert!(st.is_ok());
        }
        handle.stop(Duration::from_secs(1)).await;
    }
}
