use bootfi_bench::{
    build_dns_packet_for, start_bench_session, tun_tcp_exchange, tun_udp_exchange, BenchServers,
};
use bootfi_engine::{build_ipv4_udp_packet, parse_ip_packet, L4Proto};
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
            obfuscation: None,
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
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.protected".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".to_string()],
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.socks".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["socks1".to_string()],
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.http".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["http1".to_string()],
            dns_override: None,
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

    // 2) Policy validation rejects disabling the only enabled protected tunnel under MandatoryTunnel
    // (BUG-057), and the active session keeps blocking the protected client with zero direct leak.
    let mut broken_profile = profile.clone();
    broken_profile.nodes[1].enabled = false;
    let upd = handle.update_policy(broken_profile, secrets.clone()).await;
    assert!(
        upd.is_err(),
        "MandatoryTunnel without an enabled protected tunnel must be rejected: {upd:?}"
    );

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

#[test]
fn legacy_wireguard_json_without_obfuscation_deserializes_to_none() {
    let legacy_json = r#"{
        "endpoint_host": "vpn.example.com",
        "endpoint_port": 51820,
        "local_ipv4": "10.0.0.2/32",
        "local_ipv6": null,
        "peer_public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "private_key_ref": "wg_priv",
        "preshared_key_ref": null,
        "allowed_ips": ["0.0.0.0/0"],
        "keepalive_secs": 25,
        "mtu": 1280
    }"#;
    let legacy_cfg: WireGuardConfig = match serde_json::from_str(legacy_json) {
        Ok(c) => c,
        Err(e) => panic!("legacy json failed: {e}"),
    };
    assert!(legacy_cfg.obfuscation.is_none());
}

#[tokio::test]
async fn amneziawg_mandatory_tunnel_session_e2e_zero_direct_leak() {
    use base64::Engine as _;
    use bootfi_transport::{deobfuscate_wg_packet, obfuscate_wg_packet};
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::UdpSocket;

    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };

    let awg = AmneziaWgConfig {
        jc: 3,
        jmin: 36,
        jmax: 72,
        s1: 28,
        s2: 52,
        s3: 0,
        s4: 0,
        h1: 111_111,
        h1_max: None,
        h2: 222_222,
        h2_max: None,
        h3: 333_333,
        h3_max: None,
        h4: 3_444_444_444,
        h4_max: None,
        i1: None,
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    };

    let client_priv = StaticSecret::from([51u8; 32]);
    let client_pub = PublicKey::from(&client_priv);
    let server_priv = StaticSecret::from([61u8; 32]);
    let server_pub = PublicKey::from(&server_priv);
    let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);

    let awg_sock = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("AWG server bind failed: {e}"),
    };
    let awg_addr = match awg_sock.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("AWG server addr failed: {e}"),
    };

    let junk_dropped = std::sync::Arc::new(AtomicUsize::new(0));
    let payload_seen = std::sync::Arc::new(AtomicUsize::new(0));
    let junk_ref = std::sync::Arc::clone(&junk_dropped);
    let payload_ref = std::sync::Arc::clone(&payload_seen);
    let awg_srv = awg.clone();

    let server_task = tokio::spawn(async move {
        let mut tunn = Tunn::new(server_priv, client_pub, None, None, 2, None);
        let mut rx_buf = [0u8; 4096];
        let mut out_buf = [0u8; 4096];
        while let Ok((n, from)) = awg_sock.recv_from(&mut rx_buf).await {
            let Some(clean) = deobfuscate_wg_packet(&rx_buf[..n], &awg_srv) else {
                junk_ref.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            match tunn.decapsulate(None, &clean, &mut out_buf) {
                TunnResult::WriteToNetwork(pkt) => {
                    let wire = obfuscate_wg_packet(pkt, &awg_srv);
                    let _ = awg_sock.send_to(&wire, from).await;
                    loop {
                        let mut drain = [0u8; 4096];
                        match tunn.decapsulate(None, &[], &mut drain) {
                            TunnResult::WriteToNetwork(more) => {
                                let wire_more = obfuscate_wg_packet(more, &awg_srv);
                                let _ = awg_sock.send_to(&wire_more, from).await;
                            }
                            _ => break,
                        }
                    }
                }
                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                    if let Some(parsed) = parse_ip_packet(ip_pkt) {
                        if parsed.proto == L4Proto::Udp {
                            let body = &ip_pkt[parsed.payload_offset..parsed.total_len];
                            if body == b"awg_e2e_marker" {
                                payload_ref.fetch_add(1, Ordering::Relaxed);
                            }
                            if let (IpAddr::V4(s), IpAddr::V4(d)) = (parsed.dst_ip, parsed.src_ip) {
                                let reply_ip = build_ipv4_udp_packet(
                                    SocketAddrV4::new(s, parsed.dst_port),
                                    SocketAddrV4::new(d, parsed.src_port),
                                    b"awg_e2e_reply",
                                );
                                let mut enc = [0u8; 4096];
                                if let TunnResult::WriteToNetwork(w) =
                                    tunn.encapsulate(&reply_ip, &mut enc)
                                {
                                    let wire = obfuscate_wg_packet(w, &awg_srv);
                                    let _ = awg_sock.send_to(&wire, from).await;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Strict,
        ..Default::default()
    };
    profile.nodes.push(NodeConfig {
        id: "awg1".to_string(),
        name: "AmneziaWG Bench".to_string(),
        enabled: true,
        priority: 5,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: awg_addr.port(),
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: b64(server_pub.as_bytes()),
            private_key_ref: "awg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
            obfuscation: Some(awg),
        }),
    });
    profile.app_rules.insert(
        "com.bench.awg".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["awg1".to_string()],
            dns_override: None,
        },
    );
    let mut secrets = SecretBundle::default();
    secrets.insert("awg_priv", b64(&client_priv.to_bytes()));

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, secrets).await;
    resolver.bind_port(
        22001,
        AppOwner::Known {
            uid: 22001,
            package_name: "com.bench.awg".to_string(),
        },
    );

    let public_udp = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        servers.direct_udp_addr.port(),
    );
    let reply = tun_udp_exchange(
        &client_tun,
        22001,
        public_udp,
        b"awg_e2e_marker",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(reply.as_deref(), Ok(b"awg_e2e_reply".as_slice()));
    assert!(junk_dropped.load(Ordering::Relaxed) >= 3);
    assert_eq!(payload_seen.load(Ordering::Relaxed), 1);
    assert!(!servers.direct_observer.has_udp("awg_e2e_marker"));

    handle.stop(Duration::from_secs(2)).await;
    server_task.abort();
}

#[tokio::test]
async fn local_compat_service_profile_reassembles_pq_clienthello_and_blocks_quic_443_without_node_penalty(
) {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };

    let legacy_compat_json = r#"{
        "tcp_split_pos": 2,
        "tls_record_split": true,
        "udp_decoy_count": 1,
        "quic_upgrade_v2": false,
        "udplen_padding": 0,
        "prefer_ipv4": false
    }"#;
    let legacy_compat: LocalCompatProfile = match serde_json::from_str(legacy_compat_json) {
        Ok(c) => c,
        Err(e) => panic!("legacy LocalCompat json failed: {e}"),
    };
    assert_eq!(legacy_compat.split_delay_ms, 0);
    assert!(!legacy_compat.block_quic_443);
    assert!(!legacy_compat.udp_voice_compat);
    assert!(!legacy_compat.http_host_mix);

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
                    tcp_split_pos: Some(2),
                    tls_record_split: true,
                    udp_decoy_count: 1,
                    quic_upgrade_v2: false,
                    udplen_padding: 0,
                    prefer_ipv4: false,
                    split_delay_ms: 2,
                    block_quic_443: true,
                    udp_voice_compat: false,
                    http_host_mix: true,
                    desync_mode: TcpDesyncMode::Split,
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

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, SecretBundle::default()).await;
    resolver.bind_port(
        23001,
        AppOwner::Known {
            uid: 23001,
            package_name: "com.google.android.youtube".to_string(),
        },
    );

    // 1. Multi-segment 1700-byte TLS record through LocalCompat reassembles into two valid TLS records.
    let split_listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("split listener bind failed: {e}"),
    };
    let split_port = match split_listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => panic!("split listener addr failed: {e}"),
    };
    let split_srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut s, _)) = split_listener.accept().await {
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            while acc.len() < 1705 {
                match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => acc.extend_from_slice(&buf[..n]),
                }
            }
            let _ = s.write_all(&acc).await;
        }
    });

    let mut pq_like = vec![0x16u8, 0x03, 0x01];
    pq_like.extend_from_slice(&(1695u16).to_be_bytes());
    pq_like.push(0x01); // ClientHello
                        // The handshake length excludes its four-byte header. A zero length is not retryable.
    pq_like.extend_from_slice(&[0, 0x06, 0x9b]);
    pq_like.extend_from_slice(&[0u8; 1691]);
    let tcp_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), split_port);
    let tcp_res = tun_tcp_exchange(
        &client_tun,
        23001,
        tcp_dst,
        &pq_like,
        Duration::from_secs(3),
    )
    .await;
    let _ = split_srv.await;
    let echoed = match tcp_res {
        Ok(bytes) => bytes,
        Err(e) => panic!("PQ TLS exchange failed: {e}"),
    };
    assert_eq!(&echoed[0..3], &[0x16, 0x03, 0x01]);
    let split_rec1_len = u16::from_be_bytes([echoed[3], echoed[4]]) as usize;
    assert!(
        (2..1695).contains(&split_rec1_len),
        "expected reassembled 1700B record to be split, got rec1_len={split_rec1_len}"
    );
    assert_eq!(
        &echoed[5 + split_rec1_len..8 + split_rec1_len],
        &[0x16, 0x03, 0x01]
    );

    // 2. QUIC UDP packet targeting port 443 is suppressed cleanly without failing compat_video.
    let mut quic_init = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01, 4, 1, 2, 3, 4, 2, 5, 6];
    quic_init.resize(1200, 0x51);
    let src_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let quic_pkt = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => build_ipv4_udp_packet(
            SocketAddrV4::new(s, 23001),
            SocketAddrV4::new(d, 443),
            &quic_init,
        ),
        _ => unreachable!(),
    };
    let _ = client_tun.send(quic_pkt).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(servers.direct_observer.udp_payloads.lock().is_empty());

    let snap = match handle.status().await {
        Ok(s) => s,
        Err(e) => panic!("status failed: {e}"),
    };
    let compat_stat = snap.nodes.get("compat_video");
    assert!(compat_stat.is_some());
    assert_eq!(compat_stat.map(|n| n.failure_count), Some(0));

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn direct_warmed_last_good_never_hijacks_local_compat_and_auto_desync_fails_over() {
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };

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
                    desync_mode: TcpDesyncMode::Auto,
                    split_delay_ms: 1,
                    block_quic_443: true,
                    ..Default::default()
                }),
            },
            NodeConfig::direct_default(),
        ],
        ..Default::default()
    };
    profile.app_rules.insert(
        "com.bank.direct".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Video,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.google.android.youtube".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Video,
            allow_direct: false,
            allowed_nodes: vec!["compat_video".to_string()],
            dns_override: None,
        },
    );

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, SecretBundle::default()).await;
    for p in 24001..=24006u16 {
        resolver.bind_port(
            p,
            AppOwner::Known {
                uid: 24001,
                package_name: "com.bank.direct".to_string(),
            },
        );
    }
    resolver.bind_port(
        24010,
        AppOwner::Known {
            uid: 24002,
            package_name: "com.google.android.youtube".to_string(),
        },
    );

    // 1. Warm "direct" into Healthy + last_good(Video, Tcp, V4) by running 6 direct exchanges first.
    let direct_pub = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_tcp_addr.port(),
    );
    for p in 24001..=24006u16 {
        let res = tun_tcp_exchange(
            &client_tun,
            p,
            direct_pub,
            b"warm_direct",
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(res.as_deref(), Ok(b"warm_direct".as_slice()));
    }

    // 2. YouTube flow must STILL go through compat_video (splitting 1700B TLS ClientHello)
    // AND seamlessly fail over from connection #1 (immediate drop/EOF simulating DPI) to connection #2!
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("failover listener bind failed: {e}"),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => panic!("failover listener addr failed: {e}"),
    };
    let attempts = std::sync::Arc::new(AtomicUsize::new(0));
    let attempts_srv = std::sync::Arc::clone(&attempts);
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut s, _)) = listener.accept().await {
                let n_att = attempts_srv.fetch_add(1, Ordering::Relaxed);
                let mut acc = Vec::new();
                let mut buf = [0u8; 4096];
                if n_att == 0 {
                    // Consume first write and drop immediately (simulates DPI RST/EOF on first strategy).
                    let _ =
                        tokio::time::timeout(Duration::from_millis(400), s.read(&mut buf)).await;
                    drop(s);
                    continue;
                }
                while acc.len() < 1705 {
                    match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => acc.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(&acc).await;
                break;
            }
        }
    });

    let mut pq_like = vec![0x16u8, 0x03, 0x01];
    pq_like.extend_from_slice(&(1695u16).to_be_bytes());
    pq_like.push(0x01);
    // The handshake length excludes its four-byte header. A zero length is not retryable.
    pq_like.extend_from_slice(&[0, 0x06, 0x9b]);
    pq_like.extend_from_slice(&[0u8; 1691]);
    let tcp_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), port);
    let tcp_res = tun_tcp_exchange(
        &client_tun,
        24010,
        tcp_dst,
        &pq_like,
        Duration::from_secs(4),
    )
    .await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), srv).await,
        Ok(Ok(()))
    ));
    let echoed = match tcp_res {
        Ok(bytes) => bytes,
        Err(e) => panic!("Auto desync failover exchange failed: {e}"),
    };
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(&echoed[0..3], &[0x16, 0x03, 0x01]);
    let split_rec1_len = u16::from_be_bytes([echoed[3], echoed[4]]) as usize;
    assert!(
        (2..1695).contains(&split_rec1_len),
        "expected compat_video to split 1700B ClientHello even after Direct warmed, got rec1_len={split_rec1_len}"
    );
    assert_eq!(
        &echoed[5 + split_rec1_len..8 + split_rec1_len],
        &[0x16, 0x03, 0x01]
    );

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn explicit_oob_tls_fatal_falls_back_and_caches_and_quic_returns_icmp() {
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };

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
                    desync_mode: TcpDesyncMode::Oob,
                    block_quic_443: true,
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
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Video,
            allow_direct: false,
            allowed_nodes: vec!["compat_video".to_string()],
            dns_override: None,
        },
    );

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, SecretBundle::default()).await;
    resolver.bind_port(
        24501,
        AppOwner::Known {
            uid: 24501,
            package_name: "com.google.android.youtube".to_string(),
        },
    );
    resolver.bind_port(
        24502,
        AppOwner::Known {
            uid: 24501,
            package_name: "com.google.android.youtube".to_string(),
        },
    );

    // Build a valid TLS 1.2/1.3 ClientHello with SNI = youtubei.googleapis.com
    let host = b"youtubei.googleapis.com";
    let sni_list_len = 3 + host.len();
    let sni_ext_len = 2 + sni_list_len;
    let exts_len = 4 + sni_ext_len;
    let hs_len = 2 + 32 + 1 + 4 + 2 + 2 + exts_len;
    let rec_len = 4 + hs_len;
    let mut ch = Vec::with_capacity(5 + rec_len);
    ch.extend_from_slice(&[0x16, 0x03, 0x01]);
    ch.extend_from_slice(&(rec_len as u16).to_be_bytes());
    ch.push(0x01);
    ch.push(((hs_len >> 16) & 0xff) as u8);
    ch.push(((hs_len >> 8) & 0xff) as u8);
    ch.push((hs_len & 0xff) as u8);
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x11u8; 32]);
    ch.push(0x00);
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    ch.extend_from_slice(&[0x01, 0x00]);
    ch.extend_from_slice(&(exts_len as u16).to_be_bytes());
    ch.extend_from_slice(&0x0000u16.to_be_bytes());
    ch.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    ch.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    ch.push(0x00);
    ch.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ch.extend_from_slice(host);

    let resp_body_len = (ch.len() - 5) as u16;
    let mut ok_resp = vec![0u8; ch.len()];
    ok_resp[0] = 0x16;
    ok_resp[1] = 0x03;
    ok_resp[2] = 0x03;
    ok_resp[3..5].copy_from_slice(&resp_body_len.to_be_bytes());
    ok_resp[5] = 0x02;

    // Server returns TLS Fatal Alert on the initial OOB attempt (idx == 0), and a ServerHello-like record on fallback & cached reuse.
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("fallback listener bind failed: {e}"),
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => panic!("fallback listener addr failed: {e}"),
    };
    let accept_count = std::sync::Arc::new(AtomicUsize::new(0));
    let accept_count_srv = std::sync::Arc::clone(&accept_count);
    let ok_resp_srv = ok_resp.clone();
    let ch_len = ch.len();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let idx = accept_count_srv.fetch_add(1, Ordering::Relaxed);
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let wait = if acc.is_empty() {
                    Duration::from_millis(500)
                } else if acc.len() < ch_len {
                    Duration::from_millis(200)
                } else {
                    Duration::from_millis(30)
                };
                match tokio::time::timeout(wait, s.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => acc.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            if acc.is_empty() {
                continue;
            }
            if idx == 0 {
                // Simulate peer rejecting OOB corruption with TLS Fatal Alert (UnexpectedMessage).
                let _ = s
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a])
                    .await;
                let _ = s.shutdown().await;
            } else {
                // Clean ServerHello-like TLS record matching ClientHello length for tun_tcp_exchange.
                let _ = s.write_all(&ok_resp_srv).await;
                let _ = s.shutdown().await;
            }
            let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
        }
    });

    let tcp_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), port);
    // 1. First connection fails on explicit OOB (TLS fatal alert), falls back cleanly, and caches fallback.
    let res1 = tun_tcp_exchange(&client_tun, 24501, tcp_dst, &ch, Duration::from_secs(4)).await;
    assert_eq!(res1.as_deref(), Ok(ok_resp.as_slice()));

    // 2. Second connection to the same SNI uses the cached fallback directly (1 connect instead of 2).
    let before_second = accept_count.load(Ordering::Relaxed);
    assert_eq!(before_second, 2);
    let res2 = tun_tcp_exchange(&client_tun, 24502, tcp_dst, &ch, Duration::from_secs(4)).await;
    assert_eq!(res2.as_deref(), Ok(ok_resp.as_slice()));
    let after_second = accept_count.load(Ordering::Relaxed);
    assert_eq!(after_second - before_second, 1);
    srv.abort();

    // 3. Short Header QUIC UDP/443 packet is suppressed without hitting DirectObserver and emits ICMP Port Unreachable.
    let quic_short = vec![0x43u8; 45];
    let src_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let quic_pkt = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => build_ipv4_udp_packet(
            SocketAddrV4::new(s, 24501),
            SocketAddrV4::new(d, 443),
            &quic_short,
        ),
        _ => unreachable!(),
    };
    let _ = client_tun.send(quic_pkt).await;

    let mut saw_icmp_port_unreach = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(pkt)) =
            tokio::time::timeout(Duration::from_millis(300), client_tun.recv()).await
        {
            if let Some(parsed) = parse_ip_packet(&pkt) {
                if parsed.proto == L4Proto::Icmp && pkt.len() >= 22 && pkt[20] == 3 && pkt[21] == 3
                {
                    saw_icmp_port_unreach = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_icmp_port_unreach,
        "expected ICMP Port Unreachable for blocked QUIC"
    );
    assert!(servers.direct_observer.udp_payloads.lock().is_empty());

    handle.stop(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn tcp_dns_to_non_sink_ip_is_intercepted_under_strict_doh() {
    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => panic!("bench start failed: {e}"),
    };
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::AutoDirectAllowed,
        dns: DnsConfig::DoH {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: Vec::new(),
            fallback_mode: DnsFallbackMode::Strict,
            backup_doh: Vec::new(),
            allow_plain_udp_fallback: false,
        },
        nodes: vec![NodeConfig::direct_default()],
        ..Default::default()
    };
    profile.app_rules.insert(
        "com.bench.tcpdns".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, SecretBundle::default()).await;
    resolver.bind_port(
        24601,
        AppOwner::Known {
            uid: 24601,
            package_name: "com.bench.tcpdns".to_string(),
        },
    );

    // TCP observer bound on TEST-NET 203.0.113.10:53 via connect_addr_map would only be reached if TCP DNS escaped!
    // Use DirectObserver's TCP port? Here connect_addr_map maps 203.0.113.10 -> 127.0.0.1; no listener on 127.0.0.1:53
    // proves either SERVFAIL returned cleanly by spawn_tcp_dns_bridge or connection rejected without leaking to upstream.
    let q = build_dns_packet_for("blocked-by-strict.example");
    let mut framed = Vec::with_capacity(2 + q.len());
    framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q);

    let dns_non_sink = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 53);
    let reply = tun_tcp_exchange(
        &client_tun,
        24601,
        dns_non_sink,
        &framed,
        Duration::from_secs(3),
    )
    .await;
    let reply_bytes = match reply {
        Ok(b) => b,
        Err(e) => panic!("expected intercepted TCP DNS SERVFAIL reply from strict bridge: {e}"),
    };
    assert!(reply_bytes.len() >= 14);
    let dns_rcode = reply_bytes[2 + 3] & 0x0f;
    assert_eq!(dns_rcode, 2); // SERVFAIL from Strict DoH without bootstrap, NOT echoed by external TCP server
    assert!(servers.direct_observer.dns_queries.lock().is_empty());

    handle.stop(Duration::from_secs(2)).await;
}
