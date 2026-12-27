use bootfi_bench::{start_bench_session, tun_tcp_exchange, tun_udp_exchange, BenchServers};
use bootfi_engine::{build_ipv4_udp_packet, parse_ip_packet, L4Proto};
use bootfi_model::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::time::Duration;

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
