use bootfi_bench::{build_dns_packet_for, start_bench_session, tun_tcp_exchange, BenchServers};
use bootfi_engine::{build_ipv4_udp_packet, parse_ip_packet, L4Proto};
use bootfi_model::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::time::Duration;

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
