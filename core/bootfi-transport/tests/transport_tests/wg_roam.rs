use super::*;
use base64::Engine as _;
use bootfi_model::{LocalCompatProfile, SecretBundle, TcpDesyncMode, WireGuardConfig};
use bootfi_transport::{
    build_dns_query, classify_sni_category, decode_http_chunked_body, find_tls_sni_bounds,
    has_dns_rebinding_answer, is_quic_443_datagram, send_udp_with_compat, socks5_udp_associate,
    write_tcp_initial_with_strategy, DesyncFirstWriteStream, DesyncStrategy, DesyncStrategyCache,
    NoopProtector, ProxyTarget, TransportError, WireGuardTunnel, AUTO_CHAIN,
};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn local_compat_strategies_and_udp_loopback_preserve_payload_and_cache() {
    let sni = "rr1---sn-example.googlevideo.com";
    let pq_ch = build_synthetic_pq_client_hello(sni, 900);
    let bounds = find_tls_sni_bounds(&pq_ch[5..]);
    assert!(bounds.is_some());
    if let Some((start, mid, end)) = bounds {
        assert!(start < mid && mid < end);
    }

    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Auto,
        split_delay_ms: 1,
        udp_decoy_count: 2,
        quic_upgrade_v2: true,
        udp_voice_compat: true,
        fake_ttl: 6,
        ..Default::default()
    };

    for strat in AUTO_CHAIN {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind failed: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("addr failed: {e}"),
        };
        let srv = tokio::spawn(async move {
            let mut acc = Vec::new();
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                }
            }
            acc
        });

        let mut client = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => panic!("connect failed: {e}"),
        };
        if let Err(e) =
            write_tcp_initial_with_strategy(&mut client, &pq_ch, &compat, Some(strat)).await
        {
            panic!("strategy {strat:?} write failed: {e}");
        }
        let _ = client.shutdown().await;
        drop(client);

        let received = match srv.await {
            Ok(v) => v,
            Err(e) => panic!("server join failed: {e}"),
        };
        assert_eq!(received[0], 0x16);
        assert_eq!(received[1], 0x03);
        if matches!(
            strat,
            DesyncStrategy::RawSplitSni
                | DesyncStrategy::RawMultiSplitSni
                | DesyncStrategy::MssSplitSni
                | DesyncStrategy::RawOobSni
                | DesyncStrategy::RawDisorderSni
                | DesyncStrategy::HybridMssOob
                | DesyncStrategy::OobMultiSplit
                | DesyncStrategy::Ttl2DisorderMss
                | DesyncStrategy::Ttl3DisorderOob
                | DesyncStrategy::SniMicroLadder
                | DesyncStrategy::Split1OobSni
                | DesyncStrategy::OobPos1
                | DesyncStrategy::FakeTtlOob
                | DesyncStrategy::FakeTtlWhitelist
                | DesyncStrategy::Split1DisorderSni
                | DesyncStrategy::HostFakeSplit
                | DesyncStrategy::MultiDisorderSni
                | DesyncStrategy::DisorderSniHold
                | DesyncStrategy::HttpHostMicroSplit
        ) {
            assert_eq!(received, pq_ch);
        } else {
            let mut pos = 0usize;
            let mut record_count = 0usize;
            let mut reassembled = Vec::new();
            while pos + 5 <= received.len() {
                assert_eq!(received[pos], 0x16);
                assert_eq!(received[pos + 1], 0x03);
                assert!(received[pos + 2] == 0x01 || received[pos + 2] == 0x03);
                let rec_len = u16::from_be_bytes([received[pos + 3], received[pos + 4]]) as usize;
                assert!(pos + 5 + rec_len <= received.len());
                reassembled.extend_from_slice(&received[pos + 5..pos + 5 + rec_len]);
                pos += 5 + rec_len;
                record_count += 1;
            }
            assert_eq!(pos, received.len());
            assert!(record_count >= 2);
            assert_eq!(reassembled, &pq_ch[5..]);
        }
    }

    // DesyncFirstWriteStream splits first ClientHello write cleanly (Auto defaults to RawSplitSni).
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("addr failed: {e}"),
    };
    let srv = tokio::spawn(async move {
        let mut acc = Vec::new();
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
            }
        }
        acc
    });
    let tcp = match tokio::net::TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => panic!("connect failed: {e}"),
    };
    let mut wrapped = DesyncFirstWriteStream::new(tcp, compat.clone());
    if let Err(e) = wrapped.write_all(&pq_ch).await {
        panic!("DesyncFirstWriteStream write failed: {e}");
    }
    let _ = wrapped.shutdown().await;
    drop(wrapped);
    let received = match srv.await {
        Ok(v) => v,
        Err(e) => panic!("join failed: {e}"),
    };
    assert_eq!(received, pq_ch);

    // UDP compat sends decoys + real packet without error on loopback.
    let udp_srv = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("udp bind failed: {e}"),
    };
    let udp_dst = match udp_srv.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("udp addr failed: {e}"),
    };
    let udp_cli = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("udp cli bind failed: {e}"),
    };
    let mut stun = vec![0u8; 20];
    stun[0] = 0x00;
    stun[1] = 0x01;
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    let sent_res = send_udp_with_compat(&udp_cli, udp_dst, &stun, &compat).await;
    assert_eq!(sent_res.ok(), Some(20));

    let cache = DesyncStrategyCache::default();
    let test_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
    let cdn_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 99));
    assert_eq!(cache.preferred(1, test_ip), 0);
    assert_eq!(cache.advance(1, test_ip, 0), 1);
    assert_eq!(cache.preferred(1, test_ip), 1);
    cache.record_success(1, test_ip, 2);
    assert_eq!(cache.preferred(1, test_ip), 2);
    // Unseen IP on same network_generation inherits per-network winner.
    assert_eq!(cache.preferred(1, cdn_ip), 2);
    assert_eq!(cache.preferred(2, cdn_ip), 0);
    cache.clear();
    assert_eq!(cache.preferred(1, test_ip), 0);

    // Explicit fallback cache & Short-Header QUIC & YouTube jnn-pa classifier
    assert_eq!(cache.explicit_fallback(1, "youtubei.googleapis.com"), None);
    cache.record_explicit_fallback(
        1,
        "youtubei.googleapis.com",
        Some(DesyncStrategy::RawSplitSni),
    );
    assert_eq!(
        cache.explicit_fallback(1, "youtubei.googleapis.com"),
        Some(Some(DesyncStrategy::RawSplitSni))
    );
    cache.record_explicit_fallback(1, "www.youtube.com", None);
    assert_eq!(cache.explicit_fallback(1, "www.youtube.com"), Some(None));
    cache.clear();
    assert_eq!(cache.explicit_fallback(1, "youtubei.googleapis.com"), None);

    let quic_short_hdr = vec![0x43u8; 45];
    assert!(is_quic_443_datagram(443, &quic_short_hdr));
    assert!(!is_quic_443_datagram(80, &quic_short_hdr));
    assert_eq!(classify_sni_category("jnn-pa.googleapis.com"), "youtube");
}

#[test]
fn chunked_decoder_rejects_huge_sizes_without_panicking_and_rebinding_blocks_zero_and_mapped_ips() {
    let huge_64 = b"fffffffffffffffe\r\nhello\r\n0\r\n\r\n";
    let huge_32 = b"ffffffff\r\nhello\r\n0\r\n\r\n";
    assert!(matches!(
        decode_http_chunked_body(huge_64),
        Err(TransportError::Protocol(_))
    ));
    assert!(matches!(
        decode_http_chunked_body(huge_32),
        Err(TransportError::Protocol(_))
    ));

    fn fake_dns_answer_v4(qname: &str, ip: [u8; 4]) -> Vec<u8> {
        let mut resp = build_dns_query(0x3333, qname, 1).unwrap_or_default();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // 1 answer
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }
    fn fake_dns_answer_v6(qname: &str, ip: [u8; 16]) -> Vec<u8> {
        let mut resp = build_dns_query(0x3334, qname, 28).unwrap_or_default();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // 1 answer
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    assert!(has_dns_rebinding_answer(
        &fake_dns_answer_v4("example.com", [0, 0, 0, 0]),
        "example.com"
    ));
    assert!(has_dns_rebinding_answer(
        &fake_dns_answer_v6(
            "example.com",
            Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped().octets()
        ),
        "example.com"
    ));
    let nat64 = std::net::Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 0x0001).octets();
    assert!(has_dns_rebinding_answer(
        &fake_dns_answer_v6("example.com", nat64),
        "example.com"
    ));
    assert!(!has_dns_rebinding_answer(
        &fake_dns_answer_v4("example.com", [93, 184, 216, 34]),
        "example.com"
    ));
}

#[tokio::test]
async fn socks5_udp_recv_handles_large_datagrams_and_rejects_caller_truncation(
) -> Result<(), Box<dyn std::error::Error>> {
    let tcp_l = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = tcp_l.local_addr()?;
    let relay_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let relay_addr = relay_udp.local_addr()?;

    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = tcp_l.accept().await else {
            return;
        };
        let mut g = [0u8; 3];
        if s.read_exact(&mut g).await.is_err() {
            return;
        }
        let _ = s.write_all(&[0x05, 0x00]).await;
        let mut req = [0u8; 10];
        if s.read_exact(&mut req).await.is_err() {
            return;
        }
        let IpAddr::V4(r_ip) = relay_addr.ip() else {
            return;
        };
        let mut reply = vec![0x05, 0x00, 0x00, 0x01];
        reply.extend_from_slice(&r_ip.octets());
        reply.extend_from_slice(&relay_addr.port().to_be_bytes());
        let _ = s.write_all(&reply).await;

        let mut rx = vec![0u8; 8192];
        for _ in 0..2 {
            let Ok((n, from)) = relay_udp.recv_from(&mut rx).await else {
                break;
            };
            let _ = relay_udp.send_to(&rx[..n], from).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let sess =
        socks5_udp_associate(proxy_addr, None, Duration::from_secs(2), &NoopProtector).await?;
    let dst = ProxyTarget::SocketAddr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        5000,
    ));
    let payload = vec![0x5Au8; 5000];

    // 1. Caller buffer smaller than 5000 bytes returns Protocol truncation error instead of silent data corruption.
    sess.send_to(&dst, &payload).await?;
    let mut small = vec![0u8; 4096];
    let err = tokio::time::timeout(Duration::from_secs(2), sess.recv_from(&mut small)).await?;
    assert!(matches!(err, Err(TransportError::Protocol(_))));

    // 2. Full 65535-byte caller buffer receives all 5000 bytes (> 4096) intact.
    sess.send_to(&dst, &payload).await?;
    let mut big = vec![0u8; 65_535];
    let (_, n) = tokio::time::timeout(Duration::from_secs(2), sess.recv_from(&mut big)).await??;
    assert_eq!(n, 5000);
    assert_eq!(&big[..n], payload.as_slice());

    let _ = srv.await;
    Ok(())
}

#[tokio::test]
async fn wireguard_discards_junk_datagrams_and_supports_authenticated_roam() {
    let priv_a = StaticSecret::from([31u8; 32]);
    let pub_a = PublicKey::from(&priv_a);
    let priv_b = StaticSecret::from([42u8; 32]);
    let pub_b = PublicKey::from(&priv_b);
    let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);

    let mut sec_a = SecretBundle::default();
    sec_a.insert("k_a", b64(&priv_a.to_bytes()));
    let mut sec_b = SecretBundle::default();
    sec_b.insert("k_b", b64(&priv_b.to_bytes()));

    let protector = NoopProtector;
    let peer_b = match WireGuardTunnel::new(
        &WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: 1,
            local_ipv4: Some("10.0.0.1/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: b64(pub_a.as_bytes()),
            private_key_ref: "k_b".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
            obfuscation: None,
        },
        &sec_b,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        &protector,
    ) {
        Ok(t) => t,
        Err(e) => panic!("peer B init failed: {e}"),
    };
    let addr_b = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        match peer_b.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("peer B addr failed: {e}"),
        },
    );

    let peer_a = match WireGuardTunnel::new(
        &WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: addr_b.port(),
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: b64(pub_b.as_bytes()),
            private_key_ref: "k_a".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
            obfuscation: None,
        },
        &sec_a,
        addr_b,
        &protector,
    ) {
        Ok(t) => t,
        Err(e) => panic!("peer A init failed: {e}"),
    };
    let addr_a_initial = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        match peer_a.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("peer A addr failed: {e}"),
        },
    );
    // Deliberately point peer B at a wrong initial port first to exercise authenticated roam + junk resistance.
    let rogue_sock = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("rogue bind failed: {e}"),
    };
    let rogue_addr = match rogue_sock.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("rogue addr failed: {e}"),
    };
    peer_b.set_peer_addr(rogue_addr);

    // Send 16 malformed/unauthenticated datagrams to peer_b, then valid peer_a handshake + packet.
    for _ in 0..16 {
        let _ = rogue_sock
            .send_to(b"junk-unauthenticated-payload", addr_b)
            .await;
    }

    let mut ip_pkt = vec![0u8; 33];
    ip_pkt[0] = 0x45;
    ip_pkt[2..4].copy_from_slice(&(33u16).to_be_bytes());
    ip_pkt[8] = 64;
    ip_pkt[9] = 17;
    ip_pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    ip_pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
    ip_pkt[20..22].copy_from_slice(&5001u16.to_be_bytes());
    ip_pkt[22..24].copy_from_slice(&8081u16.to_be_bytes());
    ip_pkt[24..26].copy_from_slice(&13u16.to_be_bytes());
    ip_pkt[28..33].copy_from_slice(b"roam!");
    let csum = ipv4_checksum(&ip_pkt[0..20]);
    ip_pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    if let Err(e) = peer_a.send_ip_packet(&ip_pkt).await {
        panic!("peer A send failed: {e}");
    }
    // peer_b silently skips all 16 junk packets and completes handshake back to addr_a_initial!
    assert!(matches!(
        peer_b.recv_and_decapsulate(Duration::from_secs(2)).await,
        Ok(None)
    ));
    assert_eq!(peer_b.peer_addr().port(), addr_a_initial.port());

    let _ = peer_a.recv_and_decapsulate(Duration::from_secs(2)).await;
    let mut got = None;
    for _ in 0..4 {
        match peer_b.recv_and_decapsulate(Duration::from_secs(2)).await {
            Ok(Some(pkt)) => {
                got = Some(pkt);
                break;
            }
            Ok(None) => continue,
            Err(e) => panic!("expected clean decapsulation despite junk flood: {e}"),
        }
    }
    assert_eq!(got, Some(ip_pkt));
}
