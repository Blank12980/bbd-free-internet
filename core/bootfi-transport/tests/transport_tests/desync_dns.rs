use super::*;
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, LocalCompatProfile, SecretBundle, WireGuardConfig};
use bootfi_transport::{
    build_dns_error_response, build_dns_query, build_outbound_wire_packets,
    build_quic_v2_upgrade_decoy, decode_http_chunked_body, deobfuscate_wg_packet,
    extract_dns_answers, has_dns_rebinding_answer, http_connect, obfuscate_wg_packet,
    parse_dns_question, socks5_connect, split_tls_client_hello_record, DnsCacheKey,
    IsolatedDnsCache, NoopProtector, ProxyAuth, ProxyTarget, TransportError, WireGuardTunnel,
};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn tls_record_split_preserves_handshake_payload_across_two_valid_records() {
    // Valid TLS 1.2 ClientHello record header (type=0x16, ver=0x0301, len=20)
    let mut rec = vec![0x16, 0x03, 0x01, 0x00, 20];
    rec.extend(0x01u8..=20u8);

    let (r1, r2) = match split_tls_client_hello_record(&rec, 6) {
        Some(parts) => parts,
        None => panic!("expected split records"),
    };
    assert_eq!(&r1[0..3], &[0x16, 0x03, 0x01]);
    assert_eq!(&r2[0..3], &[0x16, 0x03, 0x01]);
    let l1 = u16::from_be_bytes([r1[3], r1[4]]) as usize;
    let l2 = u16::from_be_bytes([r2[3], r2[4]]) as usize;
    assert_eq!(l1 + l2, 20);

    let mut reassembled = Vec::new();
    reassembled.extend_from_slice(&r1[5..]);
    reassembled.extend_from_slice(&r2[5..]);
    assert_eq!(reassembled, &rec[5..]);
}

#[test]
fn quic_v2_upgrade_decoy_copies_dcid_and_scid_from_v1_initial() {
    let mut quic_v1 = vec![0xc0, 0x00, 0x00, 0x00, 0x01]; // Long header v1
    quic_v1.push(4); // DCID len
    quic_v1.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    quic_v1.push(2); // SCID len
    quic_v1.extend_from_slice(&[0x11, 0x22]);
    quic_v1.resize(1200, 0);

    let decoy = match build_quic_v2_upgrade_decoy(&quic_v1) {
        Some(d) => d,
        None => panic!("expected QUIC v2 decoy"),
    };
    assert_eq!(decoy.len(), 1200);
    assert_eq!(&decoy[1..5], &[0x6b, 0x33, 0x43, 0xcf]);
    assert_eq!(decoy[5], 4);
    assert_eq!(&decoy[6..10], &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(decoy[10], 2);
    assert_eq!(&decoy[11..13], &[0x11, 0x22]);
}

#[test]
fn dns_query_build_parse_error_and_partitioned_cache() {
    let q = match build_dns_query(0x1234, "example.org", 1) {
        Ok(pkt) => pkt,
        Err(e) => panic!("build_dns_query failed: {e}"),
    };
    let parsed = parse_dns_question(&q);
    assert_eq!(parsed, Some((0x1234, "example.org".to_string(), 1)));

    let err_resp = match build_dns_error_response(&q, 5) {
        Some(r) => r,
        None => panic!("expected error response"),
    };
    assert_eq!(err_resp[0..2], [0x12, 0x34]);
    assert_eq!(err_resp[3] & 0x0f, 5); // REFUSED

    // Minimal valid A response pointing to 93.184.216.34
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
    resp.extend_from_slice(&1u16.to_be_bytes()); // A
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&120u32.to_be_bytes()); // TTL
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&[93, 184, 216, 34]);

    let extracted = extract_dns_answers(&resp);
    assert_eq!(
        extracted,
        Some((vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))], 120))
    );
    assert!(!has_dns_rebinding_answer(&resp, "example.org"));

    let mut rebind_resp = q.clone();
    rebind_resp[2] = 0x81;
    rebind_resp[3] = 0x80;
    rebind_resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    rebind_resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4]);
    rebind_resp.extend_from_slice(&[192, 168, 1, 10]);
    assert!(has_dns_rebinding_answer(&rebind_resp, "evil.example.org"));

    let cache = IsolatedDnsCache::default();
    let k1 = DnsCacheKey::for_node(1, 1, "wg1", "example.org", 1);
    let k_node = DnsCacheKey::for_node(1, 1, "direct", "example.org", 1);
    let k_net = DnsCacheKey::for_node(2, 1, "wg1", "example.org", 1);
    let k_pol = DnsCacheKey::for_node(1, 2, "wg1", "example.org", 1);
    cache.insert(k1.clone(), resp, 60, 1_000);
    assert!(cache.get(&k1, 2_000, 0x9999).is_some());
    // Different node, network generation, or policy version must NOT reuse cached response.
    assert!(cache.get(&k_node, 2_000, 0x9999).is_none());
    assert!(cache.get(&k_net, 2_000, 0x9999).is_none());
    assert!(cache.get(&k_pol, 2_000, 0x9999).is_none());

    // Zero-TTL responses must never be cached, and hard limits evict fresh entries cleanly (B06/B15).
    let q_zero = match build_dns_query(0x5555, "zero-ttl.example.org", 1) {
        Ok(pkt) => pkt,
        Err(e) => panic!("build_dns_query failed: {e}"),
    };
    let mut zero_resp = q_zero.clone();
    zero_resp[2] = 0x81;
    zero_resp[3] = 0x80;
    zero_resp[7] = 1;
    zero_resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    zero_resp.extend_from_slice(&0u32.to_be_bytes());
    zero_resp.extend_from_slice(&4u16.to_be_bytes());
    zero_resp.extend_from_slice(&[93, 184, 216, 34]);
    assert_eq!(bootfi_transport::extract_dns_min_ttl(&zero_resp), Some(0));

    let k_zero = DnsCacheKey::for_node_and_dns(1, 1, "wg1", 99, "zero-ttl.example.org", 1);
    cache.insert(k_zero.clone(), zero_resp.clone(), 0, 1_000);
    assert!(cache.get(&k_zero, 1_001, 0x7777).is_none());

    let bounded = IsolatedDnsCache::with_limits(3, 512);
    for idx in 0..10u16 {
        let kb = DnsCacheKey::for_node_and_dns(1, 1, "local", 77, &format!("host{idx}.example"), 1);
        bounded.insert(kb, zero_resp.clone(), 120, 1_000 + u64::from(idx));
    }
    assert!(bounded.len() <= 3);
    assert!(bounded.total_bytes() <= 512);

    let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert_eq!(
        decode_http_chunked_body(chunked).ok(),
        Some(b"hello world".to_vec())
    );
}

#[tokio::test]
async fn wireguard_two_peers_handshake_and_encapsulate_ipv4_packet() {
    let priv_a = StaticSecret::from([11u8; 32]);
    let pub_a = PublicKey::from(&priv_a);
    let priv_b = StaticSecret::from([22u8; 32]);
    let pub_b = PublicKey::from(&priv_b);

    let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);

    let mut sec_a = SecretBundle::default();
    sec_a.insert("k_a", b64(&priv_a.to_bytes()));
    let mut sec_b = SecretBundle::default();
    sec_b.insert("k_b", b64(&priv_b.to_bytes()));

    let cfg_b = WireGuardConfig {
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
    };
    let protector = NoopProtector;
    let peer_b = match WireGuardTunnel::new(
        &cfg_b,
        &sec_b,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        &protector,
    ) {
        Ok(t) => t,
        Err(e) => panic!("peer B init failed: {e}"),
    };
    let addr_b_raw = match peer_b.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("peer B addr failed: {e}"),
    };
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr_b_raw.port());

    let cfg_a = WireGuardConfig {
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
    };
    let peer_a = match WireGuardTunnel::new(&cfg_a, &sec_a, addr_b, &protector) {
        Ok(t) => t,
        Err(e) => panic!("peer A init failed: {e}"),
    };
    let addr_a_raw = match peer_a.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("peer A addr failed: {e}"),
    };
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr_a_raw.port());
    peer_b.set_peer_addr(addr_a);

    // Build minimal valid IPv4 + UDP packet (20B IPv4 + 8B UDP + 5B payload)
    let mut ip_pkt = vec![0u8; 33];
    ip_pkt[0] = 0x45;
    ip_pkt[2..4].copy_from_slice(&(33u16).to_be_bytes());
    ip_pkt[8] = 64;
    ip_pkt[9] = 17; // UDP
    ip_pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    ip_pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
    ip_pkt[20..22].copy_from_slice(&5000u16.to_be_bytes());
    ip_pkt[22..24].copy_from_slice(&8080u16.to_be_bytes());
    ip_pkt[24..26].copy_from_slice(&13u16.to_be_bytes());
    ip_pkt[28..33].copy_from_slice(b"hello");
    let csum = ipv4_checksum(&ip_pkt[0..20]);
    ip_pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    if let Err(e) = peer_a.send_ip_packet(&ip_pkt).await {
        panic!("peer A send failed: {e}");
    }
    // B receives handshake init & sends handshake response
    let _ = peer_b.recv_and_decapsulate(Duration::from_secs(2)).await;
    // A receives handshake response & drains queued keepalive + encrypted IP packet
    let _ = peer_a.recv_and_decapsulate(Duration::from_secs(2)).await;
    // B receives encrypted packet(s) and decapsulates original IPv4 packet
    let mut got_opt = None;
    for _ in 0..4 {
        match peer_b.recv_and_decapsulate(Duration::from_secs(2)).await {
            Ok(Some(pkt)) => {
                got_opt = Some(pkt);
                break;
            }
            Ok(None) => continue,
            Err(e) => panic!("peer B recv error: {e}"),
        }
    }
    let got = match got_opt {
        Some(pkt) => pkt,
        None => panic!("expected decapsulated packet on peer B"),
    };
    assert_eq!(got, ip_pkt);

    // Oversized packet must fail with MtuExceeded
    let oversized = vec![0x45u8; 1300];
    let err = peer_a.send_ip_packet(&oversized).await;
    assert!(matches!(err, Err(TransportError::MtuExceeded { .. })));

    let _ = LocalCompatProfile::default();
}

#[tokio::test]
async fn socks5_and_http_connect_enforce_plaintext_auth_rule_and_relay() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let proxy_addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr failed: {e}"),
    };

    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 10];
            let _ = s.read_exact(&mut req).await;
            let _ = s
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let mut msg = [0u8; 4];
            if s.read_exact(&mut msg).await.is_ok() {
                let _ = s.write_all(&msg).await;
            }
        }
    });

    let target = ProxyTarget::SocketAddr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        443,
    ));
    let protector = NoopProtector;

    // Plaintext auth without opt-in must be rejected before connecting.
    let auth_blocked = socks5_connect(
        proxy_addr,
        &target,
        Some(ProxyAuth {
            username: "u",
            password: "p",
            allow_plaintext_auth: false,
        }),
        Duration::from_secs(2),
        &protector,
    )
    .await;
    assert!(matches!(
        auth_blocked,
        Err(TransportError::InvalidConfig(_))
    ));

    let http_blocked = http_connect(
        proxy_addr,
        &target,
        Some(ProxyAuth {
            username: "u",
            password: "p",
            allow_plaintext_auth: false,
        }),
        Duration::from_secs(2),
        &protector,
    )
    .await;
    assert!(matches!(
        http_blocked,
        Err(TransportError::InvalidConfig(_))
    ));

    // No-auth SOCKS5 relays cleanly.
    let mut stream = match socks5_connect(
        proxy_addr,
        &target,
        None,
        Duration::from_secs(2),
        &protector,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => panic!("socks5 connect failed: {e}"),
    };
    let _ = stream.write_all(b"ping").await;
    let mut reply = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut reply).await {
        panic!("read echo failed: {e}");
    }
    assert_eq!(&reply, b"ping");
    let _ = server.await;
}

#[test]
fn amneziawg_packet_obfuscation_roundtrip_and_junk_rejection() {
    let awg = AmneziaWgConfig {
        jc: 3,
        jmin: 32,
        jmax: 64,
        s1: 24,
        s2: 48,
        s3: 0,
        s4: 0,
        h1: 1_234_567_891,
        h1_max: None,
        h2: 2_345_678_912,
        h2_max: None,
        h3: 3_456_789_123,
        h3_max: None,
        h4: 4_000_000_007,
        h4_max: None,
        i1: None,
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    };

    // Type 1: Handshake Initiation (148 -> 148 + S1)
    let mut init = vec![0u8; 148];
    init[0..4].copy_from_slice(&1u32.to_le_bytes());
    init[4..12].copy_from_slice(b"INITPAYL");
    let wire_init = obfuscate_wg_packet(&init, &awg);
    assert_eq!(wire_init.len(), 148 + 24);
    assert_eq!(&wire_init[24..28], &awg.h1.to_le_bytes());
    assert_eq!(deobfuscate_wg_packet(&wire_init, &awg), Some(init.clone()));

    // Type 2: Handshake Response (92 -> 92 + S2)
    let mut resp = vec![0u8; 92];
    resp[0..4].copy_from_slice(&2u32.to_le_bytes());
    resp[4..12].copy_from_slice(b"RESPPAYL");
    let wire_resp = obfuscate_wg_packet(&resp, &awg);
    assert_eq!(wire_resp.len(), 92 + 48);
    assert_eq!(&wire_resp[48..52], &awg.h2.to_le_bytes());
    assert_eq!(deobfuscate_wg_packet(&wire_resp, &awg), Some(resp));

    // Type 3: Cookie Reply (64 -> 64)
    let mut cookie = vec![0u8; 64];
    cookie[0..4].copy_from_slice(&3u32.to_le_bytes());
    cookie[4..10].copy_from_slice(b"COOKIE");
    let wire_cookie = obfuscate_wg_packet(&cookie, &awg);
    assert_eq!(wire_cookie.len(), 64);
    assert_eq!(&wire_cookie[0..4], &awg.h3.to_le_bytes());
    assert_eq!(deobfuscate_wg_packet(&wire_cookie, &awg), Some(cookie));

    // Type 4: Transport Data (>= 32 -> same length)
    let mut data = vec![0u8; 48];
    data[0..4].copy_from_slice(&4u32.to_le_bytes());
    data[16..24].copy_from_slice(b"DATAPAYL");
    let wire_data = obfuscate_wg_packet(&data, &awg);
    assert_eq!(wire_data.len(), 48);
    assert_eq!(&wire_data[0..4], &awg.h4.to_le_bytes());
    assert_eq!(deobfuscate_wg_packet(&wire_data, &awg), Some(data.clone()));

    // Outbound sequence: Init -> Jc junk + 1 init; Data -> only 1 packet
    let init_seq = build_outbound_wire_packets(&init, &awg);
    assert_eq!(init_seq.len(), 4);
    for junk in &init_seq[..3] {
        assert!((32..=64).contains(&junk.len()));
        assert!(deobfuscate_wg_packet(junk, &awg).is_none());
    }
    assert_eq!(init_seq[3].len(), 148 + 24);

    let data_seq = build_outbound_wire_packets(&data, &awg);
    assert_eq!(data_seq.len(), 1);
    assert_eq!(&data_seq[0][0..4], &awg.h4.to_le_bytes());
}
