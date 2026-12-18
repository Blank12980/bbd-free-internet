use base64::Engine as _;
use bootfi_model::{
    AmneziaWgConfig, LocalCompatProfile, SecretBundle, TcpDesyncMode, WireGuardConfig,
};
use bootfi_transport::{
    build_dns_error_response, build_dns_query, build_outbound_wire_packets,
    build_quic_v2_upgrade_decoy, classify_sni_category, decode_http_chunked_body,
    deobfuscate_wg_packet, extract_dns_answers, find_tls_sni_bounds, has_dns_rebinding_answer,
    http_connect, is_quic_443_datagram, is_telegram_dc_ip, is_voice_discovery_udp,
    obfuscate_wg_packet, parse_and_patch_mtproto_init, parse_dns_question, send_udp_with_compat,
    socks5_connect, socks5_udp_associate, split_http_host_request, split_tls_client_hello_record,
    tls_client_hello_expected_len, write_tcp_initial_with_strategy, Aes256Ctr,
    DesyncFirstWriteStream, DesyncStrategy, DesyncStrategyCache, DnsCacheKey, IsolatedDnsCache,
    NoopProtector, ProxyAuth, ProxyTarget, TransportError, WireGuardTunnel, AUTO_CHAIN,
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

#[tokio::test]
async fn amneziawg_two_peers_obfuscated_handshake_wire_signature_and_mismatch_rejection() {
    let priv_a = StaticSecret::from([15u8; 32]);
    let pub_a = PublicKey::from(&priv_a);
    let priv_b = StaticSecret::from([25u8; 32]);
    let pub_b = PublicKey::from(&priv_b);
    let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);

    let awg = AmneziaWgConfig {
        jc: 3,
        jmin: 32,
        jmax: 80,
        s1: 24,
        s2: 48,
        s3: 0,
        s4: 0,
        h1: 100_001,
        h1_max: None,
        h2: 200_002,
        h2_max: None,
        h3: 300_003,
        h3_max: None,
        h4: 3_900_000_004,
        h4_max: None,
        i1: None,
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    };

    // Part 1: Capture raw wire datagrams emitted by AWG client against a passive observer socket.
    let probe_sock = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("probe bind failed: {e}"),
    };
    let probe_addr = match probe_sock.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("probe addr failed: {e}"),
    };
    let mut sec_probe = SecretBundle::default();
    sec_probe.insert("k_a", b64(&priv_a.to_bytes()));
    let cfg_probe = WireGuardConfig {
        endpoint_host: "127.0.0.1".to_string(),
        endpoint_port: probe_addr.port(),
        local_ipv4: Some("10.0.0.2/32".to_string()),
        local_ipv6: None,
        peer_public_key_b64: b64(pub_b.as_bytes()),
        private_key_ref: "k_a".to_string(),
        preshared_key_ref: None,
        allowed_ips: vec!["0.0.0.0/0".to_string()],
        keepalive_secs: None,
        mtu: 1280,
        obfuscation: Some(awg.clone()),
    };
    let protector = NoopProtector;
    let probe_client = match WireGuardTunnel::new(&cfg_probe, &sec_probe, probe_addr, &protector) {
        Ok(t) => t,
        Err(e) => panic!("probe client init failed: {e}"),
    };
    if let Err(e) = probe_client.send_handshake_initiation().await {
        panic!("probe init failed: {e}");
    }
    let mut captured = Vec::new();
    let mut buf = [0u8; 2048];
    for _ in 0..4 {
        let res =
            tokio::time::timeout(Duration::from_secs(2), probe_sock.recv_from(&mut buf)).await;
        match res {
            Ok(Ok((n, _))) => captured.push(buf[..n].to_vec()),
            Ok(Err(e)) => panic!("probe recv failed: {e}"),
            Err(_) => panic!("timed out waiting for AWG datagram"),
        }
    }
    assert_eq!(captured.len(), 4);
    for junk in &captured[..3] {
        assert!((32..=80).contains(&junk.len()));
    }
    let wire_init = &captured[3];
    assert_eq!(wire_init.len(), 148 + 24);
    assert_eq!(&wire_init[24..28], &awg.h1.to_le_bytes());
    assert_ne!(&wire_init[0..4], &[1, 0, 0, 0]);

    // Part 2: Plain (unobfuscated) peer must reject the obfuscated initiation and stay unestablished.
    let mut sec_b = SecretBundle::default();
    sec_b.insert("k_b", b64(&priv_b.to_bytes()));
    let cfg_plain_b = WireGuardConfig {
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
    let plain_b = match WireGuardTunnel::new(
        &cfg_plain_b,
        &sec_b,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        &protector,
    ) {
        Ok(t) => t,
        Err(e) => panic!("plain B init failed: {e}"),
    };
    let plain_b_addr = match plain_b.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("plain B addr failed: {e}"),
    };
    probe_client.set_peer_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        plain_b_addr.port(),
    ));
    let _ = probe_client.send_handshake_initiation().await;
    let _ = plain_b
        .recv_and_decapsulate(Duration::from_millis(120))
        .await;
    assert!(!plain_b.is_handshake_established());

    // Part 3: Full AWG <-> AWG handshake + IPv4 packet delivery across both peers.
    let mut cfg_awg_b = cfg_plain_b;
    cfg_awg_b.obfuscation = Some(awg.clone());
    let peer_b = match WireGuardTunnel::new(
        &cfg_awg_b,
        &sec_b,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        &protector,
    ) {
        Ok(t) => t,
        Err(e) => panic!("AWG B init failed: {e}"),
    };
    let addr_b_raw = match peer_b.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("AWG B addr failed: {e}"),
    };
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr_b_raw.port());

    let cfg_awg_a = WireGuardConfig {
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
        obfuscation: Some(awg),
    };
    let peer_a = match WireGuardTunnel::new(&cfg_awg_a, &sec_probe, addr_b, &protector) {
        Ok(t) => t,
        Err(e) => panic!("AWG A init failed: {e}"),
    };
    let addr_a_raw = match peer_a.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("AWG A addr failed: {e}"),
    };
    peer_b.set_peer_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        addr_a_raw.port(),
    ));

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
    ip_pkt[28..33].copy_from_slice(b"awgok");
    let csum = ipv4_checksum(&ip_pkt[0..20]);
    ip_pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    if let Err(e) = peer_a.send_ip_packet(&ip_pkt).await {
        panic!("AWG A send failed: {e}");
    }
    let _ = peer_b.recv_and_decapsulate(Duration::from_secs(2)).await;
    let _ = peer_a.recv_and_decapsulate(Duration::from_secs(2)).await;
    let mut got_opt = None;
    for _ in 0..4 {
        match peer_b.recv_and_decapsulate(Duration::from_secs(2)).await {
            Ok(Some(pkt)) => {
                got_opt = Some(pkt);
                break;
            }
            Ok(None) => continue,
            Err(e) => panic!("AWG B recv error: {e}"),
        }
    }
    assert_eq!(got_opt, Some(ip_pkt));
    assert!(peer_a.is_handshake_established());
    assert!(peer_b.is_handshake_established());
}

fn build_synthetic_pq_client_hello(sni: &str, total_len: usize) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_ext_payload_len = 2 + 1 + 2 + sni_bytes.len();
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    exts.extend_from_slice(&((1 + 2 + sni_bytes.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    let base_hs_prefix_len = 4 + 2 + 32 + 1 + 4 + 2 + 2;
    let record_body_target = total_len.saturating_sub(5);
    let fixed_len = base_hs_prefix_len + exts.len() + 4;
    let pad_len = record_body_target.saturating_sub(fixed_len);
    exts.extend_from_slice(&0x0015u16.to_be_bytes());
    exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
    exts.resize(exts.len() + pad_len, 0xaa);

    let mut hs = Vec::with_capacity(record_body_target);
    hs.push(0x01); // ClientHello
    let hs_body_len = (2 + 32 + 1 + 4 + 2 + 2 + exts.len()) as u32;
    hs.extend_from_slice(&hs_body_len.to_be_bytes()[1..4]);
    hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hs.extend_from_slice(&[0x11u8; 32]); // random
    hs.push(0); // session_id_len
    hs.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
    hs.extend_from_slice(&[0x13, 0x01]);
    hs.push(1); // compression_methods_len
    hs.push(0);
    hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs.extend_from_slice(&exts);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn local_compat_pq_tls_http_host_and_voice_udp_helpers() {
    let sni = "rr1---sn-example.googlevideo.com";
    let pq_ch = build_synthetic_pq_client_hello(sni, 1800);
    assert_eq!(pq_ch.len(), 1800);
    // Multi-segment first chunk (1360 B) still reports full expected length 1800 B.
    assert_eq!(tls_client_hello_expected_len(&pq_ch[..1360]), Some(1800));

    let (r1, r2) = match split_tls_client_hello_record(&pq_ch, 2) {
        Some(parts) => parts,
        None => panic!("expected PQ ClientHello split"),
    };
    assert!(r1.len() < 120);
    let mut combined = Vec::new();
    combined.extend_from_slice(&r1[5..]);
    combined.extend_from_slice(&r2[5..]);
    assert_eq!(combined, &pq_ch[5..]);

    let req = b"GET /videoplayback HTTP/1.1\r\nHost: youtube.com\r\nConnection: close\r\n\r\n";
    let (h1, h2) = match split_http_host_request(req, true) {
        Some(parts) => parts,
        None => panic!("expected HTTP Host split"),
    };
    let mut rejoined = Vec::new();
    rejoined.extend_from_slice(&h1);
    rejoined.extend_from_slice(&h2);
    assert!(rejoined.windows(5).any(|w| w == b"hOsT:"));
    assert!(h1.ends_with(b"hOsT: youtu") || h2.starts_with(b"be.com") || h1.len() < req.len());

    let mut quic_v1 = vec![0xc0, 0x00, 0x00, 0x00, 0x01];
    quic_v1.resize(1200, 0);
    assert!(is_quic_443_datagram(443, &quic_v1));
    assert!(!is_quic_443_datagram(53, &quic_v1));

    let mut stun = vec![0u8; 20];
    stun[0] = 0x00;
    stun[1] = 0x01;
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    assert!(is_voice_discovery_udp(&stun));

    let mut discord_disc = vec![0u8; 74];
    discord_disc[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
    assert!(is_voice_discovery_udp(&discord_disc));

    let rtp = vec![0x80u8, 0x6f, 0x01, 0x02, 0, 0, 0, 1, 0, 0, 0, 2, 0xaa, 0xbb];
    assert!(!is_voice_discovery_udp(&rtp));
}

#[test]
fn aes256_ctr_matches_nist_fips_197_appendix_c3_and_mtproto_splitter_works() {
    // NIST FIPS-197 Appendix C.3:
    // key = 000102..1f, block = 001122..ff -> cipher = 8ea2b7ca516745bfeafc49904b496089
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let block: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
    let expected: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60,
        0x89,
    ];
    let mut ctr = Aes256Ctr::new(&key, &block);
    let ks = ctr.keystream_bytes(16);
    assert_eq!(ks.as_slice(), expected.as_slice());

    // Telegram DC IPs & MTProto obfuscated2 init patching + abridged batch split.
    let dc2_ip = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51));
    assert!(is_telegram_dc_ip(dc2_ip));
    assert!(!is_telegram_dc_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    let mut plain_init = [0u8; 64];
    for (idx, b) in plain_init.iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(7).wrapping_add(3);
    }
    // protocol tag = abridged (0xefefefef), unpatched random dc bytes (0x00, 0x00)
    plain_init[56..60].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
    plain_init[60] = 0x77;
    plain_init[61] = 0x77;

    let mut key2 = [0u8; 32];
    let mut iv2 = [0u8; 16];
    key2.copy_from_slice(&plain_init[8..40]);
    iv2.copy_from_slice(&plain_init[40..56]);
    let mut enc_cipher = Aes256Ctr::new(&key2, &iv2);
    let ks64 = enc_cipher.keystream_bytes(64);
    let mut wire_init = plain_init;
    for i in 56..64 {
        wire_init[i] ^= ks64[i];
    }

    let info = match parse_and_patch_mtproto_init(&wire_init, dc2_ip) {
        Some(i) => i,
        None => panic!("expected MTProto init match"),
    };
    assert_eq!(info.dc_id, 2);
    assert!(!info.is_media);
    assert!(info.is_abridged);

    // Re-decrypt patched init -> DC must now be 2 (0x02, 0x00) while tag stays 0xefefefef.
    let mut ver_cipher = Aes256Ctr::new(&key2, &iv2);
    let ks_ver = ver_cipher.keystream_bytes(64);
    assert_eq!(info.patched_init[60] ^ ks_ver[60], 2);
    assert_eq!(info.patched_init[61] ^ ks_ver[61], 0);

    // Batched two abridged frames: [0x01, a, b, c, d] + [0x02, 8 bytes]
    let mut msg_batch = vec![0x01u8, 1, 2, 3, 4, 0x02, 5, 6, 7, 8, 9, 10, 11, 12];
    enc_cipher.apply_keystream(&mut msg_batch);
    let mut splitter = match info.splitter {
        Some(s) => s,
        None => panic!("expected abridged splitter"),
    };
    let parts = splitter.split_chunk(&msg_batch);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].len(), 5);
    assert_eq!(parts[1].len(), 9);
}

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

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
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
