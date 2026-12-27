use super::*;
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, SecretBundle, WireGuardConfig};
use bootfi_transport::{
    is_quic_443_datagram, is_telegram_dc_ip, is_voice_discovery_udp, parse_and_patch_mtproto_init,
    split_http_host_request, split_tls_client_hello_record, tls_client_hello_expected_len,
    Aes256Ctr, NoopProtector, WireGuardTunnel,
};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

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
