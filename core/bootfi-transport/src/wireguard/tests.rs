use crate::error::TransportError;
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, SecretBundle, WireGuardConfig};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::awg_obfs::*;
use super::tunnel::*;

#[test]
fn awg_2_3_ranges_s3_s4_and_cps_roundtrip() {
    let awg = AmneziaWgConfig {
        jc: 2,
        jmin: 20,
        jmax: 40,
        s1: 12,
        s2: 18,
        s3: 9,
        s4: 7,
        h1: 1000,
        h1_max: Some(1010),
        h2: 2000,
        h2_max: Some(2010),
        h3: 3000,
        h3_max: Some(3010),
        h4: 4000,
        h4_max: Some(4010),
        i1: Some("<b 0xc000000001><rc 4><t><rd 3><r 8>".to_string()),
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    };
    assert!(validate_awg_params(&awg).is_ok());

    // Init packet emits CPS I1 + Jc junk + obfuscated Init.
    let mut init = vec![0u8; WG_INIT_LEN];
    init[0..4].copy_from_slice(&WG_TYPE_INIT.to_le_bytes());
    let wire = build_outbound_wire_packets(&init, &awg);
    assert_eq!(wire.len(), 1 + 2 + 1);
    assert_eq!(&wire[0][..5], &[0xc0, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(wire[0].len(), 5 + 4 + 4 + 3 + 8);
    assert_eq!(deobfuscate_wg_packet(&wire[3], &awg), Some(init));

    // Cookie (S3) and Data (S4) roundtrip cleanly within H3/H4 ranges.
    let mut cookie = vec![0x33u8; WG_COOKIE_LEN];
    cookie[0..4].copy_from_slice(&WG_TYPE_COOKIE.to_le_bytes());
    let obf_cookie = obfuscate_wg_packet(&cookie, &awg);
    assert_eq!(obf_cookie.len(), WG_COOKIE_LEN + 9);
    assert_eq!(deobfuscate_wg_packet(&obf_cookie, &awg), Some(cookie));

    let mut data = vec![0x44u8; WG_DATA_MIN_LEN + 16];
    data[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
    let obf_data = obfuscate_wg_packet(&data, &awg);
    assert_eq!(obf_data.len(), data.len() + 7);
    assert_eq!(deobfuscate_wg_packet(&obf_data, &awg), Some(data));
}

#[test]
fn awg_validation_cps_errors_and_key_decoding() {
    assert_eq!(build_awg_cps_packet("   ").ok(), Some(Vec::new()));
    assert!(build_awg_cps_packet("<c>").is_ok_and(|b| b.len() == 4));
    assert!(build_awg_cps_packet("not-a-tag").is_err());
    assert!(build_awg_cps_packet("<unclosed").is_err());
    assert!(build_awg_cps_packet("<unknown>").is_err());
    assert!(build_awg_cps_packet("<b 0xzz>").is_err());
    assert!(build_awg_cps_packet("<b 0x1>").is_err());
    assert!(build_awg_cps_packet("<r 0>").is_err());
    assert!(build_awg_cps_packet("<rc 1500>").is_err());
    assert!(build_awg_cps_packet("<rd abc>").is_err());

    let base = AmneziaWgConfig {
        jc: 1,
        jmin: 10,
        jmax: 20,
        s1: 4,
        s2: 8,
        s3: 12,
        s4: 16,
        h1: 100,
        h1_max: None,
        h2: 200,
        h2_max: None,
        h3: 300,
        h3_max: None,
        h4: 400,
        h4_max: None,
        i1: None,
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    };
    assert!(validate_awg_params(&base).is_ok());

    let mut bad_jc = base.clone();
    bad_jc.jc = 129;
    assert!(validate_awg_params(&bad_jc).is_err());
    let mut bad_j = base.clone();
    bad_j.jmin = 30;
    assert!(validate_awg_params(&bad_j).is_err());
    let mut bad_s2 = base.clone();
    bad_s2.s2 = bad_s2.s1 + 56;
    assert!(validate_awg_params(&bad_s2).is_err());
    let mut bad_s3 = base.clone();
    bad_s3.s3 = bad_s3.s1 + 84;
    assert!(validate_awg_params(&bad_s3).is_err());
    let mut bad_s3b = base.clone();
    bad_s3b.s3 = bad_s3b.s2 + 28;
    assert!(validate_awg_params(&bad_s3b).is_err());
    let mut bad_h = base.clone();
    bad_h.h2 = 100;
    assert!(validate_awg_params(&bad_h).is_err());
    let mut bad_h_zero = base.clone();
    bad_h_zero.h1 = 0;
    assert!(validate_awg_params(&bad_h_zero).is_err());

    // Hint-aware deobfuscation prefers Data when established.
    let mut data_same_len_as_cookie = vec![0x77u8; WG_COOKIE_LEN];
    data_same_len_as_cookie[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
    let obf = obfuscate_wg_packet(&data_same_len_as_cookie, &base);
    let got = deobfuscate_wg_packet_with_hint(&obf, &base, true);
    assert_eq!(got, Some(data_same_len_as_cookie));
    assert_eq!(deobfuscate_wg_packet(&[1, 2, 3], &base), None);
    assert_eq!(obfuscate_wg_packet(&[1, 2], &base), vec![1, 2]);
    let mut unknown = vec![0u8; 8];
    unknown[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(obfuscate_wg_packet(&unknown, &base), unknown);

    // Resp packet obfuscate/deobfuscate roundtrip.
    let mut resp = vec![0x22u8; WG_RESP_LEN];
    resp[0..4].copy_from_slice(&WG_TYPE_RESP.to_le_bytes());
    let obf_resp = obfuscate_wg_packet(&resp, &base);
    assert_eq!(deobfuscate_wg_packet(&obf_resp, &base), Some(resp));

    // Base64 key decoding validation.
    let valid_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    assert_eq!(decode_key_32(&valid_b64, "k").ok(), Some([0x11u8; 32]));
    assert!(decode_key_32("!!!not-base64!!!", "k").is_err());
    let short_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    assert!(decode_key_32(&short_b64, "k").is_err());
}

#[tokio::test]
async fn wireguard_loopback_handshake_timers_and_ip_encap_decap() {
    let a_sk = [0x11u8; 32];
    let b_sk = [0x22u8; 32];
    let a_pk = PublicKey::from(&StaticSecret::from(a_sk)).to_bytes();
    let b_pk = PublicKey::from(&StaticSecret::from(b_sk)).to_bytes();
    let psk = [0x33u8; 32];
    let enc = |b: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(b);

    let mut secrets_a = SecretBundle::default();
    secrets_a.insert("priv_a".to_string(), enc(&a_sk));
    secrets_a.insert("psk".to_string(), enc(&psk));
    let mut secrets_b = SecretBundle::default();
    secrets_b.insert("priv_b".to_string(), enc(&b_sk));
    secrets_b.insert("psk".to_string(), enc(&psk));

    let placeholder: SocketAddr = "127.0.0.1:9".parse().unwrap_or_else(|e| panic!("{e}"));
    let cfg_a = WireGuardConfig {
        endpoint_host: "127.0.0.1".to_string(),
        endpoint_port: 9,
        peer_public_key_b64: enc(&b_pk),
        private_key_ref: "priv_a".to_string(),
        preshared_key_ref: Some("psk".to_string()),
        local_ipv4: Some("10.0.0.2/32".to_string()),
        local_ipv6: None,
        allowed_ips: vec!["0.0.0.0/0".to_string()],
        mtu: 1280,
        keepalive_secs: Some(25),
        obfuscation: None,
    };
    let cfg_b = WireGuardConfig {
        endpoint_host: "127.0.0.1".to_string(),
        endpoint_port: 9,
        peer_public_key_b64: enc(&a_pk),
        private_key_ref: "priv_b".to_string(),
        preshared_key_ref: Some("psk".to_string()),
        local_ipv4: Some("10.0.0.1/32".to_string()),
        local_ipv6: None,
        allowed_ips: vec!["0.0.0.0/0".to_string()],
        mtu: 1280,
        keepalive_secs: Some(25),
        obfuscation: None,
    };
    let Ok(tun_a) = WireGuardTunnel::new(
        &cfg_a,
        &secrets_a,
        placeholder,
        &crate::socket::NoopProtector,
    ) else {
        panic!("tun_a");
    };
    let Ok(tun_b) = WireGuardTunnel::new(
        &cfg_b,
        &secrets_b,
        placeholder,
        &crate::socket::NoopProtector,
    ) else {
        panic!("tun_b");
    };
    let (Ok(addr_a), Ok(addr_b)) = (tun_a.local_addr(), tun_b.local_addr()) else {
        panic!("local_addr");
    };
    let ep_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr_a.port());
    let ep_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr_b.port());
    tun_a.set_peer_addr(ep_b);
    tun_b.set_peer_addr(ep_a);
    assert_eq!(tun_a.mtu(), 1280);
    assert_eq!(tun_a.peer_addr(), ep_b);
    assert!(!tun_a.is_handshake_established());

    // MTU rejection check.
    assert!(matches!(
        tun_a.send_ip_packet(&vec![0u8; 1300]).await,
        Err(TransportError::MtuExceeded {
            size: 1300,
            mtu: 1280
        })
    ));

    // Drive Noise IK handshake initiation -> response -> transport data.
    if let Err(e) = tun_a.send_handshake_initiation().await {
        panic!("send_handshake_initiation failed: {e}");
    }
    assert!(tun_b
        .recv_and_decapsulate(Duration::from_secs(2))
        .await
        .is_ok());
    assert!(tun_a
        .recv_and_decapsulate(Duration::from_secs(2))
        .await
        .is_ok());
    assert!(tun_a.tick_timers().await.is_ok());
    assert!(tun_a.is_handshake_established());
    assert!(tun_b.is_handshake_established());

    // Send a minimal valid IPv4 packet (20-byte header) from A to B.
    let mut ip4 = vec![0u8; 28];
    ip4[0] = 0x45;
    ip4[2..4].copy_from_slice(&(28u16).to_be_bytes());
    ip4[9] = 17; // UDP
    ip4[12..16].copy_from_slice(&[10, 0, 0, 2]);
    ip4[16..20].copy_from_slice(&[10, 0, 0, 1]);
    assert!(tun_a.send_ip_packet(&ip4).await.is_ok());
    // The first inbound datagram on B may be A's handshake-confirming keepalive (Ok(None)).
    let mut received = None;
    for _ in 0..3 {
        match tun_b.recv_and_decapsulate(Duration::from_secs(2)).await {
            Ok(Some(pkt)) => {
                received = Some(pkt);
                break;
            }
            Ok(None) => continue,
            Err(e) => panic!("recv_and_decapsulate failed: {e}"),
        }
    }
    assert_eq!(received, Some(ip4));
}
