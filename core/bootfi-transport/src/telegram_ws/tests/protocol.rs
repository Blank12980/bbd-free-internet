use super::super::ws_probe::ws_desync_candidates;
use crate::local_compat::DesyncStrategy;
use crate::tls::TlsClientProfile;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::super::crypto_dc::*;
use super::super::gateway_cache::*;
use super::super::mtproto::*;
use super::super::stream::*;
use super::super::ws_protocol::*;

#[test]
fn gateway_ip_selection_prioritizes_overrides_and_dc_relays() {
    let dc2_orig = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50));
    let dc4_orig = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91));
    let dc5_orig = IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100));
    let gw = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
    let gw2 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99));
    let gw3 = IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205));
    let gw4 = IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130));

    let dc2_list = candidate_gateway_ips(2, dc2_orig);
    assert_eq!(dc2_list[0], gw);
    assert_eq!(dc2_list[1], gw2);
    assert!(dc2_list.contains(&gw3));
    assert!(dc2_list.contains(&gw4));
    assert_eq!(dc2_list.last(), Some(&dc2_orig));

    let dc4_list = candidate_gateway_ips(4, dc4_orig);
    assert_eq!(dc4_list[0], gw);
    assert!(dc4_list.contains(&dc4_orig));

    let dc5_list = candidate_gateway_ips(5, dc5_orig);
    assert_eq!(dc5_list[0], IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)));
    assert!(!dc5_list.contains(&gw));
    assert!(dc5_list.contains(&gw4));
    assert!(dc5_list.contains(&IpAddr::V4(Ipv4Addr::new(149, 154, 171, 5))));
    assert!(dc5_list.contains(&dc5_orig));

    let dc1_list = candidate_gateway_ips(1, IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)));
    assert!(!dc1_list.contains(&gw));
    assert!(dc1_list.contains(&IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100))));

    let gw_dedup = candidate_gateway_ips(2, gw);
    assert_eq!(gw_dedup[0], gw);
    assert_eq!(gw_dedup.iter().filter(|&&ip| ip == gw).count(), 1);

    let custom = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 222));
    let overrides = BTreeMap::from([(2u8, custom.to_string())]);
    let overridden = candidate_gateway_ips_with_overrides(2, dc2_orig, &overrides);
    assert_eq!(overridden[0], custom);
    assert_eq!(overridden[1], gw);
    assert!(overridden.contains(&dc2_orig));

    let domains = TelegramWsStream::candidate_domains(2, false);
    assert!(domains.contains(&"kws2.web.telegram.org".to_string()));
    assert!(domains.contains(&"zws2.web.telegram.org".to_string()));
    assert!(domains.contains(&"venus.web.telegram.org".to_string()));
}

#[test]
fn ipv6_and_nat64_telegram_dc_detection_and_mapping() {
    let dc1_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
    ));
    let dc2_v6_media = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000e,
    ));
    let dc3_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
    ));
    let dc4_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
    ));
    let dc5_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
    ));
    let nat64_dc2 = IpAddr::V6(Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        (149 << 8) | 154,
        (167 << 8) | 50,
    ));
    let non_tg = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

    for ip in [dc1_v6, dc2_v6_media, dc3_v6, dc4_v6, dc5_v6, nat64_dc2] {
        assert!(is_telegram_dc_ip(ip));
    }
    assert!(!is_telegram_dc_ip(non_tg));
    assert_eq!(telegram_ip_to_dc(dc1_v6), Some((1, false)));
    assert_eq!(telegram_ip_to_dc(dc2_v6_media), Some((2, true)));
    assert_eq!(telegram_ip_to_dc(dc3_v6), Some((3, false)));
    assert_eq!(telegram_ip_to_dc(dc4_v6), Some((4, false)));
    assert_eq!(telegram_ip_to_dc(dc5_v6), Some((5, false)));
    assert_eq!(telegram_ip_to_dc(nat64_dc2), Some((2, false)));
    assert_eq!(telegram_ip_to_dc(non_tg), None);
}

#[test]
fn candidate_gateway_ips_includes_v6_only_for_ipv6_dst() {
    let dc2_v4 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50));
    let v4_list = candidate_gateway_ips(2, dc2_v4);
    assert!(v4_list.iter().all(|ip| ip.is_ipv4()));

    let dc2_v6 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
    ));
    let v6_list = candidate_gateway_ips(2, dc2_v6);
    assert!(v6_list[0].is_ipv4());
    assert!(v6_list.contains(&dc2_v6));
}

#[test]
fn ws_desync_candidates_prioritizes_cached_and_telegram_override() {
    let mut compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Split,
        ..LocalCompatProfile::default()
    };
    compat
        .sni_strategy_map
        .insert("telegram".to_string(), TcpDesyncMode::Oob);

    assert_eq!(ws_desync_candidates(&compat, None, false), vec![None]);

    let list = ws_desync_candidates(&compat, Some(Some(DesyncStrategy::MssSplitSni)), true);
    assert_eq!(list[0], Some(DesyncStrategy::MssSplitSni));
    assert_eq!(list[1], Some(DesyncStrategy::RawOobSni));
    assert_eq!(list[2], None);
    assert!(list.contains(&Some(DesyncStrategy::MultiSplitSniTlsRec)));
    // Deduplicated
    let unique_count = list.len();
    for i in 0..unique_count {
        for j in (i + 1)..unique_count {
            assert_ne!(list[i], list[j]);
        }
    }
}

#[test]
fn ws_fail_cache_winner_roundtrip_and_clear() {
    let cache = TelegramWsFailCache::default();
    let gw = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
    let direct_win = WsRouteWinner::Direct {
        gw_ip: gw,
        strategy: Some(DesyncStrategy::RawOobSni),
    };
    assert_eq!(cache.preferred_winner(7, 2, false), None);
    cache.record_winner(7, 2, false, direct_win.clone());
    assert_eq!(cache.preferred_winner(7, 2, false), Some(direct_win));
    assert_eq!(cache.preferred_winner(7, 2, true), None);
    cache.clear_winner(7, 2, false);
    assert_eq!(cache.preferred_winner(7, 2, false), None);

    let cf_win = WsRouteWinner::CfProxy {
        domain: "pclead.co.uk".to_string(),
        edge_ip: IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232)),
        port: 80,
        use_tls: false,
        strategy: None,
    };
    cache.record_winner(7, 4, false, cf_win.clone());
    assert_eq!(cache.preferred_winner(7, 4, false), Some(cf_win));

    assert!(!cache.is_direct_blocked(7));
    cache.mark_direct_blocked(7, Duration::from_secs(60));
    assert!(cache.is_direct_blocked(7));

    cache.clear();
    assert_eq!(cache.preferred_winner(7, 4, false), None);
    assert!(!cache.is_direct_blocked(7));
}

#[test]
fn fail_cache_tolerates_single_glitch_and_clears_on_success() {
    let cache = TelegramWsFailCache::default();
    assert!(!cache.is_cooling_down(1, 2, false));
    cache.record_failure(1, 2, false);
    assert!(!cache.is_cooling_down(1, 2, false));
    cache.record_failure(1, 2, false);
    assert!(cache.is_cooling_down(1, 2, false));
    cache.record_success(1, 2, false);
    assert!(!cache.is_cooling_down(1, 2, false));
}

#[test]
fn mtproto_init_preserves_pipelined_trailing_frame_for_splitter() -> Result<(), &'static str> {
    let key = [0x11u8; 32];
    let iv = [0x22u8; 16];
    let mut init = [0u8; 64];
    init[8..40].copy_from_slice(&key);
    init[40..56].copy_from_slice(&iv);
    let mut cipher = Aes256Ctr::new(&key, &iv);
    let ks = cipher.keystream_bytes(64);
    // Plaintext tag 0xefefefef + dc 0 (unset -> patch from dst_ip)
    let mut plain_tail = [0u8; 8];
    plain_tail[0..4].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
    for i in 0..8 {
        init[56 + i] = plain_tail[i] ^ ks[56 + i];
    }
    // Pipelined first abridged frame [0x01, a, b, c, d] immediately following 64B init.
    let mut first_msg = vec![0x01u8, 10, 20, 30, 40];
    cipher.apply_keystream(&mut first_msg);

    let mut combined = init.to_vec();
    combined.extend_from_slice(&first_msg);

    let mut info =
        parse_and_patch_mtproto_init(&combined, IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)))
            .ok_or("expected valid mtproto init")?;
    assert_eq!(info.dc_id, 2);
    assert_eq!(info.patched_init.len(), combined.len());
    let mut sp = info.splitter.take().ok_or("expected abridged splitter")?;
    let frames = sp.split_chunk(&info.patched_init[64..]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), 5);
    Ok(())
}

#[test]
fn relay_url_parser_and_path_builder_handle_variants() {
    let ep1 = parse_telegram_ws_relay_url("https://tg.example.workers.dev/")
        .unwrap_or_else(|| panic!("expected valid https relay"));
    assert_eq!(
        ep1,
        TelegramWsRelayEndpoint {
            use_tls: true,
            host: "tg.example.workers.dev".to_string(),
            port: 443,
            base_path: "/apiws".to_string(),
        }
    );
    let ep2 = parse_telegram_ws_relay_url("ws://127.0.0.1:8080/custom")
        .unwrap_or_else(|| panic!("expected valid ws relay"));
    assert_eq!(
        ep2,
        TelegramWsRelayEndpoint {
            use_tls: false,
            host: "127.0.0.1".to_string(),
            port: 8080,
            base_path: "/custom".to_string(),
        }
    );
    assert!(parse_telegram_ws_relay_url("ftp://bad.host").is_none());
    assert!(parse_telegram_ws_relay_url("  ").is_none());
    assert_eq!(
        build_ws_relay_request_path("/apiws", "kws2.web.telegram.org"),
        "/apiws?dst=kws2.web.telegram.org"
    );
    assert_eq!(
        build_ws_relay_request_path("/apiws?v=2", "kws4.web.telegram.org"),
        "/apiws?v=2&dst=kws4.web.telegram.org"
    );
    let ep3 = parse_telegram_ws_relay_url("wss://w.example/apiws/abc123def456")
        .unwrap_or_else(|| panic!("expected valid secret-path wss relay"));
    assert_eq!(ep3.base_path, "/apiws/abc123def456");
    assert_eq!(
        build_ws_relay_request_path(&ep3.base_path, "kws2.web.telegram.org"),
        "/apiws/abc123def456?dst=kws2.web.telegram.org"
    );
}

pub(super) fn extract_ws_key_from_request(req: &str) -> String {
    req.lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn plain_ws_relay_upgrade_and_binary_frame_work_over_loopback() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = vec![0u8; 1024];
        let n = sock.read(&mut buf).await?;
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req.starts_with("GET /apiws?dst=kws2.web.telegram.org HTTP/1.1"));
        assert!(req
            .to_ascii_lowercase()
            .contains("x-target-host: kws2.web.telegram.org"));
        let key = extract_ws_key_from_request(&req);
        let accept = compute_ws_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await?;
        // Unmasked server-to-client binary WebSocket frame [0x82, 0x04, 'p', 'o', 'n', 'g']
        sock.write_all(&[0x82, 0x04, b'p', b'o', b'n', b'g'])
            .await?;
        sock.flush().await?;
        Ok::<(), io::Error>(())
    });

    let relay = TelegramWsRelayEndpoint {
        use_tls: false,
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        base_path: "/apiws".to_string(),
    };
    let compat = LocalCompatProfile::default();
    let (mut ws, gw_ip, _) = TelegramWsStream::connect_relay_endpoint(
        crate::telegram_ws::stream_connect::TelegramRelayEndpointReq {
            relay: &relay,
            target_domain: "kws2.web.telegram.org",
            compat: &compat,
            tls_profile: &TlsClientProfile::default(),
            timeout: Duration::from_millis(1500),
            use_desync: false,
            preferred: None,
        },
        &crate::socket::NoopProtector,
    )
    .await
    .map_err(|e| io::Error::other(e.to_string()))?;

    assert_eq!(gw_ip, addr.ip());
    ws.send_binary(b"ping").await?;
    let reply = ws.recv_binary().await?;
    assert_eq!(reply.as_deref(), Some(&b"pong"[..]));
    srv.await.map_err(io::Error::other)??;
    Ok(())
}

#[tokio::test]
async fn forged_101_without_valid_sec_websocket_accept_is_rejected() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = vec![0u8; 1024];
        let _ = sock.read(&mut buf).await?;
        sock.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Accept: INVALID_FORGED_ACCEPT\r\n\r\n",
        )
        .await?;
        sock.flush().await?;
        Ok::<(), io::Error>(())
    });

    let mut tcp = TcpStream::connect(addr).await?;
    let res = probe_telegram_ws_upgrade_minimal(
        &mut tcp,
        "kws2.pclead.co.uk",
        "/apiws",
        Duration::from_millis(1000),
    )
    .await;
    match res {
        Err(err) => assert!(err.to_string().contains("Sec-WebSocket-Accept")),
        Ok(()) => return Err(io::Error::other("forged Sec-WebSocket-Accept must fail")),
    }
    srv.await.map_err(io::Error::other)??;
    Ok(())
}
