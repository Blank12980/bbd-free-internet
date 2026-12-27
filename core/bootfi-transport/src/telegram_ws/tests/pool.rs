use super::super::ws_probe::{probe_telegram_ws_e2e_over_stream, ws_desync_candidates};
use super::protocol::extract_ws_key_from_request;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::super::cf_pool::*;
use super::super::cf_probe::*;
use super::super::crypto_dc::*;
use super::super::mtproto::*;
use super::super::ws_protocol::*;

#[tokio::test]
async fn minimal_ws_handshake_omits_telegram_origin_and_verifies_accept() -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = vec![0u8; 1024];
        let n = sock.read(&mut buf).await?;
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req.starts_with("GET /apiws HTTP/1.1"));
        assert!(req.contains("Host: kws2.pclead.co.uk\r\n"));
        assert!(!req.to_ascii_lowercase().contains("origin:"));
        let key = extract_ws_key_from_request(&req);
        let accept = compute_ws_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await?;
        sock.flush().await?;
        Ok::<(), io::Error>(())
    });

    let mut tcp = TcpStream::connect(addr).await?;
    probe_telegram_ws_upgrade_minimal(
        &mut tcp,
        "kws2.pclead.co.uk",
        "/apiws",
        Duration::from_millis(1000),
    )
    .await
    .map_err(|e| io::Error::other(e.to_string()))?;
    srv.await.map_err(io::Error::other)??;
    Ok(())
}

#[test]
fn rfc6455_accept_vector_matches_spec() {
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let ok_head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    assert!(verify_ws_upgrade_headers(
        ok_head,
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    ));
    assert!(!verify_ws_upgrade_headers(ok_head, "wrong"));
}

#[test]
fn cf_domain_decoder_normalizer_and_host_work() {
    assert_eq!(decode_shifted_cf_domain("virkgj.com"), "pclead.co.uk");
    assert_eq!(decode_shifted_cf_domain("vmmzovy.com"), "offshor.co.uk");
    let builtins = builtin_cf_proxy_domains();
    assert_eq!(builtins.len(), 20);
    assert_eq!(builtins[0], "pclead.co.uk");

    assert_eq!(
        normalize_cf_proxy_domain("https://Example-CF.co.uk/apiws"),
        Some("example-cf.co.uk".to_string())
    );
    assert!(normalize_cf_proxy_domain("162.159.136.232").is_none());
    assert!(normalize_cf_proxy_domain("kws2.web.telegram.org").is_none());

    assert_eq!(cf_proxy_host(2, "pclead.co.uk"), "kws2.pclead.co.uk");
    assert_eq!(cf_proxy_host(203, "pclead.co.uk"), "kws2.pclead.co.uk");
}

#[test]
fn cf_proxy_pool_prioritizes_manual_and_cools_down_failures() {
    let pool = CfProxyPool::new();
    let list = pool.select_candidates(2, &["custom-cf.example.org".to_string()]);
    assert_eq!(list[0], ("custom-cf.example.org".to_string(), true));
    assert_eq!(list[1].0, "pclead.co.uk");

    assert!(!pool.is_cooling_down(2, "pclead.co.uk"));
    pool.record_failure(2, "pclead.co.uk", CfFailureKind::RateLimit429);
    assert!(pool.is_cooling_down(2, "pclead.co.uk"));

    let list2 = pool.select_candidates(2, &[]);
    assert_ne!(list2[0].0, "pclead.co.uk");

    pool.record_success(2, "pclead.co.uk", 220);
    assert!(!pool.is_cooling_down(2, "pclead.co.uk"));
}

#[test]
fn extended_telegram_dc_ips_and_dc203_patching_work() -> Result<(), &'static str> {
    for (ip_str, exp_dc) in [
        ("149.154.175.55", 1u8),
        ("149.154.167.35", 2u8),
        ("149.154.167.36", 2u8),
        ("91.105.192.100", 2u8),
        ("91.108.56.198", 5u8),
        ("2a0a:f280:203:a:5000::100", 2u8),
    ] {
        let ip: IpAddr = ip_str.parse().map_err(|_| "invalid test IP literal")?;
        assert!(is_telegram_dc_ip(ip), "expected DC IP for {ip_str}");
        assert_eq!(telegram_ip_to_dc(ip), Some((exp_dc, false)));
    }

    // DC203 obfuscated2 init must patch DC bytes [60..62] to DC2 for WS compatibility.
    let key = [0x33u8; 32];
    let iv = [0x44u8; 16];
    let mut init = [0u8; 64];
    init[8..40].copy_from_slice(&key);
    init[40..56].copy_from_slice(&iv);
    let mut cipher = Aes256Ctr::new(&key, &iv);
    let ks = cipher.keystream_bytes(64);
    let mut plain_tail = [0u8; 8];
    plain_tail[0..4].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
    plain_tail[4..6].copy_from_slice(&203i16.to_le_bytes());
    for i in 0..8 {
        init[56 + i] = plain_tail[i] ^ ks[56 + i];
    }
    let info = parse_and_patch_mtproto_init(&init, IpAddr::V4(Ipv4Addr::new(91, 105, 192, 100)))
        .ok_or("DC203 init should parse")?;
    assert_eq!(info.dc_id, 2);
    let patched_dc = i16::from_le_bytes([
        info.patched_init[60] ^ ks[60],
        info.patched_init[61] ^ ks[61],
    ]);
    assert_eq!(patched_dc, 2);
    Ok(())
}

#[test]
fn cloudflare_edge_and_mtproto_dc_fallback_cover_mobile_paths() {
    let edges = cloudflare_relay_edge_fallbacks("tg.example.workers.dev", &[]);
    assert!(edges.contains(&IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232))));
    assert!(edges.contains(&IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))));

    let non_cf = cloudflare_relay_edge_fallbacks(
        "relay.example.org",
        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    assert!(non_cf.is_empty());

    let dc2_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), 443);
    let fb = telegram_dc_mtproto_fallback_addrs(2, dc2_sa);
    assert_eq!(fb[0], SocketAddr::new(dc2_sa.ip(), 5222));
    assert_eq!(fb[1], SocketAddr::new(dc2_sa.ip(), 80));
    assert!(fb.iter().any(|sa| sa.is_ipv6() && sa.port() == 443));
    assert!(fb
        .iter()
        .any(|sa| sa.ip() == IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51))));
}

fn build_mock_res_pq_frame(nonce: &[u8; 16]) -> Vec<u8> {
    let mut body = vec![0u8; 40];
    // auth_key_id = 0 [0..8], msg_id [8..16], msg_data_len = 20 [16..20]
    body[16..20].copy_from_slice(&20u32.to_le_bytes());
    body[20..24].copy_from_slice(&0x0516_2463u32.to_le_bytes());
    body[24..40].copy_from_slice(nonce);
    let mut framed = Vec::with_capacity(41);
    framed.push((body.len() / 4) as u8);
    framed.extend_from_slice(&body);
    framed
}

fn server_decrypt_init_and_req_pq(
    init: &[u8; 64],
    req: &[u8],
) -> Result<([u8; 16], Aes256Ctr), &'static str> {
    let mut dec_key = [0u8; 32];
    let mut dec_iv = [0u8; 16];
    dec_key.copy_from_slice(&init[8..40]);
    dec_iv.copy_from_slice(&init[40..56]);
    let mut c2s = Aes256Ctr::new(&dec_key, &dec_iv);
    let mut skip = [0u8; 64];
    c2s.apply_keystream(&mut skip);
    let mut plain = req.to_vec();
    c2s.apply_keystream(&mut plain);
    if plain.len() != 41 || plain[0] != 0x0a {
        return Err("invalid req_pq_multi length");
    }
    let ctor = u32::from_le_bytes([plain[21], plain[22], plain[23], plain[24]]);
    if ctor != 0xbe7e_8ef1 {
        return Err("invalid constructor");
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&plain[25..41]);

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = init[55 - i];
    }
    let mut s2c_key = [0u8; 32];
    let mut s2c_iv = [0u8; 16];
    s2c_key.copy_from_slice(&rev[..32]);
    s2c_iv.copy_from_slice(&rev[32..48]);
    Ok((nonce, Aes256Ctr::new(&s2c_key, &s2c_iv)))
}

#[tokio::test]
async fn mtproto_req_pq_multi_roundtrip_over_tcp_verifies_res_pq_and_rejects_bad_nonce_or_eof(
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    #[derive(Clone, Copy)]
    enum Mode {
        Valid,
        BadNonce,
        EofZeroBytes,
        Error404,
    }

    for mode in [
        Mode::Valid,
        Mode::BadNonce,
        Mode::EofZeroBytes,
        Mode::Error404,
    ] {
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res?;
        let (mut sock, _) = accept_res?;
        let srv = tokio::spawn(async move {
            if matches!(mode, Mode::EofZeroBytes) {
                let _ = sock.shutdown().await;
                return;
            }
            let mut buf = [0u8; 105];
            if sock.read_exact(&mut buf).await.is_err() {
                return;
            }
            let mut init = [0u8; 64];
            init.copy_from_slice(&buf[..64]);
            let Ok((mut nonce, mut s2c)) = server_decrypt_init_and_req_pq(&init, &buf[64..]) else {
                return;
            };
            let mut resp = match mode {
                Mode::Valid => build_mock_res_pq_frame(&nonce),
                Mode::BadNonce => {
                    nonce[0] ^= 0xff;
                    build_mock_res_pq_frame(&nonce)
                }
                Mode::Error404 => {
                    let mut f = vec![1u8];
                    f.extend_from_slice(&(-404i32).to_le_bytes());
                    f
                }
                Mode::EofZeroBytes => Vec::new(),
            };
            s2c.apply_keystream(&mut resp);
            let _ = sock.write_all(&resp).await;
            let _ = sock.flush().await;
        });
        let res = verify_mtproto_over_tcp(&mut client, 2, Duration::from_millis(800)).await;
        let _ = srv.await;
        match mode {
            Mode::Valid => assert!(res.is_ok(), "expected Ok on valid resPQ, got {res:?}"),
            Mode::BadNonce | Mode::EofZeroBytes | Mode::Error404 => {
                assert!(res.is_err(), "expected Err on broken MTProto response");
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn mtproto_ws_e2e_verifies_res_pq_and_rejects_101_without_mtproto(
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    for send_mtproto in [false, true] {
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res?;
        let (mut sock, _) = accept_res?;
        let srv = tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut tmp = [0u8; 512];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let Ok(n) = sock.read(&mut tmp).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&raw);
            let ws_key = req
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                        .map(|(_, v)| v.trim().to_string())
                })
                .unwrap_or_default();
            let accept = compute_ws_accept_key(&ws_key);
            let rsp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if sock.write_all(rsp.as_bytes()).await.is_err() {
                return;
            }
            if !send_mtproto {
                let _ = sock.shutdown().await;
                return;
            }
            let mut read_buf = Vec::new();
            let mut frag_buf = Vec::new();
            let mut exp_cont = false;
            let Ok(TelegramWsEvent::Binary(init_bytes)) =
                read_ws_event_from(&mut sock, &mut read_buf, &mut frag_buf, &mut exp_cont).await
            else {
                return;
            };
            let Ok(TelegramWsEvent::Binary(req_bytes)) =
                read_ws_event_from(&mut sock, &mut read_buf, &mut frag_buf, &mut exp_cont).await
            else {
                return;
            };
            if init_bytes.len() != 64 {
                return;
            }
            let mut init = [0u8; 64];
            init.copy_from_slice(&init_bytes);
            let Ok((nonce, mut s2c)) = server_decrypt_init_and_req_pq(&init, &req_bytes) else {
                return;
            };
            let mut resp = build_mock_res_pq_frame(&nonce);
            s2c.apply_keystream(&mut resp);
            // Unmasked server -> client RFC 6455 binary frame
            let mut frame = vec![0x82u8, resp.len() as u8];
            frame.extend_from_slice(&resp);
            let _ = sock.write_all(&frame).await;
            let _ = sock.flush().await;
        });
        let res = probe_telegram_ws_e2e_over_stream(
            &mut client,
            "kws2.web.telegram.org",
            "/apiws",
            None,
            2,
            Duration::from_millis(800),
        )
        .await;
        let _ = srv.await;
        if send_mtproto {
            assert!(
                res.is_ok(),
                "expected Ok on valid WS+MTProto resPQ, got {res:?}"
            );
        } else {
            assert!(res.is_err(), "HTTP 101 without MTProto must be rejected");
        }
    }
    Ok(())
}

#[test]
fn regression_mtproto_abridged_quick_ack_and_split_ext_header() {
    let key = [0x42u8; 32];
    let iv = [0x24u8; 16];
    let mut enc = Aes256Ctr::new(&key, &iv);
    let _ = enc.keystream_bytes(64);
    let mut splitter = MtprotoAbridgedSplitter::from_keystream_post_init(&key, &iv);

    // Quick-ACK flag (0x80) on a 1-word (4-byte) abridged packet => total 5 bytes.
    let mut pkt1 = vec![0x81u8, 0xaa, 0xbb, 0xcc, 0xdd];
    // Extended 0x7f header split across two chunks: 2 words (8 bytes payload).
    let mut pkt2 = vec![0x7fu8, 0x02, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut stream = Vec::new();
    stream.append(&mut pkt1);
    stream.append(&mut pkt2);
    enc.apply_keystream(&mut stream);

    let part1 = splitter.split_chunk(&stream[..7]);
    assert_eq!(part1.len(), 2);
    assert_eq!(part1[0].len(), 5);
    assert_eq!(part1[1].len(), 2);
    let part2 = splitter.split_chunk(&stream[7..]);
    assert_eq!(part2.len(), 1);
    assert_eq!(part2[0].len(), 10);
}

#[test]
fn regression_ws_desync_candidates_respects_tls_record_split_flag() {
    let compat = LocalCompatProfile {
        tls_record_split: false,
        desync_mode: TcpDesyncMode::HybridTlsRecOob,
        ..LocalCompatProfile::default()
    };
    let cands = ws_desync_candidates(&compat, None, true);
    assert!(cands
        .iter()
        .flatten()
        .all(|s| { !crate::local_compat::strategy_uses_tls_record_split(*s) }));
}
