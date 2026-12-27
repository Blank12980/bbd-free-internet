use super::strategy_sni::{collect_tls_record_payloads, sample_tls_client_hello};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use super::super::cache_pacer::*;
use super::super::chunks_classic::*;
use super::super::strategy::*;
use super::super::*;

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[test]
fn turn3_strategies_preserve_transcript_and_family_tracking_works() {
    let hello = sample_tls_client_hello("api.openai.com");
    let orig_body = &hello[5..];
    let profile = LocalCompatProfile::default();

    for strat in [
        DesyncStrategy::EarlyTwoOob,
        DesyncStrategy::DisorderEarlyTwoOob,
        DesyncStrategy::TlsRecMicro8,
        DesyncStrategy::TlsRecRandMicro,
        DesyncStrategy::TlsRecSniSplitHold,
        DesyncStrategy::FakeTtlMicroSni,
        DesyncStrategy::StmsTinySplit,
    ] {
        let chunks = build_desync_chunks(&hello, &profile, strat);
        let (joined, rec_count) = collect_tls_record_payloads(&chunks);
        assert_eq!(joined, orig_body, "transcript mismatch for {strat:?}");
        assert!(
            rec_count >= 2,
            "expected multiple TLS records for {strat:?}"
        );
        assert!(strategy_uses_tls_record_split(strat));
        match strat {
            DesyncStrategy::EarlyTwoOob => {
                assert!(chunks.iter().any(|c| c.use_oob));
            }
            DesyncStrategy::DisorderEarlyTwoOob => {
                assert!(chunks.iter().any(|c| c.use_oob && c.ttl == Some(1)));
            }
            DesyncStrategy::TlsRecMicro8 => {
                assert!(rec_count >= 4);
            }
            DesyncStrategy::TlsRecRandMicro => {
                assert!(rec_count >= 3);
                assert!(chunks.iter().any(|c| !c.pause_after.is_zero()));
            }
            DesyncStrategy::TlsRecSniSplitHold => {
                assert!(chunks
                    .iter()
                    .any(|c| c.pause_after >= Duration::from_millis(80)));
            }
            DesyncStrategy::FakeTtlMicroSni => {
                assert!(chunks.iter().any(|c| c.use_fake_tls_ttl.is_some()));
            }
            DesyncStrategy::StmsTinySplit => {
                assert_eq!(strategy_tcp_mss(strat, &profile), Some(88));
                assert_eq!(strategy_tcp_window_clamp(strat), Some(1024));
                assert!(chunks[0].data.len() <= 2);
            }
            _ => {}
        }
    }

    // Plain HTTP Host micro-split preserves payload semantics and chunks Host tightly.
    let http = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
    let http_chunks = build_desync_chunks(http, &profile, DesyncStrategy::HttpHostMicroSplit);
    let http_joined: Vec<u8> = http_chunks.iter().flat_map(|c| c.data.clone()).collect();
    assert!(http_chunks.len() >= 4);
    assert!(String::from_utf8_lossy(&http_joined)
        .to_ascii_lowercase()
        .contains("host: example.com"));
    // TLS fallback for HttpHostMicroSplit keeps raw bytes exact.
    let tls_fallback = build_desync_chunks(&hello, &profile, DesyncStrategy::HttpHostMicroSplit);
    let tls_joined: Vec<u8> = tls_fallback.iter().flat_map(|c| c.data.clone()).collect();
    assert_eq!(tls_joined, hello);

    // StrategyFamily adaptive failure/success tracking.
    let cache = DesyncStrategyCache::default();
    assert_eq!(cache.family_failure_score(1, DesyncStrategy::RawOobSni), 0);
    cache.record_family_failure(1, DesyncStrategy::RawOobSni);
    cache.record_family_failure(1, DesyncStrategy::OobPos1);
    assert_eq!(
        cache.family_failure_score(1, DesyncStrategy::EarlyTwoOob),
        2
    );
    assert_eq!(
        cache.family_failure_score(1, DesyncStrategy::TlsRecMicro8),
        0
    );
    cache.record_family_success(1, DesyncStrategy::DisorderEarlyTwoOob);
    assert_eq!(cache.family_failure_score(1, DesyncStrategy::RawOobSni), 0);

    // UCB1 MAB ranks untried families first, then prefers high-success families.
    let mab = DesyncStrategyCache::default();
    for _ in 0..8 {
        mab.record_family_failure(7, DesyncStrategy::RawSplitSni);
    }
    for _ in 0..8 {
        mab.record_family_success(7, DesyncStrategy::TlsRecMicro8);
    }
    let ranked = mab.ucb1_rank_families(
        7,
        &[
            DesyncStrategy::RawSplitSni,
            DesyncStrategy::TlsRecMicro8,
            DesyncStrategy::EarlyTwoOob,
        ],
    );
    assert_eq!(ranked[0], DesyncStrategy::EarlyTwoOob);
    assert_eq!(ranked[1], DesyncStrategy::TlsRecMicro8);
    assert_eq!(ranked[2], DesyncStrategy::RawSplitSni);

    // LocalDesyncMutator produces bounded parameters and respects HandshakePacer.
    let mutator = LocalDesyncMutator::default();
    let pacer = HandshakePacer::default();
    let t0 = std::time::Instant::now();
    let (p1, w1) = mutator.next_mutation("api.example.com", &pacer, t0);
    let (p2, w2) = mutator.next_mutation(
        "api.example.com",
        &pacer,
        t0 + std::time::Duration::from_millis(20),
    );
    let (p3, w3) = mutator.next_mutation(
        "api.example.com",
        &pacer,
        t0 + std::time::Duration::from_millis(40),
    );
    for p in [p1, p2, p3] {
        assert!((1..=6).contains(&p.split_offset));
        assert!((4..=28).contains(&p.split_delay_ms));
        assert!((6..=24).contains(&p.micro_record_bytes));
    }
    assert!(w1.is_zero() && w2.is_zero() && w3 >= std::time::Duration::from_millis(300));
}

#[test]
fn regression_oob_multisplit_http_preserves_host_and_marks_oob() {
    let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let profile = LocalCompatProfile {
        http_host_mix: false,
        ..LocalCompatProfile::default()
    };
    let chunks = build_desync_chunks(req, &profile, DesyncStrategy::OobMultiSplit);
    let mut rebuilt = Vec::new();
    let mut saw_oob = false;
    for c in chunks {
        if c.use_oob {
            saw_oob = true;
            // Kernel delivers MSG_OOB as out-of-band urgent byte, leaving data[..len-1] in stream.
            rebuilt.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
        } else {
            rebuilt.extend_from_slice(&c.data);
        }
    }
    assert!(
        saw_oob,
        "expected OOB flag on OobMultiSplit HTTP Host split"
    );
    assert_eq!(rebuilt, req);
}

#[test]
fn regression_handshake_pacer_spaces_four_rapid_handshakes() {
    let pacer = HandshakePacer::default();
    let t0 = std::time::Instant::now();
    let d1 = pacer.register_and_delay("burst.example", t0);
    let d2 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(10));
    let d3 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(20));
    let d4 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(30));
    assert!(d1.is_zero() && d2.is_zero());
    assert!(d3 >= Duration::from_millis(300));
    assert!(
        d4 >= d3,
        "4th rapid handshake must wait at least as long as 3rd"
    );
}

#[test]
fn regression_tls_record_split_flag_gates_winclamp_strategies() {
    assert!(strategy_uses_tls_record_split(
        DesyncStrategy::WinClampMssDisorder
    ));
    assert!(strategy_uses_tls_record_split(
        DesyncStrategy::HybridWinClampOob
    ));
    let hello = sample_tls_client_hello("video.example.com");
    let profile = LocalCompatProfile {
        tls_record_split: false,
        ..LocalCompatProfile::default()
    };
    for strat in [
        DesyncStrategy::WinClampMssDisorder,
        DesyncStrategy::HybridWinClampOob,
    ] {
        let chunks = build_desync_chunks(&hello, &profile, strat);
        let mut rebuilt = Vec::new();
        for c in chunks {
            if c.use_oob {
                rebuilt.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
            } else {
                rebuilt.extend_from_slice(&c.data);
            }
        }
        assert_eq!(rebuilt, hello);
    }
}

#[test]
fn regression_connect_http_split_and_trailing_dot_sni_normalization() {
    let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    let split = split_http_host_request(req, false);
    assert!(split.is_some());
    if let Some((a, b)) = split {
        let mut joined = a;
        joined.extend_from_slice(&b);
        assert_eq!(joined, req);
    }
    let hello = sample_tls_client_hello("Example.COM.");
    assert_eq!(extract_tls_sni_host(&hello).as_deref(), Some("example.com"));
    let mut map = BTreeMap::new();
    map.insert("*.EXAMPLE.COM.".to_string(), TcpDesyncMode::Split);
    assert_eq!(
        resolve_sni_override_mode(Some("sub.example.com."), &map),
        Some(TcpDesyncMode::Split)
    );
}

#[tokio::test]
async fn iter3_desync_first_write_stream_preserves_second_write_after_pending_flush() {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("local_addr failed");
    };
    let server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let _ = sock.read_to_end(&mut out).await;
        out
    });
    let Ok(client) = TcpStream::connect(addr).await else {
        panic!("connect failed");
    };
    let hello = sample_tls_client_hello("example.com");
    let mut expected = hello.clone();
    expected.extend_from_slice(b"SECOND");

    let mut s = DesyncFirstWriteStream::with_strategy(
        client,
        LocalCompatProfile::default(),
        DesyncStrategy::RawSplitSni,
    );
    if s.write_all(&hello).await.is_err() {
        panic!("first write failed");
    }
    if s.flush().await.is_err() {
        panic!("flush failed");
    }
    if s.write_all(b"SECOND").await.is_err() {
        panic!("second write failed");
    }
    if s.shutdown().await.is_err() {
        panic!("shutdown failed");
    }
    let Ok(got) = server.await else {
        panic!("server join failed");
    };
    assert_eq!(got, expected);
}

#[test]
fn whatsapp_noise_prefix_and_expected_len_handle_split_ed_and_wa_headers() {
    // Standalone WA header + 36-byte body (43 bytes total).
    let mut wa_frame = b"WA\x06\x03\x00\x00\x24".to_vec();
    wa_frame.extend_from_slice(&[0x42u8; 36]);

    assert!(is_whatsapp_noise_prefix(b"W"));
    assert!(is_whatsapp_noise_prefix(b"WA"));
    assert!(is_whatsapp_noise_prefix(b"WA\x06"));
    assert!(is_whatsapp_noise_prefix(&wa_frame[..4]));
    assert!(is_whatsapp_noise_handshake(&wa_frame));
    assert_eq!(whatsapp_noise_handshake_expected_len(&wa_frame[..6]), None);
    assert!(whatsapp_noise_handshake_incomplete(&wa_frame[..6]));
    assert_eq!(whatsapp_noise_handshake_expected_len(&wa_frame), Some(43));
    assert!(whatsapp_noise_handshake_incomplete(&wa_frame[..20]));
    assert!(!whatsapp_noise_handshake_incomplete(&wa_frame));

    // ED\x00\x01 + 5-byte edge block + WA\x06\x03 + 12-byte body (7 + 5 + 7 + 12 = 31 bytes).
    let mut ed_wa = b"ED\x00\x01\x00\x00\x05edge!".to_vec();
    ed_wa.extend_from_slice(b"WA\x06\x03\x00\x00\x0c");
    ed_wa.extend_from_slice(&[0x11u8; 12]);

    assert!(is_whatsapp_noise_prefix(b"E"));
    assert!(is_whatsapp_noise_prefix(b"ED"));
    assert!(is_whatsapp_noise_prefix(b"ED\x00"));
    assert!(is_whatsapp_noise_handshake(b"ED\x00\x02\x00\x00\x00"));
    assert!(!is_whatsapp_noise_handshake(b"ED\x00\x05\x00\x00\x00"));
    assert_eq!(whatsapp_noise_handshake_expected_len(&ed_wa[..6]), None);
    assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..6]));
    assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..12]));
    assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..15]));
    assert_eq!(whatsapp_noise_handshake_expected_len(&ed_wa), Some(31));
    assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..30]));
    assert!(!whatsapp_noise_handshake_incomplete(&ed_wa));

    // Invalid non-WA body after ED header must stop waiting immediately.
    let non_wa_after_ed = b"ED\x00\x01\x00\x00\x02abHTTP/1.1";
    assert_eq!(whatsapp_noise_handshake_expected_len(non_wa_after_ed), None);
    assert!(!whatsapp_noise_handshake_incomplete(non_wa_after_ed));

    // Oversized ED length (> 4096) or zero/oversized WA length must not stall.
    assert!(!whatsapp_noise_handshake_incomplete(
        b"ED\x00\x01\x00\x20\x00abcd"
    ));
    assert!(!whatsapp_noise_handshake_incomplete(
        b"WA\x06\x03\x00\x00\x00"
    ));
    assert!(!whatsapp_noise_handshake_incomplete(
        b"WA\x06\x03\x01\x00\x00"
    ));
    assert!(!is_whatsapp_noise_prefix(b"GET / HTTP/1.1\r\n"));
    assert!(!whatsapp_noise_handshake_incomplete(b"GET / HTTP/1.1\r\n"));
}

#[test]
fn os_connectivity_check_hosts_and_204_http_probes_detected_accurately() {
    for host in [
        "connectivitycheck.gstatic.com",
        "CONNECTIVITYCHECK.ANDROID.COM.",
        "clients1.google.com",
        "clients3.google.com",
        "connect.rom.miui.com",
        "connectivitycheck.platform.hicloud.com",
        "connectivitycheck.cbg-app.huawei.com",
        "wifi.vivo.com.cn",
        "captive.apple.com",
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "dns.msftncsi.com",
        "detectportal.firefox.com",
        "nmcheck.gnome.org",
        "networkcheck.kde.org",
    ] {
        assert!(is_os_connectivity_check_host(host), "expected {host} true");
    }
    for host in ["www.youtube.com", "mmg.whatsapp.net", "example.com", ""] {
        assert!(
            !is_os_connectivity_check_host(host),
            "expected {host} false"
        );
    }

    assert!(is_connectivity_204_http_request(
        b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n"
    ));
    assert!(is_connectivity_204_http_request(
        b"HEAD /gen_204?t=123 HTTP/1.1\r\nHost: clients3.google.com\r\n\r\n"
    ));
    assert!(is_connectivity_204_http_request(
        b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\n\r\n"
    ));
    assert!(is_connectivity_204_http_request(
        b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\n\r\n"
    ));
    assert!(is_connectivity_204_http_request(
        b"GET /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n"
    ));
    assert!(is_connectivity_204_http_request(
        b"GET /canonical.html HTTP/1.1\r\nHost: detectportal.firefox.com\r\n\r\n"
    ));
    assert!(!is_connectivity_204_http_request(
        b"GET /generate_204_fake HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ));
    assert!(!is_connectivity_204_http_request(
        b"POST /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n"
    ));
    assert!(!is_connectivity_204_http_request(b"\x16\x03\x01\x00\x20"));
}

#[tokio::test]
async fn iter1_desync_first_write_stream_completes_on_read_without_flush() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr failed: {e}"),
    };
    let hello = sample_tls_client_hello("www.youtube.com");
    let expected_min = hello.len() + 5;
    let srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return Vec::new();
        };
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(300), sock.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() >= expected_min {
                        let _ = sock.write_all(b"OK_REPLY").await;
                        break;
                    }
                }
                _ => break,
            }
        }
        got
    });

    let tcp = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => panic!("connect failed: {e}"),
    };
    let compat = LocalCompatProfile {
        tls_record_split: true,
        split_delay_ms: 5,
        ..LocalCompatProfile::default()
    };
    let mut wrapped =
        DesyncFirstWriteStream::with_strategy(tcp, compat, DesyncStrategy::EarlyTwoPaced);
    if let Err(e) = wrapped.write_all(&hello).await {
        panic!("write_all failed: {e}");
    }
    // Intentionally DO NOT call flush() before read()!
    let mut reply = [0u8; 16];
    let n = match tokio::time::timeout(Duration::from_secs(2), wrapped.read(&mut reply)).await {
        Ok(Ok(n)) => n,
        other => panic!("expected reply without flush, got {other:?}"),
    };
    assert_eq!(&reply[..n], b"OK_REPLY");
    let _ = srv.await;
}

#[test]
fn iter1_desync_cache_normalizes_case_and_trailing_dot() {
    let cache = DesyncStrategyCache::default();
    let ip = IpAddr::V4(std::net::Ipv4Addr::new(142, 250, 74, 14));
    cache.record_success_for_flow(1, ip, Some("YouTube.COM."), 5);
    assert_eq!(cache.preferred_for_flow(1, ip, Some("youtube.com")), 5);
    cache.record_success_for_flow(1, ip, Some(" youtube.com "), 7);
    assert_eq!(cache.reserve_for_flow(1, ip, Some("YOUTUBE.COM.")), Some(5));
    let next = cache.advance_for_flow(1, ip, Some("YouTube.com."), 7);
    assert_eq!(next, 5);
}

#[tokio::test]
async fn iter1_send_udp_with_compat_skips_decoys_on_loopback_and_zero_ttl() {
    let srv = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("bind failed: {e}"),
    };
    let dst = match srv.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr failed: {e}"),
    };
    let cli = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("cli bind failed: {e}"),
    };
    let mut quic_init = vec![0xc3u8; 1200];
    quic_init[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    quic_init[5] = 8;
    let compat = LocalCompatProfile {
        quic_upgrade_v2: true,
        udp_decoy_count: 4,
        fake_ttl: 3,
        ..LocalCompatProfile::default()
    };
    let sent = match send_udp_with_compat(&cli, dst, &quic_init, &compat).await {
        Ok(n) => n,
        Err(e) => panic!("send failed: {e}"),
    };
    assert_eq!(sent, 1200);
    let mut buf = [0u8; 2048];
    let (n, _) =
        match tokio::time::timeout(Duration::from_millis(300), srv.recv_from(&mut buf)).await {
            Ok(Ok(r)) => r,
            other => panic!("expected real packet, got {other:?}"),
        };
    assert_eq!(&buf[..n], quic_init.as_slice());
    // No leaked decoy datagram should follow.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), srv.recv_from(&mut buf))
            .await
            .is_err()
    );
}
