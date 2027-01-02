use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::super::cache_pacer::*;
use super::super::chunks_classic::*;
use super::super::fake_send::*;
use super::super::strategy::*;
use super::super::stream::*;
use super::super::tls_split::*;
use super::super::*;

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

pub(super) fn sample_tls_client_hello(sni: &str) -> Vec<u8> {
    let host_bytes = sni.as_bytes();
    let sni_entry_len = 3 + host_bytes.len();
    let sni_list_len = sni_entry_len;
    let ext_payload_len = 2 + sni_list_len;
    let ext_total_len = 4 + ext_payload_len;

    let mut body = Vec::with_capacity(64 + ext_total_len);
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(ext_total_len as u16).to_be_bytes());
    body.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
    body.extend_from_slice(&(ext_payload_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(host_bytes);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn early_framing_preserves_handshake_tail_and_write_boundaries() -> io::Result<()> {
    let input = sample_tls_client_hello("api.example");
    let mut with_tail = input.clone();
    with_tail.extend_from_slice(b"tail");
    for mode in AUTO_CHAIN
        .into_iter()
        .filter(|s| strategy_name(*s).starts_with("early_"))
    {
        let name = strategy_name(mode);
        assert_eq!(crate::parse_desync_strategy_name(name), Some(mode));
        assert_eq!(resolve_strategy(strategy_to_desync_mode(mode), None), mode);
        let (records, paced) =
            early_records(&with_tail, mode).ok_or_else(|| io::Error::other("no framing"))?;
        assert_eq!(
            records.len(),
            if paced {
                if name.contains("name") {
                    3
                } else {
                    2
                }
            } else {
                1
            }
        );
        let wire = records.concat();
        assert_eq!(wire[4], if name.contains("four") { 4 } else { 2 });
        let mut rest = wire.as_slice();
        let mut original = Vec::new();
        while rest.len() > 4 {
            let length = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            original.extend_from_slice(&rest[5..5 + length]);
            rest = &rest[5 + length..];
        }
        assert_eq!(original, input[5..]);
        assert_eq!(rest, b"tail");
        assert!(early_records(&input[..input.len() - 1], mode).is_none());
    }
    Ok(())
}

#[tokio::test]
async fn desync_first_write_stream_supports_all_auto_chain_strategies() -> io::Result<()> {
    let hello = sample_tls_client_hello("www.youtube.com");
    let compat = LocalCompatProfile {
        tls_record_split: true,
        tcp_split_pos: Some(2),
        split_delay_ms: 1,
        ..LocalCompatProfile::default()
    };

    for strat in AUTO_CHAIN {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, io::Error>(buf)
        });

        let tcp = TcpStream::connect(addr).await?;
        let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
        wrapped.write_all(&hello).await?;
        wrapped.flush().await?;
        wrapped.shutdown().await?;

        let received = srv.await.map_err(io::Error::other)??;
        assert!(
            received.len() >= hello.len() && received[0] == 0x16 && received[1] == 0x03,
            "expected valid TLS ClientHello bytes for {strat:?}, got {} bytes",
            received.len()
        );
        if matches!(
            strat,
            DesyncStrategy::RawSplitSni
                | DesyncStrategy::RawMultiSplitSni
                | DesyncStrategy::MssSplitSni
                | DesyncStrategy::RawOobSni
                | DesyncStrategy::RawDisorderSni
        ) {
            assert_eq!(
                received, hello,
                "raw strategy {strat:?} must preserve record bytes"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn post_quantum_client_hello_sni_split_preserves_payload() -> io::Result<()> {
    // Build an ~1850-byte Post-Quantum-sized TLS ClientHello with trailing key_share padding + SNI.
    let sni = b"rr3---sn-axq7en7e.googlevideo.com";
    let sni_ext_len = 2 + 3 + sni.len();
    let padding_len = 1720usize;
    let all_exts_len = 4 + padding_len + 4 + sni_ext_len;
    let mut body = Vec::with_capacity(64 + all_exts_len);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(all_exts_len as u16).to_be_bytes());
    body.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share-like extension before SNI
    body.extend_from_slice(&(padding_len as u16).to_be_bytes());
    body.resize(body.len() + padding_len, 0xab);
    body.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI extension
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    body.extend_from_slice(sni);

    let hs_len = body.len();
    let mut pq = vec![
        0x16,
        0x03,
        0x01,
        (((hs_len + 4) >> 8) & 0xff) as u8,
        ((hs_len + 4) & 0xff) as u8,
        0x01,
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    pq.extend_from_slice(&body);
    assert!(pq.len() > 1800);

    let cut = find_raw_tls_sni_split_offset(&pq, 5).unwrap_or(0);
    assert!(
        cut > 1700 && cut < pq.len(),
        "SNI midpoint cut {cut} should fall inside trailing SNI of {}B PQ ClientHello",
        pq.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, io::Error>(buf)
    });
    let mut client = TcpStream::connect(addr).await?;
    write_tcp_initial_with_strategy(
        &mut client,
        &pq,
        &LocalCompatProfile::default(),
        Some(DesyncStrategy::RawSplitSni),
    )
    .await?;
    client.shutdown().await?;
    let received = srv.await.map_err(io::Error::other)??;
    assert_eq!(received, pq);
    Ok(())
}

#[test]
fn sni_extraction_hostlists_and_raw_multisplit_chunks_work() {
    let hello = sample_tls_client_hello("rr4---sn-axq.googlevideo.com");
    assert_eq!(
        extract_tls_sni_host(&hello).as_deref(),
        Some("rr4---sn-axq.googlevideo.com")
    );
    assert_eq!(
        classify_sni_category("rr4---sn-axq.googlevideo.com"),
        "youtube"
    );
    assert_eq!(classify_sni_category("gateway.discord.gg"), "discord");
    assert_eq!(classify_sni_category("kws2.web.telegram.org"), "telegram");
    assert_eq!(classify_sni_category("e1.whatsapp.net"), "whatsapp");
    assert_eq!(classify_sni_category("github.com"), "other");

    let map = BTreeMap::from([
        ("youtube".to_string(), TcpDesyncMode::RawMultiSplit),
        ("googlevideo.com".to_string(), TcpDesyncMode::MssSplit),
        ("discord.com".to_string(), TcpDesyncMode::RawSplit),
    ]);
    assert_eq!(
        resolve_sni_override_mode(Some("rr4---sn-axq.googlevideo.com"), &map),
        Some(TcpDesyncMode::MssSplit)
    );
    assert_eq!(
        resolve_sni_override_mode(Some("m.youtube.com"), &map),
        Some(TcpDesyncMode::RawMultiSplit)
    );
    assert_eq!(
        resolve_sni_override_mode(Some("discord.com"), &map),
        Some(TcpDesyncMode::RawSplit)
    );
    assert_eq!(resolve_sni_override_mode(Some("example.org"), &map), None);

    let chunks = build_raw_multi_split_sni_chunks(&hello, 2).unwrap_or_default();
    assert!(chunks.len() >= 3);
    let reassembled: Vec<u8> = chunks.into_iter().flatten().collect();
    assert_eq!(reassembled, hello);

    let cache = DesyncStrategyCache::default();
    let ip1 = "142.250.1.1"
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::from([127, 0, 0, 1]));
    let ip2 = "142.250.1.2"
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::from([127, 0, 0, 1]));
    cache.record_success_for_flow(1, ip1, Some("youtube"), 2);
    assert_eq!(cache.preferred_for_flow(1, ip2, Some("youtube")), 2);
    cache.record_success_for_flow(1, ip2, Some("youtube"), 4);
    assert_eq!(cache.reserve_for_flow(1, ip2, Some("youtube")), Some(2));
    assert_eq!(cache.preferred_for_flow(1, ip2, Some("other")), 0);
    assert_eq!(
        cache.preferred_for_flow(1, IpAddr::from([1u8; 16]), Some("youtube")),
        0
    );
    assert_eq!(cache.advance_for_flow(1, ip2, Some("youtube"), 4), 2);
    assert_eq!(cache.reserve_for_flow(1, ip2, Some("youtube")), None);
}

#[tokio::test]
async fn wave2_multi_record_ladder_and_mtproto_strategies_preserve_payloads() -> io::Result<()> {
    let hello = sample_tls_client_hello("kws2.web.telegram.org");

    // Multi-record 3- and 4-slice ClientHello reassembles to exact inner handshake payload.
    for (cuts, fuzz) in [(3usize, false), (4usize, true)] {
        let recs = split_tls_client_hello_multi_record(&hello, cuts, fuzz)
            .ok_or_else(|| io::Error::other("multi-record split returned None"))?;
        assert!(recs.len() >= 3);
        let mut inner = Vec::new();
        for (idx, r) in recs.iter().enumerate() {
            assert_eq!(r[0], 0x16);
            assert_eq!(r[1], 0x03);
            if fuzz {
                assert_eq!(r[2], if idx % 2 == 0 { 0x01 } else { 0x03 });
            }
            let rlen = u16::from_be_bytes([r[3], r[4]]) as usize;
            assert_eq!(r.len(), 5 + rlen);
            inner.extend_from_slice(&r[5..]);
        }
        assert_eq!(inner, &hello[5..]);
    }

    // SNI micro-ladder reassembles byte-for-byte with hello.
    let ladder = build_sni_micro_ladder_chunks(&hello)
        .ok_or_else(|| io::Error::other("micro-ladder returned None"))?;
    assert!(ladder.len() >= 6);
    let reassembled_ladder: Vec<u8> = ladder.into_iter().flatten().collect();
    assert_eq!(reassembled_ladder, hello);

    // Every Wave 2 strategy delivers valid TLS bytes over loopback.
    let compat = LocalCompatProfile::default();
    for strat in WAVE2_STRATEGIES {
        let mode = strategy_to_desync_mode(strat);
        assert_eq!(resolve_strategy(mode, None), strat);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, io::Error>(buf)
        });

        let tcp = TcpStream::connect(addr).await?;
        let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
        wrapped.write_all(&hello).await?;
        wrapped.flush().await?;
        wrapped.shutdown().await?;

        let received = srv.await.map_err(io::Error::other)??;
        assert!(received.len() >= hello.len());
        assert_eq!(received[0], 0x16);
    }

    // 64-byte non-TLS MTProto obfuscated2 stream preserves payload under OOB/hybrid split.
    let mtproto_init: Vec<u8> = (0u8..64u8).collect();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await?;
        Ok::<Vec<u8>, io::Error>(buf)
    });
    let mut client = TcpStream::connect(addr).await?;
    write_tcp_initial_with_strategy(
        &mut client,
        &mtproto_init,
        &compat,
        Some(DesyncStrategy::RawSplitSni),
    )
    .await?;
    client.shutdown().await?;
    let rx_mt = srv.await.map_err(io::Error::other)??;
    assert_eq!(rx_mt, mtproto_init);

    // WhatsApp Noise_XX / ED headers must never be modified, split, or tagged with MSG_OOB/low TTL.
    let wa_noise = {
        let mut v = b"WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
        v.extend_from_slice(&[0x42u8; 32]);
        v
    };
    let wa_ed = {
        let mut v = b"ED\x00\x01WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
        v.extend_from_slice(&[0x24u8; 32]);
        v
    };
    assert!(is_whatsapp_noise_handshake(&wa_noise));
    assert!(is_whatsapp_noise_handshake(&wa_ed));
    assert!(!is_whatsapp_noise_handshake(&hello));
    assert!(!is_whatsapp_noise_handshake(&mtproto_init));
    assert!(!is_whatsapp_noise_handshake(b"GET / HTTP/1.1\r\n"));
    for strat in [
        DesyncStrategy::RawOobSni,
        DesyncStrategy::Ttl3DisorderOob,
        DesyncStrategy::FakeTtlOob,
        DesyncStrategy::WinClampMssDisorder,
        DesyncStrategy::RawSplitSni,
    ] {
        for frame in [&wa_noise, &wa_ed] {
            let c = build_desync_chunks(frame, &compat, strat);
            assert_eq!(
                c.len(),
                1,
                "expected single chunk for WhatsApp Noise under {strat:?}"
            );
            assert_eq!(c[0].data, *frame);
            assert!(!c[0].use_oob);
            assert!(c[0].ttl.is_none());
            assert!(c[0].use_fake_tls_ttl.is_none());
        }
    }

    // Verify fake ClientHello builder exact sizing and new mobile strategies over loopback.
    for len in [8usize, 40, 75, 76, 78, 79, 185, 512] {
        let fake = build_fake_tls_client_hello(len);
        assert_eq!(fake.len(), len);
        if len >= 75 {
            assert_eq!(extract_tls_sni_host(&fake).as_deref(), Some("ya.ru"));
        }
    }
    assert_eq!(build_fake_sni_slice(19).len(), 19);
    assert!(build_fake_sni_slice(19).starts_with(b"ya.ru"));
    for strat in [
        DesyncStrategy::Split1OobSni,
        DesyncStrategy::OobPos1,
        DesyncStrategy::FakeTtlTlsRec,
        DesyncStrategy::FakeTtlOob,
        DesyncStrategy::Split1DisorderSni,
        DesyncStrategy::Disorder1TlsRecSni,
        DesyncStrategy::HostFakeSplit,
        DesyncStrategy::FakeTtl3TlsRecOob,
        DesyncStrategy::MultiDisorderSni,
        DesyncStrategy::WinClampMssDisorder,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, io::Error>(buf)
        });
        let tcp = TcpStream::connect(addr).await?;
        let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
        wrapped.write_all(&hello).await?;
        wrapped.flush().await?;
        wrapped.shutdown().await?;
        let rx = srv.await.map_err(io::Error::other)??;
        if matches!(
            strat,
            DesyncStrategy::Split1DisorderSni
                | DesyncStrategy::HostFakeSplit
                | DesyncStrategy::MultiDisorderSni
        ) {
            assert_eq!(
                rx, hello,
                "raw strategy {strat:?} must preserve exact bytes"
            );
        } else {
            assert!(rx.len() >= hello.len() && rx[0] == 0x16);
        }
    }
    Ok(())
}

#[test]
fn fake_sendfile_partial_progress_aborts_instead_of_mixing_streams() {
    assert_eq!(
        classify_fake_sendfile_failure(0),
        FakeSendFailureAction::FallbackFullWrite
    );
    assert_eq!(
        classify_fake_sendfile_failure(1),
        FakeSendFailureAction::AbortConnection
    );
    assert_eq!(
        classify_fake_sendfile_failure(512),
        FakeSendFailureAction::AbortConnection
    );
}

pub(super) fn collect_tls_record_payloads(chunks: &VecDeque<DesyncChunk>) -> (Vec<u8>, usize) {
    let mut wire = Vec::new();
    for c in chunks {
        if c.use_oob {
            wire.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
        } else {
            wire.extend_from_slice(&c.data);
        }
    }
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut joined = Vec::new();
    while pos + 5 <= wire.len() {
        assert_eq!(wire[pos], 0x16, "expected TLS handshake record");
        let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
        assert!(pos + 5 + len <= wire.len(), "truncated TLS record");
        joined.extend_from_slice(&wire[pos + 5..pos + 5 + len]);
        pos += 5 + len;
        count += 1;
    }
    assert_eq!(pos, wire.len(), "leftover trailing bytes");
    (joined, count)
}

#[test]
fn new_wave2_strategies_preserve_transcript_and_expected_timing() {
    let hello = sample_tls_client_hello("api.openai.com");
    let orig_body = &hello[5..];
    let profile = LocalCompatProfile::default();

    for strat in [
        DesyncStrategy::EarlyTwoHold,
        DesyncStrategy::EarlyNameHold,
        DesyncStrategy::TlsRecMicro16,
        DesyncStrategy::TlsRecMicroSniOob,
        DesyncStrategy::FakeTtlEarlyName,
    ] {
        let chunks = build_desync_chunks(&hello, &profile, strat);
        let (joined, rec_count) = collect_tls_record_payloads(&chunks);
        assert_eq!(joined, orig_body, "transcript mismatch for {strat:?}");
        assert!(
            rec_count >= 2,
            "expected multiple TLS records for {strat:?}"
        );
        match strat {
            DesyncStrategy::EarlyTwoHold => {
                assert!(chunks[0].pause_after >= Duration::from_millis(80));
            }
            DesyncStrategy::EarlyNameHold => {
                assert!(chunks
                    .iter()
                    .any(|c| c.pause_after >= Duration::from_millis(70)));
            }
            DesyncStrategy::TlsRecMicro16 => {
                assert!((4..=16).contains(&rec_count));
            }
            DesyncStrategy::TlsRecMicroSniOob => {
                assert!(chunks.iter().any(|c| c.use_oob));
                assert!(rec_count >= 4);
            }
            DesyncStrategy::FakeTtlEarlyName => {
                assert!(chunks.iter().any(|c| c.use_fake_tls_ttl.is_some()));
            }
            _ => {}
        }
    }

    let dis_chunks = build_desync_chunks(&hello, &profile, DesyncStrategy::DisorderSniHold);
    let dis_joined: Vec<u8> = dis_chunks.iter().flat_map(|c| c.data.clone()).collect();
    assert_eq!(dis_joined, hello);
    assert_eq!(dis_chunks[0].ttl, Some(1));
    assert!(dis_chunks
        .iter()
        .any(|c| c.pause_after >= Duration::from_millis(80)));
}

#[test]
fn handshake_pacer_delays_only_rapid_bursts_for_same_host() {
    let pacer = HandshakePacer::default();
    let t0 = std::time::Instant::now();
    assert_eq!(pacer.register_and_delay("ChatGPT.com.", t0), Duration::ZERO);
    assert_eq!(
        pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(50)),
        Duration::ZERO
    );
    let third_delay = pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(100));
    assert!(third_delay >= Duration::from_millis(300));
    assert_eq!(
        pacer.register_and_delay("other.example", t0 + Duration::from_millis(110)),
        Duration::ZERO
    );
    assert_eq!(
        pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(900)),
        Duration::ZERO
    );
    pacer.clear();
    assert_eq!(
        pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(910)),
        Duration::ZERO
    );
}

#[test]
fn hierarchical_desync_cache_suffix_fallback_and_strategy_tcp_mss() {
    assert_eq!(
        parent_domain_suffix("rr4---sn-a5mekn6z.googlevideo.com").as_deref(),
        Some("googlevideo.com")
    );
    assert_eq!(parent_domain_suffix("googlevideo.com"), None);
    assert_eq!(parent_domain_suffix("142.250.74.14"), None);
    assert_eq!(
        parent_domain_suffix("cdn.sub.example.co.uk").as_deref(),
        Some("example.co.uk")
    );

    let cache = DesyncStrategyCache::default();
    let ip1 = IpAddr::from([142, 250, 1, 1]);
    let ip2 = IpAddr::from([142, 250, 99, 99]);

    // Hierarchical lookup: exact -> suffix -> category -> ip
    cache.record_success_with_category(
        1,
        ip1,
        Some("rr4---sn-a.googlevideo.com"),
        Some("youtube"),
        3,
    );
    assert_eq!(
        cache.preferred_for_flow_hierarchical(
            1,
            ip2,
            Some("rr9---sn-z.googlevideo.com"),
            Some("other"),
            true
        ),
        3
    );
    assert_eq!(
        cache.preferred_for_flow_hierarchical(1, ip2, Some("i.ytimg.com"), Some("youtube"), true),
        3
    );
    assert_eq!(
        cache.preferred_for_flow_hierarchical(1, ip2, Some("example.org"), Some("other"), true),
        0
    );

    // Explicit fallback reuses parent suffix across dynamic CDN subdomains & IPs.
    cache.record_explicit_fallback(
        1,
        "rr4---sn-a.googlevideo.com|1.2.3.4|MssSplit",
        Some(DesyncStrategy::FakeTtlTlsRec),
    );
    assert_eq!(
        cache.explicit_fallback(1, "rr9---sn-b.googlevideo.com|9.9.9.9|MssSplit"),
        Some(Some(DesyncStrategy::FakeTtlTlsRec))
    );
    cache.clear_explicit_fallback(1, "rr4---sn-a.googlevideo.com|1.2.3.4|MssSplit");
    assert_eq!(
        cache.explicit_fallback(1, "rr9---sn-b.googlevideo.com|9.9.9.9|MssSplit"),
        None
    );

    // Non-MSS strategy must ignore profile.tcp_mss even when set.
    let profile = LocalCompatProfile {
        tcp_mss: Some(88),
        ..LocalCompatProfile::default()
    };
    assert_eq!(
        strategy_tcp_mss(DesyncStrategy::RawSplitSni, &profile),
        None
    );
    assert_eq!(
        strategy_tcp_mss(DesyncStrategy::MssSplitSni, &profile),
        Some(88)
    );
}
