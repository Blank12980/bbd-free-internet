use super::super::pq_hello::{build_browser_pq_client_hello, build_short_client_hello};
use super::super::wave::compute_rtt_strategy_timeout;
use crate::diag_l7::{parse_desync_strategy_name, probe_tls_http_l7, L7ProbeSpec};
use crate::diagnostics::evaluate_http_body_probe_completion;
use crate::local_compat::{
    bundled_default_priors, clone_client_hello_with_whitelisted_sni, compute_safe_fake_ttl,
    decide_failure_action, extract_tls_sni_host, family_allowed_for_failure, resolve_strategy,
    strategy_name, strategy_to_desync_mode, DesyncStrategy, DesyncStrategyCache, FailureAction,
    ObservedFailureKind, StrategyFamily, StrategyScoreTable, AUTO_CHAIN, WAVE1_STRATEGIES,
    WAVE2_STRATEGIES,
};
use crate::quic_sni::{extract_quic_initial_sni, rewrite_quic_initial_with_fake_crypto};
use bootfi_model::{BlockRootCause, LocalCompatProfile};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn stage2_rtt_timeout_respects_floor_ceiling_and_family_multipliers() {
    // Base floor at 650 ms for low RTT (EarlyRecord / MicroRecord have 0 ms extra).
    assert_eq!(
        compute_rtt_strategy_timeout(Some(20), StrategyFamily::EarlyRecord),
        Duration::from_millis(650)
    );
    // RawSplit / Oob / FakeTtl add 650 ms kernel retransmit headroom: 650 + 650 = 1300 ms.
    assert_eq!(
        compute_rtt_strategy_timeout(Some(20), StrategyFamily::RawSplit),
        Duration::from_millis(1300)
    );
    // HoldTimeout adds 300 ms over (4*200 + 300 = 1100 ms) -> 1400 ms.
    assert_eq!(
        compute_rtt_strategy_timeout(Some(200), StrategyFamily::HoldTimeout),
        Duration::from_millis(1400)
    );
    // FakeTtl adds 650 ms over 1100 ms -> 1750 ms.
    assert_eq!(
        compute_rtt_strategy_timeout(Some(200), StrategyFamily::FakeTtl),
        Duration::from_millis(1750)
    );
    // Ceiling capped at 2100 ms for very high RTT.
    assert_eq!(
        compute_rtt_strategy_timeout(Some(900), StrategyFamily::HoldTimeout),
        Duration::from_millis(2100)
    );
    // Unknown RTT uses 1200 ms base (+ 650 ms for RawSplit = 1850 ms, + 0 ms for EarlyRecord = 1200 ms).
    assert_eq!(
        compute_rtt_strategy_timeout(None, StrategyFamily::EarlyRecord),
        Duration::from_millis(1200)
    );
    assert_eq!(
        compute_rtt_strategy_timeout(None, StrategyFamily::RawSplit),
        Duration::from_millis(1850)
    );
}

#[tokio::test]
async fn stage2_body_64kb_detects_16k_and_30k_truncation_and_separates_small_api_replies() {
    let spec = L7ProbeSpec {
        http_path: "/asset.bin".to_string(),
        ok_http_statuses: vec![200],
        geo_block_markers: Vec::new(),
        check_geo_block: false,
        check_body_20kb: true,
    };

    // 1. 16 KB truncation (Content-Length 100 KB, server closes after 16 KB).
    {
        let (mut client, mut server) = tokio::io::duplex(131_072);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = server.read(&mut req).await;
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                .await;
            let _ = server.write_all(&vec![b'a'; 16_384]).await;
            let _ = server.shutdown().await;
        });
        let out = probe_tls_http_l7(
            &mut client,
            "cdn.example.com",
            &spec,
            Duration::from_secs(2),
        )
        .await;
        let _ = srv.await;
        assert!(!out.ok, "16 KB truncated body must fail");
        assert!(out.stalled_16k);
        assert_eq!(out.root_cause, BlockRootCause::PathDpi16kThrottle);
        assert_eq!(out.body_verified_64kb, Some(false));
    }

    // 2. 30 KB truncation (previously missed by the 15-17 KB narrow check!).
    {
        let (mut client, mut server) = tokio::io::duplex(131_072);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = server.read(&mut req).await;
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                .await;
            let _ = server.write_all(&vec![b'b'; 30_720]).await;
            let _ = server.shutdown().await;
        });
        let out = probe_tls_http_l7(
            &mut client,
            "cdn.example.com",
            &spec,
            Duration::from_secs(2),
        )
        .await;
        let _ = srv.await;
        assert!(!out.ok, "30 KB truncated body must fail");
        assert!(out.stalled_16k);
        assert_eq!(out.root_cause, BlockRootCause::PathDpi16kThrottle);
        assert_eq!(out.body_verified_64kb, Some(false));
    }

    // 3. Small complete 1.5 KB API response: API reachable (`ok == true`), but `body_verified_64kb == None`.
    {
        let (mut client, mut server) = tokio::io::duplex(131_072);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = server.read(&mut req).await;
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1500\r\n\r\n")
                .await;
            let _ = server.write_all(&vec![b'c'; 1500]).await;
            let _ = server.shutdown().await;
        });
        let out = probe_tls_http_l7(
            &mut client,
            "api.example.com",
            &spec,
            Duration::from_secs(2),
        )
        .await;
        let _ = srv.await;
        assert!(out.ok);
        assert!(!out.stalled_16k);
        assert_eq!(out.body_verified_64kb, None);
    }

    // 4. Full 64 KB response: `ok == true`, `body_verified_64kb == Some(true)`.
    {
        let (mut client, mut server) = tokio::io::duplex(131_072);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = server.read(&mut req).await;
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
                .await;
            let _ = server.write_all(&vec![b'd'; 65_536]).await;
            let _ = server.shutdown().await;
        });
        let out = probe_tls_http_l7(
            &mut client,
            "cdn.example.com",
            &spec,
            Duration::from_secs(2),
        )
        .await;
        let _ = srv.await;
        assert!(out.ok);
        assert!(!out.stalled_16k);
        assert_eq!(out.body_verified_64kb, Some(true));
        assert!(out.body_kb >= 64);
    }

    // Verify 65_536 completion helper directly.
    let mut partial_30k = b"HTTP/1.1 200 OK\r\nContent-Length: 80000\r\n\r\n".to_vec();
    partial_30k.resize(partial_30k.len() + 30_720, b'x');
    assert_eq!(
        evaluate_http_body_probe_completion(&partial_30k, 65_536, true),
        Some(false)
    );
}

#[test]
fn stage2_pq_client_hello_exceeds_mtu_and_places_sni_past_first_segment() {
    let host = "www.youtube.com";
    let pq = build_browser_pq_client_hello(host);
    let short = build_short_client_hello(host);
    assert!(
        pq.len() > 1460,
        "PQ ClientHello must exceed single TCP MSS/MTU, got {}",
        pq.len()
    );
    assert!(
        pq.len() <= 2400,
        "PQ ClientHello should resemble real browser ~1.9 KB"
    );
    assert!(short.len() < 400);
    assert_eq!(pq[0], 0x16);
    assert_eq!(extract_tls_sni_host(&pq).as_deref(), Some(host));
    assert_eq!(extract_tls_sni_host(&short).as_deref(), Some(host));
    // Verify SNI bytes appear past byte 1200 (after ML-KEM-768 key_share).
    let sni_pos = pq
        .windows(host.len())
        .position(|w| w == host.as_bytes())
        .unwrap_or(0);
    assert!(
        sni_pos > 1200,
        "expected SNI after ML-KEM-768 key_share (> 1200), got offset {sni_pos}"
    );
}

#[test]
fn stage3_bayesian_scoring_decay_provider_cap_and_failure_actions() {
    // 3.1 Failure action routing
    assert_eq!(
        decide_failure_action(ObservedFailureKind::TcpConnectFailed),
        FailureAction::AltIpThenRelay
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::SilentDrop),
        FailureAction::TryFamiliesRoundRobin {
            fast_rst_path: false
        }
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::HandshakeRst),
        FailureAction::TryFamiliesRoundRobin {
            fast_rst_path: true
        }
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::ServerTlsAlert),
        FailureAction::ExcludeStrategyNotBlock
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::MidstreamStall),
        FailureAction::FakeTtlThenAltIpOrRelay
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::ServiceGeoBlock),
        FailureAction::UseExternalNode
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::QuicSilentDrop),
        FailureAction::TryQuicVariantsOrTcp
    );
    assert_eq!(
        decide_failure_action(ObservedFailureKind::NetworkOffline),
        FailureAction::RecordNothing
    );
    assert!(!family_allowed_for_failure(
        StrategyFamily::RawSplit,
        Some(ObservedFailureKind::MidstreamStall)
    ));
    assert!(!family_allowed_for_failure(
        StrategyFamily::EarlyRecord,
        Some(ObservedFailureKind::MidstreamStall)
    ));
    assert!(family_allowed_for_failure(
        StrategyFamily::FakeTtl,
        Some(ObservedFailureKind::MidstreamStall)
    ));

    // 3.2 + 3.3 Bayesian priors cap & decay
    let mut table = StrategyScoreTable::new();
    let bundled = bundled_default_priors();
    assert!(!bundled.is_empty());

    // Massive remote provider prior (1000 successes) MUST be capped to <= 6 weight so local
    // failures override it quickly.
    let mut huge_priors = BTreeMap::new();
    huge_priors.insert("raw_split".to_string(), [1000, 1000]);
    table.import_provider_priors(&huge_priors);
    let initial_score =
        table.strategy_score(ObservedFailureKind::SilentDrop, DesyncStrategy::RawSplitSni);
    for i in 0..5u64 {
        table.record_outcome(
            ObservedFailureKind::SilentDrop,
            DesyncStrategy::RawSplitSni,
            false,
            10_000 + i * 1000,
        );
    }
    let after_5_fails =
        table.strategy_score(ObservedFailureKind::SilentDrop, DesyncStrategy::RawSplitSni);
    assert!(
        after_5_fails < initial_score && after_5_fails < 0.65,
        "provider prior weight must be capped <= 6 so 5 local failures lower score clearly ({initial_score} -> {after_5_fails})"
    );

    // 24-hour half-life decay halves historical weight cleanly.
    let exported = table.export_stats();
    let mut decayed = StrategyScoreTable::new();
    let now_ms = 1_700_000_000_000u64;
    let one_day_ago = now_ms - 86_400_000;
    decayed.import_persisted_stats(&exported, Some(one_day_ago), now_ms);
    let decayed_exported = decayed.export_stats();
    let key = "silent_drop:raw_split";
    if let (Some(&[_, orig_n]), Some(&[_, dec_n])) = (exported.get(key), decayed_exported.get(key))
    {
        assert!(
            dec_n < orig_n,
            "24h decay must reduce trial weight ({orig_n} -> {dec_n})"
        );
    } else {
        panic!("expected exported stats for {key}, got {exported:?}");
    }
}

#[test]
fn stage4_whitelisted_sni_cloning_and_ttl_safety_rules() {
    let real_hello = build_short_client_hello("www.youtube.com");
    let cloned_bytes = clone_client_hello_with_whitelisted_sni(&real_hello, "gosuslugi.ru");
    assert_eq!(cloned_bytes[0], 0x16);
    assert!(
        cloned_bytes.len() >= 75,
        "cloned decoy must be full ClientHello, not <75B stub"
    );
    assert_eq!(
        cloned_bytes.len(),
        real_hello.len(),
        "whitelisted SNI clone should match original ClientHello length via subdomain padding"
    );
    let cloned_sni = extract_tls_sni_host(&cloned_bytes).unwrap_or_default();
    assert!(
        cloned_sni == "gosuslugi.ru" || cloned_sni.ends_with(".gosuslugi.ru"),
        "expected whitelisted SNI under gosuslugi.ru, got {cloned_sni}"
    );
    // Hops < 4 must NEVER use FakeTtl (risk of reaching target server).
    assert_eq!(compute_safe_fake_ttl(1), None);
    assert_eq!(compute_safe_fake_ttl(2), None);
    assert_eq!(compute_safe_fake_ttl(3), None);
    assert_eq!(compute_safe_fake_ttl(4), Some(2));
    assert_eq!(compute_safe_fake_ttl(10), Some(8));
    assert_eq!(compute_safe_fake_ttl(25), Some(16));
}

#[test]
fn stage4_quic_fake_crypto_rewrite_replaces_padding_preserves_coalesced_and_is_deterministic() {
    let raw_initial = crate::quic_probe::build_test_initial_packet("www.youtube.com");
    assert_eq!(raw_initial.len(), 1200);
    assert_eq!(
        extract_quic_initial_sni(&raw_initial).as_deref(),
        Some("www.youtube.com")
    );

    let rw1 = rewrite_quic_initial_with_fake_crypto(&raw_initial, 1200);
    let rw2 = rewrite_quic_initial_with_fake_crypto(&raw_initial, 1200);
    let Some(pkt1) = rw1 else {
        panic!("expected valid QUIC fake CRYPTO rewrite");
    };
    let Some(pkt2) = rw2 else {
        panic!("expected deterministic second rewrite");
    };
    assert_eq!(
        pkt1, pkt2,
        "rewrite must be DCID-deterministic for retransmit safety"
    );
    assert_eq!(
        pkt1.len(),
        1200,
        "1-packet Initial with trailing PADDING must NOT grow past 1200 bytes"
    );
    // Coalesced trailing 0-RTT/Handshake bytes must be preserved untouched.
    let mut coalesced = raw_initial.clone();
    let tail = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    coalesced.extend_from_slice(&tail);
    let Some(rw_coal) = rewrite_quic_initial_with_fake_crypto(&coalesced, 1280) else {
        panic!("expected coalesced rewrite to succeed");
    };
    assert!(
        rw_coal.ends_with(&tail),
        "coalesced trailing packet must be preserved byte-for-byte"
    );
}

#[test]
fn stage4_all_49_strategies_are_unique_reachable_and_bijective() {
    assert_eq!(WAVE1_STRATEGIES.len(), 12);
    assert_eq!(WAVE2_STRATEGIES.len(), 37);
    assert_eq!(AUTO_CHAIN.len(), 49);

    let mut wave_set = HashSet::new();
    for s in WAVE1_STRATEGIES.iter().chain(WAVE2_STRATEGIES.iter()) {
        assert!(
            wave_set.insert(*s),
            "duplicate strategy in WAVE1+WAVE2: {s:?}"
        );
    }
    let auto_set: HashSet<DesyncStrategy> = AUTO_CHAIN.iter().copied().collect();
    assert_eq!(
        wave_set, auto_set,
        "AUTO_CHAIN must cover 100% of WAVE1 + WAVE2"
    );

    for &strat in &AUTO_CHAIN {
        let name = strategy_name(strat);
        assert_eq!(
            parse_desync_strategy_name(name),
            Some(strat),
            "strategy_name round-trip failed for {strat:?} ({name})"
        );
        let mode = strategy_to_desync_mode(strat);
        assert_eq!(
            resolve_strategy(mode, None),
            strat,
            "TcpDesyncMode round-trip failed for {strat:?} ({mode:?})"
        );
    }

    // Verify exhaustive_plan covers all 49 strategies in AUTO_CHAIN without repeating before exhausting.
    let cache = DesyncStrategyCache::default();
    let plan = cache.exhaustive_plan(
        1,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        Some("example.org"),
        Some("general"),
        true,
        AUTO_CHAIN.len(),
    );
    assert_eq!(plan.len(), AUTO_CHAIN.len());
    let plan_set: HashSet<DesyncStrategy> = plan.into_iter().map(|(_, s)| s).collect();
    assert_eq!(plan_set, auto_set);

    // Verify LocalCompatProfile default JSON does not emit optional Stage 4/5 fields when None/false.
    let default_json = serde_json::to_string(&LocalCompatProfile::default()).unwrap_or_default();
    assert!(!default_json.contains("quic_fake_crypto"));
    assert!(!default_json.contains("fake_sni_whitelist"));
    assert!(!default_json.contains("search_flags"));
}
