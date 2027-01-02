use super::super::http_probe::*;
use super::super::strategy_select::*;
use super::super::summary::*;
use super::super::wave::*;
use super::super::*;
use crate::local_compat::WAVE2_STRATEGIES;
use bootfi_model::{
    BlockRootCause, DomainStrategyMethod, LockLayerState, ServiceTargetReport, StrategyProbeResult,
};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn summary_preserves_blocked_youtube_sibling_and_promotes_per_host_wave2_mode() {
    let make_target =
        |id: &str,
         host: &str,
         status: ServiceCheckStatus,
         root_cause: BlockRootCause,
         best_desync: Option<&str>,
         strats: Vec<StrategyProbeResult>| ServiceTargetReport {
            id: id.to_string(),
            category: "youtube".to_string(),
            label: host.to_string(),
            host: host.to_string(),
            port: 443,
            status,
            resolved_ip: Some("142.250.74.14".to_string()),
            dns_ms: Some(15),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(matches!(
                status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )),
            tls_rtt_ms: matches!(
                status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
            .then_some(55),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: best_desync.map(str::to_string),
            strategies: strats,
            detail: None,
            profile_id: Some("pack_base".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        };

    // Case 1: www.youtube.com OK_DIRECT, youtubei.googleapis.com DpiTlsBlock, i.ytimg.com OK_DIRECT
    let blocked_targets = vec![
        make_target(
            "pack_base_youtube",
            "www.youtube.com",
            ServiceCheckStatus::OkDirect,
            BlockRootCause::None,
            None,
            Vec::new(),
        ),
        make_target(
            "pack_base_youtube_2",
            "youtubei.googleapis.com",
            ServiceCheckStatus::DpiTlsBlock,
            BlockRootCause::PathDpiTls,
            None,
            Vec::new(),
        ),
        make_target(
            "pack_base_youtube_3",
            "i.ytimg.com",
            ServiceCheckStatus::OkDirect,
            BlockRootCause::None,
            None,
            Vec::new(),
        ),
    ];
    let s1 = build_summary_with_smart_dns(true, Vec::new(), true, &blocked_targets, Vec::new());
    let yt1 = s1.resolved_service_strategies.get("pack_base:youtube");
    assert_eq!(yt1.map(|r| r.root_cause), Some(BlockRootCause::PathDpiTls));

    // Case 2: www.youtube.com wins with raw_split while youtubei requires fake_ttl_tlsrec
    let split_targets = vec![
        make_target(
            "pack_base_youtube",
            "www.youtube.com",
            ServiceCheckStatus::OkWithDesync,
            BlockRootCause::PathDpiTls,
            Some("raw_split"),
            vec![StrategyProbeResult {
                strategy: "raw_split".to_string(),
                ok: true,
                tls_rtt_ms: Some(40),
                ttfb_ms: None,
                throughput_kbps: None,
                body_ok: None,
                body_verified_64kb: None,
                pq_hello_ok: None,
                error: None,
            }],
        ),
        make_target(
            "pack_base_youtube_2",
            "youtubei.googleapis.com",
            ServiceCheckStatus::OkWithDesync,
            BlockRootCause::PathDpiTls,
            Some("fake_ttl_tlsrec"),
            vec![
                StrategyProbeResult {
                    strategy: "raw_split".to_string(),
                    ok: false,
                    tls_rtt_ms: None,
                    ttfb_ms: None,
                    throughput_kbps: None,
                    body_ok: None,
                    body_verified_64kb: None,
                    pq_hello_ok: None,
                    error: Some("reset".to_string()),
                },
                StrategyProbeResult {
                    strategy: "fake_ttl_tlsrec".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(60),
                    ttfb_ms: None,
                    throughput_kbps: None,
                    body_ok: None,
                    body_verified_64kb: None,
                    pq_hello_ok: None,
                    error: None,
                },
            ],
        ),
    ];
    let s2 = build_summary_with_smart_dns(true, Vec::new(), true, &split_targets, Vec::new());
    assert_eq!(
        s2.recommended_category_modes.get("youtubei.googleapis.com"),
        Some(&TcpDesyncMode::FakeTtlTlsRec)
    );

    // Several successful endpoints for the same strategy on one target are one vote.
    let mut repeated = split_targets.clone();
    let duplicate = repeated[1].strategies[1].clone();
    repeated[1].strategies.push(duplicate);
    let dedup = build_summary(true, Vec::new(), false, &repeated);
    assert_eq!(
        dedup.recommended_category_modes,
        s2.recommended_category_modes
    );
    assert_eq!(dedup.recommended_desync_mode, s2.recommended_desync_mode);

    let endpoints = HashMap::from([
        (
            "raw_split".into(),
            (IpAddr::V4(Ipv4Addr::LOCALHOST), "first.example".into()),
        ),
        (
            "fake_ttl_tlsrec".into(),
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                "best.example".into(),
            ),
        ),
    ]);
    apply_winning_measurement(&mut repeated[1], "fake_ttl_tlsrec", endpoints);
    assert_eq!(repeated[1].host, "best.example");
    assert_eq!(repeated[1].resolved_ip.as_deref(), Some("192.0.2.4"));
    assert_eq!(repeated[1].tls_rtt_ms, Some(60));

    // A category-specific penalty cannot become the global default through that category.
    let penalties = BTreeMap::from([("youtube".to_owned(), vec!["raw_split".to_owned()])]);
    let ranked = build_summary_with_smart_dns_and_penalties(
        true,
        Vec::new(),
        false,
        &split_targets,
        Vec::new(),
        &penalties,
    );
    assert_eq!(
        ranked.recommended_desync_mode,
        Some(TcpDesyncMode::FakeTtlTlsRec)
    );

    let offline_hint_but_passing = vec![make_target(
        "pack_base_whatsapp",
        "web.whatsapp.com",
        ServiceCheckStatus::OkWithDesync,
        BlockRootCause::PathDpiTls,
        Some("raw_oob"),
        vec![StrategyProbeResult {
            strategy: "raw_oob".to_string(),
            ok: true,
            tls_rtt_ms: Some(120),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: None,
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        }],
    )];
    let s3 = build_summary_with_smart_dns(
        false,
        Vec::new(),
        false,
        &offline_hint_but_passing,
        Vec::new(),
    );
    assert!(s3.base_internet_ok);
    assert_ne!(s3.verdict_code, "network_offline");
}

#[test]
fn penalty_and_oob_ranking_avoid_failing_oob_without_sacrificing_sole_oob_winner() {
    let mut penalized = BTreeMap::new();
    penalized.insert("whatsapp".to_string(), vec!["raw_oob".to_string()]);

    let passing_both = vec![
        StrategyProbeResult {
            strategy: "raw_oob".to_string(),
            ok: true,
            tls_rtt_ms: Some(150),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: Some(true),
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        },
        StrategyProbeResult {
            strategy: "split1_disorder_sni".to_string(),
            ok: true,
            tls_rtt_ms: Some(190),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: Some(true),
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        },
    ];

    // 1. Even WITHOUT penalty, clean split1_disorder_sni within 120ms beats raw_oob (+120ms bias)
    assert_eq!(
        pick_best_from_results(&passing_both).as_deref(),
        Some("split1_disorder_sni")
    );

    // 2. When raw_oob is explicitly penalized for whatsapp, split1_disorder_sni wins even if slower
    let oob_much_faster = vec![
        StrategyProbeResult {
            strategy: "raw_oob".to_string(),
            ok: true,
            tls_rtt_ms: Some(90),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: Some(true),
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        },
        StrategyProbeResult {
            strategy: "split1_disorder_sni".to_string(),
            ok: true,
            tls_rtt_ms: Some(450),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: Some(true),
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        },
    ];
    assert_eq!(
        pick_best_from_results_with_penalty(&oob_much_faster, &penalized, "whatsapp").as_deref(),
        Some("split1_disorder_sni")
    );

    // 3. When raw_oob is the ONLY passing strategy, it still wins as fallback
    let only_oob = vec![StrategyProbeResult {
        strategy: "raw_oob".to_string(),
        ok: true,
        tls_rtt_ms: Some(180),
        ttfb_ms: None,
        throughput_kbps: None,
        body_ok: Some(true),
        body_verified_64kb: None,
        pq_hello_ok: None,
        error: None,
    }];
    assert_eq!(
        pick_best_from_results_with_penalty(&only_oob, &penalized, "whatsapp").as_deref(),
        Some("raw_oob")
    );

    // 4. Global summary ranking respects penalized strategies too
    let mut wins = HashMap::new();
    wins.insert("raw_oob", (2, 200));
    wins.insert("raw_split", (2, 300));
    assert_eq!(
        rank_winning_strategy(wins, &penalized, "whatsapp").map(|(_, c)| c),
        Some("raw_split")
    );
}

#[test]
fn stage1_base_http_head_rejects_captive_portal_redirects() {
    let valid_204 = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
    assert!(validate_base_http_head(
        valid_204,
        "cp.cloudflare.com",
        &[200, 204]
    ));

    let same_site_ya = "HTTP/1.1 302 Found\r\nLocation: https://yandex.ru/\r\n\r\n";
    assert!(validate_base_http_head(
        same_site_ya,
        "ya.ru",
        &[200, 204, 301, 302, 303, 307, 308]
    ));

    let captive_portal =
        "HTTP/1.1 302 Found\r\nLocation: http://login.wifi-portal.local/auth\r\n\r\n";
    assert!(!validate_base_http_head(
        captive_portal,
        "ya.ru",
        &[200, 204, 301, 302, 303, 307, 308]
    ));
}

#[test]
fn three_layer_lock_picker_summary_preserves_all_layers_and_whitelist_verdict() {
    let mut target = ServiceTargetReport {
        id: "chatgpt_api".to_string(),
        category: "chatgpt".to_string(),
        label: "ChatGPT".to_string(),
        host: "api.openai.com".to_string(),
        port: 2053,
        status: ServiceCheckStatus::OkViaRelay,
        resolved_ip: Some("172.67.0.1".to_string()),
        dns_ms: Some(25),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(40),
        tls_ok: Some(true),
        tls_rtt_ms: Some(180),
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: Some(401),
        http_dpi_redirect: false,
        body_probe_kb: Some(1),
        quic_ok: None,
        quic_probes: Vec::new(),
        quic_rtt_ms: None,
        best_desync: Some("CF Relay".to_string()),
        strategies: Vec::new(),
        detail: None,
        profile_id: Some("pack_ai".to_string()),
        service_id: Some("chatgpt".to_string()),
        root_cause: BlockRootCause::BothPathAndService,
        winning_method: Some(DomainStrategyMethod::WssRelay),
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: Some("relay-1".to_string()),
        lock_diagnosis: Some(LockLayerState {
            whitelist_blocked: true,
            whitelist_bypass: Some("cf_clean_edge:172.67.0.1:2053".to_string()),
            tspu_blocked: true,
            tspu_kind: Some("tls_sni".to_string()),
            tspu_bypass: Some("early_name_hold".to_string()),
            target_site_blocked: true,
            target_site_kind: Some("geo_block".to_string()),
            target_site_bypass: Some("wss_relay:relay-1".to_string()),
            unlocked: true,
        }),
    };
    target.detail = target
        .lock_diagnosis
        .as_ref()
        .map(|l| format_lock_stack_detail(l, "CF Relay", 180));

    let summary = build_summary_with_context(
        true,
        true,
        Vec::new(),
        false,
        &[target],
        Vec::new(),
        &BTreeMap::new(),
    );
    assert!(summary.whitelist_active);
    assert_eq!(summary.layered_unlock_count, 1);
    let Some(binding) = summary.resolved_service_strategies.get("pack_ai:chatgpt") else {
        panic!("binding present");
    };
    assert_eq!(binding.method, DomainStrategyMethod::WssRelay);
    assert_eq!(
        binding.outer_desync_mode,
        Some(TcpDesyncMode::EarlyNameHold)
    );
    assert_eq!(binding.edge_ip_override.as_deref(), Some("172.67.0.1"));
    assert_eq!(binding.edge_port_override, Some(2053));
    assert_eq!(
        binding.active_layers,
        vec![
            bootfi_model::LockLayer::Whitelist,
            bootfi_model::LockLayer::Tspu,
            bootfi_model::LockLayer::TargetSite,
        ]
    );

    let blocked_wl = ServiceTargetReport {
        id: "yt".to_string(),
        category: "youtube".to_string(),
        label: "YouTube".to_string(),
        host: "www.youtube.com".to_string(),
        port: 443,
        status: ServiceCheckStatus::IpTcpBlocked,
        resolved_ip: None,
        dns_ms: None,
        dns_hijacked: false,
        tcp_ok: false,
        tcp_rtt_ms: None,
        tls_ok: Some(false),
        tls_rtt_ms: None,
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: None,
        http_dpi_redirect: false,
        body_probe_kb: None,
        quic_ok: None,
        quic_probes: Vec::new(),
        quic_rtt_ms: None,
        best_desync: None,
        strategies: Vec::new(),
        detail: None,
        profile_id: Some("pack_base".to_string()),
        service_id: Some("youtube".to_string()),
        root_cause: BlockRootCause::PathIpBlocked,
        winning_method: None,
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: None,
    };
    let wl_summary = build_summary_with_context(
        true,
        true,
        Vec::new(),
        false,
        &[blocked_wl],
        Vec::new(),
        &BTreeMap::new(),
    );
    assert!(wl_summary.whitelist_active);
    assert_eq!(wl_summary.verdict_code, "whitelist_restricted");
    assert_eq!(wl_summary.layered_unlock_count, 0);
}

#[test]
fn parse_edge_override_rejects_private_addresses() {
    assert_eq!(
        parse_edge_override_from_bypass(Some("cf_clean_edge:172.67.0.1:2053")),
        (Some("172.67.0.1".to_string()), Some(2053))
    );
    assert_eq!(
        parse_edge_override_from_bypass(Some("edge:192.168.1.5:443")),
        (None, None)
    );
    assert_eq!(
        parse_edge_override_from_bypass(Some("cf_clean_edge:127.0.0.1:443")),
        (None, None)
    );
}

#[test]
fn order_wave2_prioritizes_unfailed_strategy_families() {
    let wave1_results = vec![
        StrategyProbeResult {
            strategy: "raw_oob".to_string(),
            ok: false,
            body_ok: Some(false),
            body_verified_64kb: None,
            pq_hello_ok: None,
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            error: Some("reset".to_string()),
        },
        StrategyProbeResult {
            strategy: "split1_oob_sni".to_string(),
            ok: false,
            body_ok: Some(false),
            body_verified_64kb: None,
            pq_hello_ok: None,
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            error: Some("reset".to_string()),
        },
    ];
    let mut penalized = BTreeMap::new();
    penalized.insert("youtube".to_string(), vec!["early_two_hold".to_string()]);
    let ordered =
        order_wave2_by_family_health(&WAVE2_STRATEGIES, &wave1_results, &penalized, "youtube");
    let micro_pos = ordered
        .iter()
        .position(|&s| s == DesyncStrategy::TlsRecMicro8)
        .unwrap_or(usize::MAX);
    let oob_pos = ordered
        .iter()
        .position(|&s| s == DesyncStrategy::EarlyTwoOob)
        .unwrap_or(usize::MAX);
    let pen_pos = ordered
        .iter()
        .position(|&s| s == DesyncStrategy::EarlyTwoHold)
        .unwrap_or(0);
    assert!(
        micro_pos < oob_pos,
        "expected MicroRecord before failed Oob"
    );
    assert!(oob_pos < pen_pos, "expected penalized strategy last");
}

#[test]
fn ttfb_and_throughput_rank_above_raw_tls_rtt_and_partial_report_preserves_targets() {
    let fast_tls_slow_ttfb = StrategyProbeResult {
        strategy: "mss_split".to_string(),
        ok: true,
        tls_rtt_ms: Some(45),
        ttfb_ms: Some(1600),
        throughput_kbps: Some(180),
        body_ok: Some(true),
        body_verified_64kb: None,
        pq_hello_ok: None,
        error: None,
    };
    let balanced_fast_ttfb = StrategyProbeResult {
        strategy: "raw_split".to_string(),
        ok: true,
        tls_rtt_ms: Some(120),
        ttfb_ms: Some(210),
        throughput_kbps: Some(1400),
        body_ok: Some(true),
        body_verified_64kb: None,
        pq_hello_ok: None,
        error: None,
    };
    let score_slow = effective_probe_rank_score_ms(&fast_tls_slow_ttfb, false);
    let score_fast = effective_probe_rank_score_ms(&balanced_fast_ttfb, false);
    assert!(
        score_fast < score_slow,
        "expected fast TTFB/throughput ({score_fast}) to beat slow TTFB ({score_slow})"
    );
    assert_eq!(
        pick_best_from_results(&[fast_tls_slow_ttfb, balanced_fast_ttfb]).as_deref(),
        Some("raw_split")
    );

    let severe_stall = StrategyProbeResult {
        strategy: "raw_split".to_string(),
        ok: true,
        tls_rtt_ms: Some(60),
        ttfb_ms: Some(2700),
        throughput_kbps: Some(90),
        body_ok: Some(true),
        body_verified_64kb: None,
        pq_hello_ok: None,
        error: None,
    };
    let modest_clean = StrategyProbeResult {
        strategy: "raw_multisplit".to_string(),
        ok: true,
        tls_rtt_ms: Some(180),
        ttfb_ms: Some(350),
        throughput_kbps: Some(900),
        body_ok: Some(true),
        body_verified_64kb: None,
        pq_hello_ok: None,
        error: None,
    };
    assert_eq!(
        pick_best_from_results(&[severe_stall, modest_clean]).as_deref(),
        Some("raw_multisplit")
    );

    // DiagPartialState upsert + build_partial_diagnostics_report preserves completed targets.
    let mut state = DiagPartialState {
        base_internet_ok: true,
        whitelist_active: false,
        working_doh_labels: vec!["Cloudflare".to_string()],
        targets: Vec::new(),
    };
    let target = ServiceTargetReport {
        id: "yt_video".to_string(),
        category: "youtube".to_string(),
        label: "YouTube Video".to_string(),
        host: "redirector.googlevideo.com".to_string(),
        port: 443,
        status: ServiceCheckStatus::OkWithDesync,
        resolved_ip: Some("142.250.74.14".to_string()),
        dns_ms: Some(12),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(20),
        tls_ok: Some(true),
        tls_rtt_ms: Some(70),
        ttfb_ms: Some(190),
        throughput_kbps: Some(1200),
        retry_after: None,
        http_status: Some(204),
        http_dpi_redirect: false,
        body_probe_kb: Some(64),
        quic_ok: None,
        quic_rtt_ms: None,
        quic_probes: Vec::new(),
        best_desync: Some("raw_split".to_string()),
        strategies: Vec::new(),
        detail: None,
        profile_id: Some("pack_base".to_string()),
        service_id: Some("youtube".to_string()),
        root_cause: BlockRootCause::PathDpiTls,
        winning_method: None,
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: None,
    };
    state.upsert_target(target.clone());
    let mut updated = target;
    updated.ttfb_ms = Some(140);
    state.upsert_target(updated);
    assert_eq!(state.targets.len(), 1);
    assert_eq!(state.targets[0].ttfb_ms, Some(140));

    let req = bootfi_model::AvailabilityDiagRequest::default();
    let cancel = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(parking_lot::Mutex::new(state));
    let report = build_partial_diagnostics_report(&req, Instant::now(), &cancel, &shared);
    assert!(report.ok);
    assert!(report.partial);
    assert_eq!(report.targets.len(), 1);
    assert_eq!(report.error.as_deref(), Some("diagnostics_timeout_partial"));
}
