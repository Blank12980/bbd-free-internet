use super::super::direct_helpers::*;
use super::super::direct_stage::probe_target_direct_stage;
use super::super::doh::*;
use super::super::strategy_select::*;
use super::super::targets::*;
use super::super::wave::*;
use super::super::*;
use bootfi_model::{BlockRootCause, LocalCompatProfile, ServiceTargetReport, StrategyProbeResult};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use crate::socket::NoopProtector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn interrupted_auth_or_server_errors_never_trigger_a_route_search() {
    assert!(stop_route_search(ServiceCheckStatus::ServiceUnavailable));
    assert!(stop_route_search(ServiceCheckStatus::CertMitm));
    assert!(stop_route_search(ServiceCheckStatus::WafBlocked));
    assert!(!stop_route_search(ServiceCheckStatus::IpTcpBlocked));
}

#[test]
fn service_response_clears_retry_flags_and_preserves_retry_after() {
    let mut out = DirectStageOutcome {
        report: ServiceTargetReport {
            id: "api".into(),
            category: "youtube".into(),
            label: "YouTube API".into(),
            host: "youtubei.googleapis.com".into(),
            port: 443,
            status: ServiceCheckStatus::DpiTlsBlock,
            resolved_ip: Some("142.250.0.1".into()),
            dns_ms: Some(12),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(25),
            tls_ok: Some(false),
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            http_status: None,
            retry_after: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_probes: Vec::new(),
            quic_rtt_ms: None,
            best_desync: None,
            strategies: Vec::new(),
            detail: None,
            profile_id: Some("pack_base".into()),
            service_id: Some("youtube".into()),
            root_cause: BlockRootCause::PathDpiTls,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        resolved_ip: None,
        alt_ips: Vec::new(),
        ws_endpoints: Vec::new(),
        needs_desync: true,
        needs_geo_ip_bypass: true,
        combo_desync: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
        port_override: None,
        ws_request_path: None,
        ws_target_hdr: None,
    };
    apply_service_response_to_outcome(
        &mut out,
        BlockRootCause::ServiceRateLimited,
        Some(429),
        Some("120".into()),
        "HTTP 429".into(),
    );
    assert!(!out.needs_desync);
    assert!(!out.needs_geo_ip_bypass);
    assert_eq!(out.report.status, ServiceCheckStatus::ServiceUnavailable);
    assert_eq!(out.report.root_cause, BlockRootCause::ServiceRateLimited);
    assert_eq!(out.report.http_status, Some(429));
    assert_eq!(out.report.retry_after.as_deref(), Some("120"));
    assert_eq!(out.report.tls_ok, Some(true));
    assert_eq!(out.report.detail.as_deref(), Some("HTTP 429"));
}

#[test]
fn cached_winner_prefers_host_then_category_and_scopes_penalties() {
    let mut req = AvailabilityDiagRequest {
        cached_desync_hint: Some(TcpDesyncMode::RawSplit),
        ..Default::default()
    };
    let spec = DynTargetSpec::from(QUICK_TARGETS[0]);
    assert_eq!(
        cached_strategy(&req, &spec),
        Some(DesyncStrategy::RawSplitSni)
    );
    req.compat_profile
        .sni_strategy_map
        .insert(spec.category.clone(), TcpDesyncMode::MssSplit);
    assert_eq!(
        cached_strategy(&req, &spec),
        Some(DesyncStrategy::MssSplitSni)
    );
    req.compat_profile
        .sni_strategy_map
        .insert(spec.host.clone(), TcpDesyncMode::RawMultiSplit);
    req.penalized_strategies
        .insert("unrelated".into(), vec!["raw_multisplit".into()]);
    assert_eq!(
        cached_strategy(&req, &spec),
        Some(DesyncStrategy::RawMultiSplitSni)
    );
    req.penalized_strategies
        .insert(spec.category.clone(), vec!["raw_multisplit".into()]);
    assert_eq!(cached_strategy(&req, &spec), None);
}

#[test]
fn ties_rank_consistently_and_timeout_is_distinct_from_cancellation() {
    for _ in 0..32 {
        let wins = HashMap::from([
            ("host_fake_split", (1, 20)),
            ("split1_disorder_sni", (1, 20)),
        ]);
        assert_eq!(
            rank_winning_strategy(wins, &BTreeMap::new(), "*").map(|(_, s)| s),
            Some("split1_disorder_sni")
        );
    }
    for cancelled in [false, true] {
        let report = failed_diagnostics(
            AvailabilityDiagMode::VerifyOnly,
            Instant::now(),
            &AtomicBool::new(cancelled),
            "diagnostics_timeout",
        );
        assert!(!report.ok);
        assert_eq!(
            report.error.as_deref(),
            Some(if cancelled {
                "cancelled"
            } else {
                "diagnostics_timeout"
            })
        );
    }
}

#[test]
fn http80_classifier_flags_external_dpi_redirect() {
    let clean = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.youtube.com/\r\n\r\n";
    assert_eq!(
        classify_http80_response(clean, "www.youtube.com"),
        (Some(301), false)
    );

    let dpi = "HTTP/1.1 302 Found\r\nLocation: http://warning.isp.example/block\r\n\r\n";
    assert_eq!(
        classify_http80_response(dpi, "discord.com"),
        (Some(302), true)
    );
}

#[tokio::test]
async fn paths_require_l7_progress_and_respect_trust_failure() {
    let mut ips = vec![
        IpAddr::from([8, 8, 8, 8]),
        IpAddr::from([1, 1, 1, 1]),
        IpAddr::from([9, 9, 9, 9]),
        IpAddr::from([0x2606u16, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]),
    ];
    prioritize_paths(&mut ips, &[IpAddr::from([1, 0, 0, 1])]);
    assert!(ips[1].is_ipv6());
    assert_eq!(ips[2], IpAddr::from([1, 0, 0, 1]));
    let path = |i: usize, ok: bool, cert: bool| {
        (
            ips[i],
            Some(1),
            DirectTlsL7Result {
                retry_after: None,
                direct_tls_ok: !cert,
                body_ok: ok,
                cert_mitm: cert,
                tls_rtt_ms: None,
                ttfb_ms: None,
                throughput_kbps: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                direct_err: None,
                l7_root_cause: BlockRootCause::None,
            },
        )
    };
    let won = select_checked_path(async { path(0, false, false) }, async {
        Some(path(1, true, false))
    })
    .await;
    assert_eq!(won.0, ips[1]);
    let failed =
        select_checked_path(async { path(0, false, true) }, async { panic!("no retry") }).await;
    assert!(failed.2.cert_mitm);
    let fast =
        select_checked_path(std::future::pending(), async { Some(path(1, true, false)) }).await;
    assert_eq!(fast.0, ips[1]);
}

#[test]
fn quic_initial_packet_has_valid_rfc9000_long_header() {
    let pkt = build_minimal_quic_initial();
    assert_eq!(pkt.len(), 1200);
    assert_eq!(pkt[0] & 0xf0, 0xc0);
    assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01]);
}

#[test]
fn summary_ranks_raw_split_and_split_above_disorder() {
    let targets = vec![
        ServiceTargetReport {
            id: "yt".to_string(),
            category: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("142.251.154.4".to_string()),
            dns_ms: Some(10),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(false),
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: Some(20),
            quic_ok: Some(false),
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("raw_split".to_string()),
            strategies: vec![
                StrategyProbeResult {
                    strategy: "raw_split".to_string(),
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
                    strategy: "split".to_string(),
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
                    strategy: "disorder".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(320),
                    ttfb_ms: None,
                    throughput_kbps: None,
                    body_ok: Some(true),
                    body_verified_64kb: None,
                    pq_hello_ok: None,
                    error: None,
                },
            ],
            detail: None,
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::None,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        ServiceTargetReport {
            id: "tg_ip".to_string(),
            category: "telegram".to_string(),
            label: "Telegram DC2 IP".to_string(),
            host: "149.154.167.50".to_string(),
            port: 443,
            status: ServiceCheckStatus::IpTcpBlocked,
            resolved_ip: Some("149.154.167.50".to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: false,
            tcp_rtt_ms: None,
            tls_ok: None,
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: None,
            strategies: Vec::new(),
            detail: None,
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::PathIpBlocked,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
    ];

    let summary = build_summary(true, vec!["9.9.9.9 (40 ms)".to_string()], true, &targets);
    assert!(summary.base_internet_ok);
    assert!(summary.quic_blocked);
    assert!(summary.telegram_ip_blocked);
    assert_eq!(
        summary.recommended_desync_mode,
        Some(TcpDesyncMode::RawSplit)
    );
    assert_eq!(
        summary.recommended_strategy_label.as_deref(),
        Some("raw_split")
    );
    assert_eq!(summary.bypass_ok_count, 1);
    assert_eq!(summary.blocked_count, 1);
    assert_eq!(summary.verdict_code, "desync_recommended");
}

#[tokio::test]
async fn loopback_non_tls_and_http80_probes_succeed_offline() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let protector: SharedProtector = Arc::new(NoopProtector);

    let accept_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await?;
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await?;
        Ok::<(), std::io::Error>(())
    });

    let spec = TargetSpec {
        id: "loop",
        category: "reference",
        label: "Loopback",
        host: "127.0.0.1",
        port,
        is_tls: false,
        fixed_ip: Some([127, 0, 0, 1]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    };
    let sem = Arc::new(Semaphore::new(4));
    let out = probe_target_direct_stage(
        super::super::direct_stage::DirectStageProbeReq {
            spec: DynTargetSpec::from(spec),
            mode: AvailabilityDiagMode::Quick,
            base_internet_ok: true,
            doh_list: Vec::new(),
            compat: LocalCompatProfile::default(),
            penalized: BTreeMap::new(),
            sem,
        },
        protector,
    )
    .await;
    let _ = accept_task.await;
    assert!(out.report.tcp_ok);
    assert_eq!(out.report.status, ServiceCheckStatus::OkDirect);
    assert!(!out.needs_desync);
    Ok(())
}

#[test]
fn http_body_probe_completion_handles_complete_small_responses_and_truncation() {
    let complete_302 = b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert_eq!(
        evaluate_http_body_probe_completion(complete_302, BODY_PROBE_CAP_BYTES, false),
        Some(true)
    );
    assert_eq!(
        evaluate_http_body_probe_completion(complete_302, BODY_PROBE_CAP_BYTES, true),
        Some(true)
    );

    let mut complete_404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1097\r\n\r\n".to_vec();
    complete_404.resize(complete_404.len() + 1097, b'x');
    assert_eq!(
        evaluate_http_body_probe_completion(&complete_404, BODY_PROBE_CAP_BYTES, true),
        Some(true)
    );

    let mut truncated_16k = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n".to_vec();
    truncated_16k.resize(truncated_16k.len() + 16_384, b'y');
    assert_eq!(
        evaluate_http_body_probe_completion(&truncated_16k, BODY_PROBE_CAP_BYTES, false),
        None
    );
    assert_eq!(
        evaluate_http_body_probe_completion(&truncated_16k, BODY_PROBE_CAP_BYTES, true),
        Some(false)
    );

    let mut truncated_chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4000\r\n".to_vec();
    truncated_chunked.resize(truncated_chunked.len() + 16_384, b'z');
    assert_eq!(
        evaluate_http_body_probe_completion(&truncated_chunked, BODY_PROBE_CAP_BYTES, true),
        Some(false)
    );

    let large_ok = vec![b'a'; BODY_PROBE_CAP_BYTES];
    assert_eq!(
        evaluate_http_body_probe_completion(&large_ok, BODY_PROBE_CAP_BYTES, false),
        Some(true)
    );
}

#[test]
fn summary_computes_per_category_recommended_modes() {
    let targets = vec![
        ServiceTargetReport {
            id: "yt".to_string(),
            category: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("142.251.154.4".to_string()),
            dns_ms: Some(10),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(false),
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: Some(20),
            quic_ok: Some(false),
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("raw_multisplit".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "raw_multisplit".to_string(),
                ok: true,
                tls_rtt_ms: Some(100),
                ttfb_ms: None,
                throughput_kbps: None,
                body_ok: Some(true),
                body_verified_64kb: None,
                pq_hello_ok: None,
                error: None,
            }],
            detail: None,
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::None,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        ServiceTargetReport {
            id: "dc".to_string(),
            category: "discord".to_string(),
            label: "Discord".to_string(),
            host: "discord.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("162.159.136.232".to_string()),
            dns_ms: Some(10),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(false),
            tls_rtt_ms: None,
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: Some(false),
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("mss_split".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "mss_split".to_string(),
                ok: true,
                tls_rtt_ms: Some(85),
                ttfb_ms: None,
                throughput_kbps: None,
                body_ok: None,
                body_verified_64kb: None,
                pq_hello_ok: None,
                error: None,
            }],
            detail: None,
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::None,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
    ];

    let summary = build_summary(true, vec!["9.9.9.9 (40 ms)".to_string()], false, &targets);
    assert_eq!(
        summary.recommended_category_modes.get("youtube"),
        Some(&TcpDesyncMode::RawMultiSplit)
    );
    assert_eq!(
        summary.recommended_category_modes.get("discord"),
        Some(&TcpDesyncMode::MssSplit)
    );
}

#[test]
fn quick_and_full_include_wave2_and_ws_dc_ips() {
    let quick = select_strategies_for_mode(AvailabilityDiagMode::Quick, TcpDesyncMode::Auto);
    let full = select_strategies_for_mode(AvailabilityDiagMode::Full, TcpDesyncMode::Auto);
    assert!(quick.contains(&DesyncStrategy::RawOobSni));
    assert!(quick.contains(&DesyncStrategy::RawDisorderSni));
    assert!(full.contains(&DesyncStrategy::HybridMssOob));
    assert!(full.contains(&DesyncStrategy::SniMicroLadder));
    assert!(FULL_EXTRA_TARGETS
        .iter()
        .any(|t| t.id == "telegram_ws4" && t.check_ws_upgrade));

    let ws_target = ServiceTargetReport {
        id: "telegram_ws2".to_string(),
        category: "telegram".to_string(),
        label: "Telegram WS".to_string(),
        host: "zws2.web.telegram.org".to_string(),
        port: 443,
        status: ServiceCheckStatus::OkWithDesync,
        resolved_ip: Some("149.154.167.99".to_string()),
        dns_ms: None,
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(30),
        tls_ok: Some(false),
        tls_rtt_ms: None,
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: None,
        http_dpi_redirect: false,
        body_probe_kb: None,
        quic_ok: None,
        quic_rtt_ms: None,
        quic_probes: Vec::new(),
        best_desync: Some("hybrid_mss_oob".to_string()),
        strategies: vec![StrategyProbeResult {
            strategy: "hybrid_mss_oob".to_string(),
            ok: true,
            tls_rtt_ms: Some(125),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: None,
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        }],
        detail: None,
        profile_id: None,
        service_id: None,
        root_cause: BlockRootCause::None,
        winning_method: None,
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: None,
    };
    let summary = build_summary(true, vec![], false, &[ws_target]);
    assert_eq!(
        summary.recommended_category_modes.get("telegram"),
        Some(&TcpDesyncMode::HybridMssOob)
    );
    assert_eq!(
        summary.recommended_telegram_dc_ips.get(&2),
        Some(&"149.154.167.99".to_string())
    );
}
