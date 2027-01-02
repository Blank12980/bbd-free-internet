use super::super::summary::*;
use super::super::targets::*;
use super::super::wave::*;
use super::super::*;
use bootfi_model::{
    BlockRootCause, DomainProfileConfig, DomainRouteAction, DomainStrategyMethod,
    LocalCompatProfile, LockLayerState, ServiceTargetReport, StrategyProbeResult,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn regression_focused_domain_targets_skip_ws_injection_and_web_tg_does_not_mark_passing() {
    use bootfi_model::{DomainDnsPolicy, DomainProbeSpec, DomainServiceRule};
    let make_rep =
        |id: &str, host: &str, status: ServiceCheckStatus, strats: Vec<StrategyProbeResult>| {
            ServiceTargetReport {
                id: id.to_string(),
                category: "telegram".to_string(),
                label: id.to_string(),
                host: host.to_string(),
                port: 443,
                status,
                resolved_ip: Some("149.154.167.50".to_string()),
                dns_ms: Some(10),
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
                .then_some(45),
                ttfb_ms: None,
                throughput_kbps: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: strats.first().map(|s| s.strategy.clone()),
                strategies: strats,
                detail: None,
                profile_id: Some("pack_base".to_string()),
                service_id: Some("telegram".to_string()),
                root_cause: BlockRootCause::None,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            }
        };
    let profiles = vec![DomainProfileConfig {
        id: "pack_base".to_string(),
        name: "Base".to_string(),
        description: String::new(),
        enabled: true,
        builtin: true,
        strategy_chain: vec![
            DomainStrategyMethod::Direct,
            DomainStrategyMethod::DpiDesync,
        ],
        rules: vec![DomainServiceRule {
            id: "telegram".to_string(),
            label: "Telegram".to_string(),
            enabled: true,
            domains: vec!["web.telegram.org".to_string()],
            cidrs: vec![],
            action: DomainRouteAction::Auto,
            dns_policy: DomainDnsPolicy::CleanDoh,
            block_quic_443: false,
            udp_voice_compat: false,
            telegram_ws_bridge: true,
            probes: vec![DomainProbeSpec {
                host: "web.telegram.org".to_string(),
                port: 443,
                is_tls: true,
                http_path: "/".to_string(),
                ok_http_statuses: vec![200],
                check_body_20kb: false,
                check_ws_upgrade: false,
                check_geo_block: false,
                geo_block_markers: vec![],
                check_quic: false,
            }],
            resolved_binding: None,
            resolved_by_host: Default::default(),
        }],
    }];
    let targets =
        build_targets_from_domain_profiles_scoped(&profiles, AvailabilityDiagMode::Full, true);
    assert!(
        targets
            .iter()
            .all(|t| !t.host.starts_with("kws2.") && !t.host.starts_with("kws4.")),
        "focused run must not inject kws2/kws4 probes"
    );

    let web_ok = make_rep(
        "pack_base_telegram",
        "web.telegram.org",
        ServiceCheckStatus::OkDirect,
        vec![],
    );
    let mut ip_blocked = make_rep(
        "pack_base_telegram_ip",
        "149.154.167.50",
        ServiceCheckStatus::IpTcpBlocked,
        vec![],
    );
    ip_blocked.root_cause = BlockRootCause::PathIpBlocked;
    let summary = build_summary(true, Vec::new(), false, &[web_ok, ip_blocked]);
    let tg_binding = summary
        .resolved_service_strategies
        .get("pack_base:telegram");
    assert_eq!(
        tg_binding.map(|b| b.root_cause),
        Some(BlockRootCause::PathIpBlocked),
        "web.telegram.org alone must not mask blocked telegram DC IP as passing"
    );
    assert!(summary
        .resolved_service_strategies
        .contains_key("pack_base:telegram@web.telegram.org"));
}

#[test]
fn regression_verdict_code_prefers_desync_recommended_when_bypass_ok() {
    let ok = ServiceTargetReport {
        id: "pack_base_youtube".to_string(),
        category: "youtube".to_string(),
        label: "YouTube".to_string(),
        host: "www.youtube.com".to_string(),
        port: 443,
        status: ServiceCheckStatus::OkWithDesync,
        resolved_ip: Some("142.250.0.1".to_string()),
        dns_ms: Some(10),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(20),
        tls_ok: Some(true),
        tls_rtt_ms: Some(45),
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: Some(200),
        http_dpi_redirect: false,
        body_probe_kb: None,
        quic_ok: None,
        quic_rtt_ms: None,
        quic_probes: Vec::new(),
        best_desync: Some("raw_split".to_string()),
        strategies: vec![StrategyProbeResult {
            strategy: "raw_split".to_string(),
            ok: true,
            tls_rtt_ms: Some(45),
            ttfb_ms: None,
            throughput_kbps: None,
            body_ok: None,
            body_verified_64kb: None,
            pq_hello_ok: None,
            error: None,
        }],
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
    let summary = build_summary(true, Vec::new(), false, &[ok]);
    assert_eq!(summary.bypass_ok_count, 1);
    assert_eq!(summary.verdict_code, "desync_recommended");
}

#[test]
fn iter2_tls_record_split_disabled_filters_all_tlsrec_strategies_in_wave_and_cache() {
    let spec = DynTargetSpec {
        id: "yt".to_string(),
        category: "youtube".to_string(),
        label: "YT".to_string(),
        host: "www.youtube.com".to_string(),
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_ws_upgrade: false,
        l7_spec: None,
        check_quic: false,
        profile_id: None,
        service_id: None,
        strategy_chain: Vec::new(),
    };
    let mut req = AvailabilityDiagRequest {
        mode: AvailabilityDiagMode::Full,
        compat_profile: LocalCompatProfile {
            tls_record_split: false,
            ..LocalCompatProfile::default()
        },
        ..AvailabilityDiagRequest::default()
    };
    for mode in [
        TcpDesyncMode::WinClampMssDisorder,
        TcpDesyncMode::TlsRecMicro16,
        TcpDesyncMode::Disorder1TlsRecSni,
    ] {
        req.cached_desync_hint = Some(mode);
        assert_eq!(cached_strategy(&req, &spec), None);
    }
    req.cached_desync_hint = Some(TcpDesyncMode::RawSplit);
    assert_eq!(
        cached_strategy(&req, &spec),
        Some(DesyncStrategy::RawSplitSni)
    );

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => panic!("runtime init failed: {e}"),
    };
    let wres = rt.block_on(run_target_strategy_wave(
        super::super::wave::StrategyWaveReq {
            spec,
            primary_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            ws_endpoints: Vec::new(),
            port_override: Some(1),
            ws_request_path: None,
            ws_target_hdr: None,
            wave: &[
                DesyncStrategy::WinClampMssDisorder,
                DesyncStrategy::TlsRecMicro16,
                DesyncStrategy::Disorder1TlsRecSni,
            ],
            max_wins_needed: 1,
            wave_budget: Duration::from_millis(500),
            tls_timeout: Duration::from_millis(300),
            compat: req.compat_profile.clone(),
            sem: Arc::new(Semaphore::new(2)),
            cancel: Arc::new(AtomicBool::new(false)),
        },
        Arc::new(crate::NoopProtector),
    ));
    assert!(wres.results.is_empty());
}

#[test]
fn iter2_role_penalty_demotes_category_default_without_cross_penalizing_sibling_role() {
    let mut penalized = BTreeMap::new();
    penalized.insert("youtube.video".to_string(), vec!["raw_oob".to_string()]);
    assert!(is_strategy_penalized(
        &penalized,
        "youtube.video",
        "raw_oob"
    ));
    assert!(is_strategy_penalized(&penalized, "youtube", "raw_oob"));
    assert!(!is_strategy_penalized(&penalized, "youtube.api", "raw_oob"));

    let target = ServiceTargetReport {
        id: "yt_video".to_string(),
        category: "youtube".to_string(),
        label: "YT Video".to_string(),
        host: "rr1.googlevideo.com".to_string(),
        port: 443,
        status: ServiceCheckStatus::OkWithDesync,
        resolved_ip: Some("142.250.74.14".to_string()),
        dns_ms: Some(5),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(20),
        tls_ok: Some(true),
        tls_rtt_ms: Some(40),
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: Some(200),
        http_dpi_redirect: false,
        body_probe_kb: None,
        quic_ok: None,
        quic_rtt_ms: None,
        quic_probes: Vec::new(),
        best_desync: Some("raw_oob".to_string()),
        strategies: vec![
            StrategyProbeResult {
                strategy: "raw_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(40),
                ttfb_ms: None,
                throughput_kbps: None,
                body_ok: None,
                body_verified_64kb: None,
                pq_hello_ok: None,
                error: None,
            },
            StrategyProbeResult {
                strategy: "raw_split".to_string(),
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
        detail: None,
        profile_id: Some("base_pack".to_string()),
        service_id: Some("youtube".to_string()),
        root_cause: BlockRootCause::PathDpiTls,
        winning_method: Some(DomainStrategyMethod::DpiDesync),
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: None,
    };
    let summary = build_summary_with_smart_dns_and_penalties(
        true,
        Vec::new(),
        false,
        &[target],
        Vec::new(),
        &penalized,
    );
    assert_eq!(
        summary.recommended_category_modes.get("youtube").copied(),
        Some(TcpDesyncMode::RawSplit)
    );
}

#[test]
fn iter2_summary_preserves_host_binding_for_alt_https_port() {
    let target = ServiceTargetReport {
        id: "discord_api".to_string(),
        category: "discord".to_string(),
        label: "Discord".to_string(),
        host: "discord.com".to_string(),
        port: 8443,
        status: ServiceCheckStatus::OkDirect,
        resolved_ip: Some("162.159.135.42".to_string()),
        dns_ms: Some(5),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(25),
        tls_ok: Some(true),
        tls_rtt_ms: Some(55),
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: Some(200),
        http_dpi_redirect: false,
        body_probe_kb: None,
        quic_ok: None,
        quic_rtt_ms: None,
        quic_probes: Vec::new(),
        best_desync: None,
        strategies: Vec::new(),
        detail: None,
        profile_id: Some("base_pack".to_string()),
        service_id: Some("discord".to_string()),
        root_cause: BlockRootCause::None,
        winning_method: Some(DomainStrategyMethod::Direct),
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: Some(LockLayerState {
            whitelist_blocked: true,
            whitelist_bypass: Some("cf_clean_edge:162.159.135.42:8443".to_string()),
            unlocked: true,
            ..LockLayerState::default()
        }),
    };
    let summary = build_summary(true, Vec::new(), false, &[target]);
    let binding = summary
        .resolved_service_strategies
        .get("base_pack:discord@discord.com");
    assert!(binding.is_some());
    assert_eq!(binding.and_then(|b| b.edge_port_override), Some(8443));
}

#[test]
fn bug080_report_to_telemetry_v2_events_uses_snake_case_and_exploration_gate() {
    let target = ServiceTargetReport {
        id: "yt_main".to_string(),
        category: "youtube".to_string(),
        label: "YouTube".to_string(),
        host: "youtube.com".to_string(),
        port: 443,
        status: ServiceCheckStatus::OkDirect,
        resolved_ip: Some("142.250.74.14".to_string()),
        dns_ms: Some(12),
        dns_hijacked: false,
        tcp_ok: true,
        tcp_rtt_ms: Some(20),
        tls_ok: Some(true),
        tls_rtt_ms: Some(45),
        ttfb_ms: None,
        throughput_kbps: None,
        retry_after: None,
        http_status: Some(200),
        http_dpi_redirect: false,
        body_probe_kb: Some(16),
        quic_ok: Some(true),
        quic_rtt_ms: Some(40),
        quic_probes: Vec::new(),
        best_desync: None,
        strategies: Vec::new(),
        detail: None,
        profile_id: None,
        service_id: None,
        root_cause: BlockRootCause::None,
        winning_method: Some(DomainStrategyMethod::Direct),
        smart_dns_id: None,
        backup_smart_dns_id: None,
        proxy_node_id: None,
        lock_diagnosis: None,
    };
    let geo_target = ServiceTargetReport {
        id: "geo_svc".to_string(),
        status: ServiceCheckStatus::GeoBlocked,
        ..target.clone()
    };
    let mut summary = build_summary(
        true,
        Vec::new(),
        false,
        &[target.clone(), geo_target.clone()],
    );
    summary.whitelist_active = true;
    let report = AvailabilityDiagReport {
        ok: true,
        mode: AvailabilityDiagMode::Quick,
        elapsed_ms: 100,
        targets: vec![target, geo_target],
        summary,
        partial: false,
        error: None,
    };
    let events = report_to_telemetry_v2_events(&report, "ep-1", 1_700_000_000, "wifi", None, 0);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].outcome.status, "ok_direct");
    assert!(!events[0].is_exploration);
    assert_eq!(
        events[1].diag.diff_outcome,
        bootfi_model::TelemetryDiffOutcome::TlsOkL7Geo403
    );
}
