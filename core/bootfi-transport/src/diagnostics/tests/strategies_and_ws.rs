use super::super::strategy_select::*;
use super::super::summary::*;
use super::super::targets::*;
use super::super::telegram_probe::build_interleaved_ws_endpoints;
use super::super::*;
use crate::telegram_ws::TELEGRAM_WS_PRIMARY_GATEWAY_IP;
use bootfi_model::{
    BlockRootCause, DomainStrategyMethod, ServiceTargetReport, StrategyProbeResult,
};
use std::net::{IpAddr, Ipv4Addr};

use crate::socket::NoopProtector;

#[tokio::test]
async fn cancelled_diagnostics_returns_promptly_and_streams_cancelled_stage() {
    let cancel = Arc::new(AtomicBool::new(true));
    let events = Arc::new(parking_lot::Mutex::new(Vec::<DiagProgressEvent>::new()));
    let events_cb = Arc::clone(&events);
    let sink: DiagProgressSink = Arc::new(move |ev| events_cb.lock().push(ev));
    let rep = run_availability_diagnostics_with_progress(
        &AvailabilityDiagRequest::default(),
        Arc::new(NoopProtector),
        Some(sink),
        cancel,
    )
    .await;
    assert!(!rep.ok);
    assert_eq!(rep.error.as_deref(), Some("cancelled"));
    let log = events.lock();
    assert!(log
        .iter()
        .any(|e| e.stage == "cancelled" && e.progress_pct == 100));
}

#[test]
fn interleaved_ws_endpoints_prioritize_tier0_and_span_distinct_ips() {
    let gw220 = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
    let gw99 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99));
    let gw41 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41));
    let reachable = vec![
        (1, 5, gw41),
        (1, 12, gw99),
        (0, 45, gw220),
        (1, 50, IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205))),
    ];
    let eps = build_interleaved_ws_endpoints(
        reachable,
        "kws2.web.telegram.org",
        "zws2.web.telegram.org",
        "venus.web.telegram.org",
    );
    // First 3 slots MUST be kws2 across 3 distinct gateway IPs, Tier 0 (.220) first!
    assert_eq!(eps[0], (gw220, "kws2.web.telegram.org".to_string()));
    assert_eq!(eps[1], (gw41, "kws2.web.telegram.org".to_string()));
    assert_eq!(eps[2], (gw99, "kws2.web.telegram.org".to_string()));
    assert_eq!(eps[3], (gw220, "zws2.web.telegram.org".to_string()));
}

#[test]
fn all_new_strategies_have_canonical_ranks() {
    for name in [
        "split1_disorder_sni",
        "disorder1_tlsrec_sni",
        "host_fake_split",
        "fake_ttl3_tlsrec_oob",
        "multi_disorder_sni",
        "early_two",
        "early_four",
        "early_name",
        "early_two_paced",
        "early_four_paced",
        "early_name_paced",
        "winclamp_mss_disorder",
    ] {
        assert!(
            canonical_strategy_info(name).is_some(),
            "missing canonical info for {name}"
        );
        assert!(strategy_order_rank(name) < 99, "missing rank for {name}");
    }
}

#[test]
fn summary_excludes_cloudflare_ips_from_telegram_dc_overrides_and_clears_ip_block() {
    let targets = vec![
        ServiceTargetReport {
            id: "telegram_dc2_ip".to_string(),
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
        ServiceTargetReport {
            id: "telegram_ws2".to_string(),
            category: "telegram".to_string(),
            label: "Telegram WS Gateway".to_string(),
            host: "kws2.pclead.co.uk".to_string(),
            port: 80,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("162.159.136.232".to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(295),
            tls_ok: None,
            tls_rtt_ms: Some(295),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("cf_ws80".to_string()),
            strategies: Vec::new(),
            detail: Some("CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)".to_string()),
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::None,
            winning_method: Some(DomainStrategyMethod::TelegramWs),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
    ];

    let summary = build_summary(true, vec![], false, &targets);
    assert!(!summary.telegram_ip_blocked);
    assert!(summary.recommended_telegram_dc_ips.is_empty());
    assert_eq!(summary.bypass_ok_count, 1);
}

#[test]
fn domain_profiles_build_targets_respects_enabled_order_and_deduplicates_services() {
    use bootfi_model::config::{
        DomainDnsPolicy, DomainProbeSpec, DomainProfileConfig, DomainRouteAction, DomainServiceRule,
    };
    let p1 = DomainProfileConfig {
        id: "pack_ai".to_string(),
        name: "ИИ".to_string(),
        description: String::new(),
        enabled: true,
        builtin: true,
        strategy_chain: Vec::new(),
        rules: vec![DomainServiceRule {
            id: "chatgpt".to_string(),
            label: "ChatGPT".to_string(),
            enabled: true,
            domains: vec!["chatgpt.com".to_string(), "api.openai.com".to_string()],
            cidrs: vec![],
            action: DomainRouteAction::Auto,
            dns_policy: DomainDnsPolicy::SmartDns { provider_id: None },
            block_quic_443: false,
            udp_voice_compat: false,
            telegram_ws_bridge: false,
            probes: vec![DomainProbeSpec {
                host: "chatgpt.com".to_string(),
                port: 443,
                http_path: "/".to_string(),
                ok_http_statuses: vec![200, 302, 403],
                geo_block_markers: vec![],
                check_geo_block: true,
                check_body_20kb: false,
                check_quic: false,
                check_ws_upgrade: false,
                is_tls: true,
            }],
            resolved_binding: None,
            resolved_by_host: Default::default(),
        }],
    };
    let mut p_disabled = p1.clone();
    p_disabled.id = "pack_disabled".to_string();
    p_disabled.enabled = false;

    let targets =
        build_targets_from_domain_profiles(&[p_disabled, p1], AvailabilityDiagMode::Quick);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].id, "pack_ai_chatgpt");
    assert_eq!(targets[0].host, "chatgpt.com");
    assert_eq!(targets[0].profile_id.as_deref(), Some("pack_ai"));
    assert_eq!(targets[0].service_id.as_deref(), Some("chatgpt"));
    assert_eq!(
        targets[0].l7_spec.as_ref().map(|s| s.http_path.as_str()),
        Some("/")
    );
}

#[test]
fn build_targets_always_injects_telegram_ws2_when_rule_lacks_it() {
    use bootfi_model::config::{
        DomainDnsPolicy, DomainProbeSpec, DomainProfileConfig, DomainRouteAction, DomainServiceRule,
    };
    let p = DomainProfileConfig {
        id: "pack_base".to_string(),
        name: "Base Pack".to_string(),
        description: String::new(),
        enabled: true,
        builtin: true,
        strategy_chain: Vec::new(),
        rules: vec![DomainServiceRule {
            id: "telegram".to_string(),
            label: "Telegram".to_string(),
            enabled: true,
            domains: vec!["t.me".to_string(), "web.telegram.org".to_string()],
            cidrs: Vec::new(),
            action: DomainRouteAction::Auto,
            dns_policy: DomainDnsPolicy::CleanDoh,
            block_quic_443: false,
            udp_voice_compat: false,
            telegram_ws_bridge: true,
            probes: vec![
                DomainProbeSpec {
                    host: "149.154.167.50".to_string(),
                    port: 443,
                    http_path: "/".to_string(),
                    ok_http_statuses: Vec::new(),
                    geo_block_markers: Vec::new(),
                    check_geo_block: false,
                    check_body_20kb: false,
                    check_quic: false,
                    check_ws_upgrade: false,
                    is_tls: false,
                },
                DomainProbeSpec {
                    host: "web.telegram.org".to_string(),
                    port: 443,
                    http_path: "/".to_string(),
                    ok_http_statuses: vec![200, 302],
                    geo_block_markers: Vec::new(),
                    check_geo_block: false,
                    check_body_20kb: false,
                    check_quic: false,
                    check_ws_upgrade: false,
                    is_tls: true,
                },
            ],
            resolved_binding: None,
            resolved_by_host: Default::default(),
        }],
    };

    let quick_targets =
        build_targets_from_domain_profiles(std::slice::from_ref(&p), AvailabilityDiagMode::Quick);
    assert!(quick_targets
        .iter()
        .any(|t| t.host == "kws2.web.telegram.org" && t.check_ws_upgrade));

    let full_targets = build_targets_from_domain_profiles(&[p], AvailabilityDiagMode::Full);
    assert!(full_targets
        .iter()
        .any(|t| t.host == "kws2.web.telegram.org" && t.check_ws_upgrade));
    assert!(full_targets
        .iter()
        .any(|t| t.host == "kws4.web.telegram.org" && t.check_ws_upgrade));
}

#[test]
fn summary_collects_proxy_and_relay_strategies_and_ignores_service_outage() {
    let targets = vec![
        ServiceTargetReport {
            id: "chatgpt".to_string(),
            category: "chatgpt".to_string(),
            label: "ChatGPT".to_string(),
            host: "chatgpt.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkViaProxy,
            resolved_ip: Some("185.1.1.1".to_string()),
            dns_ms: Some(35),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(45),
            tls_ok: Some(true),
            tls_rtt_ms: Some(90),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: Some(200),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("Proxy EU".to_string()),
            strategies: Vec::new(),
            detail: None,
            profile_id: Some("pack_ai".to_string()),
            service_id: Some("chatgpt".to_string()),
            root_cause: BlockRootCause::ServiceGeoBlocked,
            winning_method: Some(DomainStrategyMethod::UserProxy),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: Some("proxy-1".to_string()),
            lock_diagnosis: None,
        },
        ServiceTargetReport {
            id: "claude".to_string(),
            category: "claude".to_string(),
            label: "Claude".to_string(),
            host: "claude.ai".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkViaRelay,
            resolved_ip: None,
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(110),
            tls_ok: Some(true),
            tls_rtt_ms: Some(110),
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
            profile_id: Some("pack_ai".to_string()),
            service_id: Some("claude".to_string()),
            root_cause: BlockRootCause::ServiceGeoBlocked,
            winning_method: Some(DomainStrategyMethod::WssRelay),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: Some("relay-1".to_string()),
            lock_diagnosis: None,
        },
        ServiceTargetReport {
            id: "gemini".to_string(),
            category: "gemini".to_string(),
            label: "Google AI".to_string(),
            host: "gemini.google.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::ServiceUnavailable,
            resolved_ip: Some("142.250.1.1".to_string()),
            dns_ms: Some(25),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(30),
            tls_ok: Some(true),
            tls_rtt_ms: Some(60),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: Some(503),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: None,
            strategies: Vec::new(),
            detail: Some("Origin HTTP 503 outage".to_string()),
            profile_id: Some("pack_ai".to_string()),
            service_id: Some("gemini".to_string()),
            root_cause: BlockRootCause::ServiceOutage,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
    ];

    let summary = build_summary_with_smart_dns(
        true,
        vec!["1.1.1.1 (20 ms)".to_string()],
        false,
        &targets,
        Vec::new(),
    );
    assert_eq!(summary.bypass_ok_count, 2);
    assert_eq!(summary.blocked_count, 0);
    assert_eq!(summary.resolved_service_strategies.len(), 4);
    assert_eq!(
        summary
            .resolved_service_strategies
            .get("pack_ai:chatgpt@chatgpt.com"),
        summary.resolved_service_strategies.get("pack_ai:chatgpt")
    );
    assert_eq!(
        summary
            .resolved_service_strategies
            .get("pack_ai:claude@claude.ai"),
        summary.resolved_service_strategies.get("pack_ai:claude")
    );
    let chatgpt = summary.resolved_service_strategies.get("pack_ai:chatgpt");
    assert_eq!(
        chatgpt.map(|s| s.method),
        Some(DomainStrategyMethod::UserProxy)
    );
    assert_eq!(
        chatgpt.and_then(|s| s.proxy_node_id.as_deref()),
        Some("proxy-1")
    );
    let claude = summary.resolved_service_strategies.get("pack_ai:claude");
    assert_eq!(
        claude.map(|s| s.method),
        Some(DomainStrategyMethod::WssRelay)
    );
    assert_eq!(
        claude.and_then(|s| s.proxy_node_id.as_deref()),
        Some("relay-1")
    );
}

#[test]
fn summary_upgrades_direct_service_binding_when_sibling_target_needs_desync() {
    let targets = vec![
        ServiceTargetReport {
            id: "pack_base_youtube".to_string(),
            category: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkDirect,
            resolved_ip: Some("142.250.74.14".to_string()),
            dns_ms: Some(18),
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
            body_probe_kb: Some(20),
            quic_ok: Some(false),
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: None,
            strategies: Vec::new(),
            detail: Some("Direct TLS + L7 OK".to_string()),
            profile_id: Some("pack_base".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause: BlockRootCause::None,
            winning_method: Some(DomainStrategyMethod::Direct),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        ServiceTargetReport {
            id: "pack_base_youtube_2".to_string(),
            category: "youtube".to_string(),
            label: "YouTube (youtubei.googleapis.com)".to_string(),
            host: "youtubei.googleapis.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("142.250.74.10".to_string()),
            dns_ms: Some(15),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(22),
            tls_ok: Some(true),
            tls_rtt_ms: Some(60),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: Some(204),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("raw_split".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "raw_split".to_string(),
                ok: true,
                tls_rtt_ms: Some(60),
                ttfb_ms: None,
                throughput_kbps: None,
                body_ok: None,
                body_verified_64kb: None,
                pq_hello_ok: None,
                error: None,
            }],
            detail: Some("Bypassed with raw_split".to_string()),
            profile_id: Some("pack_base".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause: BlockRootCause::PathDpiTls,
            winning_method: Some(DomainStrategyMethod::DpiDesync),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
    ];

    let summary = build_summary_with_smart_dns(
        true,
        vec!["9.9.9.9 (18 ms)".to_string()],
        true,
        &targets,
        Vec::new(),
    );
    let yt = summary.resolved_service_strategies.get("pack_base:youtube");
    assert_eq!(yt.map(|s| s.method), Some(DomainStrategyMethod::DpiDesync));
    assert_eq!(
        yt.and_then(|s| s.desync_mode),
        Some(TcpDesyncMode::RawSplit)
    );
}
