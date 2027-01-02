use crate::local_compat::{strategy_name, DesyncFirstWriteStream, DesyncStrategy};
use crate::socket::{connect_tcp_protected, SharedProtector, SocketProtector};
use crate::telegram_ws::{
    build_ws_relay_request_path, cloudflare_relay_edge_fallbacks, parse_telegram_ws_relay_url,
    probe_cf_proxy_for_dc_filtered, probe_telegram_ws_e2e_over_stream, telegram_ip_to_dc,
    verify_mtproto_over_tcp, TELEGRAM_WS_PRIMARY_GATEWAY_IP,
};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{
    BlockRootCause, DomainStrategyMethod, LocalCompatProfile, ServiceCheckStatus,
    ServiceTargetReport,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::direct_helpers::DirectStageOutcome;
use super::doh::*;
use super::strategy_select::is_strategy_penalized;
use super::targets::*;

/// Builds an interleaved `(ip, domain)` endpoint list ordered by priority `(tier, rtt_ms)` so
/// primary host checks iterate up to 3 distinct verified WS gateway IPs before trying alt domains.
pub(crate) fn build_interleaved_ws_endpoints(
    mut reachable: Vec<(u8, u32, IpAddr)>,
    primary: &str,
    alt: &str,
    planet: &str,
) -> Vec<(IpAddr, String)> {
    reachable.sort_by_key(|(tier, rtt, _)| (*tier, *rtt));
    let mut top_ips: Vec<IpAddr> = Vec::with_capacity(3);
    for (_, _, ip) in reachable {
        if !top_ips.contains(&ip) {
            top_ips.push(ip);
            if top_ips.len() >= 3 {
                break;
            }
        }
    }
    let mut endpoints = Vec::with_capacity(top_ips.len() * 3);
    for &ip in &top_ips {
        endpoints.push((ip, primary.to_string()));
    }
    for &ip in &top_ips {
        endpoints.push((ip, alt.to_string()));
    }
    for &ip in top_ips.iter().take(2) {
        endpoints.push((ip, planet.to_string()));
    }
    endpoints
}

/// Discovers up to 3 TCP-443 reachable verified Telegram WebSocket gateway endpoints `(ip, domain)` across
/// user overrides, proven `*.web.telegram.org` gateways, and DoH A/AAAA records (excluding raw MTProto test DCs).
pub(super) async fn discover_telegram_ws_endpoints(
    spec: &DynTargetSpec,
    doh_list: &[WorkingDoh],
    compat: &LocalCompatProfile,
    sem: &Arc<Semaphore>,
    protector: SharedProtector,
) -> Vec<(IpAddr, String)> {
    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    let primary_host = if spec.host.contains("web.telegram.org") {
        spec.host.clone()
    } else {
        format!("kws{dc_id}.web.telegram.org")
    };
    let alt_host = format!("zws{dc_id}.web.telegram.org");
    let planet_host = match dc_id {
        4 => "vesta.web.telegram.org".to_string(),
        _ => "venus.web.telegram.org".to_string(),
    };

    let mut tiered_ips: Vec<(u8, IpAddr)> = Vec::with_capacity(16);
    let mut push_ip = |tier: u8, ip: IpAddr| {
        if let Some(existing) = tiered_ips
            .iter_mut()
            .find(|(_, existing_ip)| *existing_ip == ip)
        {
            existing.0 = existing.0.min(tier);
        } else {
            tiered_ips.push((tier, ip));
        }
    };

    if let Some(custom) = compat
        .telegram_dc_ips
        .get(&dc_id)
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        push_ip(0, custom);
    }
    push_ip(0, IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP));

    for gw_ip in [
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 222)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 223)),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        )),
    ] {
        push_ip(1, gw_ip);
    }

    if !doh_list.is_empty() {
        let doh_fut1 = resolve_via_doh_ips(
            &primary_host,
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let doh_fut2 =
            resolve_via_doh_ips(&alt_host, doh_list, Duration::from_millis(1200), &protector);
        let doh_fut3 = resolve_via_doh_ips(
            &planet_host,
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let doh_fut4 = resolve_via_doh_ips(
            "web.telegram.org",
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let ((ips1, _), (ips2, _), (ips3, _), (ips4, _)) =
            tokio::join!(doh_fut1, doh_fut2, doh_fut3, doh_fut4);
        for ip in ips1.into_iter().chain(ips2).chain(ips3).chain(ips4) {
            push_ip(1, ip);
        }
    }

    let mut tcp_set = JoinSet::new();
    for (tier, ip) in tiered_ips {
        let prot = Arc::clone(&protector);
        let sem_c = Arc::clone(sem);
        tcp_set.spawn(async move {
            let _permit = sem_c.acquire().await.ok();
            let started = Instant::now();
            let res = connect_tcp_protected(
                SocketAddr::new(ip, 443),
                Duration::from_millis(2400),
                prot.as_ref(),
                true,
            )
            .await;
            (tier, ip, res.is_ok(), started.elapsed().as_millis() as u32)
        });
    }

    let mut reachable: Vec<(u8, u32, IpAddr)> = Vec::new();
    while let Some(res) = tcp_set.join_next().await {
        if let Ok((tier, ip, true, rtt)) = res {
            reachable.push((tier, rtt, ip));
        }
    }

    build_interleaved_ws_endpoints(reachable, &primary_host, &alt_host, &planet_host)
}

pub(super) async fn probe_telegram_alt_ports(
    sem: &Arc<Semaphore>,
    protector: SharedProtector,
) -> Option<(IpAddr, u16, u32)> {
    const ALT_IPS: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
        IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
        )),
    ];
    let mut set = JoinSet::new();
    for &ip in ALT_IPS {
        let ports: &[u16] = if ip.is_ipv6() {
            &[443, 5222, 80]
        } else {
            &[5222, 80]
        };
        let dc_id = telegram_ip_to_dc(ip).map(|(dc, _)| dc).unwrap_or(2);
        for &port in ports {
            let prot = Arc::clone(&protector);
            let sem_c = Arc::clone(sem);
            set.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let started = Instant::now();
                let ok = match connect_tcp_protected(
                    SocketAddr::new(ip, port),
                    Duration::from_millis(1900),
                    prot.as_ref(),
                    true,
                )
                .await
                {
                    Ok(mut tcp) => {
                        verify_mtproto_over_tcp(&mut tcp, dc_id, Duration::from_millis(1800))
                            .await
                            .is_ok()
                    }
                    Err(_) => false,
                };
                (ip, port, ok, started.elapsed().as_millis() as u32)
            });
        }
    }
    let mut best: Option<(IpAddr, u16, u32)> = None;
    while let Some(res) = set.join_next().await {
        if let Ok((ip, port, true, rtt)) = res {
            if best.is_none_or(|(_, _, brtt)| rtt < brtt) {
                best = Some((ip, port, rtt));
            }
        }
    }
    best
}

pub(super) struct TgWsRelayProbeReq<'a> {
    pub(super) spec: &'a DynTargetSpec,
    pub(super) relay_raw: &'a str,
    pub(super) doh_list: &'a [WorkingDoh],
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) dns_timeout: Duration,
    pub(super) tcp_timeout: Duration,
    pub(super) tls_timeout: Duration,
}

pub(super) async fn probe_telegram_ws_relay_direct(
    req: TgWsRelayProbeReq<'_>,
    protector: SharedProtector,
) -> Option<DirectStageOutcome> {
    let TgWsRelayProbeReq {
        spec,
        relay_raw,
        doh_list,
        compat,
        dns_timeout,
        tcp_timeout,
        tls_timeout,
    } = req;
    let relay = parse_telegram_ws_relay_url(relay_raw)?;
    let mut relay_ips: Vec<IpAddr> = Vec::with_capacity(8);
    let mut dns_ms = None;
    if let Ok(ip) = relay.host.parse::<IpAddr>() {
        if !bootfi_model::is_private_or_lan_ip(ip) || crate::wss_relay::allow_test_loopback(ip) {
            relay_ips.push(ip);
        }
    } else {
        if !doh_list.is_empty() {
            let (doh_ips, ms) =
                resolve_via_doh_ips(&relay.host, doh_list, dns_timeout, &protector).await;
            dns_ms = ms;
            for ip in doh_ips {
                if !relay_ips.contains(&ip) {
                    relay_ips.push(ip);
                }
            }
        }
        if relay_ips.is_empty() {
            let (sys_ip, ms, _) =
                resolve_target_ip(&relay.host, relay.port, doh_list, dns_timeout, &protector).await;
            if dns_ms.is_none() {
                dns_ms = ms;
            }
            if let Some(ip) = sys_ip {
                relay_ips.push(ip);
            }
        }
        for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
            if !relay_ips.contains(&edge_ip) {
                relay_ips.push(edge_ip);
            }
        }
    }
    if relay_ips.is_empty() {
        return None;
    }

    let relay_path = build_ws_relay_request_path(&relay.base_path, &spec.host);
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mut tcp_reachable_ips: Vec<(IpAddr, u32)> = Vec::new();

    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    for &ip in relay_ips.iter().take(4) {
        let tcp_started = Instant::now();
        let Ok(tcp) = connect_tcp_protected(
            SocketAddr::new(ip, relay.port),
            tcp_timeout.max(Duration::from_millis(2000)),
            protector.as_ref(),
            true,
        )
        .await
        else {
            continue;
        };
        let tcp_rtt = tcp_started.elapsed().as_millis() as u32;
        tcp_reachable_ips.push((ip, tcp_rtt));

        if relay.use_tls {
            let tls_started = Instant::now();
            if let Ok(mut tls) =
                connect_tls_stream(tcp, &relay.host, &tls_profile, tls_timeout).await
            {
                let tls_ms = tls_started.elapsed().as_millis() as u32;
                if probe_telegram_ws_e2e_over_stream(
                    &mut tls,
                    &relay.host,
                    &relay_path,
                    Some(&spec.host),
                    dc_id,
                    tls_timeout,
                )
                .await
                .is_ok()
                {
                    return Some(DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.to_string(),
                            category: spec.category.to_string(),
                            label: spec.label.to_string(),
                            host: relay.host.clone(),
                            port: relay.port,
                            status: ServiceCheckStatus::OkDirect,
                            resolved_ip: Some(ip.to_string()),
                            dns_ms,
                            dns_hijacked: false,
                            tcp_ok: true,
                            tcp_rtt_ms: Some(tcp_rtt),
                            tls_ok: Some(true),
                            tls_rtt_ms: Some(tls_ms),
                            ttfb_ms: None,
                            throughput_kbps: None,
                            retry_after: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            quic_probes: Vec::new(),
                            best_desync: Some("ws_relay".to_string()),
                            strategies: Vec::new(),
                            detail: Some(format!("WS Relay 101 + MTProto OK ({})", relay.host)),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::PathIpBlocked,
                            winning_method: Some(DomainStrategyMethod::TelegramWs),
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
                            lock_diagnosis: None,
                        },
                        resolved_ip: Some(ip),
                        alt_ips: Vec::new(),
                        ws_endpoints: vec![(ip, relay.host)],
                        needs_desync: false,
                        needs_geo_ip_bypass: false,
                        combo_desync: None,
                        port_override: Some(relay.port),
                        ws_request_path: Some(relay_path),
                        ws_target_hdr: Some(spec.host.clone()),
                        outer_desync: None,
                        edge_ip_override: None,
                        used_cf_edge: false,
                    });
                }
            }
            continue;
        }

        // Plain ws:// relay (e.g. port 80) + HTTP Host split fallback
        let mut plain = tcp;
        if probe_telegram_ws_e2e_over_stream(
            &mut plain,
            &relay.host,
            &relay_path,
            Some(&spec.host),
            dc_id,
            tls_timeout,
        )
        .await
        .is_ok()
        {
            return Some(DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.to_string(),
                    category: spec.category.to_string(),
                    label: spec.label.to_string(),
                    host: relay.host.clone(),
                    port: relay.port,
                    status: ServiceCheckStatus::OkWithDesync,
                    resolved_ip: Some(ip.to_string()),
                    dns_ms,
                    dns_hijacked: false,
                    tcp_ok: true,
                    tcp_rtt_ms: Some(tcp_rtt),
                    tls_ok: None,
                    tls_rtt_ms: Some(tcp_rtt),
                    ttfb_ms: None,
                    throughput_kbps: None,
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: Some("ws_relay_http".to_string()),
                    strategies: Vec::new(),
                    detail: Some(format!(
                        "Plain WS Relay 101 + MTProto OK ({}:{})",
                        relay.host, relay.port
                    )),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: BlockRootCause::PathIpBlocked,
                    winning_method: Some(DomainStrategyMethod::TelegramWs),
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
                    lock_diagnosis: None,
                },
                resolved_ip: Some(ip),
                alt_ips: Vec::new(),
                ws_endpoints: vec![(ip, relay.host)],
                needs_desync: false,
                needs_geo_ip_bypass: false,
                combo_desync: None,
                port_override: Some(relay.port),
                ws_request_path: Some(relay_path),
                ws_target_hdr: Some(spec.host.clone()),
                outer_desync: None,
                edge_ip_override: None,
                used_cf_edge: false,
            });
        }

        if let Ok(tcp2) = connect_tcp_protected(
            SocketAddr::new(ip, relay.port),
            tcp_timeout.max(Duration::from_millis(2000)),
            protector.as_ref(),
            true,
        )
        .await
        {
            let mut relay_compat = compat.clone();
            relay_compat.http_host_mix = true;
            let mut wrapped = DesyncFirstWriteStream::with_strategy(
                tcp2,
                relay_compat,
                DesyncStrategy::RawSplitSni,
            );
            if probe_telegram_ws_e2e_over_stream(
                &mut wrapped,
                &relay.host,
                &relay_path,
                Some(&spec.host),
                dc_id,
                tls_timeout,
            )
            .await
            .is_ok()
            {
                return Some(DirectStageOutcome {
                    report: ServiceTargetReport {
                        id: spec.id.to_string(),
                        category: spec.category.to_string(),
                        label: spec.label.to_string(),
                        host: relay.host.clone(),
                        port: relay.port,
                        status: ServiceCheckStatus::OkWithDesync,
                        resolved_ip: Some(ip.to_string()),
                        dns_ms,
                        dns_hijacked: false,
                        tcp_ok: true,
                        tcp_rtt_ms: Some(tcp_rtt),
                        tls_ok: None,
                        tls_rtt_ms: Some(tcp_rtt),
                        ttfb_ms: None,
                        throughput_kbps: None,
                        retry_after: None,
                        http_status: None,
                        http_dpi_redirect: false,
                        body_probe_kb: None,
                        quic_ok: None,
                        quic_rtt_ms: None,
                        quic_probes: Vec::new(),
                        best_desync: Some("ws_relay_http".to_string()),
                        strategies: Vec::new(),
                        detail: Some(format!(
                            "Split HTTP WS Relay 101 + MTProto OK ({}:{})",
                            relay.host, relay.port
                        )),
                        profile_id: spec.profile_id.clone(),
                        service_id: spec.service_id.clone(),
                        root_cause: BlockRootCause::PathIpBlocked,
                        winning_method: Some(DomainStrategyMethod::TelegramWs),
                        smart_dns_id: None,
                        backup_smart_dns_id: None,
                        proxy_node_id: None,
                        lock_diagnosis: None,
                    },
                    resolved_ip: Some(ip),
                    alt_ips: Vec::new(),
                    ws_endpoints: vec![(ip, relay.host)],
                    needs_desync: false,
                    needs_geo_ip_bypass: false,
                    combo_desync: None,
                    port_override: Some(relay.port),
                    ws_request_path: Some(relay_path),
                    ws_target_hdr: Some(spec.host.clone()),
                    outer_desync: None,
                    edge_ip_override: None,
                    used_cf_edge: false,
                });
            }
        }
    }

    if relay.use_tls && !tcp_reachable_ips.is_empty() {
        let (first_ip, first_rtt) = tcp_reachable_ips[0];
        let ws_eps = tcp_reachable_ips
            .into_iter()
            .take(3)
            .map(|(ip, _)| (ip, relay.host.clone()))
            .collect();
        return Some(DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: relay.host.clone(),
                port: relay.port,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: Some(first_ip.to_string()),
                dns_ms,
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(first_rtt),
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
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(format!("WS Relay TLS DPI on {}", relay.host)),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(first_ip),
            alt_ips: Vec::new(),
            ws_endpoints: ws_eps,
            needs_desync: true,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: Some(relay.port),
            ws_request_path: Some(relay_path),
            ws_target_hdr: Some(spec.host.clone()),
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        });
    }
    None
}

pub(super) async fn probe_telegram_cf_proxy_direct(
    spec: &DynTargetSpec,
    compat: &LocalCompatProfile,
    penalized: &BTreeMap<String, Vec<String>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<DirectStageOutcome> {
    if !compat.telegram_cf_proxy_enabled {
        return None;
    }
    let dc_id: u8 = if spec.id == "telegram_ws4"
        || spec.host.to_ascii_lowercase().starts_with("kws4")
        || spec.host.to_ascii_lowercase().starts_with("zws4")
    {
        4
    } else {
        2
    };
    let tg_role = if dc_id == 4 {
        "telegram.dc4.chat"
    } else {
        "telegram.dc2.chat"
    };
    let skip_ws80 = is_strategy_penalized(penalized, tg_role, "cf_ws80");
    let tls_profile = TlsClientProfile {
        classical_curves_only: true,
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let hit =
        probe_cf_proxy_for_dc_filtered(dc_id, compat, &tls_profile, timeout, protector, skip_ws80)
            .await?;
    let strat_label = match hit.strategy {
        Some(s) => format!("cf_ws{}+{}", hit.port, strategy_name(s)),
        None => format!("cf_ws{}", hit.port),
    };
    let transport_tag = if hit.use_tls {
        format!("WSS/{}", hit.port)
    } else {
        format!("WS/{}", hit.port)
    };
    Some(DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: spec.label.to_string(),
            host: hit.host.clone(),
            port: hit.port,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some(hit.edge_ip.to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(hit.rtt_ms),
            tls_ok: if hit.use_tls { Some(true) } else { None },
            tls_rtt_ms: Some(hit.rtt_ms),
            ttfb_ms: None,
            throughput_kbps: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some(strat_label),
            strategies: Vec::new(),
            detail: Some(format!(
                "CF Proxy {} 101 + MTProto OK ({} @ {})",
                transport_tag, hit.domain, hit.edge_ip
            )),
            profile_id: spec.profile_id.clone(),
            service_id: spec.service_id.clone(),
            root_cause: BlockRootCause::PathIpBlocked,
            winning_method: Some(DomainStrategyMethod::TelegramWs),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        resolved_ip: Some(hit.edge_ip),
        alt_ips: Vec::new(),
        ws_endpoints: Vec::new(),
        needs_desync: false,
        needs_geo_ip_bypass: false,
        combo_desync: None,
        port_override: Some(hit.port),
        ws_request_path: None,
        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
    })
}
