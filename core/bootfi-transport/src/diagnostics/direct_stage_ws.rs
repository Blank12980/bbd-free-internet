use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::telegram_ws::probe_telegram_ws_e2e_over_stream;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, DomainStrategyMethod, LocalCompatProfile,
    ServiceCheckStatus, ServiceTargetReport,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use super::direct_helpers::*;
use super::doh::*;
use super::targets::*;
use super::telegram_probe::*;

pub(super) struct WsUpgradeStageCtx<'a> {
    pub(super) spec: &'a DynTargetSpec,
    pub(super) mode: AvailabilityDiagMode,
    pub(super) base_internet_ok: bool,
    pub(super) doh_list: &'a [WorkingDoh],
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) penalized: &'a BTreeMap<String, Vec<String>>,
    pub(super) dns_timeout: Duration,
    pub(super) tcp_timeout: Duration,
    pub(super) tls_timeout: Duration,
    pub(super) sem: &'a Arc<Semaphore>,
    pub(super) protector: &'a SharedProtector,
}

pub(super) async fn maybe_probe_ws_upgrade_stage(
    ctx: WsUpgradeStageCtx<'_>,
) -> Option<DirectStageOutcome> {
    let WsUpgradeStageCtx {
        spec,
        mode,
        base_internet_ok,
        doh_list,
        compat,
        penalized,
        dns_timeout,
        tcp_timeout,
        tls_timeout,
        sem,
        protector,
    } = ctx;
    let _ = (mode, base_internet_ok, penalized, dns_timeout, tcp_timeout);
    if spec.check_ws_upgrade {
        let ws_endpoints =
            discover_telegram_ws_endpoints(spec, doh_list, compat, sem, Arc::clone(protector))
                .await;
        let primary_ip = ws_endpoints
            .first()
            .map(|(ip, _)| *ip)
            .or_else(|| spec.fixed_ip.map(|o| IpAddr::V4(Ipv4Addr::from(o))));
        let ip_str = primary_ip.map(|ip| ip.to_string());

        if ws_endpoints.is_empty() {
            if base_internet_ok {
                if let Some(ref relay_url) = compat.telegram_ws_relay_url {
                    if let Some(relay_outcome) = probe_telegram_ws_relay_direct(
                        super::telegram_probe::TgWsRelayProbeReq {
                            spec,
                            relay_raw: relay_url,
                            doh_list,
                            compat,
                            dns_timeout,
                            tcp_timeout,
                            tls_timeout,
                        },
                        Arc::clone(protector),
                    )
                    .await
                    {
                        return Some(relay_outcome);
                    }
                }
                if let Some(cf_outcome) = probe_telegram_cf_proxy_direct(
                    spec,
                    compat,
                    penalized,
                    tls_timeout,
                    protector.as_ref(),
                )
                .await
                {
                    return Some(cf_outcome);
                }
                if let Some((alt_ip, alt_port, alt_rtt)) =
                    probe_telegram_alt_ports(sem, Arc::clone(protector)).await
                {
                    let strat = format!("mtproto_port_{alt_port}");
                    return Some(DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: alt_port,
                            status: ServiceCheckStatus::OkWithDesync,
                            resolved_ip: Some(alt_ip.to_string()),
                            dns_ms: None,
                            dns_hijacked: false,
                            tcp_ok: true,
                            tcp_rtt_ms: Some(alt_rtt),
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
                            best_desync: Some(strat),
                            strategies: Vec::new(),
                            detail: Some(format!(
                                "TCP 443 blocked; Telegram MTProto port {alt_port} reachable ({alt_ip})"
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
                        resolved_ip: Some(alt_ip),
                        alt_ips: Vec::new(),
                        ws_endpoints,
                        needs_desync: false,
                        needs_geo_ip_bypass: false,
                        combo_desync: None,
                        port_override: Some(alt_port),
                        ws_request_path: None,
                        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
                    });
                }
            }
            let status = if base_internet_ok {
                ServiceCheckStatus::IpTcpBlocked
            } else {
                ServiceCheckStatus::NetworkOffline
            };
            return Some(DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.clone(),
                    category: spec.category.clone(),
                    label: spec.label.clone(),
                    host: spec.host.clone(),
                    port: spec.port,
                    status,
                    resolved_ip: ip_str,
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
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(
                        "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — set Telegram WS Relay (CF Worker) or external node"
                            .to_string(),
                    ),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: if base_internet_ok {
                        BlockRootCause::PathIpBlocked
                    } else {
                        BlockRootCause::NetworkOffline
                    },
                    winning_method: None,
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
            lock_diagnosis: None,
                },
                resolved_ip: None,
                alt_ips: Vec::new(),
                ws_endpoints,
                needs_desync: false,
                needs_geo_ip_bypass: base_internet_ok,
                combo_desync: None,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
            });
        }

        let ws_tls_profile = TlsClientProfile {
            alpn_http11: true,
            ..TlsClientProfile::default()
        };
        let mut tested_ips: Vec<IpAddr> = Vec::with_capacity(3);
        let mut direct_err = None;
        let mut tcp_rtt_ms = None;
        let mut tcp_ok = false;

        for (test_ip, test_host) in &ws_endpoints {
            if tested_ips.contains(test_ip) {
                continue;
            }
            tested_ips.push(*test_ip);
            let tcp_started = Instant::now();
            if let Ok(tcp) = connect_tcp_protected(
                SocketAddr::new(*test_ip, spec.port),
                tcp_timeout,
                protector.as_ref(),
                true,
            )
            .await
            {
                tcp_ok = true;
                tcp_rtt_ms = Some(tcp_started.elapsed().as_millis() as u32);
                let tls_started = Instant::now();
                match connect_tls_stream(tcp, test_host, &ws_tls_profile, tls_timeout).await {
                    Ok(mut tls) => {
                        let tls_ms = tls_started.elapsed().as_millis() as u32;
                        let dc_id = if spec.id == "telegram_ws4"
                            || test_host.to_ascii_lowercase().starts_with("kws4")
                            || test_host.to_ascii_lowercase().starts_with("zws4")
                        {
                            4u8
                        } else {
                            2u8
                        };
                        if let Err(e) = probe_telegram_ws_e2e_over_stream(
                            &mut tls,
                            test_host,
                            "/apiws",
                            None,
                            dc_id,
                            tls_timeout,
                        )
                        .await
                        {
                            direct_err = Some(format!("WS+MTProto check failed ({e})"));
                        } else {
                            return Some(DirectStageOutcome {
                                report: ServiceTargetReport {
                                    id: spec.id.clone(),
                                    category: spec.category.clone(),
                                    label: spec.label.clone(),
                                    host: test_host.clone(),
                                    port: spec.port,
                                    status: ServiceCheckStatus::OkDirect,
                                    resolved_ip: Some(test_ip.to_string()),
                                    dns_ms: None,
                                    dns_hijacked: false,
                                    tcp_ok: true,
                                    tcp_rtt_ms,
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
                                    best_desync: None,
                                    strategies: Vec::new(),
                                    detail: Some("WS 101 + MTProto resPQ OK".to_string()),
                                    profile_id: spec.profile_id.clone(),
                                    service_id: spec.service_id.clone(),
                                    root_cause: BlockRootCause::None,
                                    winning_method: Some(DomainStrategyMethod::Direct),
                                    smart_dns_id: None,
                                    backup_smart_dns_id: None,
                                    proxy_node_id: None,
                                    lock_diagnosis: None,
                                },
                                resolved_ip: Some(*test_ip),
                                alt_ips: Vec::new(),
                                ws_endpoints,
                                needs_desync: false,
                                needs_geo_ip_bypass: false,
                                combo_desync: None,
                                port_override: None,
                                ws_request_path: None,
                                ws_target_hdr: None,
                                outer_desync: None,
                                edge_ip_override: None,
                                used_cf_edge: false,
                            });
                        }
                    }
                    Err(e @ crate::error::TransportError::TlsCert(_)) => {
                        return Some(DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: test_host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::CertMitm,
                                resolved_ip: Some(test_ip.to_string()),
                                dns_ms: None,
                                dns_hijacked: false,
                                tcp_ok: true,
                                tcp_rtt_ms,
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
                                detail: Some(format!("TLS certificate verification failed ({e})")),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::PathCertMitm,
                                winning_method: None,
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(*test_ip),
                            alt_ips: Vec::new(),
                            ws_endpoints,
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: None,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        });
                    }
                    Err(e) => direct_err = Some(format!("TLS handshake failed ({e})")),
                }
            }
            if tested_ips.len() >= 3 {
                break;
            }
        }

        return Some(DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: ip_str,
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok,
                tcp_rtt_ms,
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
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: primary_ip,
            alt_ips: Vec::new(),
            ws_endpoints,
            needs_desync: true,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        });
    }

    None
}
