use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::telegram_ws::{is_telegram_dc_ip, telegram_ip_to_dc, verify_mtproto_over_tcp};
use crate::whatsapp_vip::{
    is_whatsapp_chat_host, verify_whatsapp_noise_over_tcp, whatsapp_chat_fallback_addrs,
};
use bootfi_model::{BlockRootCause, DomainStrategyMethod, ServiceCheckStatus, ServiceTargetReport};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use super::direct_helpers::*;
use super::targets::*;

pub(super) struct NonTlsStageCtx<'a> {
    pub(super) spec: &'a DynTargetSpec,
    pub(super) ip: IpAddr,
    pub(super) ip_str: String,
    pub(super) tcp_stream: &'a mut TcpStream,
    pub(super) tcp_rtt_ms: Option<u32>,
    pub(super) dns_ms: Option<u32>,
    pub(super) dns_hijacked: bool,
    pub(super) base_internet_ok: bool,
    pub(super) selected_port_override: Option<u16>,
    pub(super) used_wa_chat_fallback: bool,
    pub(super) tls_timeout: Duration,
    pub(super) tcp_timeout: Duration,
    pub(super) sem: &'a Arc<Semaphore>,
    pub(super) protector: &'a SharedProtector,
}

pub(super) async fn probe_nontls_direct_stage(
    ctx: NonTlsStageCtx<'_>,
) -> Option<DirectStageOutcome> {
    let NonTlsStageCtx {
        spec,
        ip,
        ip_str,
        tcp_stream,
        tcp_rtt_ms,
        dns_ms,
        dns_hijacked,
        base_internet_ok,
        selected_port_override,
        used_wa_chat_fallback,
        tls_timeout,
        tcp_timeout,
        sem,
        protector,
    } = ctx;
    let _ = (selected_port_override, tcp_timeout, sem, protector);
    if !spec.is_tls {
        if spec.category == "telegram" || is_telegram_dc_ip(ip) {
            let dc_id = telegram_ip_to_dc(ip).map(|(dc, _)| dc).unwrap_or_else(|| {
                if spec.id.contains('4') {
                    4
                } else {
                    2
                }
            });
            match verify_mtproto_over_tcp(tcp_stream, dc_id, tls_timeout).await {
                Ok(()) => {
                    return Some(DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: spec.port,
                            status: ServiceCheckStatus::OkDirect,
                            resolved_ip: Some(ip_str),
                            dns_ms,
                            dns_hijacked,
                            tcp_ok: true,
                            tcp_rtt_ms,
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
                            detail: Some("MTProto resPQ OK".to_string()),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::None,
                            winning_method: Some(DomainStrategyMethod::Direct),
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
                            lock_diagnosis: None,
                        },
                        resolved_ip: Some(ip),
                        alt_ips: Vec::new(),
                        ws_endpoints: Vec::new(),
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
                Err(e) => {
                    return Some(DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: spec.port,
                            status: ServiceCheckStatus::DpiTlsBlock,
                            resolved_ip: Some(ip_str),
                            dns_ms,
                            dns_hijacked,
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
                            detail: Some(format!(
                                "TCP connected but MTProto handshake failed ({e})"
                            )),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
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
            }
        }
        if spec.category == "whatsapp" || is_whatsapp_chat_host(&spec.host) {
            let first_noise_err =
                match verify_whatsapp_noise_over_tcp(tcp_stream, tls_timeout).await {
                    Ok(()) => {
                        let detail = if used_wa_chat_fallback {
                            format!(
                                "WhatsApp Noise fallback OK ({}:{})",
                                ip,
                                selected_port_override.unwrap_or(spec.port)
                            )
                        } else {
                            "WhatsApp Noise ServerHello OK".to_string()
                        };
                        return Some(DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: spec.host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::OkDirect,
                                resolved_ip: Some(ip_str),
                                dns_ms,
                                dns_hijacked,
                                tcp_ok: true,
                                tcp_rtt_ms,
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
                                detail: Some(detail),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::None,
                                winning_method: Some(DomainStrategyMethod::Direct),
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(ip),
                            alt_ips: Vec::new(),
                            ws_endpoints: Vec::new(),
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: selected_port_override,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        });
                    }
                    Err(e) => e,
                };

            for addr in whatsapp_chat_fallback_addrs(ip, spec.port)
                .into_iter()
                .take(4)
            {
                let permit = sem.acquire().await.ok();
                let fb_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(addr, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                if let Ok(mut fb_stream) = tcp_res {
                    let fb_rtt = fb_started.elapsed().as_millis() as u32;
                    if verify_whatsapp_noise_over_tcp(&mut fb_stream, tls_timeout)
                        .await
                        .is_ok()
                    {
                        let p_ov = (addr.port() != spec.port).then_some(addr.port());
                        return Some(DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: spec.host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::OkDirect,
                                resolved_ip: Some(addr.ip().to_string()),
                                dns_ms,
                                dns_hijacked,
                                tcp_ok: true,
                                tcp_rtt_ms: Some(fb_rtt),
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
                                detail: Some(format!(
                                    "WhatsApp Noise fallback OK ({}:{})",
                                    addr.ip(),
                                    addr.port()
                                )),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::None,
                                winning_method: Some(DomainStrategyMethod::Direct),
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(addr.ip()),
                            alt_ips: Vec::new(),
                            ws_endpoints: Vec::new(),
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: p_ov,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        });
                    }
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
                    resolved_ip: Some(ip_str),
                    dns_ms,
                    dns_hijacked,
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
                    detail: Some(format!(
                        "TCP connected but WhatsApp Noise handshake failed ({first_noise_err})"
                    )),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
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
        return Some(DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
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
                detail: Some("TCP SYN-ACK OK".to_string()),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::None,
                winning_method: Some(DomainStrategyMethod::Direct),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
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

    None
}
