use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::whatsapp_vip::is_same_whatsapp_blocked_prefix;
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, DomainStrategyMethod, ServiceCheckStatus,
    ServiceTargetReport,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use super::direct_helpers::*;
use super::http_probe::*;
use super::targets::*;

pub(super) struct ConnectedTargetCtx {
    pub(super) spec: DynTargetSpec,
    pub(super) mode: AvailabilityDiagMode,
    pub(super) base_internet_ok: bool,
    pub(super) is_full: bool,
    pub(super) dns_ms: Option<u32>,
    pub(super) dns_hijacked: bool,
    pub(super) resolved_ips: Vec<IpAddr>,
    pub(super) ip: IpAddr,
    pub(super) ip_str: String,
    pub(super) tcp_stream: TcpStream,
    pub(super) tcp_rtt_ms: Option<u32>,
    pub(super) tcp_timeout: Duration,
    pub(super) tls_timeout: Duration,
    pub(super) probe_quic: bool,
    pub(super) probe_quic_variants: bool,
    pub(super) selected_port_override: Option<u16>,
    pub(super) used_gfe_fallback: bool,
    pub(super) used_wa_vip_fallback: bool,
    pub(super) used_cf_edge_fallback: bool,
    pub(super) used_wa_chat_fallback: bool,
    pub(super) sem: Arc<Semaphore>,
    pub(super) protector: SharedProtector,
}

pub(super) async fn probe_connected_target_stage(ctx: ConnectedTargetCtx) -> DirectStageOutcome {
    let ConnectedTargetCtx {
        spec,
        mode,
        base_internet_ok,
        is_full,
        dns_ms,
        dns_hijacked,
        resolved_ips,
        ip,
        ip_str,
        tcp_stream,
        tcp_rtt_ms,
        tcp_timeout,
        tls_timeout,
        probe_quic,
        probe_quic_variants,
        selected_port_override,
        used_gfe_fallback,
        used_wa_vip_fallback,
        used_cf_edge_fallback,
        used_wa_chat_fallback,
        sem,
        protector,
    } = ctx;
    let (ip, ip_str, mut tcp_stream, tcp_rtt_ms) = (ip, ip_str, tcp_stream, tcp_rtt_ms);
    if !spec.is_tls {
        if let Some(outcome) = super::direct_stage_nontls::probe_nontls_direct_stage(
            super::direct_stage_nontls::NonTlsStageCtx {
                spec: &spec,
                ip,
                ip_str: ip_str.clone(),
                tcp_stream: &mut tcp_stream,
                tcp_rtt_ms,
                dns_ms,
                dns_hijacked,
                base_internet_ok,
                selected_port_override,
                used_wa_chat_fallback,
                tls_timeout,
                tcp_timeout,
                sem: &sem,
                protector: &protector,
            },
        )
        .await
        {
            return outcome;
        }
    }

    let primary = async {
        (
            ip,
            tcp_rtt_ms,
            probe_direct_tls_and_l7(tcp_stream, &spec, tls_timeout).await,
        )
    };
    let backup = async {
        if mode == AvailabilityDiagMode::VerifyOnly
            || used_gfe_fallback
            || used_wa_vip_fallback
            || used_cf_edge_fallback
            || used_wa_chat_fallback
        {
            return None;
        }
        let next = resolved_ips
            .iter()
            .copied()
            .filter(|addr| *addr != ip)
            .min_by_key(|addr| {
                (
                    addr.is_ipv4() == ip.is_ipv4(),
                    is_same_whatsapp_blocked_prefix(*addr, ip),
                )
            })?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _permit = tokio::time::timeout(tcp_timeout, sem.acquire())
            .await
            .ok()?
            .ok()?;
        let start = Instant::now();
        let socket = connect_tcp_protected(
            SocketAddr::new(next, spec.port),
            tcp_timeout,
            protector.as_ref(),
            true,
        )
        .await
        .ok()?;
        let rtt = Some(start.elapsed().as_millis() as u32);
        Some((
            next,
            rtt,
            probe_direct_tls_and_l7(socket, &spec, tls_timeout).await,
        ))
    };
    let (ip, tcp_rtt_ms, tls_l7) = select_checked_path(primary, backup).await;
    let ip_str = ip.to_string();
    let alt_ips = resolved_ips
        .iter()
        .copied()
        .filter(|&candidate| candidate != ip)
        .take(3)
        .collect();
    let http_fut = async {
        if is_full && spec.check_http80 {
            probe_http80(
                ip,
                &spec.host,
                Duration::from_millis(1000),
                protector.as_ref(),
            )
            .await
        } else {
            (None, false)
        }
    };
    let quic_fut = async {
        if probe_quic && !tls_l7.cert_mitm {
            crate::quic_probe::compare_with_options(
                &spec.host,
                ip,
                probe_quic_variants,
                protector.as_ref(),
            )
            .await
        } else {
            Vec::new()
        }
    };

    let ((mut http_status, mut http_dpi_redirect), quic_probes) = tokio::join!(http_fut, quic_fut);
    let quic_rtt_ms = quic_probes.iter().filter_map(|p| p.verified_ms).min();
    let quic_ok = quic_rtt_ms.map(|_| true);

    let direct_tls_ok = tls_l7.direct_tls_ok;
    let tls_rtt_ms = tls_l7.tls_rtt_ms;
    http_status = tls_l7.http_status.or(http_status);
    http_dpi_redirect = http_dpi_redirect || tls_l7.http_dpi_redirect;
    let body_probe_kb = tls_l7.body_probe_kb;
    let body_ok = tls_l7.body_ok;
    let cert_mitm = tls_l7.cert_mitm;
    let direct_err = tls_l7.direct_err;
    let l7_root_cause = tls_l7.l7_root_cause;

    if direct_tls_ok && body_ok {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: selected_port_override.unwrap_or(spec.port),
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                ttfb_ms: tls_l7.ttfb_ms,
                throughput_kbps: tls_l7.throughput_kbps,
                retry_after: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(if used_gfe_fallback {
                    format!("GFE IP fallback OK ({ip})")
                } else if used_wa_vip_fallback {
                    format!("WhatsApp VIP fallback OK ({ip})")
                } else if used_cf_edge_fallback {
                    format!(
                        "CF edge fallback OK ({}:{})",
                        ip,
                        selected_port_override.unwrap_or(spec.port)
                    )
                } else if used_wa_chat_fallback {
                    format!(
                        "WhatsApp chat fallback OK ({}:{})",
                        ip,
                        selected_port_override.unwrap_or(spec.port)
                    )
                } else {
                    "Direct TLS + L7 OK".to_string()
                }),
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
            alt_ips,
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
        };
    }

    if cert_mitm {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::CertMitm,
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
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathCertMitm,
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
        };
    }

    // An HTTP refusal is not a path failure. Do not retry other routes.
    if direct_tls_ok
        && matches!(
            l7_root_cause,
            BlockRootCause::ServiceOutage
                | BlockRootCause::ServiceRateLimited
                | BlockRootCause::ServiceAccessDenied
        )
    {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::ServiceUnavailable,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                ttfb_ms: tls_l7.ttfb_ms,
                throughput_kbps: tls_l7.throughput_kbps,
                retry_after: tls_l7.retry_after,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: l7_root_cause,
                winning_method: None,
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
        };
    }

    // Pure L7 geo-block or WAF refusal (TLS succeeded cleanly, no DPI path block!) -> skip DPI desync!
    if direct_tls_ok
        && matches!(
            l7_root_cause,
            BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge
        )
    {
        let status = if l7_root_cause == BlockRootCause::ServiceWafChallenge {
            ServiceCheckStatus::WafBlocked
        } else {
            ServiceCheckStatus::GeoBlocked
        };
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                ttfb_ms: tls_l7.ttfb_ms,
                throughput_kbps: tls_l7.throughput_kbps,
                retry_after: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: l7_root_cause,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: true,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    let status = if l7_root_cause == BlockRootCause::PathDpi16kThrottle {
        ServiceCheckStatus::DpiThrottle16k
    } else {
        ServiceCheckStatus::DpiTlsBlock
    };

    DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.clone(),
            category: spec.category.clone(),
            label: spec.label.clone(),
            host: spec.host.clone(),
            port: selected_port_override.unwrap_or(spec.port),
            status,
            resolved_ip: Some(ip_str),
            dns_ms,
            dns_hijacked,
            tcp_ok: true,
            tcp_rtt_ms,
            tls_ok: Some(direct_tls_ok),
            tls_rtt_ms,
            ttfb_ms: tls_l7.ttfb_ms,
            throughput_kbps: tls_l7.throughput_kbps,
            retry_after: None,
            http_status,
            http_dpi_redirect,
            body_probe_kb,
            quic_ok,
            quic_rtt_ms,
            quic_probes,
            best_desync: None,
            strategies: Vec::new(),
            detail: direct_err,
            profile_id: spec.profile_id.clone(),
            service_id: spec.service_id.clone(),
            root_cause: l7_root_cause,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        resolved_ip: Some(ip),
        alt_ips,
        ws_endpoints: Vec::new(),
        needs_desync: true,
        needs_geo_ip_bypass: false,
        combo_desync: None,
        port_override: selected_port_override,
        ws_request_path: None,
        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
    }
}
