use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge, is_cloudflare_discord_eligible_host,
    CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::google_gfe::{discover_reachable_google_gfe_ip, is_google_gfe_eligible_host};
use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::whatsapp_vip::{
    discover_reachable_whatsapp_vip_ip, is_whatsapp_chat_host, is_whatsapp_mmx_eligible_host,
    whatsapp_chat_fallback_addrs,
};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, LocalCompatProfile, ServiceCheckStatus,
    ServiceTargetReport,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use super::direct_helpers::*;
use super::direct_stage_probes::{probe_connected_target_stage, ConnectedTargetCtx};
use super::doh::*;
use super::targets::*;

pub(super) struct DirectStageProbeReq {
    pub(super) spec: DynTargetSpec,
    pub(super) mode: AvailabilityDiagMode,
    pub(super) base_internet_ok: bool,
    pub(super) doh_list: Vec<WorkingDoh>,
    pub(super) compat: LocalCompatProfile,
    pub(super) penalized: BTreeMap<String, Vec<String>>,
    pub(super) sem: Arc<Semaphore>,
}

pub(super) async fn probe_target_direct_stage(
    req: DirectStageProbeReq,
    protector: SharedProtector,
) -> DirectStageOutcome {
    let DirectStageProbeReq {
        spec,
        mode,
        base_internet_ok,
        doh_list,
        compat,
        penalized,
        sem,
    } = req;
    let dns_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1000
    } else {
        1200
    });
    let tcp_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2200
    });
    let tls_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });

    if let Some(outcome) = super::direct_stage_ws::maybe_probe_ws_upgrade_stage(
        super::direct_stage_ws::WsUpgradeStageCtx {
            spec: &spec,
            mode,
            base_internet_ok,
            doh_list: &doh_list,
            compat: &compat,
            penalized: &penalized,
            dns_timeout,
            tcp_timeout,
            tls_timeout,
            sem: &sem,
            protector: &protector,
        },
    )
    .await
    {
        return outcome;
    }

    let is_full = mode == AvailabilityDiagMode::Full;
    let mut supports_quic = true;
    let (resolved_ips, dns_ms, dns_hijacked) = if let Some(octets) = spec.fixed_ip {
        (vec![IpAddr::V4(Ipv4Addr::from(octets))], None, false)
    } else {
        let started = Instant::now();
        let hints = async {
            if is_full && spec.is_tls && spec.port == 443 {
                discover_binding(&spec.host, doh_list.first()?, dns_timeout, &protector).await
            } else {
                None
            }
        };
        let ((mut ips, ms, hijacked), binding) = tokio::join!(
            resolve_target_ips(&spec.host, spec.port, &doh_list, dns_timeout, &protector),
            hints
        );
        let binding = binding.filter(|b| started.elapsed().as_secs() < u64::from(b.ttl));
        let hints = binding
            .as_ref()
            .filter(|b| b.http11)
            .map(|b| b.ips.as_slice())
            .unwrap_or_default();
        supports_quic = binding.as_ref().is_none_or(|b| {
            b.h3 && (b.target.is_empty()
                || b.target == spec.host
                || b.ips.iter().any(|ip| ips.contains(ip)))
        });
        prioritize_paths(&mut ips, hints);
        (ips, ms, hijacked)
    };

    let Some(first_ip) = resolved_ips.first().copied() else {
        let status = if !base_internet_ok && doh_list.is_empty() {
            ServiceCheckStatus::NetworkOffline
        } else {
            ServiceCheckStatus::DnsBlocked
        };
        let rc = if status == ServiceCheckStatus::NetworkOffline {
            BlockRootCause::NetworkOffline
        } else {
            if dns_hijacked {
                BlockRootCause::DnsPoisoned
            } else {
                BlockRootCause::Inconclusive
            }
        };
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status,
                resolved_ip: None,
                dns_ms,
                dns_hijacked,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: if spec.is_tls { Some(false) } else { None },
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
                detail: Some(if dns_hijacked {
                    "DNS returned private/hijacked IP".to_string()
                } else {
                    "DNS lookup failed or timed out".to_string()
                }),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: rc,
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
    };

    let first_ip_str = first_ip.to_string();

    let (mut tcp_connected, mut last_tcp_err) =
        race_tcp_connect_candidates(&resolved_ips, spec.port, tcp_timeout, &sem, &protector).await;

    if tcp_connected.is_none() && resolved_ips.len() == 1 && base_internet_ok {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let cand_ip = resolved_ips[0];
        let permit = sem.acquire().await.ok();
        let tcp_started = Instant::now();
        let tcp_res = connect_tcp_protected(
            SocketAddr::new(cand_ip, spec.port),
            tcp_timeout,
            protector.as_ref(),
            true,
        )
        .await;
        drop(permit);
        match tcp_res {
            Ok(s) => {
                tcp_connected = Some((cand_ip, s, tcp_started.elapsed().as_millis() as u32));
            }
            Err(e) => {
                last_tcp_err = Some(e);
            }
        }
    }

    let mut used_gfe_fallback = false;
    let mut used_wa_vip_fallback = false;
    let mut used_cf_edge_fallback = false;
    let mut used_wa_chat_fallback = false;
    let mut selected_port_override: Option<u16> = None;
    if tcp_connected.is_none() && spec.port == 443 {
        let doh_tuples: Vec<(SocketAddr, &str, &str)> =
            doh_list.iter().map(|d| (d.addr, d.host, d.path)).collect();
        if is_google_gfe_eligible_host(&spec.host) {
            if let Some(gfe_ip) = discover_reachable_google_gfe_ip(
                first_ip,
                443,
                &doh_tuples,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res = connect_tcp_protected(
                    SocketAddr::new(gfe_ip, 443),
                    tcp_timeout,
                    protector.as_ref(),
                    true,
                )
                .await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_gfe_fallback = true;
                        tcp_connected = Some((gfe_ip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_whatsapp_mmx_eligible_host(&spec.host) {
            if let Some(wa_ip) = discover_reachable_whatsapp_vip_ip(
                &resolved_ips,
                443,
                &doh_tuples,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res = connect_tcp_protected(
                    SocketAddr::new(wa_ip, 443),
                    tcp_timeout,
                    protector.as_ref(),
                    true,
                )
                .await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_wa_vip_fallback = true;
                        tcp_connected = Some((wa_ip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_cloudflare_discord_eligible_host(&spec.host) {
            let cf_edges = discover_reachable_cloudflare_edge(
                Some(first_ip),
                &CLOUDFLARE_ALT_HTTPS_PORTS,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await;
            for edge in cf_edges.into_iter().take(3) {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(edge, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_cf_edge_fallback = true;
                        selected_port_override = (edge.port() != spec.port).then_some(edge.port());
                        tcp_connected =
                            Some((edge.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_whatsapp_chat_host(&spec.host) {
            for addr in whatsapp_chat_fallback_addrs(first_ip, spec.port)
                .into_iter()
                .take(4)
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(addr, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_wa_chat_fallback = true;
                        selected_port_override = (addr.port() != spec.port).then_some(addr.port());
                        tcp_connected =
                            Some((addr.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        }
    }

    let probe_quic = is_full
        && spec.is_tls
        && spec.check_quic
        && !compat.block_quic_443
        && spec.port == 443
        && supports_quic;
    let probe_quic_on_tcp_block =
        is_full && spec.is_tls && spec.check_quic && spec.port == 443 && supports_quic;
    let probe_quic_variants = compat.effective_search_flags().quic_fake_crypto_probe;
    let (ip, ip_str, tcp_stream, tcp_rtt_ms) = match tcp_connected {
        Some((cand_ip, s, rtt)) => (cand_ip, cand_ip.to_string(), s, Some(rtt)),
        None => {
            let quic_probes = if probe_quic_on_tcp_block && base_internet_ok {
                crate::quic_probe::compare_with_options(
                    &spec.host,
                    first_ip,
                    probe_quic_variants,
                    protector.as_ref(),
                )
                .await
            } else {
                Vec::new()
            };
            let quic_rtt_ms = quic_probes.iter().filter_map(|p| p.verified_ms).min();
            let status = if base_internet_ok {
                ServiceCheckStatus::IpTcpBlocked
            } else {
                ServiceCheckStatus::NetworkOffline
            };
            let rc = if base_internet_ok {
                BlockRootCause::Inconclusive
            } else {
                BlockRootCause::NetworkOffline
            };
            let detail = match last_tcp_err {
                Some(e) => format!("TCP port {} unreachable ({e})", spec.port),
                None => format!("TCP port {} unreachable", spec.port),
            };
            return DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.clone(),
                    category: spec.category.clone(),
                    label: spec.label.clone(),
                    host: spec.host.clone(),
                    port: spec.port,
                    status,
                    resolved_ip: Some(first_ip_str),
                    dns_ms,
                    dns_hijacked,
                    tcp_ok: false,
                    tcp_rtt_ms: None,
                    tls_ok: if spec.is_tls { Some(false) } else { None },
                    tls_rtt_ms: None,
                    ttfb_ms: None,
                    throughput_kbps: None,
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: quic_rtt_ms.map(|_| true),
                    quic_rtt_ms,
                    quic_probes,
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(detail),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: rc,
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
    };

    probe_connected_target_stage(ConnectedTargetCtx {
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
    })
    .await
}
