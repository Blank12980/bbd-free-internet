use crate::diag_l7::{probe_target_via_external_node_layered, ExternalProbeError, L7ProbeSpec};
use crate::local_compat::strategy_name;
use bootfi_model::{
    AvailabilityDiagReport, BlockRootCause, DomainStrategyMethod, NodeKind, ServiceCheckStatus,
    ServiceTargetReport,
};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::direct_helpers::*;
use super::stages_init::{DiagRunCtx, Stage1State};
use super::stop_route_search;
use super::summary::*;
use super::targets::*;
use super::wave::*;

pub(super) async fn run_stage5_external_and_report(
    ctx: &DiagRunCtx<'_>,
    s1: &Stage1State,
    mut outcomes: Vec<Option<(DynTargetSpec, DirectStageOutcome)>>,
) -> AvailabilityDiagReport {
    let req = ctx.req;
    let secrets = ctx.secrets;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let hard_deadline = ctx.hard_deadline;
    let started = ctx.started;
    let _sem = &ctx.sem;
    let working_doh = &s1.working_doh;
    let working_doh_labels = &s1.working_doh_labels;
    let base_internet_ok = s1.base_internet_ok;
    let whitelist_active = s1.whitelist_active;
    // Stage 5: 3-Layer Lock-Picker — compose external Proxy / WSS Relay (Layer 3)
    // atop clean-edge IP/port override (Layer 1) and outer DPI desync cascade (Layer 2).
    let working_smart_dns_labels: Vec<String> = Vec::new();
    let geo_indices: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref().and_then(|(spec, out)| {
                let is_passing = matches!(
                    out.report.status,
                    ServiceCheckStatus::OkDirect
                        | ServiceCheckStatus::OkWithDesync
                        | ServiceCheckStatus::OkViaSmartDns
                        | ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                );
                let eligible_status = out.needs_geo_ip_bypass
                    || whitelist_active
                    || matches!(
                        out.report.status,
                        ServiceCheckStatus::IpTcpBlocked
                            | ServiceCheckStatus::DpiTlsBlock
                            | ServiceCheckStatus::DpiThrottle16k
                            | ServiceCheckStatus::DnsBlocked
                            | ServiceCheckStatus::GeoBlocked
                            | ServiceCheckStatus::WafBlocked
                            | ServiceCheckStatus::BothPathAndGeoBlocked
                    );
                (!is_passing
                    && !stop_route_search(out.report.status)
                    && eligible_status
                    && spec.is_tls)
                    .then_some(idx)
            })
        })
        .collect();

    let stage5_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !geo_indices.is_empty()
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
        && stage5_rem >= Duration::from_millis(600)
    {
        emit_stage_progress(
            progress,
            "external_nodes",
            84,
            started,
            None,
            Some("Composing layered bypass (L1 edge + L2 desync + L3 node)"),
        );

        let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
            .iter()
            .map(|d| (d.addr, d.host, d.path))
            .collect();

        // 5a. Probe User Proxy / WSS Relay where profile chain allows them
        let mut ext_nodes = req.external_nodes.clone();
        ext_nodes.sort_by_key(|n| n.priority);

        for &idx in &geo_indices {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Some((spec, out)) = outcomes[idx].as_mut() else {
                continue;
            };
            let allows_proxy = spec
                .strategy_chain
                .contains(&DomainStrategyMethod::UserProxy);
            let allows_relay = spec
                .strategy_chain
                .contains(&DomainStrategyMethod::WssRelay);
            if (allows_proxy || allows_relay) && !ext_nodes.is_empty() {
                let l7 = spec.l7_spec.clone().unwrap_or_else(|| L7ProbeSpec {
                    http_path: "/".to_string(),
                    ok_http_statuses: Vec::new(),
                    geo_block_markers: Vec::new(),
                    check_geo_block: false,
                    check_body_20kb: spec.check_body_probe,
                });
                let mut saw_outer_dpi = false;
                let mut saw_target_block: Option<&'static str> = None;
                let mut saw_proxy_auth: Option<String> = None;
                for node in &ext_nodes {
                    let s5_rem =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if !node.enabled
                        || cancel.load(Ordering::Relaxed)
                        || s5_rem < Duration::from_millis(300)
                    {
                        continue;
                    }
                    let is_relay = matches!(
                        node.kind,
                        NodeKind::WssRelay(_)
                            | NodeKind::XhttpRelay(_)
                            | NodeKind::XdriveRelay(_)
                            | NodeKind::WasmTransport(_)
                            | NodeKind::ProxyPool(_)
                            | NodeKind::DnsTunnel(_)
                            | NodeKind::Vless(_)
                            | NodeKind::Hysteria2(_)
                            | NodeKind::Warp(_)
                            | NodeKind::TrustTunnel(_)
                            | NodeKind::AnyTls(_)
                            | NodeKind::TurnRelay(_)
                            | NodeKind::WebRtcSfu(_)
                            | NodeKind::Plugin(_)
                    );
                    let is_proxy = matches!(
                        node.kind,
                        NodeKind::Socks5(_) | NodeKind::HttpProxy(_) | NodeKind::HttpsProxy(_)
                    );
                    if (is_relay && !allows_relay)
                        || (is_proxy && !allows_proxy)
                        || (!is_relay && !is_proxy)
                    {
                        continue;
                    }
                    let s5_budget = s5_rem.min(Duration::from_millis(2600));
                    match tokio::time::timeout(
                        s5_budget,
                        probe_target_via_external_node_layered(
                            crate::diag_l7::ExternalNodeProbeReq {
                                node,
                                secrets,
                                bootstrap_doh: &doh_tuples,
                                compat: &req.compat_profile,
                                target_host: &spec.host,
                                target_port: spec.port,
                                l7_spec: &l7,
                                outer_desync_hint: None,
                                edge_override: None,
                                allow_outer_desync_cascade: true,
                                allow_cf_edge_discovery: true,
                                timeout: s5_budget,
                            },
                            Arc::clone(protector),
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(ExternalProbeError::OuterUnreachable(
                            "probe_timeout".to_string(),
                        ))
                    }) {
                        Ok(ext_ok) => {
                            let used_relay = ext_ok.used_relay;
                            let rtt_ms = ext_ok.rtt_ms;
                            let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
                            if whitelist_active
                                || out.used_cf_edge
                                || ext_ok.used_cf_edge
                                || ext_ok.used_edge_ip.is_some()
                            {
                                state.whitelist_blocked = true;
                                if let (Some(eip), Some(eport)) =
                                    (ext_ok.used_edge_ip, ext_ok.used_edge_port)
                                {
                                    out.edge_ip_override = Some(eip);
                                    out.port_override = Some(eport);
                                    out.used_cf_edge = ext_ok.used_cf_edge;
                                    state.whitelist_bypass = Some(format!(
                                        "{}:{}",
                                        if ext_ok.used_cf_edge {
                                            "cf_clean_edge"
                                        } else {
                                            "edge"
                                        },
                                        SocketAddr::new(eip, eport)
                                    ));
                                }
                            }
                            if saw_outer_dpi
                                || out.combo_desync.is_some()
                                || ext_ok.used_outer_desync.is_some()
                                || matches!(
                                    out.report.status,
                                    ServiceCheckStatus::DpiTlsBlock
                                        | ServiceCheckStatus::DpiThrottle16k
                                        | ServiceCheckStatus::BothPathAndGeoBlocked
                                )
                            {
                                state.tspu_blocked = true;
                                state.tspu_kind.get_or_insert_with(|| {
                                    if out.report.status == ServiceCheckStatus::DpiThrottle16k {
                                        "throttle_16k".to_string()
                                    } else {
                                        "tls_sni".to_string()
                                    }
                                });
                                if let Some(outer_strat) = ext_ok.used_outer_desync {
                                    out.outer_desync = Some(outer_strat);
                                    state.tspu_bypass =
                                        Some(strategy_name(outer_strat).to_string());
                                } else {
                                    let pfx = if used_relay { "wss_relay" } else { "proxy" };
                                    state.tspu_bypass = Some(format!("{pfx}:{}", node.id));
                                }
                            }
                            let prefix = if used_relay { "wss_relay" } else { "proxy" };
                            if let Some(kind) = saw_target_block {
                                state.target_site_blocked = true;
                                state.target_site_kind = Some(kind.to_string());
                                state.target_site_bypass = Some(format!("{prefix}:{}", node.id));
                            } else if matches!(
                                out.report.status,
                                ServiceCheckStatus::GeoBlocked
                                    | ServiceCheckStatus::WafBlocked
                                    | ServiceCheckStatus::BothPathAndGeoBlocked
                            ) {
                                state.target_site_blocked = true;
                                state.target_site_kind.get_or_insert_with(|| {
                                    if out.report.status == ServiceCheckStatus::WafBlocked {
                                        "waf_challenge".to_string()
                                    } else {
                                        "geo_block".to_string()
                                    }
                                });
                                state.target_site_bypass = Some(format!("{prefix}:{}", node.id));
                            }
                            state.unlocked = true;
                            out.report.lock_diagnosis = Some(state.clone());
                            out.report.status = if used_relay {
                                ServiceCheckStatus::OkViaRelay
                            } else {
                                ServiceCheckStatus::OkViaProxy
                            };
                            out.report.winning_method = Some(if used_relay {
                                DomainStrategyMethod::WssRelay
                            } else {
                                DomainStrategyMethod::UserProxy
                            });
                            out.report.proxy_node_id = Some(node.id.clone());
                            out.report.tls_rtt_ms = Some(rtt_ms);
                            out.report.best_desync = Some(node.name.clone());
                            out.report.detail =
                                Some(format_lock_stack_detail(&state, &node.name, rtt_ms));
                            emit_target_progress(
                                progress,
                                "external_nodes",
                                88,
                                started,
                                spec,
                                "ok_desync",
                                &out.report,
                            );
                            break;
                        }
                        Err(ExternalProbeError::OuterAuth(msg)) => {
                            saw_proxy_auth.get_or_insert(msg);
                        }
                        Err(ExternalProbeError::OuterTlsOrDpi(_)) => {
                            saw_outer_dpi = true;
                        }
                        Err(ExternalProbeError::InnerGeoBlocked(_)) => {
                            saw_target_block = Some("geo_block");
                        }
                        Err(ExternalProbeError::InnerWafBlocked(_)) => {
                            saw_target_block = Some("waf_challenge");
                        }
                        Err(ExternalProbeError::InnerServiceResponse {
                            http_status,
                            retry_after,
                            root_cause,
                            detail,
                        }) => {
                            apply_service_response_to_outcome(
                                out,
                                root_cause,
                                http_status,
                                retry_after,
                                detail,
                            );
                            emit_target_progress(
                                progress,
                                "external_nodes",
                                88,
                                started,
                                spec,
                                "service_unavailable",
                                &out.report,
                            );
                            break;
                        }
                        Err(
                            ExternalProbeError::OuterUnreachable(_)
                            | ExternalProbeError::InnerOther(_),
                        ) => {}
                    }
                }
                if !matches!(
                    out.report.status,
                    ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                        | ServiceCheckStatus::ServiceUnavailable
                ) {
                    if let Some(auth_msg) = saw_proxy_auth {
                        out.report.status = ServiceCheckStatus::ServiceUnavailable;
                        out.report.root_cause = BlockRootCause::ServiceAccessDenied;
                        out.report.http_status = Some(407);
                        out.report.detail = Some(auth_msg);
                        emit_target_progress(
                            progress,
                            "external_nodes",
                            88,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
                    }
                }
                if !matches!(
                    out.report.status,
                    ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                        | ServiceCheckStatus::ServiceUnavailable
                ) && (saw_outer_dpi || saw_target_block.is_some())
                {
                    let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
                    if saw_outer_dpi {
                        state.tspu_blocked = true;
                        state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                    }
                    if let Some(kind) = saw_target_block {
                        state.target_site_blocked = true;
                        state.target_site_kind = Some(kind.to_string());
                    }
                    out.report.lock_diagnosis = Some(state);
                }
            }
        }
    }

    let was_cancelled = cancel.load(Ordering::Relaxed);
    let final_stage = if was_cancelled { "cancelled" } else { "done" };
    if !was_cancelled {
        for (spec, out) in outcomes.iter().flatten() {
            let is_passing = matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaSmartDns
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            );
            if !is_passing {
                let tok = if out.report.status == ServiceCheckStatus::ServiceUnavailable {
                    "service_unavailable"
                } else {
                    "blocked"
                };
                emit_target_progress(progress, final_stage, 98, started, spec, tok, &out.report);
            }
        }
    }

    for slot in &mut outcomes {
        if let Some((_, out)) = slot.as_mut() {
            ensure_report_lock_diagnosis(out, whitelist_active);
        }
    }
    let targets: Vec<ServiceTargetReport> = outcomes
        .into_iter()
        .flatten()
        .map(|(_, out)| out.report)
        .collect();

    // Absence of a verified response cannot prove a network-wide UDP restriction.
    let quic_blocked = false;

    let mut summary = build_summary_with_context(
        base_internet_ok,
        whitelist_active,
        working_doh_labels.clone(),
        quic_blocked,
        &targets,
        working_smart_dns_labels,
        &req.penalized_strategies,
    );
    summary.strategy_stats_delta = ctx.stats_delta.lock().clone();
    summary.recommended_fake_sni = ctx.recommended_fake_sni.lock().clone();
    if was_cancelled {
        summary.verdict_code = "cancelled".to_string();
    }
    emit_stage_progress(
        progress,
        final_stage,
        100,
        started,
        summary.recommended_strategy_label.as_deref(),
        Some(&summary.verdict_code),
    );

    AvailabilityDiagReport {
        ok: !was_cancelled,
        mode: req.mode,
        elapsed_ms: started.elapsed().as_millis() as u32,
        summary,
        targets,
        partial: false,
        error: if was_cancelled {
            Some("cancelled".to_string())
        } else {
            None
        },
    }
}
