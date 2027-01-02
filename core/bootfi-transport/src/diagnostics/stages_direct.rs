use crate::diag_l7::{probe_target_via_external_node_layered, ExternalProbeError, L7ProbeSpec};
use crate::local_compat::{resolve_strategy, strategy_name, DesyncStrategy};
use crate::socket::connect_tcp_protected;
use bootfi_model::{
    is_private_or_lan_ip, AvailabilityDiagMode, AvailabilityDiagReport, BlockRootCause,
    DomainRouteAction, DomainStrategyMethod, NodeKind, ServiceCheckStatus, ServiceTargetReport,
    TcpDesyncMode,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

use super::direct_helpers::*;
use super::direct_stage::probe_target_direct_stage;
use super::stages_init::{DiagRunCtx, Stage1State};
use super::strategy_select::*;
use super::summary::*;
use super::targets::*;
use super::telegram_probe::*;
use super::wave::*;
use super::{penalty_scope, stop_route_search, target_mode};

pub(super) async fn run_stage2_direct(
    ctx: &DiagRunCtx<'_>,
    s1: &Stage1State,
) -> Result<
    (Vec<Option<(DynTargetSpec, DirectStageOutcome)>>, Vec<usize>),
    Box<AvailabilityDiagReport>,
> {
    let req = ctx.req;
    let secrets = ctx.secrets;
    let working_doh_labels = &s1.working_doh_labels;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let hard_deadline = ctx.hard_deadline;
    let started = ctx.started;
    let sem = &ctx.sem;
    let working_doh = &s1.working_doh;
    let base_internet_ok = s1.base_internet_ok;
    let whitelist_active = s1.whitelist_active;
    let specs = &s1.specs;
    let total_targets = s1.total_targets;
    // Stage 2: Layered Direct + L7 root-cause diagnosis across all targets concurrently
    let mut direct_set = JoinSet::new();
    for (idx, spec) in specs.iter().cloned().enumerate() {
        let doh_c = working_doh.clone();
        let compat_c = req.compat_profile.clone();
        let penalized_c = req.penalized_strategies.clone();
        let sem_c = Arc::clone(sem);
        let prot_c = Arc::clone(protector);
        let mode = req.mode;
        direct_set.spawn(async move {
            let outcome = probe_target_direct_stage(
                super::direct_stage::DirectStageProbeReq {
                    spec: spec.clone(),
                    mode,
                    base_internet_ok,
                    doh_list: doh_c,
                    compat: compat_c,
                    penalized: penalized_c,
                    sem: sem_c,
                },
                prot_c,
            )
            .await;
            (idx, spec, outcome)
        });
    }

    let mut outcomes: Vec<Option<(DynTargetSpec, DirectStageOutcome)>> =
        std::iter::repeat_with(|| None).take(specs.len()).collect();
    let mut direct_done = 0usize;
    while let Some(res) = direct_set.join_next().await {
        match res {
            Ok((idx, spec, outcome)) => {
                direct_done += 1;
                let pct = 16 + ((direct_done * 18) / total_targets) as u8;
                let st_label = if outcome.report.status == ServiceCheckStatus::OkDirect {
                    "ok_direct"
                } else if outcome.report.status == ServiceCheckStatus::ServiceUnavailable {
                    "service_unavailable"
                } else if outcome.needs_desync {
                    "probing"
                } else {
                    "blocked"
                };
                emit_target_progress(
                    progress,
                    "direct",
                    pct,
                    started,
                    &spec,
                    st_label,
                    &outcome.report,
                );
                ctx.partial_state
                    .lock()
                    .upsert_target(outcome.report.clone());
                outcomes[idx] = Some((spec, outcome));
            }
            Err(join_err) => {
                direct_done += 1;
                tracing::warn!(error = %join_err, "diagnostic target task failed; isolating as inconclusive");
            }
        }
        if cancel.load(Ordering::Relaxed) {
            direct_set.abort_all();
            break;
        }
    }
    // Fill any unpopulated slot (e.g. from an isolated task panic/JoinError) as inconclusive.
    for (idx, slot) in outcomes.iter_mut().enumerate() {
        if slot.is_none() && !cancel.load(Ordering::Relaxed) {
            let spec = specs[idx].clone();
            let inc_report = ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::ServiceUnavailable,
                resolved_ip: None,
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: None,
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
                detail: Some("target_probe_inconclusive".to_string()),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::Inconclusive,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            };
            ctx.partial_state.lock().upsert_target(inc_report.clone());
            *slot = Some((
                spec,
                DirectStageOutcome {
                    report: inc_report,
                    resolved_ip: None,
                    alt_ips: Vec::new(),
                    ws_endpoints: Vec::new(),
                    port_override: None,
                    edge_ip_override: None,
                    used_cf_edge: false,
                    outer_desync: None,
                    combo_desync: None,
                    ws_request_path: None,
                    ws_target_hdr: None,
                    needs_desync: false,
                    needs_geo_ip_bypass: false,
                },
            ));
        }
    }

    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1700
    } else if req.mode == AvailabilityDiagMode::VerifyOnly {
        1500
    } else {
        2000
    });

    if req.mode == AvailabilityDiagMode::VerifyOnly {
        if base_internet_ok && !cancel.load(Ordering::Relaxed) {
            emit_stage_progress(
                progress,
                "verify_only",
                52,
                started,
                None,
                Some("Verifying active strategies"),
            );
            let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
                .iter()
                .map(|d| (d.addr, d.host, d.path))
                .collect();
            let mut ext_nodes = req.external_nodes.clone();
            ext_nodes.sort_by_key(|n| n.priority);

            for slot in &mut outcomes {
                let verify_rem =
                    hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                if cancel.load(Ordering::Relaxed) || verify_rem < Duration::from_millis(250) {
                    break;
                }
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if out.report.status == ServiceCheckStatus::OkDirect
                    || stop_route_search(out.report.status)
                {
                    continue;
                }

                let matching_rule = req.domain_profiles.iter().find_map(|prof| {
                    if !prof.enabled {
                        return None;
                    }
                    if let (Some(ref pid), Some(ref sid)) = (&spec.profile_id, &spec.service_id) {
                        if &prof.id == pid {
                            return prof.rules.iter().find(|r| &r.id == sid);
                        }
                    }
                    None
                });

                let mut preferred_ext_id: Option<String> = None;
                let mut explicit_desync: Option<TcpDesyncMode> = None;
                let mut learned_desync: Option<TcpDesyncMode> = None;
                let mut learned_outer_desync: Option<DesyncStrategy> = None;
                let mut learned_edge_override: Option<SocketAddr> = None;
                let mut prefer_telegram_ws = false;
                if let Some(rule) = matching_rule {
                    match &rule.action {
                        DomainRouteAction::Node { node_id } => {
                            preferred_ext_id = Some(node_id.clone());
                        }
                        DomainRouteAction::DpiDesync { mode } => {
                            explicit_desync = Some(*mode);
                        }
                        DomainRouteAction::Auto => {
                            let norm_host =
                                spec.host.trim().trim_end_matches('.').to_ascii_lowercase();
                            if let Some(rb) = rule
                                .resolved_by_host
                                .get(&norm_host)
                                .or_else(|| rule.resolved_by_host.get(&spec.host))
                                .or(rule.resolved_binding.as_ref())
                            {
                                learned_outer_desync =
                                    rb.outer_desync_mode.map(|m| resolve_strategy(m, None));
                                learned_edge_override = rb
                                    .edge_ip_override
                                    .as_deref()
                                    .and_then(|s| s.parse::<IpAddr>().ok())
                                    .filter(|ip| !is_private_or_lan_ip(*ip))
                                    .map(|ip| {
                                        SocketAddr::new(
                                            ip,
                                            rb.edge_port_override.unwrap_or(spec.port),
                                        )
                                    });
                                match rb.method {
                                    DomainStrategyMethod::UserProxy
                                    | DomainStrategyMethod::WssRelay => {
                                        preferred_ext_id = rb.proxy_node_id.clone();
                                    }
                                    DomainStrategyMethod::DpiDesync => {
                                        learned_desync = rb.desync_mode;
                                    }
                                    DomainStrategyMethod::TelegramWs => {
                                        prefer_telegram_ws = true;
                                        learned_desync = rb.desync_mode;
                                    }
                                    DomainStrategyMethod::Direct
                                    | DomainStrategyMethod::SmartDns
                                    | DomainStrategyMethod::SmartDnsWithDesync => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let allows_proxy = spec
                    .strategy_chain
                    .contains(&DomainStrategyMethod::UserProxy);
                let allows_relay = spec
                    .strategy_chain
                    .contains(&DomainStrategyMethod::WssRelay);
                let should_check_ext = preferred_ext_id.is_some()
                    || (out.needs_geo_ip_bypass && (allows_proxy || allows_relay));

                let mut solved = false;
                if should_check_ext && spec.is_tls && !ext_nodes.is_empty() {
                    let l7 = spec.l7_spec.clone().unwrap_or_else(|| L7ProbeSpec {
                        http_path: "/".to_string(),
                        ok_http_statuses: Vec::new(),
                        geo_block_markers: Vec::new(),
                        check_geo_block: false,
                        check_body_20kb: spec.check_body_probe,
                    });
                    let mut ordered_nodes: Vec<&bootfi_model::NodeConfig> = Vec::new();
                    if let Some(ref pid) = preferred_ext_id {
                        if let Some(n) = ext_nodes.iter().find(|n| n.enabled && &n.id == pid) {
                            ordered_nodes.push(n);
                        }
                    }
                    for n in &ext_nodes {
                        if n.enabled && ordered_nodes.iter().all(|o| o.id != n.id) {
                            let is_relay = matches!(
                                n.kind,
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
                                n.kind,
                                NodeKind::Socks5(_)
                                    | NodeKind::HttpProxy(_)
                                    | NodeKind::HttpsProxy(_)
                            );
                            if (is_relay && allows_relay) || (is_proxy && allows_proxy) {
                                ordered_nodes.push(n);
                            }
                        }
                    }
                    let mut saw_proxy_auth: Option<String> = None;
                    for node in ordered_nodes {
                        let ext_rem =
                            hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if cancel.load(Ordering::Relaxed) || ext_rem < Duration::from_millis(250) {
                            break;
                        }
                        let ext_budget = ext_rem.min(Duration::from_millis(2400));
                        let node_edge_override = learned_edge_override.map(|sa| {
                            if sa.port() == spec.port {
                                let node_port = match &node.kind {
                                    NodeKind::Socks5(p) => p.port,
                                    NodeKind::HttpProxy(p) => p.port,
                                    NodeKind::HttpsProxy(p) => p.port,
                                    _ => sa.port(),
                                };
                                SocketAddr::new(sa.ip(), node_port)
                            } else {
                                sa
                            }
                        });
                        match tokio::time::timeout(
                            ext_budget,
                            probe_target_via_external_node_layered(
                                crate::diag_l7::ExternalNodeProbeReq {
                                    node,
                                    secrets,
                                    bootstrap_doh: &doh_tuples,
                                    compat: &req.compat_profile,
                                    target_host: &spec.host,
                                    target_port: spec.port,
                                    l7_spec: &l7,
                                    outer_desync_hint: learned_outer_desync,
                                    edge_override: node_edge_override,
                                    allow_outer_desync_cascade: false,
                                    allow_cf_edge_discovery: true,
                                    timeout: ext_budget,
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
                                let mut state =
                                    out.report.lock_diagnosis.clone().unwrap_or_default();
                                if whitelist_active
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
                                if let Some(outer_strat) = ext_ok.used_outer_desync {
                                    state.tspu_blocked = true;
                                    state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                                    state.tspu_bypass =
                                        Some(strategy_name(outer_strat).to_string());
                                    out.outer_desync = Some(outer_strat);
                                }
                                let prefix = if used_relay { "wss_relay" } else { "proxy" };
                                if matches!(
                                    out.report.status,
                                    ServiceCheckStatus::GeoBlocked
                                        | ServiceCheckStatus::WafBlocked
                                        | ServiceCheckStatus::BothPathAndGeoBlocked
                                ) || state.target_site_blocked
                                {
                                    state.target_site_blocked = true;
                                    state
                                        .target_site_kind
                                        .get_or_insert_with(|| "geo_block".to_string());
                                    state.target_site_bypass =
                                        Some(format!("{prefix}:{}", node.id));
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
                                solved = true;
                                break;
                            }
                            Err(ExternalProbeError::OuterAuth(msg)) => {
                                saw_proxy_auth.get_or_insert(msg);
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
                                solved = true;
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                    if !solved {
                        if let Some(auth_msg) = saw_proxy_auth {
                            out.report.status = ServiceCheckStatus::ServiceUnavailable;
                            out.report.root_cause = BlockRootCause::ServiceAccessDenied;
                            out.report.http_status = Some(407);
                            out.report.detail = Some(auth_msg);
                            solved = true;
                        }
                    }
                }

                if !solved
                    && out.report.status == ServiceCheckStatus::IpTcpBlocked
                    && explicit_desync.is_none()
                    && target_mode(req, spec).is_none()
                    && learned_desync.is_none()
                    && spec.is_tls
                {
                    if let Some(edge_sa) = learned_edge_override {
                        let edge_rem =
                            hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if edge_rem >= Duration::from_millis(250) {
                            let edge_budget = edge_rem.min(Duration::from_millis(1600));
                            if let Ok(tcp_stream) = connect_tcp_protected(
                                edge_sa,
                                edge_budget,
                                protector.as_ref(),
                                true,
                            )
                            .await
                            {
                                let direct_res = probe_direct_tls_and_l7(
                                    tcp_stream,
                                    spec,
                                    tls_timeout.min(edge_rem),
                                )
                                .await;
                                if direct_res.cert_mitm {
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = false;
                                    out.report.status = ServiceCheckStatus::CertMitm;
                                    out.report.root_cause = BlockRootCause::PathCertMitm;
                                    out.report.tls_ok = Some(false);
                                    out.report.detail = direct_res.direct_err.or_else(|| {
                                        Some("TLS certificate verification failed".to_string())
                                    });
                                    solved = true;
                                } else if matches!(
                                    direct_res.l7_root_cause,
                                    BlockRootCause::ServiceRateLimited
                                        | BlockRootCause::ServiceOutage
                                        | BlockRootCause::ServiceAccessDenied
                                ) {
                                    apply_service_response_to_outcome(
                                        out,
                                        direct_res.l7_root_cause,
                                        direct_res.http_status,
                                        direct_res.retry_after,
                                        direct_res.direct_err.unwrap_or_else(|| {
                                            format!(
                                                "HTTP {}",
                                                direct_res.http_status.unwrap_or_default()
                                            )
                                        }),
                                    );
                                    solved = true;
                                } else if matches!(
                                    direct_res.l7_root_cause,
                                    BlockRootCause::ServiceGeoBlocked
                                        | BlockRootCause::ServiceWafChallenge
                                ) {
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = true;
                                    out.report.status = if direct_res.l7_root_cause
                                        == BlockRootCause::ServiceWafChallenge
                                    {
                                        ServiceCheckStatus::WafBlocked
                                    } else {
                                        ServiceCheckStatus::GeoBlocked
                                    };
                                    out.report.root_cause = direct_res.l7_root_cause;
                                    out.report.http_status = direct_res.http_status;
                                } else if direct_res.direct_tls_ok && direct_res.body_ok {
                                    out.edge_ip_override = Some(edge_sa.ip());
                                    if edge_sa.port() != spec.port {
                                        out.port_override = Some(edge_sa.port());
                                        out.report.port = edge_sa.port();
                                    }
                                    out.resolved_ip = Some(edge_sa.ip());
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = false;
                                    out.report.status = ServiceCheckStatus::OkDirect;
                                    out.report.resolved_ip = Some(edge_sa.ip().to_string());
                                    out.report.tcp_ok = true;
                                    out.report.tls_ok = Some(true);
                                    out.report.tls_rtt_ms = direct_res.tls_rtt_ms;
                                    out.report.http_status = direct_res.http_status;
                                    out.report.http_dpi_redirect = direct_res.http_dpi_redirect;
                                    out.report.body_probe_kb = direct_res.body_probe_kb;
                                    out.report.best_desync = None;
                                    out.report.root_cause = BlockRootCause::None;
                                    out.report.winning_method = Some(DomainStrategyMethod::Direct);
                                    out.report.detail =
                                        Some(format!("Direct TLS + L7 OK (edge {edge_sa})"));
                                    solved = true;
                                } else {
                                    out.needs_desync = true;
                                }
                            }
                        }
                    }
                }

                if !solved
                    && (out.needs_desync
                        || (learned_edge_override.is_some()
                            && out.report.status == ServiceCheckStatus::IpTcpBlocked))
                    && (out.resolved_ip.is_some()
                        || learned_edge_override.is_some()
                        || !out.ws_endpoints.is_empty())
                {
                    let wave_rem =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if wave_rem >= Duration::from_millis(250) {
                        let verify_ip = learned_edge_override.map(|sa| sa.ip()).or(out.resolved_ip);
                        let verify_port = learned_edge_override
                            .map(|sa| sa.port())
                            .filter(|&p| p != spec.port)
                            .or(out.port_override);
                        let mode_to_verify = explicit_desync
                            .or_else(|| target_mode(req, spec))
                            .or(learned_desync)
                            .or(req.cached_desync_hint)
                            .unwrap_or(req.compat_profile.desync_mode);
                        let single_strat = [resolve_strategy(mode_to_verify, None)];
                        let wres = run_target_strategy_wave(
                            super::wave::StrategyWaveReq {
                                spec: spec.clone(),
                                primary_ip: verify_ip,
                                ws_endpoints: out.ws_endpoints.clone(),
                                port_override: verify_port,
                                ws_request_path: out.ws_request_path.clone(),
                                ws_target_hdr: out.ws_target_hdr.clone(),
                                wave: &single_strat,
                                max_wins_needed: 1,
                                wave_budget: wave_rem.min(Duration::from_millis(2600)),
                                tls_timeout: tls_timeout.min(wave_rem),
                                compat: req.compat_profile.clone(),
                                sem: Arc::clone(sem),
                                cancel: Arc::clone(cancel),
                            },
                            Arc::clone(protector),
                        )
                        .await;
                        out.report.strategies.extend(wres.results);
                        if let Some((rc, http_status, retry_after, detail)) = wres.service_response
                        {
                            apply_service_response_to_outcome(
                                out,
                                rc,
                                http_status,
                                retry_after,
                                detail,
                            );
                            solved = true;
                        } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                            out.needs_desync = false;
                            out.needs_geo_ip_bypass = true;
                            out.combo_desync = Some(strat);
                            out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                            out.report.root_cause = BlockRootCause::BothPathAndService;
                            out.report.best_desync = Some(strategy_name(strat).to_string());
                            out.report.detail = Some(format!(
                                "DPI unlocked ({}) -> {detail}",
                                strategy_name(strat)
                            ));
                            solved = true;
                        } else if let Some(best) = pick_best_from_results_with_penalty(
                            &out.report.strategies,
                            &req.penalized_strategies,
                            penalty_scope(spec),
                        ) {
                            if let Some(ov) = learned_edge_override {
                                out.edge_ip_override = Some(ov.ip());
                                if ov.port() != spec.port {
                                    out.port_override = Some(ov.port());
                                }
                            }
                            out.report.status = ServiceCheckStatus::OkWithDesync;
                            out.report.best_desync = Some(best.clone());
                            out.report.winning_method = Some(if spec.check_ws_upgrade {
                                DomainStrategyMethod::TelegramWs
                            } else {
                                DomainStrategyMethod::DpiDesync
                            });
                            out.report.detail = Some(format!("Verified active strategy {best}"));
                            apply_winning_measurement(&mut out.report, &best, wres.endpoints);
                            solved = true;
                        }
                    }
                }

                if !solved
                    && spec.check_ws_upgrade
                    && spec.category == "telegram"
                    && (prefer_telegram_ws || req.compat_profile.telegram_cf_proxy_enabled)
                {
                    if let Some(ref relay_url) = req.compat_profile.telegram_ws_relay_url {
                        if let Some(relay_out) = probe_telegram_ws_relay_direct(
                            super::telegram_probe::TgWsRelayProbeReq {
                                spec,
                                relay_raw: relay_url,
                                doh_list: working_doh,
                                compat: &req.compat_profile,
                                dns_timeout: Duration::from_millis(1200),
                                tcp_timeout: Duration::from_millis(1600),
                                tls_timeout,
                            },
                            Arc::clone(protector),
                        )
                        .await
                        {
                            if matches!(
                                relay_out.report.status,
                                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                            ) {
                                *out = relay_out;
                                solved = true;
                            }
                        }
                    }
                    if !solved && req.compat_profile.telegram_cf_proxy_enabled {
                        if let Some(cf_out) = probe_telegram_cf_proxy_direct(
                            spec,
                            &req.compat_profile,
                            &req.penalized_strategies,
                            tls_timeout,
                            protector.as_ref(),
                        )
                        .await
                        {
                            *out = cf_out;
                        }
                    }
                }

                let final_tok = match out.report.status {
                    ServiceCheckStatus::OkDirect => "ok_direct",
                    ServiceCheckStatus::OkWithDesync => "ok_desync",
                    ServiceCheckStatus::OkViaSmartDns => "ok_via_smart_dns",
                    ServiceCheckStatus::OkViaProxy => "ok_via_proxy",
                    ServiceCheckStatus::OkViaRelay => "ok_via_relay",
                    ServiceCheckStatus::ServiceUnavailable => "service_unavailable",
                    _ => "blocked",
                };
                emit_target_progress(
                    progress,
                    "verify_only",
                    92,
                    started,
                    spec,
                    final_tok,
                    &out.report,
                );
            }
        } else if !cancel.load(Ordering::Relaxed) {
            for slot in &outcomes {
                if let Some((spec, out)) = slot.as_ref() {
                    emit_target_progress(
                        progress,
                        "verify_only",
                        92,
                        started,
                        spec,
                        "blocked",
                        &out.report,
                    );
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
        let mut summary = build_summary_with_context(
            base_internet_ok,
            whitelist_active,
            working_doh_labels.clone(),
            false,
            &targets,
            Vec::new(),
            &req.penalized_strategies,
        );
        let was_cancelled = cancel.load(Ordering::Relaxed);
        if was_cancelled {
            summary.verdict_code = "cancelled".to_string();
        }
        emit_stage_progress(
            progress,
            if was_cancelled { "cancelled" } else { "done" },
            100,
            started,
            summary.recommended_strategy_label.as_deref(),
            Some(&summary.verdict_code),
        );
        return Err(Box::new(AvailabilityDiagReport {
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
        }));
    }

    let pending_dpi_indices: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .and_then(|(_, out)| out.needs_desync.then_some(idx))
        })
        .collect();

    Ok((outcomes, pending_dpi_indices))
}
