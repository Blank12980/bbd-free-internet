use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge, is_cloudflare_discord_eligible_host, is_cloudflare_ip,
    CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::google_gfe::{discover_reachable_google_gfe_ip, is_google_gfe_eligible_host};
use crate::local_compat::{strategy_name, DesyncStrategy, WAVE1_STRATEGIES, WAVE2_STRATEGIES};
use crate::socket::connect_tcp_protected;
use crate::whatsapp_vip::{discover_reachable_whatsapp_vip_ip, is_whatsapp_mmx_eligible_host};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, DomainStrategyMethod, ServiceCheckStatus,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

use super::direct_helpers::*;
use super::stages_init::{DiagRunCtx, Stage1State};
use super::stages_waves::classify_target_failure_kind;
use super::strategy_select::*;
use super::targets::*;
use super::telegram_probe::*;
use super::wave::*;
use super::{penalty_scope, stop_route_search};

pub(super) async fn run_stage4_wave2(
    ctx: &DiagRunCtx<'_>,
    s1: &Stage1State,
    outcomes: &mut [Option<(DynTargetSpec, DirectStageOutcome)>],
    pending_dpi_indices: &mut [usize],
) {
    let req = ctx.req;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let hard_deadline = ctx.hard_deadline;
    let started = ctx.started;
    let sem = &ctx.sem;
    let working_doh = &s1.working_doh;
    let base_internet_ok = s1.base_internet_ok;
    let _total_targets = s1.total_targets;
    let flags = req.compat_profile.effective_search_flags();
    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });
    // Stage 4: Wave 2 deep custom, hybrid & fake-TTL strategies ONLY for still-blocked DPI categories
    let wave2_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !pending_dpi_indices.is_empty()
        && !cancel.load(Ordering::Relaxed)
        && wave2_rem >= Duration::from_millis(600)
    {
        emit_stage_progress(progress, "wave2", 64, started, None, None);

        let wave2_budget = wave2_rem.min(Duration::from_millis(7500));
        let scores_snapshot = ctx.score_table.lock().clone();
        let mut full_cat: Vec<DesyncStrategy> =
            Vec::with_capacity(WAVE1_STRATEGIES.len() + WAVE2_STRATEGIES.len());
        full_cat.extend_from_slice(&WAVE1_STRATEGIES);
        for &s in &WAVE2_STRATEGIES {
            if !full_cat.contains(&s) {
                full_cat.push(s);
            }
        }
        let mut wave2_set = JoinSet::new();
        for &idx in pending_dpi_indices.iter() {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                let failure_kind = classify_target_failure_kind(out);
                let already_tried: std::collections::HashSet<&str> = out
                    .report
                    .strategies
                    .iter()
                    .map(|r| r.strategy.as_str())
                    .collect();
                let wave2_list: Vec<DesyncStrategy> = if flags.bayesian_scoring {
                    diverse_catalogue_ordered(
                        &full_cat,
                        &scores_snapshot,
                        flags.failure_action_routing.then_some(failure_kind),
                        req.compat_profile.tls_record_split,
                    )
                    .into_iter()
                    .filter(|s| {
                        !already_tried.contains(strategy_name(*s))
                            && !is_strategy_penalized(
                                &req.penalized_strategies,
                                penalty_scope(spec),
                                strategy_name(*s),
                            )
                    })
                    .collect()
                } else {
                    order_wave2_by_family_health(
                        &WAVE2_STRATEGIES,
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    )
                };
                if wave2_list.is_empty() {
                    continue;
                }
                let spec_c = spec.clone();
                let primary_ip = out.resolved_ip;
                let ws_eps = out.ws_endpoints.clone();
                let port_ov = out.port_override;
                let ws_path_c = out.ws_request_path.clone();
                let ws_hdr_c = out.ws_target_hdr.clone();
                let compat_c = req.compat_profile.clone();
                let tcp_rtt_ms = out.report.tcp_rtt_ms;
                let sem_c = Arc::clone(sem);
                let prot_c = Arc::clone(protector);
                let cancel_c = Arc::clone(cancel);
                let opts = WaveRunOptions {
                    tcp_rtt_ms,
                    use_rtt_timeout: flags.rtt_adaptive_timeout,
                    two_stage: flags.two_stage_verify,
                    check_pq_hello: flags.pq_client_hello_probe,
                    confirm_winner_twice: flags.two_stage_verify,
                };
                wave2_set.spawn(async move {
                    let wres = run_target_strategy_wave_ex(
                        super::wave::StrategyWaveReq {
                            spec: spec_c,
                            primary_ip,
                            ws_endpoints: ws_eps,
                            port_override: port_ov,
                            ws_request_path: ws_path_c,
                            ws_target_hdr: ws_hdr_c,
                            wave: &wave2_list,
                            max_wins_needed: 1,
                            wave_budget: wave2_budget,
                            tls_timeout,
                            compat: compat_c,
                            sem: sem_c,
                            cancel: cancel_c,
                        },
                        opts,
                        prot_c,
                    )
                    .await;
                    (idx, failure_kind, wres)
                });
            }
        }

        let w2_total = pending_dpi_indices.len().max(1);
        let mut w2_done = 0usize;
        while let Some(res) = wave2_set.join_next().await {
            if let Ok((idx, failure_kind, wres)) = res {
                w2_done += 1;
                ctx.record_probe_outcomes(failure_kind, &wres.results);
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(wres.results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                        apply_service_response_to_outcome(
                            out,
                            rc,
                            http_status,
                            retry_after,
                            detail,
                        );
                        emit_target_progress(
                            progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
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
                        emit_target_progress(
                            progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    } else if let Some(ref b) = pick_best_from_results_with_penalty(
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    ) {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.winning_method = Some(if spec.check_ws_upgrade {
                            DomainStrategyMethod::TelegramWs
                        } else {
                            DomainStrategyMethod::DpiDesync
                        });
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        out.needs_desync = false;
                        apply_winning_measurement(&mut out.report, b, wres.endpoints);
                        emit_target_progress(
                            progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        // Also allow Stage 3 Smart DNS / Proxy / Relay fallback if path blocked even after Wave 2
                        if !spec.strategy_chain.is_empty() && base_internet_ok {
                            out.needs_geo_ip_bypass = true;
                        }
                        emit_target_progress(
                            progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "blocked",
                            &out.report,
                        );
                    }
                }
            }
        }
    }

    // Stage 3.5: Bounded numeric parameter exploration around a winner (AutoTune + research only).
    if (req.research_exploration || flags.param_exploration)
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
    {
        let exp_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
        if exp_rem >= Duration::from_millis(1200) {
            let mutator = crate::local_compat::LocalDesyncMutator::default();
            let pacer = crate::local_compat::HandshakePacer::default();
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1);
            for slot in outcomes.iter_mut() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem < Duration::from_millis(900) {
                    break;
                }
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if out.report.status != ServiceCheckStatus::OkWithDesync || !spec.is_tls {
                    continue;
                }
                let Some(ip) = out.resolved_ip else {
                    continue;
                };
                let Some(best_name) = out.report.best_desync.as_deref() else {
                    continue;
                };
                let Some(best_strat) = crate::diag_l7::parse_desync_strategy_name(best_name) else {
                    continue;
                };
                // Generate an exploration Strategy IR candidate + bounded numeric parameter mutation.
                let _ir_cand = super::telemetry::select_exploration_ir_candidate(
                    Some(best_name),
                    bootfi_model::IrProtocolContext::Tls,
                    seed,
                    100, // always evaluate one bounded mutation per winning target in research mode
                );
                let (mutated, wait) = mutator.next_mutation(&spec.host, &pacer, Instant::now());
                if !wait.is_zero() {
                    tokio::time::sleep(wait.min(Duration::from_millis(250))).await;
                }
                let mut mutated_compat = req.compat_profile.clone();
                mutated_compat.tcp_split_pos = Some(mutated.split_offset);
                mutated_compat.split_delay_ms = mutated.split_delay_ms as u16;
                let probe_out = probe_single_strategy(
                    StrategyProbeReq {
                        ip,
                        port: out.port_override.unwrap_or(spec.port),
                        host: spec.host.clone(),
                        compat: mutated_compat,
                        strategy: best_strat,
                        do_body_probe: spec.check_body_probe,
                        do_ws_upgrade: spec.check_ws_upgrade,
                        l7_spec: spec.l7_spec.clone(),
                        ws_request_path: out.ws_request_path.clone(),
                        ws_target_hdr: out.ws_target_hdr.clone(),
                        timeout: tls_timeout.min(rem),
                        sem: Arc::clone(sem),
                    },
                    Arc::clone(protector),
                )
                .await;
                if probe_out.probe.ok
                    && probe_out.probe.tls_rtt_ms.unwrap_or(u32::MAX)
                        < out.report.tls_rtt_ms.unwrap_or(u32::MAX)
                {
                    out.report.tls_rtt_ms = probe_out.probe.tls_rtt_ms;
                }
                break; // Bound exploration to at most 1 extra probe per AutoTune run.
            }
        }
    }

    // Alternate-prefix IP retry for non-WS TLS targets still blocked after Wave 2
    let alt_ip_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if base_internet_ok
        && !cancel.load(Ordering::Relaxed)
        && alt_ip_rem >= Duration::from_millis(1200)
    {
        let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
            .iter()
            .map(|d| (d.addr, d.host, d.path))
            .collect();
        for slot in outcomes.iter_mut() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem < Duration::from_millis(1200) {
                break;
            }
            let Some((spec, out)) = slot.as_mut() else {
                continue;
            };
            if spec.check_ws_upgrade
                || !spec.is_tls
                || !matches!(
                    out.report.status,
                    ServiceCheckStatus::DpiTlsBlock
                        | ServiceCheckStatus::DpiThrottle16k
                        | ServiceCheckStatus::IpTcpBlocked
                )
            {
                continue;
            }

            let mut excluded = Vec::new();
            if let Some(ip) = out.resolved_ip {
                excluded.push(ip);
            }
            let mut found_alt: Option<(IpAddr, tokio::net::TcpStream, u32)> = None;
            for &cand in out.alt_ips.iter().take(2) {
                let tcp_started = Instant::now();
                match connect_tcp_protected(
                    SocketAddr::new(cand, spec.port),
                    Duration::from_millis(1400),
                    protector.as_ref(),
                    true,
                )
                .await
                {
                    Ok(s) => {
                        found_alt = Some((cand, s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(_) => excluded.push(cand),
                }
            }
            if found_alt.is_none() && is_whatsapp_mmx_eligible_host(&spec.host) {
                if let Some(vip) = discover_reachable_whatsapp_vip_ip(
                    &excluded,
                    spec.port,
                    &doh_tuples,
                    Duration::from_millis(1600),
                    Arc::clone(protector),
                )
                .await
                {
                    let tcp_started = Instant::now();
                    if let Ok(s) = connect_tcp_protected(
                        SocketAddr::new(vip, spec.port),
                        Duration::from_millis(1400),
                        protector.as_ref(),
                        true,
                    )
                    .await
                    {
                        found_alt = Some((vip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                }
            } else if found_alt.is_none() && is_google_gfe_eligible_host(&spec.host) {
                if let Some(blocked_ip) = out.resolved_ip {
                    if let Some(gfe_ip) = discover_reachable_google_gfe_ip(
                        blocked_ip,
                        spec.port,
                        &doh_tuples,
                        Duration::from_millis(1600),
                        Arc::clone(protector),
                    )
                    .await
                    {
                        let tcp_started = Instant::now();
                        if let Ok(s) = connect_tcp_protected(
                            SocketAddr::new(gfe_ip, spec.port),
                            Duration::from_millis(1400),
                            protector.as_ref(),
                            true,
                        )
                        .await
                        {
                            found_alt = Some((gfe_ip, s, tcp_started.elapsed().as_millis() as u32));
                        }
                    }
                }
            }
            let mut cand_edge_ip: Option<IpAddr> = None;
            let mut cand_port_override: Option<u16> = None;
            let mut cand_used_cf_edge = false;
            if found_alt.is_none()
                && (is_cloudflare_discord_eligible_host(&spec.host)
                    || out.resolved_ip.is_some_and(is_cloudflare_ip))
            {
                let cf_edges = discover_reachable_cloudflare_edge(
                    out.resolved_ip,
                    &CLOUDFLARE_ALT_HTTPS_PORTS,
                    Duration::from_millis(1200),
                    Arc::clone(protector),
                )
                .await;
                for edge in cf_edges.into_iter().take(2) {
                    let tcp_started = Instant::now();
                    if let Ok(s) = connect_tcp_protected(
                        edge,
                        Duration::from_millis(1400),
                        protector.as_ref(),
                        true,
                    )
                    .await
                    {
                        cand_edge_ip = Some(edge.ip());
                        cand_used_cf_edge = true;
                        if edge.port() != spec.port {
                            cand_port_override = Some(edge.port());
                        }
                        found_alt = Some((edge.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                }
            }

            let Some((alt_ip, tcp_stream, alt_tcp_rtt)) = found_alt else {
                continue;
            };
            let direct_res = probe_direct_tls_and_l7(tcp_stream, spec, tls_timeout).await;
            if direct_res.cert_mitm {
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::CertMitm;
                out.report.root_cause = BlockRootCause::PathCertMitm;
                out.report.tls_ok = Some(false);
                out.report.detail = direct_res
                    .direct_err
                    .or_else(|| Some("TLS certificate verification failed".to_string()));
                continue;
            }
            if matches!(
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
                        format!("HTTP {}", direct_res.http_status.unwrap_or_default())
                    }),
                );
                continue;
            }
            if matches!(
                direct_res.l7_root_cause,
                BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge
            ) {
                out.needs_desync = false;
                out.needs_geo_ip_bypass = true;
                out.report.status =
                    if direct_res.l7_root_cause == BlockRootCause::ServiceWafChallenge {
                        ServiceCheckStatus::WafBlocked
                    } else {
                        ServiceCheckStatus::GeoBlocked
                    };
                out.report.root_cause = direct_res.l7_root_cause;
                out.report.http_status = direct_res.http_status;
                continue;
            }
            if direct_res.direct_tls_ok && direct_res.body_ok {
                if let Some(eip) = cand_edge_ip {
                    out.edge_ip_override = Some(eip);
                    out.used_cf_edge = cand_used_cf_edge;
                }
                if let Some(ep) = cand_port_override {
                    out.port_override = Some(ep);
                    out.report.port = ep;
                }
                out.resolved_ip = Some(alt_ip);
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::OkDirect;
                out.report.resolved_ip = Some(alt_ip.to_string());
                out.report.tcp_ok = true;
                out.report.tcp_rtt_ms = Some(alt_tcp_rtt);
                out.report.tls_ok = Some(true);
                out.report.tls_rtt_ms = direct_res.tls_rtt_ms;
                out.report.http_status = direct_res.http_status;
                out.report.http_dpi_redirect = direct_res.http_dpi_redirect;
                out.report.body_probe_kb = direct_res.body_probe_kb;
                out.report.best_desync = None;
                out.report.root_cause = BlockRootCause::None;
                out.report.winning_method = Some(DomainStrategyMethod::Direct);
                out.report.detail = Some(format!("Direct TLS + L7 OK (alt IP {alt_ip})"));
                emit_target_progress(
                    progress,
                    "alt_ip",
                    81,
                    started,
                    spec,
                    "ok_direct",
                    &out.report,
                );
                continue;
            }

            let wave1_filtered: Vec<DesyncStrategy> = WAVE1_STRATEGIES
                .iter()
                .copied()
                .filter(|s| {
                    !is_strategy_penalized(
                        &req.penalized_strategies,
                        penalty_scope(spec),
                        strategy_name(*s),
                    )
                })
                .collect();
            if wave1_filtered.is_empty() {
                continue;
            }
            let wres = run_target_strategy_wave(
                super::wave::StrategyWaveReq {
                    spec: spec.clone(),
                    primary_ip: Some(alt_ip),
                    ws_endpoints: Vec::new(),
                    port_override: cand_port_override.or(out.port_override),
                    ws_request_path: None,
                    ws_target_hdr: None,
                    wave: &wave1_filtered,
                    max_wins_needed: 1,
                    wave_budget: rem.min(Duration::from_millis(3500)),
                    tls_timeout: tls_timeout.min(rem),
                    compat: req.compat_profile.clone(),
                    sem: Arc::clone(sem),
                    cancel: Arc::clone(cancel),
                },
                Arc::clone(protector),
            )
            .await;
            let alt_best = pick_best_from_results_with_penalty(
                &wres.results,
                &req.penalized_strategies,
                penalty_scope(spec),
            );
            out.report.strategies.extend(wres.results);
            out.report
                .strategies
                .sort_by_key(|r| strategy_order_rank(&r.strategy));
            if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                apply_service_response_to_outcome(out, rc, http_status, retry_after, detail);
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
            } else if let Some(b) = alt_best {
                if let Some(eip) = cand_edge_ip {
                    out.edge_ip_override = Some(eip);
                    out.used_cf_edge = cand_used_cf_edge;
                }
                if let Some(ep) = cand_port_override {
                    out.port_override = Some(ep);
                    out.report.port = ep;
                }
                out.resolved_ip = Some(alt_ip);
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::OkWithDesync;
                out.report.resolved_ip = Some(alt_ip.to_string());
                out.report.tcp_ok = true;
                out.report.tcp_rtt_ms = Some(alt_tcp_rtt);
                out.report.best_desync = Some(b.clone());
                out.report.root_cause = BlockRootCause::None;
                out.report.winning_method = Some(if spec.check_ws_upgrade {
                    DomainStrategyMethod::TelegramWs
                } else {
                    DomainStrategyMethod::DpiDesync
                });
                out.report.detail = Some(format!("Bypassed with {b} (alt IP {alt_ip})"));
                apply_winning_measurement(&mut out.report, &b, wres.endpoints);
                emit_target_progress(
                    progress,
                    "alt_ip",
                    81,
                    started,
                    spec,
                    "ok_desync",
                    &out.report,
                );
            }
        }
    }

    // Telegram WS Relay + CF Proxy fallbacks when direct gateways failed even after Wave 1 + Wave 2
    if let Some(ref relay_url) = req.compat_profile.telegram_ws_relay_url {
        if base_internet_ok && !cancel.load(Ordering::Relaxed) {
            for slot in outcomes.iter_mut() {
                let tg_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                if cancel.load(Ordering::Relaxed) || tg_rem < Duration::from_millis(300) {
                    break;
                }
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if !spec.check_ws_upgrade
                    || spec.category != "telegram"
                    || out.ws_request_path.is_some()
                    || stop_route_search(out.report.status)
                    || matches!(
                        out.report.status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    )
                {
                    continue;
                }
                if let Some(mut relay_out) = probe_telegram_ws_relay_direct(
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
                    if relay_out.needs_desync && !relay_out.ws_endpoints.is_empty() {
                        let wres = run_target_strategy_wave(
                            super::wave::StrategyWaveReq {
                                spec: spec.clone(),
                                primary_ip: relay_out.resolved_ip,
                                ws_endpoints: relay_out.ws_endpoints.clone(),
                                port_override: relay_out.port_override,
                                ws_request_path: relay_out.ws_request_path.clone(),
                                ws_target_hdr: relay_out.ws_target_hdr.clone(),
                                wave: &WAVE1_STRATEGIES,
                                max_wins_needed: 1,
                                wave_budget: Duration::from_millis(2600),
                                tls_timeout,
                                compat: req.compat_profile.clone(),
                                sem: Arc::clone(sem),
                                cancel: Arc::clone(cancel),
                            },
                            Arc::clone(protector),
                        )
                        .await;
                        relay_out.report.strategies.extend(wres.results);
                        if let Some(b) = pick_best_from_results_with_penalty(
                            &relay_out.report.strategies,
                            &req.penalized_strategies,
                            penalty_scope(spec),
                        ) {
                            relay_out.report.status = ServiceCheckStatus::OkWithDesync;
                            relay_out.report.best_desync = Some(b.clone());
                            relay_out.report.winning_method =
                                Some(DomainStrategyMethod::TelegramWs);
                            relay_out.report.detail = Some(format!("WS Relay bypassed with {b}"));
                            relay_out.needs_desync = false;
                            apply_winning_measurement(&mut relay_out.report, &b, wres.endpoints);
                        }
                    }
                    if matches!(
                        relay_out.report.status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    ) {
                        *out = relay_out;
                    }
                }
            }
        }
    }

    if req.compat_profile.telegram_cf_proxy_enabled
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
    {
        for slot in outcomes.iter_mut() {
            let cf_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
            if cancel.load(Ordering::Relaxed) || cf_rem < Duration::from_millis(300) {
                break;
            }
            let Some((spec, out)) = slot.as_mut() else {
                continue;
            };
            if !spec.check_ws_upgrade
                || spec.category != "telegram"
                || stop_route_search(out.report.status)
                || matches!(
                    out.report.status,
                    ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                )
            {
                continue;
            }
            if let Some(cf_out) = probe_telegram_cf_proxy_direct(
                spec,
                &req.compat_profile,
                &req.penalized_strategies,
                tls_timeout,
                protector.as_ref(),
            )
            .await
            {
                emit_target_progress(
                    progress,
                    "cf_proxy",
                    82,
                    started,
                    spec,
                    "ok_desync",
                    &cf_out.report,
                );
                *out = cf_out;
            }
        }
    }
}
