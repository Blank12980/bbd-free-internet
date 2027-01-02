use crate::local_compat::{strategy_name, DesyncStrategy, WAVE1_STRATEGIES};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, DomainStrategyMethod, ServiceCheckStatus,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

use super::direct_helpers::*;
use super::penalty_scope;
use super::stages_init::{DiagRunCtx, Stage1State};
use super::strategy_select::*;
use super::targets::*;
use super::wave::*;

pub(super) async fn run_stage3_wave1(
    ctx: &DiagRunCtx<'_>,
    s1: &Stage1State,
    outcomes: &mut [Option<(DynTargetSpec, DirectStageOutcome)>],
    pending_dpi_indices: &mut Vec<usize>,
) {
    let req = ctx.req;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let hard_deadline = ctx.hard_deadline;
    let started = ctx.started;
    let sem = &ctx.sem;
    let _working_doh = &s1.working_doh;
    let _base_internet_ok = s1.base_internet_ok;
    let _total_targets = s1.total_targets;
    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });
    // Stage 3: Wave 1 core strategies for remaining DPI targets
    let wave1_rem = hard_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(4500));
    if !pending_dpi_indices.is_empty() && !cancel.load(Ordering::Relaxed) && !wave1_rem.is_zero() {
        emit_stage_progress(progress, "wave1", 42, started, None, None);

        let mut wave1_set = JoinSet::new();
        for &idx in pending_dpi_indices.iter() {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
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
                let spec_c = spec.clone();
                let primary_ip = out.resolved_ip;
                let ws_eps = out.ws_endpoints.clone();
                let port_ov = out.port_override;
                let ws_path_c = out.ws_request_path.clone();
                let ws_hdr_c = out.ws_target_hdr.clone();
                let compat_c = req.compat_profile.clone();
                let sem_c = Arc::clone(sem);
                let prot_c = Arc::clone(protector);
                let cancel_c = Arc::clone(cancel);
                wave1_set.spawn(async move {
                    let wres = run_target_strategy_wave(
                        super::wave::StrategyWaveReq {
                            spec: spec_c,
                            primary_ip,
                            ws_endpoints: ws_eps,
                            port_override: port_ov,
                            ws_request_path: ws_path_c,
                            ws_target_hdr: ws_hdr_c,
                            wave: &wave1_filtered,
                            max_wins_needed: 2,
                            wave_budget: wave1_rem,
                            tls_timeout,
                            compat: compat_c,
                            sem: sem_c,
                            cancel: cancel_c,
                        },
                        prot_c,
                    )
                    .await;
                    (idx, wres)
                });
            }
        }

        let mut still_blocked = Vec::new();
        for &idx in pending_dpi_indices.iter() {
            if let Some((spec, _)) = outcomes[idx].as_ref() {
                let all_w1_penalized = WAVE1_STRATEGIES.iter().all(|s| {
                    is_strategy_penalized(
                        &req.penalized_strategies,
                        penalty_scope(spec),
                        strategy_name(*s),
                    )
                });
                if all_w1_penalized {
                    still_blocked.push(idx);
                }
            }
        }
        let w1_total = pending_dpi_indices.len().max(1);
        let mut w1_done = 0usize;
        while let Some(res) = wave1_set.join_next().await {
            if let Ok((idx, wres)) = res {
                w1_done += 1;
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
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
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
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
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
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        still_blocked.push(idx);
                        emit_target_progress(
                            progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    }
                }
            }
        }
        for &idx in pending_dpi_indices.iter() {
            if let Some((_, out)) = outcomes[idx].as_ref() {
                ctx.partial_state.lock().upsert_target(out.report.clone());
            }
        }
        *pending_dpi_indices = still_blocked;
    }

    // For Telegram, a passing WebSocket gateway legitimately bypasses raw DC IP blocks.
    // For all other services (e.g., YouTube Web + YouTube App API), never skip Wave 2 for a
    // still-blocked endpoint just because a sibling endpoint passed Wave 1.
    let telegram_ws_passing = outcomes.iter().flatten().any(|(spec, out)| {
        spec.category == "telegram"
            && spec.check_ws_upgrade
            && matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
    });
    if telegram_ws_passing {
        pending_dpi_indices.retain(|&idx| {
            outcomes[idx]
                .as_ref()
                .is_some_and(|(spec, _)| spec.category != "telegram")
        });
    }
}
