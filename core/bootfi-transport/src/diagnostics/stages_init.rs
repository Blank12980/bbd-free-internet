use crate::local_compat::strategy_name;
use crate::socket::{connect_tcp_protected, SharedProtector};
use bootfi_model::{
    AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest, AvailabilityDiagSummary,
    BlockRootCause, DomainStrategyMethod, SecretBundle, ServiceCheckStatus,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::direct_helpers::*;
use super::doh::*;
use super::http_probe::*;
use super::strategy_select::*;
use super::targets::*;
use super::wave::*;
use super::{
    cached_strategy, failed_diagnostics, penalty_scope, DiagProgressSink, MAX_PARALLEL_PROBES,
};

pub(super) struct DiagRunCtx<'a> {
    pub(super) req: &'a AvailabilityDiagRequest,
    pub(super) secrets: &'a SecretBundle,
    pub(super) protector: SharedProtector,
    pub(super) progress: Option<DiagProgressSink>,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) hard_deadline: tokio::time::Instant,
    pub(super) started: Instant,
    pub(super) sem: Arc<Semaphore>,
    pub(super) partial_state: Arc<parking_lot::Mutex<super::DiagPartialState>>,
    pub(super) score_table: Arc<parking_lot::Mutex<crate::local_compat::StrategyScoreTable>>,
    pub(super) stats_delta: Arc<parking_lot::Mutex<std::collections::BTreeMap<String, [u32; 2]>>>,
    pub(super) recommended_fake_sni: Arc<parking_lot::Mutex<Option<String>>>,
    pub(super) measured_ttls:
        Arc<parking_lot::Mutex<std::collections::HashMap<String, Option<u8>>>>,
}

impl DiagRunCtx<'_> {
    pub(super) fn record_probe_outcomes(
        &self,
        failure_kind: crate::local_compat::ObservedFailureKind,
        results: &[bootfi_model::StrategyProbeResult],
    ) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut table = self.score_table.lock();
        let mut delta = self.stats_delta.lock();
        for r in results {
            if let Some(strat) = crate::diag_l7::parse_desync_strategy_name(&r.strategy) {
                table.record_outcome(failure_kind, strat, r.ok, now_ms);
                let key = format!(
                    "{}:{}",
                    failure_kind.as_token(),
                    crate::local_compat::strategy_name(strat)
                );
                let entry = delta.entry(key).or_insert([0, 0]);
                entry[1] = entry[1].saturating_add(1);
                if r.ok {
                    entry[0] = entry[0].saturating_add(1);
                }
            }
        }
    }
}

pub(super) struct Stage1State {
    pub(super) working_doh: Vec<WorkingDoh>,
    pub(super) working_doh_labels: Vec<String>,
    pub(super) base_internet_ok: bool,
    pub(super) whitelist_active: bool,
    pub(super) specs: Vec<DynTargetSpec>,
    pub(super) total_targets: usize,
}

pub(super) async fn run_stage1_doh_and_targets(
    ctx: &DiagRunCtx<'_>,
) -> Result<Stage1State, Box<AvailabilityDiagReport>> {
    let req = ctx.req;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let _started = ctx.started;
    let _sem = &ctx.sem;
    let started = Instant::now();
    let cancel = Arc::clone(cancel);
    let _sem = Arc::new(Semaphore::new(MAX_PARALLEL_PROBES));
    let phase1_timeout = Duration::from_millis(1600);

    emit_stage_progress(
        progress,
        "doh",
        6,
        started,
        None,
        Some("Checking protected DoH and base link"),
    );

    // Stage 1: race primary DoH, secondary DoH, desync-DoH, and DoT (853) concurrently
    // inside a single bounded 2.5s window so censored/slow resolvers never burn ~5s sequentially.
    let stage1_timeout = Duration::from_millis(2500);
    let (primary_res, secondary_res, primary_desync_res, dot_res) =
        tokio::time::timeout(stage1_timeout, async {
            tokio::join!(
                probe_doh_batch(PRIMARY_DOH_ENDPOINTS, phase1_timeout, false, protector),
                probe_doh_batch(SECONDARY_DOH_ENDPOINTS, phase1_timeout, false, protector),
                probe_doh_batch(PRIMARY_DOH_ENDPOINTS, phase1_timeout, true, protector),
                probe_dot_fallback(phase1_timeout, protector),
            )
        })
        .await
        .unwrap_or_else(|_| (Vec::new(), Vec::new(), Vec::new(), None));
    let mut working_doh = primary_res;
    for candidate in secondary_res
        .into_iter()
        .chain(primary_desync_res)
        .chain(dot_res)
    {
        if !working_doh
            .iter()
            .any(|existing| existing.addr == candidate.addr)
        {
            working_doh.push(candidate);
        }
    }
    working_doh.sort_by_key(|d| (d.addr.port() == 853, d.use_desync, d.rtt_ms));
    let working_doh_labels: Vec<String> = working_doh
        .iter()
        .map(|d| {
            if d.use_desync {
                format!("{}+desync ({} ms)", d.label, d.rtt_ms)
            } else {
                format!("{} ({} ms)", d.label, d.rtt_ms)
            }
        })
        .collect();

    if cancel.load(Ordering::Relaxed) {
        emit_stage_progress(progress, "cancelled", 100, started, None, None);
        return Err(Box::new(AvailabilityDiagReport {
            ok: false,
            mode: req.mode,
            elapsed_ms: started.elapsed().as_millis() as u32,
            summary: AvailabilityDiagSummary {
                base_internet_ok: !working_doh.is_empty(),
                working_doh_servers: working_doh_labels,
                verdict_code: "cancelled".to_string(),
                ..AvailabilityDiagSummary::default()
            },
            targets: Vec::new(),
            partial: false,
            error: Some("cancelled".to_string()),
        }));
    }

    let (yaru_ok, cf_204_ok, gstatic_ok) = tokio::join!(
        probe_base_host_with_path(
            "ya.ru",
            "/",
            &[200, 204, 301, 302, 303, 307, 308],
            &working_doh,
            phase1_timeout,
            protector,
        ),
        probe_base_host_with_path(
            "cp.cloudflare.com",
            "/generate_204",
            &[200, 204],
            &working_doh,
            phase1_timeout,
            protector,
        ),
        async {
            if req.mode == AvailabilityDiagMode::Full {
                probe_base_host_with_path(
                    "connectivitycheck.gstatic.com",
                    "/generate_204",
                    &[200, 204],
                    &working_doh,
                    phase1_timeout,
                    protector,
                )
                .await
            } else {
                false
            }
        },
    );
    let foreign_ok = !working_doh.is_empty() || cf_204_ok || gstatic_ok;
    let domestic_tcp_ok = if !foreign_ok && !yaru_ok {
        connect_tcp_protected(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(77, 88, 55, 242)), 443),
            Duration::from_millis(1600),
            protector.as_ref(),
            true,
        )
        .await
        .is_ok()
    } else {
        false
    };
    let whitelist_active = !foreign_ok && (yaru_ok || domestic_tcp_ok);
    let base_internet_ok = foreign_ok || yaru_ok || domestic_tcp_ok;
    {
        let mut ps = ctx.partial_state.lock();
        ps.base_internet_ok = base_internet_ok;
        ps.whitelist_active = whitelist_active;
        ps.working_doh_labels = working_doh_labels.clone();
    }
    if whitelist_active {
        emit_stage_progress(
            progress,
            "doh",
            12,
            started,
            None,
            Some("Whitelist mode detected — foreign IPs restricted"),
        );
    }

    if req.focused && req.domain_profiles.is_empty() {
        return Err(Box::new(failed_diagnostics(
            req.mode,
            started,
            &cancel,
            "no_selected_targets",
        )));
    }
    let specs: Vec<DynTargetSpec> = if !req.domain_profiles.is_empty() {
        let built =
            build_targets_from_domain_profiles_scoped(&req.domain_profiles, req.mode, req.focused);
        if built.is_empty() && req.focused {
            return Err(Box::new(failed_diagnostics(
                req.mode,
                started,
                &cancel,
                "no_selected_targets",
            )));
        }
        if built.is_empty() {
            QUICK_TARGETS
                .iter()
                .copied()
                .map(DynTargetSpec::from)
                .collect()
        } else {
            built
        }
    } else {
        let mut s: Vec<DynTargetSpec> = QUICK_TARGETS
            .iter()
            .copied()
            .map(DynTargetSpec::from)
            .collect();
        if req.mode == AvailabilityDiagMode::Full {
            s.extend(FULL_EXTRA_TARGETS.iter().copied().map(DynTargetSpec::from));
        }
        s
    };
    let total_targets = specs.len().max(1);

    if cancel.load(Ordering::Relaxed) {
        emit_stage_progress(progress, "cancelled", 100, started, None, Some("cancelled"));
        return Err(Box::new(AvailabilityDiagReport {
            ok: false,
            mode: req.mode,
            elapsed_ms: started.elapsed().as_millis() as u32,
            summary: AvailabilityDiagSummary {
                base_internet_ok,
                whitelist_active,
                working_doh_servers: working_doh_labels,
                verdict_code: "cancelled".to_string(),
                ..AvailabilityDiagSummary::default()
            },
            targets: Vec::new(),
            partial: false,
            error: Some("cancelled".to_string()),
        }));
    }

    emit_stage_progress(progress, "direct", 16, started, None, None);

    Ok(Stage1State {
        working_doh,
        working_doh_labels,
        base_internet_ok,
        whitelist_active,
        specs,
        total_targets,
    })
}

pub(super) async fn run_stage2b_cached_winners(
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
    // Stage 2b: try each target's own cached winner before the broad search.
    if req.cached_desync_hint.is_some() || !req.compat_profile.sni_strategy_map.is_empty() {
        let wave0_rem = hard_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(2200));
        if !pending_dpi_indices.is_empty()
            && !cancel.load(Ordering::Relaxed)
            && !wave0_rem.is_zero()
        {
            emit_stage_progress(
                progress,
                "wave0",
                36,
                started,
                None,
                Some("Testing hot winner strategy"),
            );
            let mut wave0_set = JoinSet::new();
            for &idx in pending_dpi_indices.iter() {
                if let Some((spec, out)) = outcomes[idx].as_ref() {
                    let Some(hint) = cached_strategy(req, spec) else {
                        continue;
                    };
                    let wave_slice = [hint];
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
                    wave0_set.spawn(async move {
                        let wres = run_target_strategy_wave(
                            super::wave::StrategyWaveReq {
                                spec: spec_c,
                                primary_ip,
                                ws_endpoints: ws_eps,
                                port_override: port_ov,
                                ws_request_path: ws_path_c,
                                ws_target_hdr: ws_hdr_c,
                                wave: &wave_slice,
                                max_wins_needed: 1,
                                wave_budget: wave0_rem,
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
            while let Some(res) = wave0_set.join_next().await {
                if let Ok((idx, wres)) = res {
                    if let Some((spec, out)) = outcomes[idx].as_mut() {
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
                            emit_target_progress(
                                progress,
                                "wave0",
                                40,
                                started,
                                spec,
                                "service_unavailable",
                                &out.report,
                            );
                        } else if let Some((strat, rc, detail)) = wres.combo_geo_desync {
                            out.needs_desync = false;
                            out.needs_geo_ip_bypass = true;
                            out.combo_desync = Some(strat);
                            out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                            out.report.root_cause = BlockRootCause::BothPathAndService;
                            out.report.best_desync = Some(strategy_name(strat).to_string());
                            out.report.detail = Some(format!(
                                "DPI unlocked ({}) -> {detail} ({rc:?})",
                                strategy_name(strat)
                            ));
                        } else if let Some(b) = pick_best_from_results_with_penalty(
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
                            out.report.detail = Some(format!("Bypassed with {b} (Wave 0)"));
                            out.needs_desync = false;
                            apply_winning_measurement(&mut out.report, &b, wres.endpoints);
                            emit_target_progress(
                                progress,
                                "wave0",
                                40,
                                started,
                                spec,
                                "ok_desync",
                                &out.report,
                            );
                        }
                    }
                }
            }
            pending_dpi_indices.retain(|&idx| {
                outcomes[idx]
                    .as_ref()
                    .is_some_and(|(_, out)| out.needs_desync)
            });
        }
    }
}
