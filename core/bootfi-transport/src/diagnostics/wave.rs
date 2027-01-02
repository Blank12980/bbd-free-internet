use crate::local_compat::{
    family_allowed_for_failure, strategy_family, strategy_name, strategy_uses_tls_record_split,
    DesyncStrategy, ObservedFailureKind, StrategyFamily, StrategyScoreTable,
};
use crate::socket::SharedProtector;
use bootfi_model::{
    BlockRootCause, LocalCompatProfile, ServiceCheckStatus, ServiceTargetReport,
    StrategyProbeResult,
};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::direct_helpers::DirectStageOutcome;
use super::strategy_select::*;
use super::targets::*;

pub(super) type WaveServiceResponse = (BlockRootCause, Option<u16>, Option<String>, String);

pub(super) struct WaveExecutionResult {
    pub(super) results: Vec<StrategyProbeResult>,
    pub(super) endpoints: HashMap<String, (IpAddr, String)>,
    pub(super) combo_geo_desync: Option<(DesyncStrategy, BlockRootCause, String)>,
    pub(super) service_response: Option<WaveServiceResponse>,
}

/// Stage 2.2: Computes per-strategy reply timeout from measured TCP RTT and family overhead.
///
/// ```text
/// base    = (4 * RTT + 300 ms).clamp(650 ms, 2100 ms)
/// extra   = 650 ms for FakeTtl, Oob, RawSplit (kernel retransmit / disorder)
///           300 ms for HoldTimeout
///           0 ms otherwise
/// timeout = min(base + extra, 2100 ms)
/// ```
pub fn compute_rtt_strategy_timeout(tcp_rtt_ms: Option<u32>, family: StrategyFamily) -> Duration {
    let base_ms = match tcp_rtt_ms {
        Some(rtt) => u64::from(rtt)
            .saturating_mul(4)
            .saturating_add(300)
            .clamp(650, 2100),
        None => 1200,
    };
    let extra_ms: u64 = match family {
        StrategyFamily::FakeTtl | StrategyFamily::Oob | StrategyFamily::RawSplit => 650,
        StrategyFamily::HoldTimeout => 300,
        StrategyFamily::EarlyRecord | StrategyFamily::MicroRecord => 0,
    };
    Duration::from_millis((base_ms + extra_ms).min(2100))
}

/// Builds a diverse round-robin strategy order (one strategy per family in turn), ordering
/// families and members by Stage 3.2/3.3 Bayesian scores and filtering by Stage 3.1 failure kind.
pub fn diverse_catalogue_ordered(
    candidates: &[DesyncStrategy],
    scores: &StrategyScoreTable,
    failure_kind: Option<ObservedFailureKind>,
    allow_tls_rec: bool,
) -> Vec<DesyncStrategy> {
    let eff_kind = failure_kind.unwrap_or(ObservedFailureKind::SilentDrop);
    let mut primary_groups: Vec<(StrategyFamily, VecDeque<DesyncStrategy>)> = Vec::new();
    let mut secondary_groups: Vec<(StrategyFamily, VecDeque<DesyncStrategy>)> = Vec::new();
    let mut seen = Vec::with_capacity(candidates.len());

    for &s in candidates {
        if seen.contains(&s) || (!allow_tls_rec && strategy_uses_tls_record_split(s)) {
            continue;
        }
        seen.push(s);
        let fam = strategy_family(s);
        let bucket = if family_allowed_for_failure(fam, failure_kind) {
            &mut primary_groups
        } else {
            &mut secondary_groups
        };
        match bucket.iter_mut().find(|g| g.0 == fam) {
            Some(g) => g.1.push_back(s),
            None => bucket.push((fam, VecDeque::from([s]))),
        }
    }

    let sort_groups = |groups: &mut Vec<(StrategyFamily, VecDeque<DesyncStrategy>)>| {
        for (_, q) in groups.iter_mut() {
            let mut items: Vec<DesyncStrategy> = q.drain(..).collect();
            items.sort_by(|&a, &b| {
                let sa = scores.strategy_score(eff_kind, a);
                let sb = scores.strategy_score(eff_kind, b);
                sb.total_cmp(&sa)
            });
            q.extend(items);
        }
        groups.sort_by(|a, b| {
            let fa = scores.family_score(eff_kind, a.0);
            let fb = scores.family_score(eff_kind, b.0);
            fb.total_cmp(&fa)
        });
    };
    sort_groups(&mut primary_groups);
    sort_groups(&mut secondary_groups);

    let mut out = Vec::with_capacity(seen.len());
    while primary_groups.iter().any(|g| !g.1.is_empty()) {
        for g in &mut primary_groups {
            if let Some(s) = g.1.pop_front() {
                out.push(s);
            }
        }
    }
    if failure_kind != Some(ObservedFailureKind::MidstreamStall) {
        while secondary_groups.iter().any(|g| !g.1.is_empty()) {
            for g in &mut secondary_groups {
                if let Some(s) = g.1.pop_front() {
                    out.push(s);
                }
            }
        }
    }
    out
}

pub(super) fn apply_service_response_to_outcome(
    out: &mut DirectStageOutcome,
    rc: BlockRootCause,
    http_status: Option<u16>,
    retry_after: Option<String>,
    detail: String,
) {
    out.needs_desync = false;
    out.needs_geo_ip_bypass = false;
    out.report.status = ServiceCheckStatus::ServiceUnavailable;
    out.report.root_cause = rc;
    out.report.http_status = http_status;
    out.report.retry_after = retry_after;
    out.report.tls_ok = Some(true);
    out.report.detail = Some(detail);
}

pub(super) fn apply_winning_measurement(
    report: &mut ServiceTargetReport,
    best: &str,
    endpoints: HashMap<String, (IpAddr, String)>,
) {
    let best_probe = report
        .strategies
        .iter()
        .filter(|s| s.ok && s.strategy == best)
        .min_by_key(|s| effective_probe_rank_score_ms(s, false));
    report.tls_rtt_ms = best_probe.and_then(|s| s.tls_rtt_ms);
    if let Some(p) = best_probe {
        if p.ttfb_ms.is_some() {
            report.ttfb_ms = p.ttfb_ms;
        }
        if p.throughput_kbps.is_some() {
            report.throughput_kbps = p.throughput_kbps;
        }
    }
    if report.tls_ok.is_some() && report.tls_rtt_ms.is_some() {
        report.tls_ok = Some(true);
    }
    if let Some((ip, host)) = endpoints.get(best) {
        report.resolved_ip = Some(ip.to_string());
        report.host.clone_from(host);
    }
}

pub(super) struct StrategyWaveReq<'a> {
    pub(super) spec: DynTargetSpec,
    pub(super) primary_ip: Option<IpAddr>,
    pub(super) ws_endpoints: Vec<(IpAddr, String)>,
    pub(super) port_override: Option<u16>,
    pub(super) ws_request_path: Option<String>,
    pub(super) ws_target_hdr: Option<String>,
    pub(super) wave: &'a [DesyncStrategy],
    pub(super) max_wins_needed: usize,
    pub(super) wave_budget: Duration,
    pub(super) tls_timeout: Duration,
    pub(super) compat: LocalCompatProfile,
    pub(super) sem: Arc<Semaphore>,
    pub(super) cancel: Arc<AtomicBool>,
}

/// Optional Stage 2.2 / 2.3 / 2.5 execution controls for [`run_target_strategy_wave_ex`].
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WaveRunOptions {
    pub(super) tcp_rtt_ms: Option<u32>,
    pub(super) use_rtt_timeout: bool,
    pub(super) two_stage: bool,
    pub(super) check_pq_hello: bool,
    pub(super) confirm_winner_twice: bool,
}

/// Runs a single strategy wave with default options (preserving backwards compatibility).
pub(super) async fn run_target_strategy_wave(
    req: StrategyWaveReq<'_>,
    protector: SharedProtector,
) -> WaveExecutionResult {
    run_target_strategy_wave_ex(req, WaveRunOptions::default(), protector).await
}

/// Runs a strategy wave with optional RTT-adaptive timeouts + second-round safety net (Stage 2.2),
/// two-stage ServerHello -> full L7/64KB verification (Stages 2.3–2.5), and 2x confirmation.
pub(super) async fn run_target_strategy_wave_ex(
    req: StrategyWaveReq<'_>,
    opts: WaveRunOptions,
    protector: SharedProtector,
) -> WaveExecutionResult {
    let flags = req.compat.effective_search_flags();
    let use_two_stage = opts.two_stage
        && flags.two_stage_verify
        && req.spec.is_tls
        && !req.spec.check_ws_upgrade
        && req.wave.len() > 2;

    if use_two_stage {
        return run_two_stage_wave(req, opts, protector).await;
    }

    let deadline = tokio::time::Instant::now() + req.wave_budget;
    let first = run_single_pass_wave(&req, opts, false, deadline, Arc::clone(&protector)).await;
    // Stage 2.2 safety net: if the fast RTT pass produced no winner and strategies silently timed
    // out under shortened timeouts, run a second round with the full `tls_timeout`.
    if opts.use_rtt_timeout
        && flags.rtt_adaptive_timeout
        && first.outcome.endpoints.is_empty()
        && first.outcome.service_response.is_none()
        && first.outcome.combo_geo_desync.is_none()
        && !first.silent_timeouts.is_empty()
        && !req.cancel.load(Ordering::Relaxed)
    {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem >= Duration::from_millis(600) {
            let retry_req = StrategyWaveReq {
                spec: req.spec.clone(),
                primary_ip: req.primary_ip,
                ws_endpoints: req.ws_endpoints.clone(),
                port_override: req.port_override,
                ws_request_path: req.ws_request_path.clone(),
                ws_target_hdr: req.ws_target_hdr.clone(),
                wave: &first.silent_timeouts,
                max_wins_needed: req.max_wins_needed,
                wave_budget: rem,
                tls_timeout: req.tls_timeout,
                compat: req.compat.clone(),
                sem: Arc::clone(&req.sem),
                cancel: Arc::clone(&req.cancel),
            };
            let second = run_single_pass_wave(
                &retry_req,
                WaveRunOptions {
                    use_rtt_timeout: false,
                    ..opts
                },
                true,
                deadline,
                protector,
            )
            .await;
            let mut merged = first.outcome;
            for item in second.outcome.results {
                merged.results.retain(|r| r.strategy != item.strategy);
                merged.results.push(item);
            }
            merged.endpoints.extend(second.outcome.endpoints);
            if merged.combo_geo_desync.is_none() {
                merged.combo_geo_desync = second.outcome.combo_geo_desync;
            }
            if merged.service_response.is_none() {
                merged.service_response = second.outcome.service_response;
            }
            return merged;
        }
    }
    first.outcome
}

/// Stage 2.3 + 2.5 two-stage wave:
/// - Stage A: fast ServerHello filter (short + optional PQ ~1940 B ClientHello) over all candidates.
/// - Stage B: full TLS + HTTP L7 + 64 KB body verification on only the top 2 Stage A winners,
///   with optional 2x confirmation when requested.
async fn run_two_stage_wave(
    req: StrategyWaveReq<'_>,
    opts: WaveRunOptions,
    protector: SharedProtector,
) -> WaveExecutionResult {
    let Some(ip) = req.primary_ip else {
        return WaveExecutionResult {
            results: Vec::new(),
            endpoints: HashMap::new(),
            combo_geo_desync: None,
            service_response: None,
        };
    };
    let target_port = req.port_override.unwrap_or(req.spec.port);
    let total_deadline = tokio::time::Instant::now() + req.wave_budget;
    let stage_a_budget = req
        .wave_budget
        .mul_f32(0.55)
        .max(Duration::from_millis(900));
    let stage_a_deadline = (tokio::time::Instant::now() + stage_a_budget).min(total_deadline);
    let check_pq = opts.check_pq_hello && req.compat.effective_search_flags().pq_client_hello_probe;

    let run_stage_a_pass = |cands: &[DesyncStrategy],
                            use_rtt: bool,
                            pass_deadline: tokio::time::Instant| {
        let mut set = JoinSet::new();
        let host_sem = Arc::new(Semaphore::new(2));
        for (idx, &strat) in cands.iter().enumerate() {
            if !req.compat.tls_record_split && strategy_uses_tls_record_split(strat) {
                continue;
            }
            let stagger = Duration::from_millis((idx as u64).saturating_mul(120));
            let timeout = if use_rtt {
                compute_rtt_strategy_timeout(opts.tcp_rtt_ms, strategy_family(strat))
            } else {
                req.tls_timeout
            };
            let host = req.spec.host.clone();
            let compat = req.compat.clone();
            let sem = Arc::clone(&req.sem);
            let hsem = Arc::clone(&host_sem);
            let prot = Arc::clone(&protector);
            set.spawn(async move {
                if !stagger.is_zero() {
                    tokio::time::sleep(stagger).await;
                }
                let _hs = hsem.acquire().await;
                let (ok, rtt, pq_ok, timed_out, alert) = probe_stage_a_server_hello(
                    StageAProbeReq {
                        ip,
                        port: target_port,
                        host: &host,
                        compat: &compat,
                        strategy: strat,
                        timeout,
                        check_pq,
                        sem: &sem,
                    },
                    &prot,
                )
                .await;
                (strat, ok, rtt, pq_ok, timed_out, alert)
            });
        }
        let cancel_c = Arc::clone(&req.cancel);
        async move {
            let mut passed: Vec<(DesyncStrategy, u32, Option<bool>)> = Vec::new();
            let mut silent: Vec<DesyncStrategy> = Vec::new();
            let mut failed_probes: Vec<StrategyProbeResult> = Vec::new();
            let mut grace: Option<tokio::time::Instant> = None;
            loop {
                if cancel_c.load(Ordering::Relaxed) {
                    break;
                }
                let now = tokio::time::Instant::now();
                let stop = grace.map_or(pass_deadline, |g| g.min(pass_deadline));
                if now >= stop {
                    break;
                }
                match tokio::time::timeout(stop.saturating_duration_since(now), set.join_next())
                    .await
                {
                    Ok(Some(Ok((strat, ok, rtt, pq_ok, timed_out, alert)))) => {
                        if ok {
                            passed.push((strat, rtt.unwrap_or(1500), pq_ok));
                            if grace.is_none() {
                                grace =
                                    Some(tokio::time::Instant::now() + Duration::from_millis(300));
                            }
                            if passed.len() >= 3 {
                                break;
                            }
                        } else {
                            if timed_out {
                                silent.push(strat);
                            }
                            failed_probes.push(StrategyProbeResult {
                                strategy: strategy_name(strat).to_string(),
                                ok: false,
                                tls_rtt_ms: None,
                                ttfb_ms: None,
                                throughput_kbps: None,
                                body_ok: None,
                                body_verified_64kb: None,
                                pq_hello_ok: pq_ok,
                                error: Some(if alert {
                                    "Server TLS fatal alert".to_string()
                                } else if timed_out {
                                    "Stage A ServerHello timeout".to_string()
                                } else {
                                    "Stage A ServerHello reset/EOF".to_string()
                                }),
                            });
                        }
                    }
                    Ok(Some(Err(_))) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
            set.abort_all();
            (passed, silent, failed_probes)
        }
    };

    let (mut passed, silent, mut stage_a_failed) =
        run_stage_a_pass(req.wave, opts.use_rtt_timeout, stage_a_deadline).await;

    // Stage 2.2 second round on Stage A if shortened timeouts found nothing.
    if passed.is_empty()
        && opts.use_rtt_timeout
        && !silent.is_empty()
        && !req.cancel.load(Ordering::Relaxed)
    {
        let rem = total_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem >= Duration::from_millis(700) {
            let round2_dl = tokio::time::Instant::now() + rem.mul_f32(0.5);
            let (p2, _, f2) = run_stage_a_pass(&silent, false, round2_dl).await;
            passed.extend(p2);
            for fp in f2 {
                stage_a_failed.retain(|r| r.strategy != fp.strategy);
                stage_a_failed.push(fp);
            }
        }
    }

    if passed.is_empty() {
        // Fallback: if Stage A raw ServerHello returned nothing (e.g. non-standard mock server
        // that requires full rustls handshake), fall back gracefully to Stage B single-pass if time permits.
        let rem = total_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem >= Duration::from_millis(500) && !req.cancel.load(Ordering::Relaxed) {
            let fallback_slice: Vec<DesyncStrategy> = req.wave.iter().take(4).copied().collect();
            let fb_req = StrategyWaveReq {
                spec: req.spec.clone(),
                primary_ip: req.primary_ip,
                ws_endpoints: req.ws_endpoints.clone(),
                port_override: req.port_override,
                ws_request_path: req.ws_request_path.clone(),
                ws_target_hdr: req.ws_target_hdr.clone(),
                wave: &fallback_slice,
                max_wins_needed: req.max_wins_needed,
                wave_budget: rem,
                tls_timeout: req.tls_timeout,
                compat: req.compat.clone(),
                sem: Arc::clone(&req.sem),
                cancel: Arc::clone(&req.cancel),
            };
            let fb = run_single_pass_wave(&fb_req, opts, true, total_deadline, protector).await;
            let mut res = fb.outcome;
            for fp in stage_a_failed {
                if !res.results.iter().any(|r| r.strategy == fp.strategy) {
                    res.results.push(fp);
                }
            }
            return res;
        }
        return WaveExecutionResult {
            results: stage_a_failed,
            endpoints: HashMap::new(),
            combo_geo_desync: None,
            service_response: None,
        };
    }

    // Prefer candidates that passed BOTH short and PQ ClientHello, then lowest ServerHello RTT.
    passed.sort_by_key(|(_, rtt, pq_ok)| (pq_ok != &Some(true), *rtt));
    let pq_map: HashMap<DesyncStrategy, Option<bool>> =
        passed.iter().map(|&(s, _, pq)| (s, pq)).collect();
    let top_two: Vec<DesyncStrategy> = passed.into_iter().take(2).map(|(s, _, _)| s).collect();

    let stage_b_rem = total_deadline.saturating_duration_since(tokio::time::Instant::now());
    if stage_b_rem < Duration::from_millis(250) {
        return WaveExecutionResult {
            results: stage_a_failed,
            endpoints: HashMap::new(),
            combo_geo_desync: None,
            service_response: None,
        };
    }

    let stage_b_req = StrategyWaveReq {
        spec: req.spec.clone(),
        primary_ip: req.primary_ip,
        ws_endpoints: req.ws_endpoints.clone(),
        port_override: req.port_override,
        ws_request_path: req.ws_request_path.clone(),
        ws_target_hdr: req.ws_target_hdr.clone(),
        wave: &top_two,
        max_wins_needed: req.max_wins_needed.min(2),
        wave_budget: stage_b_rem,
        tls_timeout: req.tls_timeout,
        compat: req.compat.clone(),
        sem: Arc::clone(&req.sem),
        cancel: Arc::clone(&req.cancel),
    };
    let mut stage_b = run_single_pass_wave(
        &stage_b_req,
        opts,
        true,
        total_deadline,
        Arc::clone(&protector),
    )
    .await
    .outcome;

    for r in &mut stage_b.results {
        if let Some(strat) = crate::diag_l7::parse_desync_strategy_name(&r.strategy) {
            if let Some(&pq) = pq_map.get(&strat) {
                r.pq_hello_ok = pq;
            }
        }
    }

    // Stage 2.3 confirmation: when requested (e.g. single-target group), confirm the winning
    // strategy a second time so a single lucky reply cannot hijack selection.
    if opts.confirm_winner_twice && !req.cancel.load(Ordering::Relaxed) {
        let rem = total_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem >= Duration::from_millis(500) {
            if let Some(best_name) = stage_b
                .results
                .iter()
                .filter(|r| r.ok)
                .min_by_key(|r| effective_probe_rank_score_ms(r, false))
                .map(|r| r.strategy.clone())
            {
                if let Some(best_strat) = crate::diag_l7::parse_desync_strategy_name(&best_name) {
                    let confirm = probe_single_strategy(
                        StrategyProbeReq {
                            ip,
                            port: target_port,
                            host: req.spec.host.clone(),
                            compat: req.compat.clone(),
                            strategy: best_strat,
                            do_body_probe: req.spec.check_body_probe,
                            do_ws_upgrade: req.spec.check_ws_upgrade,
                            l7_spec: req.spec.l7_spec.clone(),
                            ws_request_path: req.ws_request_path.clone(),
                            ws_target_hdr: req.ws_target_hdr.clone(),
                            timeout: req.tls_timeout.min(rem),
                            sem: Arc::clone(&req.sem),
                        },
                        protector,
                    )
                    .await;
                    if !confirm.probe.ok {
                        // Demote unconfirmed fluke!
                        for r in &mut stage_b.results {
                            if r.strategy == best_name {
                                r.ok = false;
                                r.error = Some("Failed 2nd confirmation probe".to_string());
                            }
                        }
                        stage_b.endpoints.remove(&best_name);
                    }
                }
            }
        }
    }

    for fp in stage_a_failed {
        if !stage_b.results.iter().any(|r| r.strategy == fp.strategy) {
            stage_b.results.push(fp);
        }
    }
    stage_b
}

struct SinglePassResult {
    outcome: WaveExecutionResult,
    silent_timeouts: Vec<DesyncStrategy>,
}

async fn run_single_pass_wave(
    req: &StrategyWaveReq<'_>,
    opts: WaveRunOptions,
    force_full_timeout: bool,
    wave_deadline: tokio::time::Instant,
    protector: SharedProtector,
) -> SinglePassResult {
    let mut set = JoinSet::new();
    let endpoints: Vec<(IpAddr, String)> =
        if req.spec.check_ws_upgrade && !req.ws_endpoints.is_empty() {
            req.ws_endpoints.iter().take(3).cloned().collect()
        } else if let Some(ip) = req.primary_ip {
            vec![(ip, req.spec.host.clone())]
        } else {
            return SinglePassResult {
                outcome: WaveExecutionResult {
                    results: Vec::new(),
                    endpoints: HashMap::new(),
                    combo_geo_desync: None,
                    service_response: None,
                },
                silent_timeouts: Vec::new(),
            };
        };
    let target_port = req.port_override.unwrap_or(req.spec.port);

    let slots = Arc::new(Semaphore::new(4));
    let mut per_host_slots: HashMap<String, Arc<Semaphore>> = HashMap::new();
    let mut per_host_index: HashMap<String, u64> = HashMap::new();
    for &strat in req.wave {
        if !req.compat.tls_record_split && strategy_uses_tls_record_split(strat) {
            continue;
        }
        let eff_timeout = if opts.use_rtt_timeout && !force_full_timeout {
            compute_rtt_strategy_timeout(opts.tcp_rtt_ms, strategy_family(strat))
                .min(req.tls_timeout)
        } else {
            req.tls_timeout
        };
        for (ep_ip, ep_host) in &endpoints {
            let ip_copy = *ep_ip;
            let host_copy = ep_host.clone();
            let host_key = host_copy.to_ascii_lowercase();
            // Cap concurrent handshakes to the exact same SNI at 2 and stagger by 180ms so stateful
            // DPI does not trigger rapid-handshake bans mid-diagnostics.
            let host_sem = Arc::clone(
                per_host_slots
                    .entry(host_key.clone())
                    .or_insert_with(|| Arc::new(Semaphore::new(2))),
            );
            let stagger_idx = {
                let c = per_host_index.entry(host_key).or_insert(0);
                let cur = *c;
                *c += 1;
                cur
            };
            let stagger_delay = Duration::from_millis(stagger_idx.saturating_mul(180));
            let compat_copy = req.compat.clone();
            let sem_copy = Arc::clone(&req.sem);
            let prot_copy = Arc::clone(&protector);
            let do_body = req.spec.check_body_probe;
            let do_ws = req.spec.check_ws_upgrade;
            let l7_c = req.spec.l7_spec.clone();
            let ws_path_c = req.ws_request_path.clone();
            let ws_hdr_c = req.ws_target_hdr.clone();
            let local_slots = Arc::clone(&slots);
            set.spawn(async move {
                if !stagger_delay.is_zero() {
                    tokio::time::sleep(stagger_delay).await;
                }
                let _host_slot = host_sem.acquire().await;
                let _slot = local_slots.acquire().await;
                let res = probe_single_strategy(
                    StrategyProbeReq {
                        ip: ip_copy,
                        port: target_port,
                        host: host_copy.clone(),
                        compat: compat_copy,
                        strategy: strat,
                        do_body_probe: do_body,
                        do_ws_upgrade: do_ws,
                        l7_spec: l7_c,
                        ws_request_path: ws_path_c,
                        ws_target_hdr: ws_hdr_c,
                        timeout: eff_timeout,
                        sem: sem_copy,
                    },
                    prot_copy,
                )
                .await;
                (res, ip_copy, host_copy)
            });
        }
    }

    let mut results: Vec<StrategyProbeResult> = Vec::new();
    let mut winners = HashMap::new();
    let mut silent_timeouts = Vec::new();
    let mut combo_geo_desync: Option<(DesyncStrategy, BlockRootCause, String)> = None;
    let mut service_response: Option<WaveServiceResponse> = None;
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        if req.cancel.load(Ordering::Relaxed) {
            break;
        }
        let now = tokio::time::Instant::now();
        let next_stop = match grace_deadline {
            Some(g) => g.min(wave_deadline),
            None => wave_deadline,
        };
        if now >= next_stop {
            break;
        }
        let rem = next_stop.saturating_duration_since(now);
        match tokio::time::timeout(rem, set.join_next()).await {
            Ok(Some(Ok((attempt, ep_ip, ep_host)))) => {
                let item = attempt.probe;
                if let Some(rc @ BlockRootCause::ServiceRateLimited) = attempt.l7_root_cause {
                    let detail = item.error.clone().unwrap_or_else(|| {
                        format!("HTTP {}", attempt.http_status.unwrap_or_default())
                    });
                    if winners.is_empty() {
                        service_response =
                            Some((rc, attempt.http_status, attempt.retry_after, detail));
                    }
                    results.push(item);
                    break;
                }
                if let Some(
                    rc @ (BlockRootCause::ServiceOutage | BlockRootCause::ServiceAccessDenied),
                ) = attempt.l7_root_cause
                {
                    if winners.is_empty() {
                        let detail = item.error.clone().unwrap_or_else(|| {
                            format!("HTTP {}", attempt.http_status.unwrap_or_default())
                        });
                        service_response =
                            Some((rc, attempt.http_status, attempt.retry_after, detail));
                        results.push(item);
                        break;
                    }
                    results.push(item);
                    continue;
                }
                if matches!(
                    attempt.l7_root_cause,
                    Some(BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge)
                ) && combo_geo_desync.is_none()
                {
                    if winners.is_empty() {
                        let detail = item
                            .error
                            .clone()
                            .unwrap_or_else(|| "Geo/WAF block after DPI desync".to_string());
                        if let Some(rc) = attempt.l7_root_cause {
                            combo_geo_desync = Some((attempt.strategy, rc, detail));
                        }
                        results.push(item);
                        break;
                    }
                    results.push(item);
                    continue;
                }
                if item.ok {
                    let existing_score = results
                        .iter()
                        .find(|r| r.strategy == item.strategy && r.ok)
                        .map(|r| effective_probe_rank_score_ms(r, false));
                    let new_score = effective_probe_rank_score_ms(&item, false);
                    let is_faster = existing_score.is_none_or(|prev| new_score < prev)
                        || !winners.contains_key(&item.strategy);
                    if is_faster {
                        winners.insert(item.strategy.clone(), (ep_ip, ep_host));
                        results.retain(|r| r.strategy != item.strategy);
                        results.push(item);
                    }
                    if grace_deadline.is_none() {
                        grace_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(400));
                    }
                } else {
                    if attempt.timed_out_silently
                        && !attempt.server_tls_alert
                        && !silent_timeouts.contains(&attempt.strategy)
                    {
                        silent_timeouts.push(attempt.strategy);
                    }
                    if !results.iter().any(|r| r.strategy == item.strategy) {
                        results.push(item);
                    }
                }
                if winners.len() >= req.max_wins_needed {
                    break;
                }
            }
            Ok(Some(Err(_))) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    SinglePassResult {
        outcome: WaveExecutionResult {
            results,
            endpoints: winners,
            combo_geo_desync,
            service_response,
        },
        silent_timeouts,
    }
}
