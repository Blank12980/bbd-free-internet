use crate::local_compat::DesyncStrategy;
use crate::socket::SharedProtector;
use bootfi_model::{
    BlockRootCause, LocalCompatProfile, ServiceCheckStatus, ServiceTargetReport,
    StrategyProbeResult,
};
use std::collections::HashMap;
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

/// Runs a single strategy wave (`WAVE1_STRATEGIES`, `WAVE2_STRATEGIES`, or Wave 0 hot winner)
/// for one DPI-blocked target with early exit on win or when L7 proves `BothPathAndService`.
pub(super) async fn run_target_strategy_wave(
    req: StrategyWaveReq<'_>,
    protector: SharedProtector,
) -> WaveExecutionResult {
    let StrategyWaveReq {
        spec,
        primary_ip,
        ws_endpoints,
        port_override,
        ws_request_path,
        ws_target_hdr,
        wave,
        max_wins_needed,
        wave_budget,
        tls_timeout,
        compat,
        sem,
        cancel,
    } = req;
    let mut set = JoinSet::new();
    let endpoints: Vec<(IpAddr, String)> = if spec.check_ws_upgrade && !ws_endpoints.is_empty() {
        ws_endpoints.into_iter().take(3).collect()
    } else if let Some(ip) = primary_ip {
        vec![(ip, spec.host.clone())]
    } else {
        return WaveExecutionResult {
            results: Vec::new(),
            endpoints: HashMap::new(),
            combo_geo_desync: None,
            service_response: None,
        };
    };
    let target_port = port_override.unwrap_or(spec.port);

    let slots = Arc::new(Semaphore::new(4));
    let mut per_host_slots: HashMap<String, Arc<Semaphore>> = HashMap::new();
    let mut per_host_index: HashMap<String, u64> = HashMap::new();
    for &strat in wave {
        if !compat.tls_record_split && crate::local_compat::strategy_uses_tls_record_split(strat) {
            continue;
        }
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
            let compat_copy = compat.clone();
            let sem_copy = Arc::clone(&sem);
            let prot_copy = Arc::clone(&protector);
            let do_body = spec.check_body_probe;
            let do_ws = spec.check_ws_upgrade;
            let l7_c = spec.l7_spec.clone();
            let ws_path_c = ws_request_path.clone();
            let ws_hdr_c = ws_target_hdr.clone();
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
                        timeout: tls_timeout,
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
    let mut combo_geo_desync: Option<(DesyncStrategy, BlockRootCause, String)> = None;
    let mut service_response: Option<WaveServiceResponse> = None;
    let wave_deadline = tokio::time::Instant::now() + wave_budget;
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        if cancel.load(Ordering::Relaxed) {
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
                } else if !results.iter().any(|r| r.strategy == item.strategy) {
                    results.push(item);
                }
                if winners.len() >= max_wins_needed {
                    break;
                }
            }
            Ok(Some(Err(_))) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    WaveExecutionResult {
        results,
        endpoints: winners,
        combo_geo_desync,
        service_response,
    }
}
