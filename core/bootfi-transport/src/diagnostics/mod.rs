use crate::local_compat::{
    resolve_sni_override_mode, resolve_strategy, strategy_name, DesyncStrategy,
};
use crate::socket::SharedProtector;
use bootfi_model::{
    AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest, AvailabilityDiagSummary,
    DiagProgressEvent, SecretBundle, ServiceCheckStatus, TcpDesyncMode,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

mod direct_helpers;
mod direct_stage;
mod direct_stage_nontls;
mod direct_stage_probes;
mod direct_stage_ws;
mod doh;
mod http_probe;
mod pq_hello;
mod stages_direct;
mod stages_external;
mod stages_init;
mod stages_wave2;
mod stages_waves;
mod strategy_select;
mod summary;
mod targets;
mod telegram_probe;
mod telemetry;
mod wave;

pub use http_probe::{
    build_minimal_quic_initial, classify_http80_response, evaluate_http_body_probe_completion,
    probe_tls_body_20kb,
};
pub use pq_hello::{
    build_browser_pq_client_hello, build_short_client_hello, probe_server_hello_only,
    ServerHelloProbeOutcome,
};
pub(crate) use strategy_select::is_strategy_penalized;
pub use summary::build_summary;
pub use telemetry::{
    report_to_telemetry_v2_events, select_exploration_ir_candidate, DEFAULT_EXPLORATION_RATE_PCT,
};
pub use wave::{compute_rtt_strategy_timeout, diverse_catalogue_ordered};

use stages_direct::run_stage2_direct;
use stages_external::run_stage5_external_and_report;
use stages_init::{run_stage1_doh_and_targets, run_stage2b_cached_winners, DiagRunCtx};
use stages_wave2::run_stage4_wave2;
use stages_waves::run_stage3_wave1;
use targets::DynTargetSpec;

pub type DiagProgressSink = Arc<dyn Fn(DiagProgressEvent) + Send + Sync>;

pub(super) const MAX_PARALLEL_PROBES: usize = 24;

/// Runs fast, staged parallel availability and root-cause strategy selection (Wave 0 + Wave 1 + Wave 2 + Proxy/Relay/Smart DNS)
/// without external node secrets.
pub async fn run_availability_diagnostics_with_progress(
    req: &AvailabilityDiagRequest,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    run_availability_diagnostics_with_secrets(
        req,
        &SecretBundle::default(),
        protector,
        progress,
        cancel,
    )
    .await
}

fn target_mode(req: &AvailabilityDiagRequest, spec: &DynTargetSpec) -> Option<TcpDesyncMode> {
    let modes = &req.compat_profile.sni_strategy_map;
    resolve_sni_override_mode(Some(&spec.host), modes)
        .or_else(|| modes.get(&spec.category).copied())
}

fn penalty_scope(spec: &DynTargetSpec) -> &str {
    crate::service_role::service_role(&spec.category, &spec.host, spec.host.parse().ok())
}

fn cached_strategy(req: &AvailabilityDiagRequest, spec: &DynTargetSpec) -> Option<DesyncStrategy> {
    target_mode(req, spec)
        .or(req.cached_desync_hint)
        .filter(|mode| *mode != TcpDesyncMode::Auto)
        .map(|mode| resolve_strategy(mode, None))
        .filter(|strategy| {
            req.compat_profile.tls_record_split
                || !crate::local_compat::strategy_uses_tls_record_split(*strategy)
        })
        .filter(|strategy| {
            !is_strategy_penalized(
                &req.penalized_strategies,
                penalty_scope(spec),
                strategy_name(*strategy),
            )
        })
}

pub(super) struct DiagPartialState {
    pub(super) base_internet_ok: bool,
    pub(super) whitelist_active: bool,
    pub(super) working_doh_labels: Vec<String>,
    pub(super) targets: Vec<bootfi_model::ServiceTargetReport>,
}

impl DiagPartialState {
    pub(super) fn upsert_target(&mut self, report: bootfi_model::ServiceTargetReport) {
        if let Some(pos) = self.targets.iter().position(|t| t.id == report.id) {
            self.targets[pos] = report;
        } else {
            self.targets.push(report);
        }
    }
}

/// Full root-cause availability and strategy diagnostics with access to `SecretBundle` for WSS Relay / Proxy probing.
pub async fn run_availability_diagnostics_with_secrets(
    req: &AvailabilityDiagRequest,
    secrets: &SecretBundle,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    let started = Instant::now();
    let hard_cap = Duration::from_secs(if req.focused {
        8
    } else if req.mode == AvailabilityDiagMode::Quick {
        16
    } else {
        26
    });
    let hard_deadline = tokio::time::Instant::now() + hard_cap;
    let partial_state = Arc::new(parking_lot::Mutex::new(DiagPartialState {
        base_internet_ok: false,
        whitelist_active: false,
        working_doh_labels: Vec::new(),
        targets: Vec::new(),
    }));
    // Reserve >= 600ms inside hard_deadline for summary synthesis so partial results are returned cleanly.
    let stage_deadline = hard_deadline
        .checked_sub(Duration::from_millis(600))
        .unwrap_or(hard_deadline);
    let stages = run_diagnostic_stages(
        req,
        secrets,
        protector,
        progress,
        &cancel,
        stage_deadline,
        Arc::clone(&partial_state),
    );
    match tokio::time::timeout_at(hard_deadline + Duration::from_millis(400), stages).await {
        Ok(report) => report,
        Err(_) => build_partial_diagnostics_report(req, started, &cancel, &partial_state),
    }
}

fn build_partial_diagnostics_report(
    req: &AvailabilityDiagRequest,
    started: Instant,
    cancel: &AtomicBool,
    partial_state: &Arc<parking_lot::Mutex<DiagPartialState>>,
) -> AvailabilityDiagReport {
    let ps = partial_state.lock();
    if ps.targets.is_empty() && !ps.base_internet_ok {
        return failed_diagnostics(req.mode, started, cancel, "diagnostics_timeout");
    }
    let targets = ps.targets.clone();
    let base_ok = ps.base_internet_ok;
    let wl = ps.whitelist_active;
    let doh_labels = ps.working_doh_labels.clone();
    drop(ps);

    let mut summary = summary::build_summary_with_context(
        base_ok,
        wl,
        doh_labels,
        false,
        &targets,
        Vec::new(),
        &req.penalized_strategies,
    );
    let was_cancelled = cancel.load(Ordering::Relaxed);
    if was_cancelled {
        summary.verdict_code = "cancelled".to_owned();
    } else if summary.verdict_code.is_empty() {
        summary.verdict_code = "partial_results".to_owned();
    }
    AvailabilityDiagReport {
        ok: !targets.is_empty() || base_ok,
        mode: req.mode,
        elapsed_ms: started.elapsed().as_millis() as u32,
        summary,
        targets,
        partial: true,
        error: if was_cancelled {
            Some("cancelled".to_owned())
        } else {
            Some("diagnostics_timeout_partial".to_owned())
        },
    }
}

fn failed_diagnostics(
    mode: AvailabilityDiagMode,
    started: Instant,
    cancel: &AtomicBool,
    reason: &str,
) -> AvailabilityDiagReport {
    let error = if cancel.load(Ordering::Relaxed) {
        "cancelled"
    } else {
        reason
    };
    AvailabilityDiagReport {
        ok: false,
        mode,
        elapsed_ms: started.elapsed().as_millis() as u32,
        summary: AvailabilityDiagSummary {
            verdict_code: error.to_owned(),
            ..AvailabilityDiagSummary::default()
        },
        targets: Vec::new(),
        partial: false,
        error: Some(error.to_owned()),
    }
}

fn stop_route_search(status: ServiceCheckStatus) -> bool {
    matches!(
        status,
        ServiceCheckStatus::ServiceUnavailable
            | ServiceCheckStatus::CertMitm
            | ServiceCheckStatus::WafBlocked
    )
}

/// Runs fast, staged parallel availability and DPI diagnostics without progress callbacks.
pub async fn run_availability_diagnostics(
    req: &AvailabilityDiagRequest,
    protector: SharedProtector,
) -> AvailabilityDiagReport {
    run_availability_diagnostics_with_progress(
        req,
        protector,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .await
}

async fn run_diagnostic_stages(
    req: &AvailabilityDiagRequest,
    secrets: &SecretBundle,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: &Arc<AtomicBool>,
    hard_deadline: tokio::time::Instant,
    partial_state: Arc<parking_lot::Mutex<DiagPartialState>>,
) -> AvailabilityDiagReport {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut initial_scores = crate::local_compat::StrategyScoreTable::new();
    initial_scores.import_provider_priors(&req.provider_priors);
    initial_scores.import_persisted_stats(
        &req.strategy_stats,
        req.strategy_stats_updated_ms,
        now_ms,
    );
    let ctx = DiagRunCtx {
        req,
        secrets,
        protector,
        progress,
        cancel: Arc::clone(cancel),
        hard_deadline,
        started: Instant::now(),
        sem: Arc::new(Semaphore::new(MAX_PARALLEL_PROBES)),
        partial_state,
        score_table: Arc::new(parking_lot::Mutex::new(initial_scores)),
        stats_delta: Arc::new(parking_lot::Mutex::new(std::collections::BTreeMap::new())),
        recommended_fake_sni: Arc::new(parking_lot::Mutex::new(None)),
        measured_ttls: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
    };
    let s1 = match run_stage1_doh_and_targets(&ctx).await {
        Ok(s) => s,
        Err(report) => return *report,
    };
    let (mut outcomes, mut pending_dpi_indices) = match run_stage2_direct(&ctx, &s1).await {
        Ok(v) => v,
        Err(report) => return *report,
    };
    run_stage2b_cached_winners(&ctx, &s1, &mut outcomes, &mut pending_dpi_indices).await;
    run_stage3_wave1(&ctx, &s1, &mut outcomes, &mut pending_dpi_indices).await;
    run_stage4_wave2(&ctx, &s1, &mut outcomes, &mut pending_dpi_indices).await;
    run_stage5_external_and_report(&ctx, &s1, outcomes).await
}

#[cfg(test)]
mod tests;
