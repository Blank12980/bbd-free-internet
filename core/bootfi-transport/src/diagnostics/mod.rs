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
pub(crate) use strategy_select::is_strategy_penalized;
pub use summary::build_summary;
pub use telemetry::{
    report_to_telemetry_v2_events, select_exploration_ir_candidate, DEFAULT_EXPLORATION_RATE_PCT,
};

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
    // Individual stages share the search budget. Allow one second to collect
    // completed measurements, including when the last wave used its full budget.
    let stages = run_diagnostic_stages(req, secrets, protector, progress, &cancel, hard_deadline);
    match tokio::time::timeout_at(hard_deadline + Duration::from_secs(1), stages).await {
        Ok(report) => report,
        Err(_) => failed_diagnostics(req.mode, started, &cancel, "diagnostics_timeout"),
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
) -> AvailabilityDiagReport {
    let ctx = DiagRunCtx {
        req,
        secrets,
        protector,
        progress,
        cancel: Arc::clone(cancel),
        hard_deadline,
        started: Instant::now(),
        sem: Arc::new(Semaphore::new(MAX_PARALLEL_PROBES)),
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
