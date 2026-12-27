use bootfi_model::{AvailabilityDiagMode, AvailabilityDiagReport, ServiceCheckStatus};

/// Default exploration rate (8%, inside the 5–10% Offline RL budget) for Strategy IR mutations.
pub const DEFAULT_EXPLORATION_RATE_PCT: u8 = 8;

/// Selects a validated Strategy IR exploration mutation with `exploration_rate_pct` probability (5–10%).
pub fn select_exploration_ir_candidate(
    base_strategy: Option<&str>,
    protocol: bootfi_model::IrProtocolContext,
    episode_seed: u64,
    exploration_rate_pct: u8,
) -> Option<bootfi_model::StrategyIr> {
    if !crate::ir_executor::should_trigger_exploration(episode_seed, exploration_rate_pct) {
        return None;
    }
    let canon = base_strategy
        .and_then(bootfi_model::strategy_ir_for_legacy_name)
        .unwrap_or("v1:1121100200");
    let base = bootfi_model::StrategyIr::from_canonical_str(canon).ok()?;
    crate::ir_executor::mutate_strategy_ir_for_exploration(
        &base,
        bootfi_model::RuntimeCaps::ANDROID_NON_ROOT,
        protocol,
        episode_seed,
    )
}

/// Converts a completed `AvailabilityDiagReport` into zero-PII `TelemetryEventV2` records
/// with canonical `strategy_ir`, `rst_latency_ratio`, counterfactual `classify_root_cause_v2`,
/// honest `peer_ttl`/`ttl_source`, and optional 5–10% exploration candidate tags.
pub fn report_to_telemetry_v2_events(
    report: &AvailabilityDiagReport,
    episode_id: &str,
    ts_unix_s: u64,
    transport: &str,
    peer_ttl: Option<crate::socket::PeerTtlObservation>,
    exploration_rate_pct: u8,
) -> Vec<bootfi_model::TelemetryEventV2> {
    let ts_bucket_s = bootfi_model::quantize_ts_bucket_s(ts_unix_s);
    let ttl_obs = peer_ttl.unwrap_or_default();
    let run_mode = match report.mode {
        AvailabilityDiagMode::Quick => "quick",
        AvailabilityDiagMode::Full => "full",
        AvailabilityDiagMode::VerifyOnly => "verify_only",
    };

    let mut events = Vec::new();
    let mut seq: u32 = 0;

    for (t_idx, target) in report.targets.iter().enumerate() {
        let direct_failed = !matches!(target.status, ServiceCheckStatus::OkDirect);
        let desync_ok = matches!(target.status, ServiceCheckStatus::OkWithDesync)
            || target.strategies.iter().any(|s| s.ok);
        let is_quic = target.quic_ok == Some(false) && target.tls_ok == Some(true);
        let fail_kind = target.detail.as_deref().and_then(|d| {
            let l = d.to_ascii_lowercase();
            if l.contains("reset") || l.contains("rst") {
                Some("conn_reset")
            } else if l.contains("timeout") {
                Some("timeout")
            } else {
                None
            }
        });
        let rst_ratio =
            bootfi_model::compute_rst_latency_ratio(target.tcp_rtt_ms, target.tls_rtt_ms);
        let diff_outcome = if report.summary.whitelist_active
            && direct_failed
            && !matches!(
                target.status,
                ServiceCheckStatus::GeoBlocked | ServiceCheckStatus::WafBlocked
            ) {
            bootfi_model::TelemetryDiffOutcome::DomesticOkForeignBlocked
        } else if matches!(target.status, ServiceCheckStatus::GeoBlocked) {
            bootfi_model::TelemetryDiffOutcome::TlsOkL7Geo403
        } else if matches!(target.status, ServiceCheckStatus::IpTcpBlocked) {
            bootfi_model::TelemetryDiffOutcome::BothTcpTimeout
        } else {
            bootfi_model::TelemetryDiffOutcome::None
        };
        let bytes_recv = target.body_probe_kb.map(|kb| u64::from(kb) * 1024);
        let (root_cause, label_source, label_confidence) =
            bootfi_model::classify_root_cause_v2(bootfi_model::RootCauseEvidenceV2 {
                dns_hijacked: target.dns_hijacked,
                direct_failed,
                desync_succeeded_same_tuple: desync_ok,
                diff_outcome,
                rst_latency_ratio: rst_ratio,
                fail_kind,
                bytes_recv,
                is_quic,
            });

        let episode_seed = ts_bucket_s
            .wrapping_add((t_idx as u64).wrapping_mul(17))
            .wrapping_add(u64::from(target.port));
        let is_exploration =
            crate::ir_executor::should_trigger_exploration(episode_seed, exploration_rate_pct);
        let strategy_ir = target
            .best_desync
            .as_deref()
            .and_then(bootfi_model::strategy_ir_for_legacy_name)
            .map(str::to_owned);

        seq = seq.saturating_add(1);
        events.push(bootfi_model::TelemetryEventV2 {
            ts_bucket_s,
            probe_seq: seq,
            episode_id: episode_id.to_owned(),
            run_mode: run_mode.to_owned(),
            is_exploration,
            net: bootfi_model::TelemetryNetContext {
                transport: transport.to_owned(),
                ..bootfi_model::TelemetryNetContext::default()
            },
            target: bootfi_model::TelemetryTargetContext {
                service_class: target.category.clone(),
                protocol: if target.port == 5222 {
                    "wa_noise".to_owned()
                } else if target.port == 80 {
                    "http11".to_owned()
                } else {
                    "tls13".to_owned()
                },
                port_class: match target.port {
                    443 => "https_443".to_owned(),
                    80 => "http_80".to_owned(),
                    5222 => "noise_5222".to_owned(),
                    _ => "other".to_owned(),
                },
                ..bootfi_model::TelemetryTargetContext::default()
            },
            action: bootfi_model::TelemetryActionContext {
                method: if desync_ok {
                    "local_ir".to_owned()
                } else {
                    "direct".to_owned()
                },
                strategy_ir,
                legacy_name: target.best_desync.clone(),
                attempt_idx: 0,
                is_direct_baseline: !desync_ok,
            },
            outcome: bootfi_model::TelemetryOutcome {
                ok: matches!(
                    target.status,
                    ServiceCheckStatus::OkDirect
                        | ServiceCheckStatus::OkWithDesync
                        | ServiceCheckStatus::OkViaSmartDns
                        | ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                ),
                status: serde_json::to_value(target.status)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned()),
                fail_kind: fail_kind.map(str::to_owned),
                fail_stage: None,
                tls_alert_code: None,
                http_status_class: target.http_status.map(|c| format!("{}xx", c / 100)),
                dns_hijacked: target.dns_hijacked,
            },
            metrics: bootfi_model::TelemetryMetrics {
                dns_ms: target.dns_ms,
                syn_rtt_ms: target.tcp_rtt_ms,
                fail_or_ttfb_ms: target.tls_rtt_ms,
                rst_latency_ratio: rst_ratio,
                bytes_recv,
                peer_ttl: ttl_obs.peer_ttl,
                ttl_source: ttl_obs.ttl_source,
                ..bootfi_model::TelemetryMetrics::default()
            },
            diag: bootfi_model::TelemetryDiag {
                diff_outcome,
                root_cause,
                label_source,
                label_confidence,
                active_layers: Vec::new(),
            },
        });
    }

    events
}
