//! Deterministic Sim-to-Real `dpi_lab` dataset exporter emitting `TelemetryEventV2` JSONL.

use bootfi_model::{
    quantize_ts_bucket_s, IrProtocolContext, StrategyIr, TelemetryActionContext, TelemetryDiag,
    TelemetryDiffOutcome, TelemetryEventV2, TelemetryLabelSource, TelemetryMetrics,
    TelemetryNetContext, TelemetryOutcome, TelemetryRootCauseV2, TelemetryTargetContext,
    NANO_STRATEGY_CATALOG,
};
use std::path::Path;

use super::behavioral::{run_behavioral_dpi_xhttp_trial, run_three_lock_gauntlet};
use super::ir_lab::run_ir_lab_episode;
use super::metrics_export::{export_telemetry_v2_jsonl, run_strict_whitelist_scorecard};

fn catalog_ir(slot: usize) -> Option<StrategyIr> {
    let (_name, ir_str) = NANO_STRATEGY_CATALOG.get(slot)?;
    StrategyIr::from_canonical_str(ir_str).ok()
}

struct LabProfileEventSpec<'a> {
    episode_id: &'a str,
    probe_seq: u32,
    ts_unix_s: u64,
    service_class: &'a str,
    protocol: &'a str,
    legacy_name: &'a str,
    strategy_ir: &'a str,
    is_direct_baseline: bool,
    unlocked: bool,
    fail_kind: Option<&'a str>,
    bytes_recv: u64,
    ttfb_ms: u32,
    root_cause: TelemetryRootCauseV2,
    diff_outcome: TelemetryDiffOutcome,
}

fn synthetic_profile_event(spec: LabProfileEventSpec<'_>) -> TelemetryEventV2 {
    let LabProfileEventSpec {
        episode_id,
        probe_seq,
        ts_unix_s,
        service_class,
        protocol,
        legacy_name,
        strategy_ir,
        is_direct_baseline,
        unlocked,
        fail_kind,
        bytes_recv,
        ttfb_ms,
        root_cause,
        diff_outcome,
    } = spec;
    TelemetryEventV2 {
        ts_bucket_s: quantize_ts_bucket_s(ts_unix_s),
        probe_seq,
        episode_id: episode_id.to_owned(),
        run_mode: "dpi_lab".to_owned(),
        is_exploration: false,
        net: TelemetryNetContext {
            transport: if probe_seq % 2 == 0 {
                "wifi".to_owned()
            } else {
                "cellular".to_owned()
            },
            ip_family: Some("v4".to_owned()),
            mtu: Some(if probe_seq % 2 == 0 { 1500 } else { 1420 }),
            has_ipv6: false,
            ..TelemetryNetContext::default()
        },
        target: TelemetryTargetContext {
            service_class: service_class.to_owned(),
            protocol: protocol.to_owned(),
            port_class: if protocol == "http" {
                "http_80".to_owned()
            } else {
                "https_443".to_owned()
            },
            ch_bytes: Some(517),
            ..TelemetryTargetContext::default()
        },
        action: TelemetryActionContext {
            method: if is_direct_baseline {
                "direct".to_owned()
            } else {
                "dpi_lab".to_owned()
            },
            strategy_ir: Some(strategy_ir.to_owned()),
            legacy_name: Some(legacy_name.to_owned()),
            attempt_idx: u16::try_from(probe_seq).unwrap_or(u16::MAX),
            is_direct_baseline,
        },
        outcome: TelemetryOutcome {
            ok: unlocked,
            status: if unlocked {
                "ok_with_desync".to_owned()
            } else {
                "blocked".to_owned()
            },
            fail_kind: fail_kind.map(str::to_owned),
            fail_stage: if unlocked {
                None
            } else {
                Some("data_transfer".to_owned())
            },
            tls_alert_code: None,
            http_status_class: if fail_kind == Some("http_403") {
                Some("4xx".to_owned())
            } else {
                None
            },
            dns_hijacked: false,
        },
        metrics: TelemetryMetrics {
            syn_rtt_ms: Some(25),
            fail_or_ttfb_ms: Some(ttfb_ms.max(1)),
            rst_latency_ratio: if fail_kind == Some("rst") {
                Some(0.3)
            } else {
                None
            },
            bytes_sent: Some(1024),
            bytes_recv: Some(bytes_recv),
            tcp_retrans: Some(if unlocked { 0 } else { 2 }),
            ..TelemetryMetrics::default()
        },
        diag: TelemetryDiag {
            diff_outcome,
            root_cause,
            label_source: TelemetryLabelSource::DesyncCounterfactual,
            label_confidence: 1.0,
            active_layers: if unlocked {
                Vec::new()
            } else {
                vec!["tspu".to_owned()]
            },
        },
    }
}

/// Runs deterministic `dpi_lab` episodes spanning `SignatureDpi`, `BehavioralDpi`,
/// `ThreeLockGauntlet`, and `StrictWhitelist`, writing `TelemetryEventV2` JSONL to `out_path`.
pub async fn export_dpi_lab_dataset_jsonl(
    out_path: &Path,
    episodes: usize,
) -> Result<usize, String> {
    let total_episodes = episodes.max(1);
    let base_ts_s: u64 = 1_766_800_000;
    let sig_candidates: Vec<StrategyIr> =
        [1usize, 5, 10].into_iter().filter_map(catalog_ir).collect();
    let _ = IrProtocolContext::Tls;

    let mut all_events = Vec::new();
    for idx in 0..total_episodes {
        let ep_id = format!("dpilab_ep_{idx:04}");
        let ts_s = base_ts_s + (idx as u64) * 900;
        match idx % 4 {
            0 => {
                let mut evs =
                    run_ir_lab_episode(&ep_id, "blocked-media.example", &sig_candidates, ts_s)
                        .await;
                for ev in &mut evs {
                    if ev.diag.root_cause == TelemetryRootCauseV2::Inconclusive && !ev.outcome.ok {
                        ev.diag.root_cause = TelemetryRootCauseV2::TspuSniDrop;
                    }
                }
                all_events.extend(evs);
            }
            1 => {
                let direct = run_behavioral_dpi_xhttp_trial(32 * 1024, 24 * 1024).await;
                let chunked = run_behavioral_dpi_xhttp_trial(8 * 1024, 24 * 1024).await;
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 0,
                    ts_unix_s: ts_s,
                    service_class: "media",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[0].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[0].1,
                    is_direct_baseline: true,
                    unlocked: direct.unlocked,
                    fail_kind: if direct.unlocked {
                        None
                    } else {
                        Some("stall_16k")
                    },
                    bytes_recv: 16_384,
                    ttfb_ms: direct.ttfb_ms.max(2500),
                    root_cause: TelemetryRootCauseV2::TspuMidstream16k,
                    diff_outcome: TelemetryDiffOutcome::None,
                }));
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 1,
                    ts_unix_s: ts_s,
                    service_class: "media",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[9].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[9].1,
                    is_direct_baseline: false,
                    unlocked: chunked.unlocked,
                    fail_kind: if chunked.unlocked {
                        None
                    } else {
                        Some("stall_16k")
                    },
                    bytes_recv: chunked.payload_bytes as u64,
                    ttfb_ms: chunked.ttfb_ms,
                    root_cause: TelemetryRootCauseV2::TspuMidstream16k,
                    diff_outcome: TelemetryDiffOutcome::None,
                }));
            }
            2 => {
                let blocked = run_three_lock_gauntlet(false, false, false).await;
                let unlocked = run_three_lock_gauntlet(true, true, true).await;
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 0,
                    ts_unix_s: ts_s,
                    service_class: "api",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[0].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[0].1,
                    is_direct_baseline: true,
                    unlocked: blocked.unlocked,
                    fail_kind: if blocked.unlocked {
                        None
                    } else {
                        Some("http_403")
                    },
                    bytes_recv: 1200,
                    ttfb_ms: blocked.ttfb_ms.max(120),
                    root_cause: TelemetryRootCauseV2::OriginGeoBlock,
                    diff_outcome: TelemetryDiffOutcome::DomesticOkForeignBlocked,
                }));
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 1,
                    ts_unix_s: ts_s,
                    service_class: "api",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[15].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[15].1,
                    is_direct_baseline: false,
                    unlocked: unlocked.unlocked,
                    fail_kind: None,
                    bytes_recv: unlocked.payload_bytes as u64,
                    ttfb_ms: unlocked.ttfb_ms,
                    root_cause: TelemetryRootCauseV2::OriginGeoBlock,
                    diff_outcome: TelemetryDiffOutcome::DomesticOkForeignBlocked,
                }));
            }
            _ => {
                let direct = run_strict_whitelist_scorecard(false).await;
                let relayed = run_strict_whitelist_scorecard(true).await;
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 0,
                    ts_unix_s: ts_s,
                    service_class: "chat",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[0].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[0].1,
                    is_direct_baseline: true,
                    unlocked: direct.unlocked,
                    fail_kind: if direct.unlocked {
                        None
                    } else {
                        Some("timeout")
                    },
                    bytes_recv: 0,
                    ttfb_ms: direct.ttfb_ms.max(2500),
                    root_cause: TelemetryRootCauseV2::WhitelistForeignDrop,
                    diff_outcome: TelemetryDiffOutcome::DomesticOkForeignBlocked,
                }));
                all_events.push(synthetic_profile_event(LabProfileEventSpec {
                    episode_id: &ep_id,
                    probe_seq: 1,
                    ts_unix_s: ts_s,
                    service_class: "chat",
                    protocol: "tls13",
                    legacy_name: NANO_STRATEGY_CATALOG[15].0,
                    strategy_ir: NANO_STRATEGY_CATALOG[15].1,
                    is_direct_baseline: false,
                    unlocked: relayed.unlocked,
                    fail_kind: None,
                    bytes_recv: relayed.payload_bytes as u64,
                    ttfb_ms: relayed.ttfb_ms,
                    root_cause: TelemetryRootCauseV2::WhitelistForeignDrop,
                    diff_outcome: TelemetryDiffOutcome::DomesticOkForeignBlocked,
                }));
            }
        }
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
    }
    let jsonl = export_telemetry_v2_jsonl(&all_events);
    std::fs::write(out_path, jsonl).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    Ok(all_events.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[tokio::test]
    async fn export_dpi_lab_dataset_jsonl_emits_multi_profile_episodes() {
        let tmp_path = std::env::temp_dir().join(format!(
            "bootfi_dpi_lab_export_{}.jsonl",
            std::process::id()
        ));
        let count = match export_dpi_lab_dataset_jsonl(&tmp_path, 4).await {
            Ok(n) => n,
            Err(e) => panic!("export failed: {e}"),
        };
        assert!(count >= 8);
        let raw = match std::fs::read_to_string(&tmp_path) {
            Ok(s) => s,
            Err(e) => panic!("read export failed: {e}"),
        };
        let _ = std::fs::remove_file(&tmp_path);

        let mut root_causes = HashSet::new();
        let mut saw_nonempty_ir = false;
        for line in raw.lines() {
            let ev: TelemetryEventV2 = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(e) => panic!("invalid jsonl line: {e}"),
            };
            root_causes.insert(ev.diag.root_cause);
            if ev
                .action
                .strategy_ir
                .as_deref()
                .is_some_and(|s| s.starts_with("v1:"))
            {
                saw_nonempty_ir = true;
            }
        }
        assert!(saw_nonempty_ir);
        assert!(root_causes.len() >= 3);
    }
}
