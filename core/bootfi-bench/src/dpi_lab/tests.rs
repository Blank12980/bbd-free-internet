//! Synthetic "TSPU-in-a-box" DPI lab and transport scorecard for reproducible local E2E testing.
//!
//! Covers three deterministic loopback profiles:
//! - `SignatureDpi`: blocks an unsplit TLS ClientHello whose first TCP read contains the target SNI.
//! - `BehavioralDpi`: stalls single uplink HTTP POST payloads above `16 KiB` and enforces rapid-burst
//!   handshake spacing (`> 3` handshakes within `400 ms`).
//! - `ThreeLockGauntlet`: combines Layer 1 (blocked direct IP), Layer 2 (unsplit outer relay SNI
//!   reset), and Layer 3 (origin geo-block `403 unsupported_country_region_territory`).

use std::time::Duration;

use super::ir_lab::*;
use super::metrics_export::*;

use bootfi_model::{StrategyIr, TelemetryLabelSource, TelemetryRootCauseV2};

#[tokio::test]
async fn ir_executor_bypasses_signature_dpi_and_exports_telemetry_v2_episode(
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = vec![
        StrategyIr::from_canonical_str("v1:1122100001140100")?,
        StrategyIr::from_canonical_str("v1:1123110200100100130001")?,
    ];
    let events = run_ir_lab_episode(
        "ep_lab_001",
        "blocked-cdn.example",
        &candidates,
        1_766_400_456,
    )
    .await;

    assert_eq!(events.len(), 3);
    assert!(
        !events[0].outcome.ok,
        "DirectNoop baseline must be blocked by SignatureDpi"
    );
    assert!(
        events[1].outcome.ok || events[2].outcome.ok,
        "At least one Strategy IR must bypass SignatureDpi"
    );
    assert_eq!(
        events[0].diag.label_source,
        TelemetryLabelSource::DesyncCounterfactual
    );
    assert_eq!(events[0].diag.root_cause, TelemetryRootCauseV2::TspuSniRst);
    assert_eq!(events[0].ts_bucket_s % 900, 0);

    let jsonl = export_telemetry_v2_jsonl(&events);
    assert!(jsonl.contains("ep_lab_001"));
    assert_eq!(jsonl.lines().count(), 3);
    assert!(jsonl.contains("v1:1123110200100100130001"));
    assert!(!jsonl.contains("blocked-cdn.example"));
    Ok(())
}

#[tokio::test]
async fn invalid_tier_b_ir_returns_inconclusive_without_deadlock(
) -> Result<(), Box<dyn std::error::Error>> {
    let bad_ir = StrategyIr {
        version: 1,
        trigger: bootfi_model::IrTrigger::TlsClientHello,
        flags: bootfi_model::IrFlags::default(),
        trigger_arg: None,
        ops: vec![bootfi_model::IrOp::new(
            bootfi_model::IrOpcode::RawBadSum,
            1,
            0,
        )],
    };
    let (_card, ev) = tokio::time::timeout(
        Duration::from_secs(2),
        run_signature_dpi_ir_trial(
            "blocked-cdn.example",
            &bad_ir,
            &bootfi_transport::IrExecutionContext::default(),
            "ep_bad_ir",
            0,
            1_766_400_456,
            false,
        ),
    )
    .await?;
    assert!(!ev.outcome.ok);
    assert_eq!(ev.outcome.fail_kind.as_deref(), Some("ir_invalid"));
    assert_eq!(ev.outcome.fail_stage.as_deref(), Some("ir_compile"));
    assert_eq!(ev.diag.root_cause, TelemetryRootCauseV2::Inconclusive);
    Ok(())
}
