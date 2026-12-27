//! Synthetic "TSPU-in-a-box" DPI lab and transport scorecard for reproducible local E2E testing.
//!
//! Covers three deterministic loopback profiles:
//! - `SignatureDpi`: blocks an unsplit TLS ClientHello whose first TCP read contains the target SNI.
//! - `BehavioralDpi`: stalls single uplink HTTP POST payloads above `16 KiB` and enforces rapid-burst
//!   handshake spacing (`> 3` handshakes within `400 ms`).
//! - `ThreeLockGauntlet`: combines Layer 1 (blocked direct IP), Layer 2 (unsplit outer relay SNI
//!   reset), and Layer 3 (origin geo-block `403 unsupported_country_region_territory`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::signature::*;

/// Runs a loopback `SignatureDpi` trial using the shared Strategy IR v1 executor (`ir_executor`)
/// and emits both a `TransportScorecard` and a Sim-to-Real `TelemetryEventV2` record.
pub async fn run_signature_dpi_ir_trial(
    sni: &str,
    ir: &bootfi_model::StrategyIr,
    ctx: &bootfi_transport::IrExecutionContext,
    episode_id: &str,
    probe_seq: u32,
    ts_unix_s: u64,
    is_exploration: bool,
) -> (TransportScorecard, bootfi_model::TelemetryEventV2) {
    let canonical_ir = ir.to_canonical_str().ok();
    let is_direct = ir.trigger == bootfi_model::IrTrigger::DirectNoop && ir.ops.is_empty();
    let ts_bucket_s = bootfi_model::quantize_ts_bucket_s(ts_unix_s);
    let card_label = canonical_ir.as_deref().unwrap_or("invalid_ir");

    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            let card = compute_scorecard(
                card_label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (0, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_failed: {e}"),
            );
            let ev = bootfi_model::TelemetryEventV2 {
                ts_bucket_s,
                probe_seq,
                episode_id: episode_id.to_owned(),
                run_mode: "dpi_lab".to_owned(),
                is_exploration,
                ..bootfi_model::TelemetryEventV2::default()
            };
            return (card, ev);
        }
    };
    let Ok(addr) = listener.local_addr() else {
        let card = compute_scorecard(
            card_label,
            DpiProfile::SignatureDpi,
            false,
            false,
            (0, 0),
            (Duration::ZERO, Duration::ZERO),
            "local_addr_failed",
        );
        let ev = bootfi_model::TelemetryEventV2 {
            ts_bucket_s,
            probe_seq,
            episode_id: episode_id.to_owned(),
            run_mode: "dpi_lab".to_owned(),
            is_exploration,
            ..bootfi_model::TelemetryEventV2::default()
        };
        return (card, ev);
    };

    let sni_bytes = sni.as_bytes().to_vec();
    let wire_rx = Arc::new(AtomicUsize::new(0));
    let wire_rx_srv = Arc::clone(&wire_rx);
    let srv = tokio::spawn(async move {
        let Ok(Ok((mut sock, _))) =
            tokio::time::timeout(Duration::from_millis(600), listener.accept()).await
        else {
            return;
        };
        let mut first = [0u8; 4096];
        let Ok(Ok(n1)) =
            tokio::time::timeout(Duration::from_millis(600), sock.read(&mut first)).await
        else {
            return;
        };
        if n1 == 0 {
            return;
        }
        wire_rx_srv.fetch_add(n1, Ordering::Relaxed);
        if contains_subslice(&first[..n1], &sni_bytes) {
            return;
        }
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    wire_rx_srv.fetch_add(n, Ordering::Relaxed);
                }
                Ok(Err(_)) => break,
            }
        }
        let _ = sock.write_all(b"OK_SH").await;
    });

    let ch = build_lab_client_hello(sni);
    let started = Instant::now();
    let syn_started = Instant::now();
    let mut client = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            srv.abort();
            let card = compute_scorecard(
                card_label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (ch.len(), 0),
                (started.elapsed(), started.elapsed()),
                format!("connect_failed: {e}"),
            );
            let ev = bootfi_model::TelemetryEventV2 {
                ts_bucket_s,
                probe_seq,
                episode_id: episode_id.to_owned(),
                run_mode: "dpi_lab".to_owned(),
                is_exploration,
                ..bootfi_model::TelemetryEventV2::default()
            };
            return (card, ev);
        }
    };
    let syn_rtt_ms = (syn_started.elapsed().as_millis() as u32).max(1);
    let _ = client.set_nodelay(true);

    let send_started = Instant::now();
    let exec_res = bootfi_transport::execute_strategy_ir_tcp(&mut client, ir, &ch, ctx).await;
    let tcp_info = exec_res.as_ref().ok().and_then(|m| m.tcp_info);
    let bytes_sent = exec_res
        .as_ref()
        .map(|m| m.wire_bytes_written as u64)
        .unwrap_or(0);

    let ir_failed = exec_res.is_err();
    let (unlocked, fail_kind) = if exec_res.is_ok() {
        let _ = client.shutdown().await;
        let mut resp = [0u8; 16];
        let read_res =
            tokio::time::timeout(Duration::from_millis(600), client.read(&mut resp)).await;
        match read_res {
            Ok(Ok(n)) if &resp[..n] == b"OK_SH" => (true, None),
            Ok(Ok(_)) => (false, Some("conn_reset")),
            Ok(Err(_)) => (false, Some("conn_reset")),
            Err(_) => (false, Some("timeout")),
        }
    } else {
        // Close client and abort server before awaiting so invalid IR never deadlocks.
        drop(client);
        srv.abort();
        (false, Some("ir_invalid"))
    };
    let fail_or_ttfb_ms = send_started.elapsed().as_millis() as u32;
    let ttfb = started.elapsed();
    let _ = srv.await;

    let rst_ratio =
        bootfi_model::compute_rst_latency_ratio(Some(syn_rtt_ms), Some(fail_or_ttfb_ms));
    let (root_cause, label_source, label_confidence) = if unlocked {
        (
            bootfi_model::TelemetryRootCauseV2::None,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    } else if ir_failed {
        (
            bootfi_model::TelemetryRootCauseV2::Inconclusive,
            bootfi_model::TelemetryLabelSource::Heuristic,
            0.0,
        )
    } else if fail_kind == Some("timeout") {
        (
            bootfi_model::TelemetryRootCauseV2::TspuSniDrop,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    } else {
        (
            bootfi_model::TelemetryRootCauseV2::TspuSniRst,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    };

    let card = compute_scorecard(
        card_label,
        DpiProfile::SignatureDpi,
        unlocked,
        unlocked,
        (ch.len(), wire_rx.load(Ordering::Relaxed)),
        (started.elapsed(), ttfb),
        if unlocked {
            "signature_dpi_ir_bypassed"
        } else if ir_failed {
            "ir_invalid"
        } else {
            "blocked_unsplit_sni"
        },
    );

    let event = bootfi_model::TelemetryEventV2 {
        ts_bucket_s,
        probe_seq,
        episode_id: episode_id.to_owned(),
        run_mode: "dpi_lab".to_owned(),
        is_exploration,
        net: bootfi_model::TelemetryNetContext {
            transport: "loopback_lab".to_owned(),
            ip_family: Some("v4".to_owned()),
            mtu: Some(1500),
            ..bootfi_model::TelemetryNetContext::default()
        },
        target: bootfi_model::TelemetryTargetContext {
            service_class: "media".to_owned(),
            protocol: "tls13".to_owned(),
            port_class: "https_443".to_owned(),
            ch_bytes: u16::try_from(ch.len()).ok(),
            ..bootfi_model::TelemetryTargetContext::default()
        },
        action: bootfi_model::TelemetryActionContext {
            method: if is_direct {
                "direct".to_owned()
            } else {
                "local_ir".to_owned()
            },
            strategy_ir: canonical_ir,
            legacy_name: None,
            attempt_idx: u16::try_from(probe_seq).unwrap_or(u16::MAX),
            is_direct_baseline: is_direct,
        },
        outcome: bootfi_model::TelemetryOutcome {
            ok: unlocked,
            status: if unlocked {
                "ok_with_desync".to_owned()
            } else if ir_failed {
                "ir_invalid".to_owned()
            } else {
                "dpi_tls_block".to_owned()
            },
            fail_kind: fail_kind.map(str::to_owned),
            fail_stage: if unlocked {
                None
            } else if ir_failed {
                Some("ir_compile".to_owned())
            } else {
                Some("after_client_hello".to_owned())
            },
            tls_alert_code: None,
            http_status_class: None,
            dns_hijacked: false,
        },
        metrics: bootfi_model::TelemetryMetrics {
            syn_rtt_ms: Some(syn_rtt_ms),
            fail_or_ttfb_ms: Some(fail_or_ttfb_ms),
            rst_latency_ratio: rst_ratio,
            bytes_sent: Some(bytes_sent),
            bytes_recv: Some(if unlocked { 5 } else { 0 }),
            tcp_retrans: tcp_info.map(|ti| ti.total_retrans),
            snd_mss: tcp_info.map(|ti| ti.snd_mss),
            ..bootfi_model::TelemetryMetrics::default()
        },
        diag: bootfi_model::TelemetryDiag {
            diff_outcome: bootfi_model::TelemetryDiffOutcome::None,
            root_cause,
            label_source,
            label_confidence,
            active_layers: if unlocked || ir_failed {
                Vec::new()
            } else {
                vec!["tspu".to_owned()]
            },
        },
    };

    (card, event)
}

/// Runs a full Sim-to-Real `dpi_lab` episode (`DirectNoop` baseline + candidate `StrategyIr` programs)
/// and applies counterfactual root-cause labeling (`DesyncCounterfactual`) across the episode.
pub async fn run_ir_lab_episode(
    episode_id: &str,
    sni: &str,
    candidates: &[bootfi_model::StrategyIr],
    ts_unix_s: u64,
) -> Vec<bootfi_model::TelemetryEventV2> {
    let ctx = bootfi_transport::IrExecutionContext::default();
    let mut events = Vec::with_capacity(candidates.len() + 1);

    let (_base_card, base_ev) = run_signature_dpi_ir_trial(
        sni,
        &bootfi_model::StrategyIr::direct_noop(),
        &ctx,
        episode_id,
        0,
        ts_unix_s,
        false,
    )
    .await;
    let direct_failed = !base_ev.outcome.ok;
    events.push(base_ev);

    let mut any_desync_succeeded = false;
    for (idx, ir) in candidates.iter().enumerate() {
        let (_card, ev) = run_signature_dpi_ir_trial(
            sni,
            ir,
            &ctx,
            episode_id,
            (idx + 1) as u32,
            ts_unix_s,
            false,
        )
        .await;
        if ev.outcome.ok && !ev.action.is_direct_baseline {
            any_desync_succeeded = true;
        }
        events.push(ev);
    }

    if direct_failed && any_desync_succeeded {
        let base_ratio = events.first().and_then(|e| e.metrics.rst_latency_ratio);
        let base_fail_kind = events
            .first()
            .and_then(|e| e.outcome.fail_kind.as_deref())
            .map(str::to_owned);
        let base_bytes = events.first().and_then(|e| e.metrics.bytes_recv);
        let (rc, src, conf) =
            bootfi_model::classify_root_cause_v2(bootfi_model::RootCauseEvidenceV2 {
                direct_failed: true,
                desync_succeeded_same_tuple: true,
                diff_outcome: bootfi_model::TelemetryDiffOutcome::None,
                rst_latency_ratio: base_ratio,
                fail_kind: base_fail_kind.as_deref(),
                bytes_recv: base_bytes,
                ..bootfi_model::RootCauseEvidenceV2::default()
            });
        for ev in &mut events {
            if ev.action.is_direct_baseline || ev.outcome.ok {
                ev.diag.root_cause = rc;
                ev.diag.label_source = src;
                ev.diag.label_confidence = conf;
            }
        }
    }

    events
}
