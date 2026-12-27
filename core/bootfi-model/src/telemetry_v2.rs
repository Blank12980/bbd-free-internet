//! Telemetry v2 privacy-first schema, 15-minute timestamp bucketing,
//! and counterfactual / differential root-cause classification to eliminate `inconclusive`.

use serde::{Deserialize, Serialize};

pub const TELEMETRY_SCHEMA_VERSION_V2: u8 = 2;
pub const TS_BUCKET_SECONDS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryBuildChannel {
    #[default]
    Release,
    Beta,
    Research,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryTtlSource {
    #[default]
    None,
    UdpCmsg,
    IcmpDgram,
    TtlSweep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryDiffOutcome {
    #[default]
    None,
    NeutralOkTargetRst,
    NeutralOkTargetDrop,
    DomesticOkForeignBlocked,
    TlsOkL7Geo403,
    BothTcpTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLabelSource {
    #[default]
    Heuristic,
    DesyncCounterfactual,
    DifferentialProbe,
    SignatureRstRatio,
    SimulatorGroundTruth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryRootCauseV2 {
    #[default]
    None,
    TspuSniRst,
    TspuSniDrop,
    #[serde(rename = "tspu_midstream_16k")]
    TspuMidstream16k,
    TspuQuicDrop,
    TspuHttpBlock,
    IpBlackhole,
    WhitelistForeignDrop,
    DnsPoisoned,
    OriginGeoBlock,
    OriginRateLimit,
    LocalOffline,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryNetContext {
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    pub has_ipv6: bool,
    pub captive_portal: bool,
    pub private_dns_active: bool,
    pub net_gen: u64,
    pub metered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryTargetContext {
    pub service_class: String,
    pub protocol: String,
    pub port_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_bytes: Option<u16>,
    pub has_pq_keyshare: bool,
    pub has_ech: bool,
    pub is_cdn_edge: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryActionContext {
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_ir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_name: Option<String>,
    pub attempt_idx: u16,
    pub is_direct_baseline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryOutcome {
    pub ok: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_alert_code: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status_class: Option<String>,
    pub dns_hijacked: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syn_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_or_ttfb_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rst_latency_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_recv: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_retrans: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snd_mss: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goodput_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ttl: Option<u8>,
    pub ttl_source: TelemetryTtlSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpi_hop_est: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryDiag {
    pub diff_outcome: TelemetryDiffOutcome,
    pub root_cause: TelemetryRootCauseV2,
    pub label_source: TelemetryLabelSource,
    pub label_confidence: f32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_layers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryEventV2 {
    pub ts_bucket_s: u64,
    pub probe_seq: u32,
    pub episode_id: String,
    pub run_mode: String,
    pub is_exploration: bool,
    pub net: TelemetryNetContext,
    pub target: TelemetryTargetContext,
    pub action: TelemetryActionContext,
    pub outcome: TelemetryOutcome,
    pub metrics: TelemetryMetrics,
    pub diag: TelemetryDiag,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEnvelopeV2 {
    pub schema_version: u8,
    pub app_version: String,
    pub ir_version: u8,
    pub build_channel: TelemetryBuildChannel,
    pub session_salt: String,
    pub events: Vec<TelemetryEventV2>,
}

/// Rounds Unix seconds down to the nearest 15-minute bucket (`900s`) to prevent timing correlation.
pub const fn quantize_ts_bucket_s(unix_seconds: u64) -> u64 {
    (unix_seconds / TS_BUCKET_SECONDS) * TS_BUCKET_SECONDS
}

/// Computes `fail_after_send_ms / syn_rtt_ms` used to identify on-path TSPU RST injection.
/// Returns `None` if `syn_rtt_ms` is absent or `0` to avoid false-positive `0.0` ratios.
pub fn compute_rst_latency_ratio(
    syn_rtt_ms: Option<u32>,
    fail_after_send_ms: Option<u32>,
) -> Option<f32> {
    let syn = syn_rtt_ms?;
    if syn == 0 {
        return None;
    }
    let fail = fail_after_send_ms?;
    Some((fail as f32) / (syn as f32))
}

/// Evidence inputs passed to `classify_root_cause_v2`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RootCauseEvidenceV2<'a> {
    pub dns_hijacked: bool,
    pub direct_failed: bool,
    pub desync_succeeded_same_tuple: bool,
    pub diff_outcome: TelemetryDiffOutcome,
    pub rst_latency_ratio: Option<f32>,
    pub fail_kind: Option<&'a str>,
    pub bytes_recv: Option<u64>,
    pub is_quic: bool,
}

/// Resolves `TelemetryRootCauseV2` and its provenance (`TelemetryLabelSource`, confidence)
/// using counterfactual desync evidence, differential probes, and fast-RST ratios.
pub fn classify_root_cause_v2(
    evidence: RootCauseEvidenceV2<'_>,
) -> (TelemetryRootCauseV2, TelemetryLabelSource, f32) {
    let RootCauseEvidenceV2 {
        dns_hijacked,
        direct_failed,
        desync_succeeded_same_tuple,
        diff_outcome,
        rst_latency_ratio,
        fail_kind,
        bytes_recv,
        is_quic,
    } = evidence;
    if dns_hijacked {
        return (
            TelemetryRootCauseV2::DnsPoisoned,
            TelemetryLabelSource::Heuristic,
            0.95,
        );
    }

    if !direct_failed {
        return (
            TelemetryRootCauseV2::None,
            TelemetryLabelSource::Heuristic,
            0.90,
        );
    }

    // Counterfactual gold label: direct failed, Strategy IR passed L7 on the same tuple.
    if desync_succeeded_same_tuple {
        let rc = if is_quic {
            TelemetryRootCauseV2::TspuQuicDrop
        } else if bytes_recv.is_some_and(|b| (15_000..=20_000).contains(&b)) {
            TelemetryRootCauseV2::TspuMidstream16k
        } else if fail_kind == Some("conn_reset") {
            TelemetryRootCauseV2::TspuSniRst
        } else {
            TelemetryRootCauseV2::TspuSniDrop
        };
        return (rc, TelemetryLabelSource::DesyncCounterfactual, 0.96);
    }

    match diff_outcome {
        TelemetryDiffOutcome::NeutralOkTargetRst => {
            return (
                TelemetryRootCauseV2::TspuSniRst,
                TelemetryLabelSource::DifferentialProbe,
                0.92,
            );
        }
        TelemetryDiffOutcome::NeutralOkTargetDrop => {
            return (
                TelemetryRootCauseV2::TspuSniDrop,
                TelemetryLabelSource::DifferentialProbe,
                0.90,
            );
        }
        TelemetryDiffOutcome::DomesticOkForeignBlocked => {
            return (
                TelemetryRootCauseV2::WhitelistForeignDrop,
                TelemetryLabelSource::DifferentialProbe,
                0.91,
            );
        }
        TelemetryDiffOutcome::TlsOkL7Geo403 => {
            return (
                TelemetryRootCauseV2::OriginGeoBlock,
                TelemetryLabelSource::DifferentialProbe,
                0.93,
            );
        }
        TelemetryDiffOutcome::BothTcpTimeout => {
            return (
                TelemetryRootCauseV2::IpBlackhole,
                TelemetryLabelSource::DifferentialProbe,
                0.85,
            );
        }
        TelemetryDiffOutcome::None => {}
    }

    if fail_kind == Some("conn_reset")
        && rst_latency_ratio.is_some_and(|r| r.is_finite() && (0.0..0.65).contains(&r))
    {
        return (
            TelemetryRootCauseV2::TspuSniRst,
            TelemetryLabelSource::SignatureRstRatio,
            0.84,
        );
    }

    if bytes_recv.is_some_and(|b| (15_000..=20_000).contains(&b)) {
        return (
            TelemetryRootCauseV2::TspuMidstream16k,
            TelemetryLabelSource::Heuristic,
            0.82,
        );
    }

    if is_quic {
        return (
            TelemetryRootCauseV2::TspuQuicDrop,
            TelemetryLabelSource::Heuristic,
            0.78,
        );
    }

    (
        TelemetryRootCauseV2::Inconclusive,
        TelemetryLabelSource::Heuristic,
        0.30,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_bucket_quantizes_to_15_minutes() {
        assert_eq!(quantize_ts_bucket_s(1_766_400_456) % 900, 0);
        assert_eq!(quantize_ts_bucket_s(1_766_400_456), 1_766_400_300);
    }

    #[test]
    fn counterfactual_eliminates_inconclusive_root_cause() {
        let (rc, src, conf) = classify_root_cause_v2(RootCauseEvidenceV2 {
            direct_failed: true,
            desync_succeeded_same_tuple: true,
            rst_latency_ratio: Some(0.28),
            fail_kind: Some("conn_reset"),
            ..RootCauseEvidenceV2::default()
        });
        assert_eq!(rc, TelemetryRootCauseV2::TspuSniRst);
        assert_eq!(src, TelemetryLabelSource::DesyncCounterfactual);
        assert!(conf > 0.9);
    }

    #[test]
    fn healthy_direct_and_invalid_ratios_never_misclassify() {
        let (rc, _src, _conf) = classify_root_cause_v2(RootCauseEvidenceV2 {
            diff_outcome: TelemetryDiffOutcome::DomesticOkForeignBlocked,
            rst_latency_ratio: Some(0.1),
            fail_kind: Some("conn_reset"),
            bytes_recv: Some(16_384),
            ..RootCauseEvidenceV2::default()
        });
        assert_eq!(rc, TelemetryRootCauseV2::None);
        assert_eq!(compute_rst_latency_ratio(Some(0), Some(0)), None);

        let (rc_nan, _, _) = classify_root_cause_v2(RootCauseEvidenceV2 {
            direct_failed: true,
            rst_latency_ratio: Some(f32::NAN),
            fail_kind: Some("conn_reset"),
            ..RootCauseEvidenceV2::default()
        });
        assert_eq!(rc_nan, TelemetryRootCauseV2::Inconclusive);

        let (rc_neg, _, _) = classify_root_cause_v2(RootCauseEvidenceV2 {
            direct_failed: true,
            rst_latency_ratio: Some(-1.0),
            fail_kind: Some("conn_reset"),
            ..RootCauseEvidenceV2::default()
        });
        assert_eq!(rc_neg, TelemetryRootCauseV2::Inconclusive);

        let (rc_quic, _, _) = classify_root_cause_v2(RootCauseEvidenceV2 {
            direct_failed: true,
            fail_kind: Some("timeout"),
            is_quic: true,
            ..RootCauseEvidenceV2::default()
        });
        assert_eq!(rc_quic, TelemetryRootCauseV2::TspuQuicDrop);

        let mid_json = serde_json::to_string(&TelemetryRootCauseV2::TspuMidstream16k);
        assert_eq!(mid_json.ok().as_deref(), Some("\"tspu_midstream_16k\""));
    }

    #[test]
    fn deserializes_minimal_android_v2_event() {
        let raw = r#"{
            "ts_bucket_s": 1766400300,
            "episode_id": "ep_1",
            "net": { "transport": "wifi", "metered": false },
            "target": { "service_class": "media", "protocol": "tls13", "port_class": "https_443" },
            "action": { "method": "local_ir", "strategy_ir": "v1:1000" },
            "outcome": { "ok": true, "status": "ok_direct", "dns_hijacked": false },
            "diag": { "root_cause": "none", "label_source": "heuristic", "label_confidence": 0.9 }
        }"#;
        let parsed: Result<TelemetryEventV2, _> = serde_json::from_str(raw);
        assert!(parsed.is_ok(), "unexpected error: {:?}", parsed.err());
    }
}
