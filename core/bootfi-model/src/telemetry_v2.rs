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
pub struct TelemetryDiag {
    pub diff_outcome: TelemetryDiffOutcome,
    pub root_cause: TelemetryRootCauseV2,
    pub label_source: TelemetryLabelSource,
    pub label_confidence: f32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_layers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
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

/// Computes `fail_after_send_ms / max(syn_rtt_ms, 1)` used to identify on-path TSPU RST injection.
pub fn compute_rst_latency_ratio(
    syn_rtt_ms: Option<u32>,
    fail_after_send_ms: Option<u32>,
) -> Option<f32> {
    let syn = syn_rtt_ms?;
    let fail = fail_after_send_ms?;
    Some((fail as f32) / (syn.max(1) as f32))
}

/// Resolves `TelemetryRootCauseV2` and its provenance (`TelemetryLabelSource`, confidence)
/// using counterfactual desync evidence, differential probes, and fast-RST ratios.
#[allow(clippy::too_many_arguments)]
pub fn classify_root_cause_v2(
    dns_hijacked: bool,
    direct_failed: bool,
    desync_succeeded_same_tuple: bool,
    diff_outcome: TelemetryDiffOutcome,
    rst_latency_ratio: Option<f32>,
    fail_kind: Option<&str>,
    bytes_recv: Option<u64>,
    is_quic: bool,
) -> (TelemetryRootCauseV2, TelemetryLabelSource, f32) {
    if dns_hijacked {
        return (
            TelemetryRootCauseV2::DnsPoisoned,
            TelemetryLabelSource::Heuristic,
            0.95,
        );
    }

    // Counterfactual gold label: direct failed, Strategy IR passed L7 on the same tuple.
    if direct_failed && desync_succeeded_same_tuple {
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

    if fail_kind == Some("conn_reset") && rst_latency_ratio.is_some_and(|r| r < 0.65) {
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

    if !direct_failed {
        return (
            TelemetryRootCauseV2::None,
            TelemetryLabelSource::Heuristic,
            0.90,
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
        let (rc, src, conf) = classify_root_cause_v2(
            false,
            true,
            true,
            TelemetryDiffOutcome::None,
            Some(0.28),
            Some("conn_reset"),
            None,
            false,
        );
        assert_eq!(rc, TelemetryRootCauseV2::TspuSniRst);
        assert_eq!(src, TelemetryLabelSource::DesyncCounterfactual);
        assert!(conf > 0.9);
    }
}
