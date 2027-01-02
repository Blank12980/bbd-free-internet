use crate::{
    BlockRootCause, DomainProfileConfig, DomainStrategyMethod, LocalCompatProfile, LockLayerState,
    NodeConfig, ResolvedDomainStrategy, SmartDnsProvider, TcpDesyncMode,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Depth mode for Zapret-style active DPI & availability diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityDiagMode {
    #[default]
    Quick,
    Full,
    VerifyOnly,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Request payload passed from Kotlin UI through JNI into the native diagnostics runner.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AvailabilityDiagRequest {
    /// A bounded retry of a selected rule. Never silently fall back to default targets.
    #[serde(default)]
    pub focused: bool,
    #[serde(default)]
    pub mode: AvailabilityDiagMode,
    #[serde(default)]
    pub compat_profile: LocalCompatProfile,
    #[serde(default)]
    pub domain_profiles: Vec<DomainProfileConfig>,
    #[serde(default)]
    pub smart_dns_catalog: Vec<SmartDnsProvider>,
    #[serde(default)]
    pub external_nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub allow_smart_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_desync_hint: Option<TcpDesyncMode>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub penalized_strategies: BTreeMap<String, Vec<String>>,
    /// Stage 3.2: Per-network strategy counters `[wins, attempts]` keyed by `<failure_kind>:<strategy>` (no hostnames).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub strategy_stats: BTreeMap<String, [u32; 2]>,
    /// Timestamp (ms since epoch) when `strategy_stats` were last updated (for 24h half-life decay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_stats_updated_ms: Option<u64>,
    /// Stage 3.3: Provider priors `[wins, attempts]` keyed by strategy name (weight capped <= 6).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_priors: BTreeMap<String, [u32; 2]>,
    /// Stage 3.5: Enables bounded parameter exploration around AutoTune winners (research flavor).
    #[serde(default, skip_serializing_if = "is_false")]
    pub research_exploration: bool,
}

/// High-level diagnostic verdict for an individual probed domain or IP target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceCheckStatus {
    OkDirect,
    OkWithDesync,
    OkViaSmartDns,
    OkViaProxy,
    OkViaRelay,
    DpiTlsBlock,
    #[serde(rename = "dpi_throttle_16k", alias = "dpi_throttle16k")]
    DpiThrottle16k,
    IpTcpBlocked,
    DnsBlocked,
    CertMitm,
    GeoBlocked,
    WafBlocked,
    BothPathAndGeoBlocked,
    ServiceUnavailable,
    NetworkOffline,
}

/// Outcome of probing a specific non-root TCP desynchronization strategy against a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyProbeResult {
    pub strategy: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_ok: Option<bool>,
    /// Stage 2.4: `Some(true)` if >= 64 KB transferred cleanly, `Some(false)` if truncated/stalled, `None` if response < 64 KB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_verified_64kb: Option<bool>,
    /// Stage 2.5: Whether browser-like PQ ML-KEM-768 long ClientHello also elicited a valid ServerHello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_hello_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Evidence from one isolated, certificate-verified QUIC probe. A UDP reply alone is inconclusive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicEvidence {
    pub version: u8,
    pub udp_reply: bool,
    pub version_negotiation: bool,
    pub verified_ms: Option<u32>,
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ooo_crypto_ok: Option<bool>,
    /// Stage 4.2: Whether QUIC v2 upgrade decoy + v1 Initial passed TLS/H3 verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_v2_ok: Option<bool>,
    /// Stage 4.2: Whether high-offset fake CRYPTO frame Initial rewrite passed TLS/H3 verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_crypto_ok: Option<bool>,
}

/// Layered diagnostic report (DNS -> TCP Ping -> HTTP/80 -> TLS -> 20 KB body -> QUIC -> Desync matrix)
/// for a single service endpoint or diagnostic host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceTargetReport {
    pub id: String,
    pub category: String,
    pub label: String,
    pub host: String,
    pub port: u16,
    pub status: ServiceCheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u32>,
    #[serde(default)]
    pub dns_hijacked: bool,
    pub tcp_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<String>,
    #[serde(default)]
    pub http_dpi_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_probe_kb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quic_probes: Vec<QuicEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_desync: Option<String>,
    #[serde(default)]
    pub strategies: Vec<StrategyProbeResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    #[serde(default)]
    pub root_cause: BlockRootCause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_method: Option<DomainStrategyMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_dns_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_smart_dns_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_diagnosis: Option<LockLayerState>,
}

/// Aggregated conclusions and actionable strategy recommendation for the tested network.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AvailabilityDiagSummary {
    pub base_internet_ok: bool,
    #[serde(default)]
    pub whitelist_active: bool,
    #[serde(default)]
    pub working_doh_servers: Vec<String>,
    pub quic_blocked: bool,
    pub telegram_ip_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_desync_mode: Option<TcpDesyncMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_strategy_label: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub recommended_category_modes: BTreeMap<String, TcpDesyncMode>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "crate::config::dc_ip_map_serde"
    )]
    pub recommended_telegram_dc_ips: BTreeMap<u8, String>,
    pub direct_ok_count: u32,
    pub bypass_ok_count: u32,
    pub blocked_count: u32,
    #[serde(default)]
    pub layered_unlock_count: u32,
    pub verdict_code: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved_service_strategies: BTreeMap<String, ResolvedDomainStrategy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub working_smart_dns: Vec<String>,
    /// Stage 3.2: Observed `[wins, attempts]` counter deltas keyed by `<failure_kind>:<strategy>` (no hostnames).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub strategy_stats_delta: BTreeMap<String, [u32; 2]>,
    /// Stage 4.2: Services whose HTTP/3 QUIC probe succeeded with a verified HTTP status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_quic_services: Vec<String>,
    /// Stage 4.1: Whitelisted SNI domain that succeeded for `FakeTtlWhitelist` on this network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_fake_sni: Option<String>,
}

/// Real-time diagnostic progress event streamed via `onEngineEvent` during autonomous probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagProgressEvent {
    pub event: String,
    pub stage: String,
    pub progress_pct: u8,
    pub elapsed_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause: Option<String>,
}

/// Per-service reachability probe outcome returned for `LocalCompat` nodes on the Nodes tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeServiceCheck {
    pub service: String,
    pub host: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Complete availability & DPI diagnostics output returned by native Rust core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityDiagReport {
    pub ok: bool,
    pub mode: AvailabilityDiagMode,
    pub elapsed_ms: u32,
    pub summary: AvailabilityDiagSummary,
    #[serde(default)]
    pub targets: Vec<ServiceTargetReport>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_diag_report_roundtrips_json() -> Result<(), serde_json::Error> {
        let report = AvailabilityDiagReport {
            ok: true,
            mode: AvailabilityDiagMode::Full,
            elapsed_ms: 4120,
            summary: AvailabilityDiagSummary {
                base_internet_ok: true,
                whitelist_active: false,
                working_doh_servers: vec!["9.9.9.9 (45 ms)".to_string()],
                quic_blocked: true,
                telegram_ip_blocked: true,
                recommended_desync_mode: Some(TcpDesyncMode::Split),
                recommended_strategy_label: Some("split".to_string()),
                recommended_category_modes: BTreeMap::from([(
                    "youtube".to_string(),
                    TcpDesyncMode::RawMultiSplit,
                )]),
                recommended_telegram_dc_ips: BTreeMap::from([(2u8, "149.154.167.99".to_string())]),
                direct_ok_count: 2,
                bypass_ok_count: 3,
                blocked_count: 2,
                layered_unlock_count: 1,
                verdict_code: "desync_recommended".to_string(),
                resolved_service_strategies: BTreeMap::new(),
                working_smart_dns: Vec::new(),
                strategy_stats_delta: BTreeMap::new(),
                verified_quic_services: Vec::new(),
                recommended_fake_sni: None,
            },
            targets: vec![ServiceTargetReport {
                id: "youtube_web".to_string(),
                category: "youtube".to_string(),
                label: "YouTube".to_string(),
                host: "www.youtube.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("142.251.154.4".to_string()),
                dns_ms: Some(18),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(28),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                ttfb_ms: Some(140),
                throughput_kbps: Some(420),
                retry_after: None,
                http_status: Some(301),
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("split".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(112),
                    ttfb_ms: Some(140),
                    throughput_kbps: Some(420),
                    body_ok: Some(true),
                    body_verified_64kb: Some(true),
                    pq_hello_ok: Some(true),
                    error: None,
                }],
                detail: Some("split bypassed TLS DPI".to_string()),
                profile_id: Some("pack_base".to_string()),
                service_id: Some("youtube".to_string()),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: Some(DomainStrategyMethod::DpiDesync),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: Some(LockLayerState {
                    whitelist_blocked: false,
                    whitelist_bypass: None,
                    tspu_blocked: true,
                    tspu_kind: Some("tls_sni".to_string()),
                    tspu_bypass: Some("split".to_string()),
                    target_site_blocked: false,
                    target_site_kind: None,
                    target_site_bypass: None,
                    unlocked: true,
                }),
            }],
            partial: false,
            error: None,
        };

        let json = serde_json::to_string(&report)?;
        let parsed: AvailabilityDiagReport = serde_json::from_str(&json)?;
        assert_eq!(parsed, report);

        let prog = DiagProgressEvent {
            event: "diag_progress".to_string(),
            stage: "wave2".to_string(),
            progress_pct: 72,
            elapsed_ms: 4800,
            category: Some("telegram".to_string()),
            target_id: Some("telegram_ws2".to_string()),
            target_label: Some("Telegram WS Gateway".to_string()),
            status: Some("ok_desync".to_string()),
            strategy: Some("hybrid_mss_oob".to_string()),
            rtt_ms: Some(134),
            detail: None,
            profile_id: Some("pack_base".to_string()),
            root_cause: Some("path_dpi_tls".to_string()),
        };
        let prog_json = serde_json::to_string(&prog)?;
        let parsed_prog: DiagProgressEvent = serde_json::from_str(&prog_json)?;
        assert_eq!(parsed_prog, prog);

        let req_json = r#"{"mode":"quick"}"#;
        let req: AvailabilityDiagRequest = serde_json::from_str(req_json)?;
        assert_eq!(req.mode, AvailabilityDiagMode::Quick);
        assert_eq!(req.compat_profile, LocalCompatProfile::default());
        Ok(())
    }
}
