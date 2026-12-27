use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Sensitive secret string zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PluginSecretValue(String);

impl PluginSecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PluginSecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Initialization payload passed to a plugin instance (secrets redacted in `Debug`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PluginInitPayload {
    pub plugin_id: String,
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, PluginSecretValue>,
}

impl PluginInitPayload {
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.secrets.get(key).map(PluginSecretValue::expose)
    }
}

impl fmt::Debug for PluginInitPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginInitPayload")
            .field("plugin_id", &self.plugin_id)
            .field("config_len", &self.config_json.len())
            .field("secret_count", &self.secrets.len())
            .finish()
    }
}

/// Metadata accompanying a bidirectional stream transform hook.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMeta {
    pub flow_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
}

/// Direction of a filtered packet or datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketDirection {
    #[default]
    Outbound,
    Inbound,
}

/// Transport protocol of a filtered packet or datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketProto {
    #[default]
    Tcp,
    Udp,
}

/// Layer at which a packet filter executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketLayer {
    #[default]
    LocalCompatTcp,
    UdpDatagram,
    WireGuardOuterUdp,
    PluginTransport,
}

/// Metadata passed to `filter_packet_outbound` / `filter_packet_inbound`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketMeta {
    #[serde(default)]
    pub direction: PacketDirection,
    #[serde(default)]
    pub proto: PacketProto,
    #[serde(default)]
    pub layer: PacketLayer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
    #[serde(default)]
    pub packet_index: u64,
}

/// Decision returned by a packet filter hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketAction {
    PassThrough,
    Drop,
    Modified(Vec<u8>),
}

/// Dial parameters sent to a `TransportTcp` / `TransportUdp` plugin.
#[derive(Clone, Serialize, Deserialize)]
pub struct TransportDialRequest {
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub proto: PacketProto,
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, PluginSecretValue>,
    #[serde(default = "default_dial_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub allow_ipv6: bool,
}

fn default_dial_timeout_ms() -> u32 {
    5_000
}

impl TransportDialRequest {
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.secrets.get(key).map(PluginSecretValue::expose)
    }
}

impl fmt::Debug for TransportDialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportDialRequest")
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("proto", &self.proto)
            .field("secret_count", &self.secrets.len())
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_ipv6", &self.allow_ipv6)
            .finish()
    }
}

/// Request to probe a plugin transport node's health and capabilities.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PluginProbeRequest {
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, PluginSecretValue>,
    #[serde(default = "default_dial_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub allow_ipv6: bool,
}

impl fmt::Debug for PluginProbeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginProbeRequest")
            .field("config_len", &self.config_json.len())
            .field("secret_count", &self.secrets.len())
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_ipv6", &self.allow_ipv6)
            .finish()
    }
}

/// Probe result returned by a plugin transport or self-check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginProbeResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub tcp: bool,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub remote_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request to a `StrategyProvider` plugin for per-flow DPI bypass recommendation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStrategyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub proto: PacketProto,
    #[serde(default)]
    pub attempt_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<String>,
    #[serde(default)]
    pub config_json: String,
}

/// Recommendation returned by a `StrategyProvider` plugin.
/// `strategy_ir_hex` is validated strictly by the host against Strategy IR v1 rules before use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStrategyResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_ir_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desync_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mss: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_splits: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ttl: Option<u8>,
    #[serde(default)]
    pub use_packet_filter: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Input to a `PolicyHook` plugin. Strictly subordinate to BootFI fail-closed safety invariants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPolicyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub proto: PacketProto,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default)]
    pub kill_switch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_transport: Option<String>,
    #[serde(default)]
    pub config_json: String,
}

/// Advisory response returned by a `PolicyHook` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PluginPolicyResponse {
    #[default]
    Pass,
    PreferNode {
        node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Block {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Classify {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quality_hint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strategy_hint: Option<String>,
    },
}

/// Request to a `DnsHook` plugin before upstream resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDnsResolveRequest {
    pub qname: String,
    pub qtype: u16,
    #[serde(default)]
    pub wire_query_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_transport: Option<String>,
    #[serde(default)]
    pub config_json: String,
}

/// Response from `DnsHook::resolve_dns`. All wire responses are RFC 1035 & rebinding-checked by host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PluginDnsResolveResponse {
    #[default]
    Pass,
    BlockNxdomain,
    Respond {
        wire_packet_b64: String,
    },
    RewriteUpstream {
        doh_url: String,
    },
}

/// Request to a `DnsHook` plugin after receiving an upstream DNS response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDnsFilterRequest {
    pub qname: String,
    pub qtype: u16,
    pub wire_response_b64: String,
    #[serde(default)]
    pub config_json: String,
}

/// Response from `DnsHook::filter_dns_response`. Replaced packets are RFC 1035 & rebinding-checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PluginDnsFilterResponse {
    #[default]
    Pass,
    Replace {
        wire_packet_b64: String,
    },
    BlockNxdomain,
}

/// Request to a `DiagnosticProbe` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDiagRequest {
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub network_transport: Option<String>,
    #[serde(default)]
    pub config_json: String,
}

/// Individual check result produced by a `DiagnosticProbe` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDiagCheckResult {
    pub id: String,
    pub label: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregate result returned by a `DiagnosticProbe` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDiagResponse {
    #[serde(default)]
    pub checks: Vec<PluginDiagCheckResult>,
}

/// Request to an `AutoTuneAdvisor` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAutoTuneRequest {
    #[serde(default)]
    pub network_transport: Option<String>,
    #[serde(default)]
    pub failed_services: Vec<String>,
    #[serde(default)]
    pub observed_strategies: BTreeMap<String, String>,
    #[serde(default)]
    pub penalized_strategies: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub config_json: String,
}

/// Strategy tuning advice returned by an `AutoTuneAdvisor` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAutoTuneResponse {
    #[serde(default)]
    pub recommended_strategies: BTreeMap<String, String>,
    #[serde(default)]
    pub recommended_ir_hex: BTreeMap<String, String>,
    #[serde(default)]
    pub penalize_strategies: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request to a `SubscriptionParser` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSubscriptionParseRequest {
    pub raw_content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default = "default_max_sub_entries")]
    pub max_entries: u32,
    #[serde(default)]
    pub config_json: String,
}

fn default_max_sub_entries() -> u32 {
    128
}

/// Structured node entry returned by a `SubscriptionParser` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginParsedNode {
    pub name: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_json: Option<String>,
}

/// Result returned by a `SubscriptionParser` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSubscriptionParseResponse {
    #[serde(default)]
    pub uris: Vec<String>,
    #[serde(default)]
    pub nodes: Vec<PluginParsedNode>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Sanitized read-only event delivered to `EventObserver` plugins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEventNotice {
    pub timestamp_ms: u64,
    pub session_id: u64,
    pub network_generation: u64,
    pub policy_version: u64,
    pub event_kind: String,
    #[serde(default)]
    pub summary_json: String,
}
