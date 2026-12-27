use super::{default_true, NodeId, SecretRef, TcpDesyncMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_XHTTP_MAX_PACKET_UP_BYTES: u32 = 12_288;
pub const DEFAULT_XHTTP_XMUX_MAX_CONNECTIONS: u8 = 2;
pub const DEFAULT_XHTTP_XMUX_MAX_REQUESTS: u32 = 600;

fn default_xhttp_max_packet_up_bytes() -> u32 {
    DEFAULT_XHTTP_MAX_PACKET_UP_BYTES
}

pub(super) fn default_xhttp_xmux_max_connections() -> u8 {
    DEFAULT_XHTTP_XMUX_MAX_CONNECTIONS
}

pub(super) fn default_xhttp_xmux_max_requests() -> u32 {
    DEFAULT_XHTTP_XMUX_MAX_REQUESTS
}

/// SplitHTTP (`XHTTP` `packet-up`) relay node with STMS chunking, optional asymmetric downlink,
/// and XMUX connection rotation budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XhttpRelayConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_xhttp_max_packet_up_bytes")]
    pub max_packet_up_bytes: u32,
    #[serde(default = "default_xhttp_xmux_max_connections")]
    pub xmux_max_connections: u8,
    #[serde(default = "default_xhttp_xmux_max_requests")]
    pub xmux_max_requests: u32,
    #[serde(default)]
    pub http2: bool,
    #[serde(default)]
    pub h2_header_fragmentation: bool,
}

pub const DEFAULT_XDRIVE_SLOT_COUNT: u8 = 8;
pub const DEFAULT_XDRIVE_MAX_CHUNK_BYTES: u32 = 12_288;
pub const DEFAULT_XDRIVE_POLL_INTERVAL_MS: u32 = 150;

fn default_xdrive_slot_count() -> u8 {
    DEFAULT_XDRIVE_SLOT_COUNT
}

fn default_xdrive_max_chunk_bytes() -> u32 {
    DEFAULT_XDRIVE_MAX_CHUNK_BYTES
}

fn default_xdrive_poll_interval_ms() -> u32 {
    DEFAULT_XDRIVE_POLL_INTERVAL_MS
}

/// Storage backend mode for `XDRIVE` object-storage relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdriveStorageMode {
    #[default]
    RawTemplate,
    #[serde(rename = "s3_sigv4")]
    S3SigV4,
}

/// Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XdriveRelayConfig {
    pub put_url_template: String,
    pub get_url_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_url_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_xdrive_slot_count")]
    pub slot_count: u8,
    #[serde(default = "default_xdrive_max_chunk_bytes")]
    pub max_chunk_bytes: u32,
    #[serde(default = "default_xdrive_poll_interval_ms")]
    pub poll_interval_ms: u32,
    #[serde(default)]
    pub storage_mode: XdriveStorageMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_secret_key_ref: Option<SecretRef>,
    /// Optional 32-byte X25519 public key (64 hex chars) enabling inner E2E `ChaCha20-Poly1305`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pubkey_hex: Option<String>,
}

pub const DEFAULT_WASM_MAX_MEMORY_BYTES: u32 = 4 * 1024 * 1024;
pub const DEFAULT_WASM_FUEL_PER_CALL: u64 = 1_000_000;
pub const MAX_WASM_MODULE_BYTES: usize = 2 * 1024 * 1024;

fn default_wasm_max_memory_bytes() -> u32 {
    DEFAULT_WASM_MAX_MEMORY_BYTES
}

fn default_wasm_fuel_per_call() -> u64 {
    DEFAULT_WASM_FUEL_PER_CALL
}

/// Execution ABI mode for signed `W.A.T.E.R.` WebAssembly transport modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmAbiMode {
    /// Zero-import byte-stream transformer (`water_transform_outbound`/`water_transform_inbound`).
    #[default]
    ByteFilter,
    /// Capability-restricted `W.A.T.E.R.` v1 dialer allowing only the 5 `water.*` host imports
    /// locked to the validated non-private `upstream_url`.
    WaterV1,
}

/// Ed25519-signed sandboxed WebAssembly transport node (`W.A.T.E.R.` pattern on `wasmi`).
/// Requires explicit `allowSignedWasmTransports` consent; unsigned/untrusted modules are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTransportConfig {
    /// Upstream `wss://`, `https://`, or `tcp://` endpoint carrying the transformed stream.
    pub upstream_url: String,
    /// Inline base64-encoded `.wasm` binary (<= 2 MiB) signed with an Ed25519 key in `trusted_signer_pubkeys_hex`.
    pub module_base64: String,
    /// Detached 64-byte Ed25519 signature (128 hex chars) over the raw `.wasm` bytes.
    pub signature_hex: String,
    /// Pinned 32-byte Ed25519 signer public keys (64 hex chars each).
    pub trusted_signer_pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub abi_mode: WasmAbiMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_wasm_max_memory_bytes")]
    pub max_memory_bytes: u32,
    #[serde(default = "default_wasm_fuel_per_call")]
    pub fuel_per_call: u64,
}

/// Outbound transport node backed by a Rust/WASM plugin implementing `transport_tcp`/`transport_udp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginNodeConfig {
    pub plugin_id: String,
    #[serde(default)]
    pub config_json: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_refs: BTreeMap<String, SecretRef>,
    #[serde(default = "default_true")]
    pub supports_tcp: bool,
    #[serde(default)]
    pub supports_udp: bool,
    #[serde(default)]
    pub is_encrypted_tunnel: bool,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default)]
    pub remote_dns: bool,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
}

/// Profile-level attachment binding a Rust/WASM plugin to selected hooks, domains, and nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAttachmentConfig {
    pub plugin_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_plugin_priority")]
    pub priority: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_hooks: Vec<bootfi_plugin_api::PluginHookKind>,
    #[serde(default)]
    pub config_json: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_refs: BTreeMap<String, SecretRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_node_ids: Vec<NodeId>,
}

fn default_plugin_priority() -> u32 {
    100
}

/// Format/mode for user-configured external proxy/edge pool sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPoolKind {
    /// Plain `ip[:port]` or `host[:port]` ProxyIP list for EdgeTunnel-style clean-edge failover.
    #[default]
    ProxyIp,
    /// `EdgeTunnel` WSS worker URL parameterized with rotated `proxyip=IP:PORT`.
    EdgeTunnel,
    /// Generic HTTP CONNECT proxy list (`ip:port` or `host:port`) fetched over HTTPS.
    HttpProxyList,
    /// Plain-text or Base64 subscription URI list (`vless://`, `hy2://`, `anytls://`, `tt://`, `socks5://`, `https://`).
    SubscriptionUriList,
}

pub const DEFAULT_PROXY_POOL_REFRESH_SECS: u32 = 1800;
pub const DEFAULT_PROXY_POOL_MAX_ENTRIES: u16 = 64;

fn default_proxy_pool_refresh_secs() -> u32 {
    DEFAULT_PROXY_POOL_REFRESH_SECS
}

fn default_proxy_pool_max_entries() -> u16 {
    DEFAULT_PROXY_POOL_MAX_ENTRIES
}

/// Opt-in HTTPS `ProxyIP` / `EdgeTunnel` / HTTP proxy pool / Subscription node.
/// Requires explicit `allowExternalProxyScrapers` consent; private/LAN IPs are always rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyPoolConfig {
    /// HTTPS URL serving a newline/CSV/JSON list of public `ip[:port]` or `host[:port]` entries.
    pub source_url: String,
    #[serde(default)]
    pub pool_kind: ProxyPoolKind,
    /// Required for `EdgeTunnel` / `ProxyIp` WSS/VLESS relaying: `wss://` or `https://` worker endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_url: Option<String>,
    /// Optional VLESS UUID secret reference enabling native `VLESS-over-WS` for `EdgeTunnel` workers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_uuid_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_proxy_pool_refresh_secs")]
    pub refresh_interval_secs: u32,
    #[serde(default = "default_proxy_pool_max_entries")]
    pub max_entries: u16,
}

/// Carrier protocol for non-root encrypted DNS tunneling (`dnstt` / `XDNS` pattern).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTunnelTransport {
    #[default]
    Doh,
    Dot,
    Udp,
    Tcp,
}

/// DNS record type used to carry tunnel downlink payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTunnelRecordType {
    #[default]
    Txt,
    #[serde(rename = "https_svc")]
    HttpsSvc,
    Aaaa,
}

/// Framing protocol mode for DNS tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTunnelProtocol {
    #[default]
    BootfiArq,
    DnsttCompat,
}

/// Transport protocol for RFC 5766/8656 TURN relay nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnTransport {
    #[default]
    Udp,
    Tcp,
    Tls,
}

/// Pure-Rust RFC 5389/5766/8656 TURN relay node config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRelayConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub transport: TurnTransport,
    #[serde(default)]
    pub sni: String,
    pub username: String,
    pub password_ref: SecretRef,
    pub peer_addr: String,
    #[serde(default)]
    pub allow_ipv6: bool,
}

/// Signaling mode for WebRTC-style SFU DataChannel relay nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcSfuMode {
    #[default]
    LiveKitWs,
    GenericWebSocket,
}

/// Pure-Rust WebRTC-style SFU DataChannel relay node config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRtcSfuConfig {
    pub signaling_url: String,
    #[serde(default)]
    pub mode: WebRtcSfuMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_pubkey_hex: Option<String>,
    #[serde(default)]
    pub frame_pacing_ms: u32,
    #[serde(default)]
    pub allow_ipv6: bool,
}

pub const DEFAULT_DNS_TUNNEL_MAX_LABEL_BYTES: u8 = 63;
pub const DEFAULT_DNS_TUNNEL_MAX_QNAME_BYTES: u8 = 220;
pub const DEFAULT_DNS_TUNNEL_POLL_INTERVAL_MS: u32 = 120;

fn default_dns_tunnel_max_label_bytes() -> u8 {
    DEFAULT_DNS_TUNNEL_MAX_LABEL_BYTES
}

fn default_dns_tunnel_max_qname_bytes() -> u8 {
    DEFAULT_DNS_TUNNEL_MAX_QNAME_BYTES
}

fn default_dns_tunnel_poll_interval_ms() -> u32 {
    DEFAULT_DNS_TUNNEL_POLL_INTERVAL_MS
}

/// Opt-in encrypted non-root DNS tunnel node (base32 TXT framing + X25519/ChaCha20-Poly1305).
/// Zero raw IP-spoofing; strictly separated from BootFI's clean-DNS resolver and gated by
/// `allowDnsTunneling` consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsTunnelConfig {
    /// Authoritative zone domain delegated to the tunnel server (e.g. `t.example.com`).
    pub domain: String,
    /// DoH `https://...` URL (for `Doh`) or `ip:port` / `host:port` address (for `Dot`/`Udp`).
    pub resolver: String,
    #[serde(default)]
    pub transport: DnsTunnelTransport,
    /// 32-byte X25519 public key (64 hex chars) authenticating and encrypting tunnel frames.
    pub server_pubkey_hex: String,
    #[serde(default = "default_dns_tunnel_max_label_bytes")]
    pub max_label_bytes: u8,
    #[serde(default = "default_dns_tunnel_max_qname_bytes")]
    pub max_qname_bytes: u8,
    #[serde(default = "default_dns_tunnel_poll_interval_ms")]
    pub poll_interval_ms: u32,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    /// Optional multi-resolver pool rotated on timeout/loss.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    #[serde(default)]
    pub record_type: DnsTunnelRecordType,
    #[serde(default)]
    pub protocol: DnsTunnelProtocol,
}
