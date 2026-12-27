use super::{
    default_true, default_xhttp_xmux_max_connections, default_xhttp_xmux_max_requests, NodeId,
    SecretRef, TcpDesyncMode,
};
use serde::{Deserialize, Serialize};

/// to empty/zero so existing AWG 1.0 configs remain 100% backward compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// AmneziaWG (AWG 1.0 / 2.0 / 3.1) UDP obfuscation parameters layered around WireGuard framing.
/// Optional `s3`/`s4`, `h*_max` header ranges, and `i1..=i5` CPS pre-handshake signatures default
pub struct AmneziaWgConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    #[serde(default)]
    pub s3: u16,
    #[serde(default)]
    pub s4: u16,
    pub h1: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h1_max: Option<u32>,
    pub h2: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_max: Option<u32>,
    pub h3: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h3_max: Option<u32>,
    pub h4: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h4_max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
}

/// WireGuard node configuration (keys stored out-of-band via `SecretBundle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub local_ipv4: Option<String>,
    pub local_ipv6: Option<String>,
    pub peer_public_key_b64: String,
    pub private_key_ref: SecretRef,
    pub preshared_key_ref: Option<SecretRef>,
    pub allowed_ips: Vec<String>,
    pub keepalive_secs: Option<u16>,
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscation: Option<AmneziaWgConfig>,
}

/// SOCKS5 proxy node configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Config {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password_ref: Option<SecretRef>,
    pub udp_associate: bool,
    pub remote_dns: bool,
    pub allow_ipv6: bool,
    /// RFC 1929 warns plaintext password auth over unencrypted SOCKS5 exposes credentials.
    #[serde(default)]
    pub allow_insecure_plaintext_auth: bool,
}

/// Plain HTTP CONNECT proxy node configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProxyConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password_ref: Option<SecretRef>,
    pub allow_ipv6: bool,
    #[serde(default)]
    pub allow_insecure_plaintext_auth: bool,
}

/// HTTPS CONNECT proxy node configuration (TLS-authenticated to the proxy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsProxyConfig {
    pub host: String,
    pub port: u16,
    pub sni_override: Option<String>,
    pub username: Option<String>,
    pub password_ref: Option<SecretRef>,
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub allow_classical_curves_fallback: bool,
    /// RFC 9298 over authenticated HTTPS. Never inferred from ordinary CONNECT.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connect_udp: bool,
}

/// WebSocket-over-TLS TCP Relay node (e.g. Google Cloud Run or Cloudflare Workers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WssRelayConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_ref: Option<SecretRef>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default)]
    pub allow_ipv6: bool,
}

/// TLS ClientHello fingerprint preset for pure-Rust TLS 1.3 / REALITY impersonation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsFingerprintPreset {
    #[default]
    Default,
    Firefox,
    #[serde(rename = "okhttp")]
    OkHttp,
    Chrome,
}

/// Underlying carrier transport for `VLESS` nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VlessTransport {
    #[default]
    Tcp,
    Ws,
    Xhttp,
}

/// `XHTTP` (`SplitHTTP`) framing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XhttpMode {
    #[default]
    PacketUp,
    StreamOne,
}

/// Native `VLESS` v0 client node supporting `TCP`/`REALITY`, `WS` (EdgeTunnel/CFnew), and `XHTTP` (HTTP/2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessConfig {
    pub host: String,
    pub port: u16,
    pub uuid_ref: SecretRef,
    #[serde(default)]
    pub transport: VlessTransport,
    #[serde(default)]
    pub xhttp_mode: XhttpMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub fingerprint: TlsFingerprintPreset,
    #[serde(default)]
    pub sni_push_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default = "default_xhttp_xmux_max_connections")]
    pub xmux_max_connections: u8,
    #[serde(default = "default_xhttp_xmux_max_requests")]
    pub xmux_max_requests: u32,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

/// Hysteria2 (HTTP/3 QUIC + optional Salamander BLAKE2b obfuscation + port hopping) node config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Config {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_hopping: Option<String>,
    pub password_ref: SecretRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salamander_password_ref: Option<SecretRef>,
    #[serde(default)]
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_sha256_hex: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub up_mbps: u32,
    #[serde(default)]
    pub down_mbps: u32,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

/// Cloudflare WARP tunnel carrier mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpMode {
    #[default]
    WireGuardAwg,
    #[serde(rename = "masque_h3")]
    MasqueH3,
}

/// Cloudflare WARP / MASQUE (HTTP/3) node config supporting anonymous registration and chaining.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpConfig {
    #[serde(default)]
    pub mode: WarpMode,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ipv4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ipv6: Option<String>,
    #[serde(default = "default_warp_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscation: Option<AmneziaWgConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_node_id: Option<NodeId>,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

fn default_warp_mtu() -> u16 {
    1280
}

impl WarpConfig {
    /// Converts a `WarpMode::WireGuardAwg` node into a `WireGuardConfig` when credentials are present.
    pub fn as_wireguard_config(&self) -> Option<WireGuardConfig> {
        if self.mode != WarpMode::WireGuardAwg {
            return None;
        }
        let private_key_ref = self.private_key_ref.clone()?;
        let peer_public_key_b64 = self.peer_public_key_b64.clone()?;
        if private_key_ref.trim().is_empty() || peer_public_key_b64.trim().is_empty() {
            return None;
        }
        Some(WireGuardConfig {
            endpoint_host: self.endpoint_host.clone(),
            endpoint_port: self.endpoint_port,
            local_ipv4: self.local_ipv4.clone(),
            local_ipv6: self.local_ipv6.clone(),
            peer_public_key_b64,
            private_key_ref,
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            keepalive_secs: Some(25),
            mtu: self.mtu,
            obfuscation: self.obfuscation.clone(),
        })
    }
}

/// AdGuard TrustTunnel protocol selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTunnelProtocol {
    #[default]
    Auto,
    #[serde(rename = "http3")]
    Http3,
    #[serde(rename = "http2")]
    Http2,
}

/// TrustTunnel (HTTP/3 & HTTP/2 `CONNECT` + UDP-over-HTTP) node config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustTunnelConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub sni: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<SecretRef>,
    #[serde(default)]
    pub protocol: TrustTunnelProtocol,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

/// AnyTLS v2 session-multiplexed TLS proxy node config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub sni: String,
    pub password_ref: SecretRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_scheme: Option<String>,
    #[serde(default = "default_anytls_check_secs")]
    pub idle_session_check_interval_secs: u32,
    #[serde(default = "default_anytls_timeout_secs")]
    pub idle_session_timeout_secs: u32,
    #[serde(default = "default_anytls_min_idle")]
    pub min_idle_session: u8,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

fn default_anytls_check_secs() -> u32 {
    30
}

fn default_anytls_timeout_secs() -> u32 {
    30
}

fn default_anytls_min_idle() -> u8 {
    1
}
