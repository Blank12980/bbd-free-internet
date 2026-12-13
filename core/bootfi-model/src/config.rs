use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Current portable profile schema version supported by this build.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Unique identifier for a configured outbound node/path.
pub type NodeId = String;

/// Reference key into `SecretBundle`, keeping secrets out of exported profile JSON.
pub type SecretRef = String;

/// Versioned BootFI configuration profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub schema_version: u32,
    pub profile_id: String,
    pub name: String,
    pub revision: u64,
    pub kill_switch: KillSwitchMode,
    pub scope: ScopeConfig,
    pub default_rule: AppRule,
    pub app_rules: BTreeMap<String, AppRule>,
    pub nodes: Vec<NodeConfig>,
    pub dns: DnsConfig,
    pub lan_policy: LanPolicy,
    pub captive_portal_policy: CaptivePortalPolicy,
    pub mtu: MtuConfig,
    pub auto_routing: bool,
    pub allow_ipv6: bool,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            profile_id: "default".to_string(),
            name: "Default".to_string(),
            revision: 1,
            kill_switch: KillSwitchMode::Selective,
            scope: ScopeConfig::AllApps,
            default_rule: AppRule {
                kind: AppRuleKind::Auto,
                quality: QualityProfile::Default,
                allow_direct: true,
                allowed_nodes: Vec::new(),
            },
            app_rules: BTreeMap::new(),
            nodes: vec![NodeConfig::direct_default()],
            dns: DnsConfig::SystemTunnel,
            lan_policy: LanPolicy::Block,
            captive_portal_policy: CaptivePortalPolicy::BlockUntilUserAction,
            mtu: MtuConfig::default(),
            auto_routing: true,
            allow_ipv6: true,
        }
    }
}

/// Kill Switch enforcement mode inside BootFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchMode {
    /// Automatic selection with direct path allowed when policy permits.
    AutoDirectAllowed,
    /// Selected apps/rules strictly require designated tunnels; others follow rules.
    Selective,
    /// Strict mode: covered traffic requires configured protected tunnels; no path = block.
    Strict,
}

/// Which installed applications are captured by the Android VPN TUN interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ScopeConfig {
    AllApps,
    AllowList { packages: BTreeSet<String> },
    DenyList { packages: BTreeSet<String> },
}

/// Per-application or default traffic policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    pub kind: AppRuleKind,
    pub quality: QualityProfile,
    pub allow_direct: bool,
    pub allowed_nodes: Vec<NodeId>,
}

/// Enforcement behavior for an application or rule group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRuleKind {
    Auto,
    DirectOnly,
    MandatoryNode,
    MandatoryTunnel,
    Blocked,
}

/// Quality optimization objective for selecting among equally permitted paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityProfile {
    #[default]
    Default,
    Voice,
    Video,
    Files,
    Saver,
}

/// Configuration for a single outbound path or node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: NodeId,
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    pub kind: NodeKind,
}

impl NodeConfig {
    /// Creates the built-in direct outbound path.
    pub fn direct_default() -> Self {
        Self {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            enabled: true,
            priority: 100,
            kind: NodeKind::Direct,
        }
    }
}

/// Concrete transport kind of an outbound node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeKind {
    Direct,
    LocalCompat(LocalCompatProfile),
    WireGuard(WireGuardConfig),
    Socks5(Socks5Config),
    HttpProxy(HttpProxyConfig),
    HttpsProxy(HttpsProxyConfig),
}

impl NodeKind {
    /// Returns true if this path provides an encrypted tunnel to an external trusted node.
    pub fn is_protected_tunnel(&self) -> bool {
        matches!(self, Self::WireGuard(_))
    }

    /// Returns true if this path relays traffic through a configured external node (proxy or tunnel).
    pub fn is_external_node(&self) -> bool {
        !matches!(self, Self::Direct | Self::LocalCompat(_))
    }
}

/// Preferred non-root TCP desynchronization strategy for `LocalCompat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpDesyncMode {
    #[default]
    Auto,
    RawSplit,
    RawMultiSplit,
    MssSplit,
    Disorder,
    Split,
    Oob,
    DisOob,
    #[serde(rename = "hybrid_tlsrec_oob")]
    HybridTlsRecOob,
    #[serde(rename = "hybrid_mss_oob")]
    HybridMssOob,
    #[serde(rename = "hybrid_disorder_tlsrec")]
    HybridDisorderTlsRec,
    #[serde(rename = "oob_multisplit")]
    OobMultiSplit,
    #[serde(rename = "ttl2_disorder_mss")]
    Ttl2DisorderMss,
    #[serde(rename = "ttl3_disorder_oob")]
    Ttl3DisorderOob,
    #[serde(rename = "tlsrec_ver_fuzz")]
    TlsRecVerFuzz,
    #[serde(rename = "sni_micro_ladder")]
    SniMicroLadder,
    #[serde(rename = "hybrid_winclamp_oob")]
    HybridWinClampOob,
    #[serde(rename = "split1_oob_sni")]
    Split1OobSni,
    #[serde(rename = "oob_pos1")]
    OobPos1,
    #[serde(rename = "fake_ttl_tlsrec")]
    FakeTtlTlsRec,
    #[serde(rename = "fake_ttl_oob")]
    FakeTtlOob,
    #[serde(rename = "split1_disorder_sni")]
    Split1DisorderSni,
    #[serde(rename = "disorder1_tlsrec_sni")]
    Disorder1TlsRecSni,
    #[serde(rename = "host_fake_split")]
    HostFakeSplit,
    #[serde(rename = "fake_ttl3_tlsrec_oob")]
    FakeTtl3TlsRecOob,
    #[serde(rename = "multi_disorder_sni")]
    MultiDisorderSni,
    #[serde(rename = "winclamp_mss_disorder")]
    WinClampMssDisorder,
}

fn default_fake_ttl() -> u8 {
    6
}

fn default_true() -> bool {
    true
}

pub(crate) mod dc_ip_map_serde {
    use serde::de::Error as DeError;
    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(map: &BTreeMap<u8, String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut ser_map = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser_map.serialize_entry(&k.to_string(), v)?;
        }
        ser_map.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<u8, String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let dc = k
                .parse::<u8>()
                .map_err(|_| D::Error::custom(format!("invalid Telegram DC key: {k}")))?;
            out.insert(dc, v);
        }
        Ok(out)
    }
}

/// Non-root userspace local compatibility parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCompatProfile {
    pub tcp_split_pos: Option<usize>,
    pub tls_record_split: bool,
    pub udp_decoy_count: u8,
    pub quic_upgrade_v2: bool,
    pub udplen_padding: u16,
    pub prefer_ipv4: bool,
    #[serde(default)]
    pub split_delay_ms: u16,
    #[serde(default)]
    pub block_quic_443: bool,
    #[serde(default)]
    pub udp_voice_compat: bool,
    #[serde(default)]
    pub http_host_mix: bool,
    #[serde(default)]
    pub desync_mode: TcpDesyncMode,
    #[serde(default = "default_fake_ttl")]
    pub fake_ttl: u8,
    #[serde(default)]
    pub telegram_ws_bridge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mss: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sni_strategy_map: BTreeMap<String, TcpDesyncMode>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "dc_ip_map_serde"
    )]
    pub telegram_dc_ips: BTreeMap<u8, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_ws_relay_url: Option<String>,
    #[serde(default = "default_true")]
    pub telegram_cf_proxy_enabled: bool,
    #[serde(default = "default_true")]
    pub telegram_cf_proxy_ws80: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telegram_cf_proxy_domains: Vec<String>,
}

impl Default for LocalCompatProfile {
    fn default() -> Self {
        Self {
            tcp_split_pos: Some(2),
            tls_record_split: true,
            udp_decoy_count: 1,
            quic_upgrade_v2: false,
            udplen_padding: 0,
            prefer_ipv4: false,
            split_delay_ms: 0,
            block_quic_443: false,
            udp_voice_compat: false,
            http_host_mix: false,
            desync_mode: TcpDesyncMode::Auto,
            fake_ttl: 6,
            telegram_ws_bridge: false,
            tcp_mss: None,
            sni_strategy_map: BTreeMap::new(),
            telegram_dc_ips: BTreeMap::new(),
            telegram_ws_relay_url: None,
            telegram_cf_proxy_enabled: true,
            telegram_cf_proxy_ws80: true,
            telegram_cf_proxy_domains: Vec::new(),
        }
    }
}

/// AmneziaWG (AWG 1.0) UDP obfuscation parameters layered around WireGuard framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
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
    #[serde(default)]
    pub allow_classical_curves_fallback: bool,
}

/// Backup DoH / fallback policy for encrypted DNS (`B06`, `D5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsFallbackMode {
    /// Strict privacy: query ONLY the chosen primary resolver.
    Strict,
    /// Balanced (default): primary resolver first, then configured encrypted `backup_doh` list.
    #[default]
    Balanced,
    /// Max availability: primary -> encrypted `backup_doh` -> `allow_plain_udp_fallback` if explicitly opted in.
    MaxAvailability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBackupEndpoint {
    pub url: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
}

/// Built-in encrypted backup DoH resolvers used when `fallback_mode != Strict` (Quad9, Cloudflare, Google).
pub fn default_backup_doh_endpoints() -> Vec<DnsBackupEndpoint> {
    vec![
        DnsBackupEndpoint {
            url: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".to_string(), "149.112.112.112".to_string()],
        },
        DnsBackupEndpoint {
            url: "https://one.one.one.one/dns-query".to_string(),
            bootstrap_ips: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
        },
        DnsBackupEndpoint {
            url: "https://dns.google/dns-query".to_string(),
            bootstrap_ips: vec!["8.8.8.8".to_string(), "8.8.4.4".to_string()],
        },
    ]
}

/// DNS routing mode for protected and local traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsConfig {
    SystemTunnel,
    #[serde(rename = "doh")]
    DoH {
        url: String,
        bootstrap_ips: Vec<String>,
        #[serde(default)]
        fallback_mode: DnsFallbackMode,
        #[serde(default = "default_backup_doh_endpoints")]
        backup_doh: Vec<DnsBackupEndpoint>,
        #[serde(default)]
        allow_plain_udp_fallback: bool,
    },
    #[serde(rename = "dot")]
    DoT {
        host: String,
        port: u16,
        bootstrap_ips: Vec<String>,
        #[serde(default)]
        fallback_mode: DnsFallbackMode,
        #[serde(default = "default_backup_doh_endpoints")]
        backup_doh: Vec<DnsBackupEndpoint>,
        #[serde(default)]
        allow_plain_udp_fallback: bool,
    },
    PlainUdp {
        servers: Vec<String>,
    },
}

impl DnsConfig {
    /// Stable hash of the DNS provider and fallback settings used to partition caches cleanly.
    pub fn config_fingerprint(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        };
        match self {
            DnsConfig::SystemTunnel => mix(b"system_tunnel"),
            DnsConfig::DoH {
                url,
                bootstrap_ips,
                fallback_mode,
                backup_doh,
                allow_plain_udp_fallback,
            } => {
                mix(b"doh");
                mix(url.as_bytes());
                for ip in bootstrap_ips {
                    mix(ip.as_bytes());
                }
                mix(match fallback_mode {
                    DnsFallbackMode::Strict => b"strict",
                    DnsFallbackMode::Balanced => b"balanced",
                    DnsFallbackMode::MaxAvailability => b"max",
                });
                mix(if *allow_plain_udp_fallback {
                    b"udp1"
                } else {
                    b"udp0"
                });
                for b in backup_doh {
                    mix(b.url.as_bytes());
                    for bip in &b.bootstrap_ips {
                        mix(bip.as_bytes());
                    }
                }
            }
            DnsConfig::DoT {
                host,
                port,
                bootstrap_ips,
                fallback_mode,
                backup_doh,
                allow_plain_udp_fallback,
            } => {
                mix(b"dot");
                mix(host.as_bytes());
                mix(&port.to_le_bytes());
                for ip in bootstrap_ips {
                    mix(ip.as_bytes());
                }
                mix(match fallback_mode {
                    DnsFallbackMode::Strict => b"strict",
                    DnsFallbackMode::Balanced => b"balanced",
                    DnsFallbackMode::MaxAvailability => b"max",
                });
                mix(if *allow_plain_udp_fallback {
                    b"udp1"
                } else {
                    b"udp0"
                });
                for b in backup_doh {
                    mix(b.url.as_bytes());
                    for bip in &b.bootstrap_ips {
                        mix(bip.as_bytes());
                    }
                }
            }
            DnsConfig::PlainUdp { servers } => {
                mix(b"plain_udp");
                for s in servers {
                    mix(s.as_bytes());
                }
            }
        }
        h
    }
}

/// Policy for RFC1918/link-local/ULA private subnet traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanPolicy {
    #[default]
    Block,
    AllowPrivateSubnets,
}

/// Policy when the active Wi-Fi network signals a captive portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CaptivePortalPolicy {
    #[default]
    BlockUntilUserAction,
    TemporaryBypass {
        expires_at_ms: u64,
    },
}

/// Explicit MTU configuration aligning Android TUN and WireGuard encapsulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuConfig {
    pub tun_mtu: u16,
    pub wireguard_mtu: u16,
}

impl Default for MtuConfig {
    fn default() -> Self {
        Self {
            tun_mtu: 1420,
            wireguard_mtu: 1280,
        }
    }
}

/// Sensitive secret string zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Out-of-band secrets store transferred separately from profile configs.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SecretBundle {
    pub secrets: BTreeMap<SecretRef, SecretValue>,
}

impl SecretBundle {
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.secrets.insert(key.into(), SecretValue::new(value));
    }

    pub fn get(&self, key: &str) -> Option<&SecretValue> {
        self.secrets.get(key)
    }

    /// Returns secret reference keys that were added, removed, or whose value changed.
    pub fn diff_keys(&self, other: &Self) -> std::collections::HashSet<String> {
        let mut changed = std::collections::HashSet::new();
        for (k, v) in &self.secrets {
            if other.secrets.get(k).map(SecretValue::expose) != Some(v.expose()) {
                changed.insert(k.clone());
            }
        }
        for k in other.secrets.keys() {
            if !self.secrets.contains_key(k) {
                changed.insert(k.clone());
            }
        }
        changed
    }
}

impl fmt::Debug for SecretBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBundle")
            .field("count", &self.secrets.len())
            .finish()
    }
}
