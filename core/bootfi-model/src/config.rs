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

/// Precedence between manual per-application rules and stacked domain profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePrecedenceMode {
    #[default]
    AppRulesFirst,
    DomainProfilesFirst,
}

/// Strategy method applied or resolved for a domain service rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStrategyMethod {
    #[default]
    Direct,
    DpiDesync,
    SmartDns,
    SmartDnsWithDesync,
    UserProxy,
    WssRelay,
    TelegramWs,
}

/// Root-cause classification of why direct access to a domain/service failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockRootCause {
    #[default]
    None,
    DnsPoisoned,
    PathDpiTls,
    #[serde(rename = "path_dpi_16k_throttle", alias = "path_dpi16k_throttle")]
    PathDpi16kThrottle,
    PathIpBlocked,
    PathCertMitm,
    ServiceGeoBlocked,
    ServiceWafChallenge,
    BothPathAndService,
    ServiceOutage,
    ServiceRateLimited,
    ServiceAccessDenied,
    Inconclusive,
    NetworkOffline,
}

/// Encrypted transport protocol used by a Smart DNS provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartDnsProtocol {
    #[default]
    Doh,
    Dot,
}

fn default_smart_dns_port() -> u16 {
    443
}

fn default_smart_dns_path() -> String {
    "/dns-query".to_string()
}

/// Smart DNS resolver entry used selectively for geo-blocked / AI / social domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartDnsProvider {
    pub id: String,
    pub label: String,
    pub host: String,
    #[serde(default = "default_smart_dns_port")]
    pub port: u16,
    #[serde(default = "default_smart_dns_path")]
    pub path: String,
    #[serde(default)]
    pub protocol: SmartDnsProtocol,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub prefer_ipv4: bool,
    #[serde(default)]
    pub is_custom: bool,
}

/// Built-in catalog of 18 Smart DNS candidates for AI & social unblocking.
pub fn default_smart_dns_catalog() -> Vec<SmartDnsProvider> {
    let entries: &[(&str, &str, SmartDnsProtocol, u16, &str)] = &[
        (
            "dns_ai_ru",
            "dns.dns-ai.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "dagami_ru",
            "dns.dagami.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "magicdns_ru",
            "dns.magicdns.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "zapret_moe",
            "dns.zapret.moe",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "bezmezhau_com",
            "dns.bezmezhau.com",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "eu_geohide_ru",
            "eu.geohide.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "dns_geohide_ru",
            "dns.geohide.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "malw_link",
            "dns.malw.link",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "cf_gw_5u35",
            "5u35p8m9i7.cloudflare-gateway.com",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "astracat_ru",
            "dns.astracat.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "dot_astracat_ru",
            "dot.dns.astracat.ru",
            SmartDnsProtocol::Dot,
            853,
            "",
        ),
        (
            "astracat_network",
            "dns.astracat.network",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "mafioznik_xyz",
            "dns.mafioznik.xyz",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "dns2_mafioznik_xyz",
            "dns2.mafioznik.xyz",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "webshiftvpn_ru",
            "d.webshiftvpn.ru",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "wlrus_cfd",
            "dns.wlrus.cfd",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "free_shecan_ir",
            "free.shecan.ir",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
        (
            "pro_shecan_ir",
            "pro.shecan.ir",
            SmartDnsProtocol::Doh,
            443,
            "/dns-query",
        ),
    ];
    entries
        .iter()
        .map(|(id, host, protocol, port, path)| SmartDnsProvider {
            id: (*id).to_string(),
            label: (*host).to_string(),
            host: (*host).to_string(),
            port: *port,
            path: (*path).to_string(),
            protocol: *protocol,
            bootstrap_ips: Vec::new(),
            enabled: true,
            prefer_ipv4: true,
            is_custom: false,
        })
        .collect()
}

fn default_probe_port() -> u16 {
    443
}

fn default_probe_path() -> String {
    "/".to_string()
}

/// Probe specification used to check reachability and detect geo/WAF/DPI root causes on L7.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainProbeSpec {
    pub host: String,
    #[serde(default = "default_probe_port")]
    pub port: u16,
    #[serde(default = "default_probe_path")]
    pub http_path: String,
    #[serde(default)]
    pub ok_http_statuses: Vec<u16>,
    #[serde(default)]
    pub geo_block_markers: Vec<String>,
    #[serde(default)]
    pub check_geo_block: bool,
    #[serde(default)]
    pub check_body_20kb: bool,
    #[serde(default)]
    pub check_quic: bool,
    #[serde(default)]
    pub check_ws_upgrade: bool,
    #[serde(default = "default_true")]
    pub is_tls: bool,
}

impl Default for DomainProbeSpec {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 443,
            http_path: "/".to_string(),
            ok_http_statuses: Vec::new(),
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
            check_quic: false,
            check_ws_upgrade: false,
            is_tls: true,
        }
    }
}

/// Transport action selected or configured for a domain rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DomainRouteAction {
    #[default]
    Auto,
    Direct,
    DpiDesync {
        #[serde(default)]
        mode: TcpDesyncMode,
    },
    SmartDns {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_id: Option<String>,
        #[serde(default)]
        desync_mode: Option<TcpDesyncMode>,
    },
    Node {
        node_id: NodeId,
    },
    Block,
}

/// DNS selection policy for a matched domain rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DomainDnsPolicy {
    #[default]
    Auto,
    CleanDoh,
    SmartDns {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_id: Option<String>,
    },
    CustomDoh {
        url: String,
        #[serde(default)]
        bootstrap_ips: Vec<String>,
    },
    CustomDot {
        host: String,
        #[serde(default = "default_dot_port")]
        port: u16,
        #[serde(default)]
        bootstrap_ips: Vec<String>,
    },
    SystemTunnel,
}

fn default_dot_port() -> u16 {
    853
}

/// Independent censorship / access-restriction layers detected per service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockLayer {
    /// Layer 1: carrier mobile whitelist / foreign-IP default-deny restriction.
    Whitelist,
    /// Layer 2: ISP / TSPU DPI interference (DNS poisoning, SNI/TLS block, 16 KB stall, IP block, MITM).
    Tspu,
    /// Layer 3: target-side geo/country block or WAF challenge.
    TargetSite,
}

/// Multi-layer lock diagnosis describing which of the 3 restriction layers were detected
/// and which composed mechanism unlocked each layer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LockLayerState {
    #[serde(default)]
    pub whitelist_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whitelist_bypass: Option<String>,
    #[serde(default)]
    pub tspu_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tspu_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tspu_bypass: Option<String>,
    #[serde(default)]
    pub target_site_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_site_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_site_bypass: Option<String>,
    #[serde(default)]
    pub unlocked: bool,
}

impl LockLayerState {
    /// Returns the ordered list of detected active restriction layers.
    pub fn active_layers(&self) -> Vec<LockLayer> {
        let mut out = Vec::with_capacity(3);
        if self.whitelist_blocked {
            out.push(LockLayer::Whitelist);
        }
        if self.tspu_blocked {
            out.push(LockLayer::Tspu);
        }
        if self.target_site_blocked {
            out.push(LockLayer::TargetSite);
        }
        out
    }

    /// Returns `true` if all three restriction layers were observed simultaneously.
    pub fn all_three_layers(&self) -> bool {
        self.whitelist_blocked && self.tspu_blocked && self.target_site_blocked
    }

    /// Returns `true` if two or more restriction layers were observed simultaneously.
    pub fn is_multi_layer(&self) -> bool {
        self.active_layers().len() >= 2
    }
}

/// Calibrated runtime strategy + DNS binding resolved for a specific domain service rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResolvedDomainStrategy {
    pub method: DomainStrategyMethod,
    #[serde(default)]
    pub root_cause: BlockRootCause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desync_mode: Option<TcpDesyncMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mss: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_dns_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_smart_dns_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_layers: Vec<LockLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_desync_mode: Option<TcpDesyncMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_ip_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_port_override: Option<u16>,
}

/// Single domain/service rule inside a `DomainProfileConfig`, ordered by priority (`0` = highest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainServiceRule {
    pub id: String,
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub action: DomainRouteAction,
    #[serde(default)]
    pub dns_policy: DomainDnsPolicy,
    #[serde(default)]
    pub block_quic_443: bool,
    #[serde(default)]
    pub udp_voice_compat: bool,
    #[serde(default)]
    pub telegram_ws_bridge: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<DomainProbeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_binding: Option<ResolvedDomainStrategy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved_by_host: BTreeMap<String, ResolvedDomainStrategy>,
}

/// Ordered domain-based profile (e.g. Base Pack, Social, AI Services, or user-created).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainProfileConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub strategy_chain: Vec<DomainStrategyMethod>,
    #[serde(default)]
    pub rules: Vec<DomainServiceRule>,
}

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
    #[serde(default)]
    pub rule_precedence: RulePrecedenceMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_profiles: Vec<DomainProfileConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub smart_dns_catalog: Vec<SmartDnsProvider>,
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
                dns_override: None,
            },
            app_rules: BTreeMap::new(),
            nodes: vec![NodeConfig::direct_default()],
            dns: DnsConfig::SystemTunnel,
            lan_policy: LanPolicy::Block,
            captive_portal_policy: CaptivePortalPolicy::BlockUntilUserAction,
            mtu: MtuConfig::default(),
            auto_routing: true,
            allow_ipv6: true,
            rule_precedence: RulePrecedenceMode::AppRulesFirst,
            domain_profiles: Vec::new(),
            smart_dns_catalog: Vec::new(),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_override: Option<DnsConfig>,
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
    WssRelay(WssRelayConfig),
    XhttpRelay(XhttpRelayConfig),
    XdriveRelay(XdriveRelayConfig),
    WasmTransport(WasmTransportConfig),
    ProxyPool(ProxyPoolConfig),
    DnsTunnel(DnsTunnelConfig),
    Vless(VlessConfig),
    #[serde(rename = "hysteria2")]
    Hysteria2(Hysteria2Config),
    Warp(WarpConfig),
    TrustTunnel(TrustTunnelConfig),
    AnyTls(AnyTlsConfig),
    TurnRelay(TurnRelayConfig),
    WebRtcSfu(WebRtcSfuConfig),
}

impl NodeKind {
    /// Returns true if this path provides an encrypted tunnel to an external trusted node.
    pub fn is_protected_tunnel(&self) -> bool {
        match self {
            Self::WireGuard(_) | Self::AnyTls(_) | Self::TrustTunnel(_) => true,
            Self::Hysteria2(h) => {
                !h.insecure
                    || h.pin_sha256_hex
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty())
            }
            Self::Warp(w) => w.mode == WarpMode::WireGuardAwg,
            Self::Vless(v) => {
                v.tls
                    || v.reality_public_key_b64
                        .as_deref()
                        .is_some_and(|k| !k.trim().is_empty())
            }
            Self::TurnRelay(t) => matches!(t.transport, TurnTransport::Tls),
            Self::WebRtcSfu(s) => s
                .peer_pubkey_hex
                .as_deref()
                .map(str::trim)
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
            _ => false,
        }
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
    #[serde(rename = "raw_multisplit", alias = "raw_multi_split")]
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
    #[serde(rename = "early_two")]
    EarlyTwo,
    #[serde(rename = "early_four")]
    EarlyFour,
    #[serde(rename = "early_name")]
    EarlyName,
    #[serde(rename = "early_two_paced")]
    EarlyTwoPaced,
    #[serde(rename = "early_four_paced")]
    EarlyFourPaced,
    #[serde(rename = "early_name_paced")]
    EarlyNamePaced,
    #[serde(rename = "early_two_hold")]
    EarlyTwoHold,
    #[serde(rename = "early_name_hold")]
    EarlyNameHold,
    #[serde(rename = "tlsrec_micro_16")]
    TlsRecMicro16,
    #[serde(rename = "tlsrec_micro_sni_oob")]
    TlsRecMicroSniOob,
    #[serde(rename = "disorder_sni_hold")]
    DisorderSniHold,
    #[serde(rename = "fake_ttl_early_name")]
    FakeTtlEarlyName,
    #[serde(rename = "early_two_oob")]
    EarlyTwoOob,
    #[serde(rename = "tlsrec_micro_8")]
    TlsRecMicro8,
    #[serde(rename = "tlsrec_rand_micro")]
    TlsRecRandMicro,
    #[serde(rename = "tlsrec_sni_split_hold")]
    TlsRecSniSplitHold,
    #[serde(rename = "fake_ttl_micro_sni")]
    FakeTtlMicroSni,
    #[serde(rename = "stms_tiny_split")]
    StmsTinySplit,
    #[serde(rename = "disorder_early_two_oob")]
    DisorderEarlyTwoOob,
    #[serde(rename = "http_host_micro_split")]
    HttpHostMicroSplit,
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
    /// Session-only preference. Can reorder but never add DNS answers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preferred_addresses: BTreeMap<String, Vec<std::net::IpAddr>>,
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
            preferred_addresses: BTreeMap::new(),
            telegram_dc_ips: BTreeMap::new(),
            telegram_ws_relay_url: None,
            telegram_cf_proxy_enabled: true,
            telegram_cf_proxy_ws80: true,
            telegram_cf_proxy_domains: Vec::new(),
        }
    }
}

/// AmneziaWG (AWG 1.0 / 2.0 / 3.1) UDP obfuscation parameters layered around WireGuard framing.
/// Optional `s3`/`s4`, `h*_max` header ranges, and `i1..=i5` CPS pre-handshake signatures default
/// to empty/zero so existing AWG 1.0 configs remain 100% backward compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

pub const DEFAULT_XHTTP_MAX_PACKET_UP_BYTES: u32 = 12_288;
pub const DEFAULT_XHTTP_XMUX_MAX_CONNECTIONS: u8 = 2;
pub const DEFAULT_XHTTP_XMUX_MAX_REQUESTS: u32 = 600;

fn default_xhttp_max_packet_up_bytes() -> u32 {
    DEFAULT_XHTTP_MAX_PACKET_UP_BYTES
}

fn default_xhttp_xmux_max_connections() -> u8 {
    DEFAULT_XHTTP_XMUX_MAX_CONNECTIONS
}

fn default_xhttp_xmux_max_requests() -> u32 {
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
