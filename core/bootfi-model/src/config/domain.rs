use super::{default_true, NodeId, TcpDesyncMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
