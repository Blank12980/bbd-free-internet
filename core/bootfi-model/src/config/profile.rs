use super::{
    DnsConfig, DomainProfileConfig, NodeConfig, NodeId, PluginAttachmentConfig, RulePrecedenceMode,
    SmartDnsProvider,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Versioned BootFI configuration profile.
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<PluginAttachmentConfig>,
    #[serde(default)]
    pub power_settings: PowerSettings,
}

/// Global power-saving mode trading keepalive/probe cadence against battery usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerSaveMode {
    Performance,
    #[default]
    Balanced,
    Eco,
}

/// Per-application background activity policy inside BootFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppPowerPolicy {
    #[default]
    Balanced,
    Eco,
    AlwaysActive,
}

/// User-configurable battery optimization and idle sleep controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerSettings {
    #[serde(default)]
    pub mode: PowerSaveMode,
    #[serde(default = "default_true")]
    pub pause_probes_on_screen_off: bool,
    #[serde(default = "default_true")]
    pub adaptive_sleep_enabled: bool,
    #[serde(default)]
    pub exclude_eco_apps_from_vpn: bool,
    #[serde(default = "default_true")]
    pub exclude_banking_apps: bool,
    #[serde(default)]
    pub auto_pause_on_bank_apps: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub custom_bank_packages: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app_policies: BTreeMap<String, AppPowerPolicy>,
}

const fn default_true() -> bool {
    true
}

impl Default for PowerSettings {
    fn default() -> Self {
        Self {
            mode: PowerSaveMode::Balanced,
            pause_probes_on_screen_off: true,
            adaptive_sleep_enabled: true,
            exclude_eco_apps_from_vpn: false,
            exclude_banking_apps: true,
            auto_pause_on_bank_apps: false,
            custom_bank_packages: BTreeSet::new(),
            app_policies: BTreeMap::new(),
        }
    }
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
            plugins: Vec::new(),
            power_settings: PowerSettings::default(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_settings_legacy_json_deserializes_with_banking_defaults() {
        let legacy = r#"{"mode":"balanced","pause_probes_on_screen_off":true,"adaptive_sleep_enabled":true,"exclude_eco_apps_from_vpn":false}"#;
        let parsed: PowerSettings = match serde_json::from_str(legacy) {
            Ok(p) => p,
            Err(e) => panic!("legacy PowerSettings parse failed: {e}"),
        };
        assert!(parsed.exclude_banking_apps);
        assert!(!parsed.auto_pause_on_bank_apps);
        assert!(parsed.custom_bank_packages.is_empty());
    }
}
