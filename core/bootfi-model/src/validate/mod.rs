mod dns_awg;
mod helpers;
mod nodes_core;
mod nodes_extended;

pub use helpers::is_valid_public_https_url;

use crate::config::{KillSwitchMode, NodeKind, ProfileConfig, ScopeConfig};
use dns_awg::{validate_app_rule, validate_domain_profile, validate_plugins};
use nodes_core::validate_core_node;
use nodes_extended::validate_extended_node;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Structured validation error pointing to the exact failing rule or node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub path: String,
    pub code: ValidationCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationCode {
    UnsupportedSchemaVersion,
    EmptyIdentifier,
    DuplicateNodeId,
    MissingNodeReference,
    NoTunnelForStrictRule,
    EmptyAllowList,
    OwnPackageInAllowList,
    InvalidMtu,
    InvalidAddress,
    InvalidKeyFormat,
    InvalidObfuscation,
    InsecurePlaintextAuth,
    EmptyDnsServers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<ValidationError>,
}

/// Returns a copy of `profile` with `own_package_name` stripped from `AllowList` if present.
pub fn strip_own_package_from_allow_list(
    profile: &ProfileConfig,
    own_package_name: &str,
) -> ProfileConfig {
    let mut cloned = profile.clone();
    if let ScopeConfig::AllowList { packages } = &mut cloned.scope {
        packages.remove(own_package_name);
    }
    cloned
}

/// Sanitizes an imported profile: strips `own_package_name` from `AllowList` and resets
/// `is_encrypted_tunnel = false` on every `NodeKind::Plugin` so imported JSON cannot claim
/// protected-tunnel status before local Ed25519 verification.
pub fn sanitize_imported_profile(profile: &ProfileConfig, own_package_name: &str) -> ProfileConfig {
    let mut cloned = strip_own_package_from_allow_list(profile, own_package_name);
    for node in &mut cloned.nodes {
        if let NodeKind::Plugin(ref mut pl) = node.kind {
            pl.is_encrypted_tunnel = false;
        }
    }
    cloned
}

/// Validates a complete `ProfileConfig` fail-closed before activation or persistence.
/// Unverified `NodeKind::Plugin` nodes with `is_encrypted_tunnel: true` are rejected.
pub fn validate_profile(profile: &ProfileConfig, own_package_name: &str) -> ValidationReport {
    validate_profile_with_plugin_trust(profile, own_package_name, |_| false)
}

/// Validates a complete `ProfileConfig`, consulting `is_trusted_signed_plugin` before allowing
/// `NodeKind::Plugin` nodes to claim `is_encrypted_tunnel` or satisfy `MandatoryTunnel`/`Strict`.
pub fn validate_profile_with_plugin_trust(
    profile: &ProfileConfig,
    own_package_name: &str,
    is_trusted_signed_plugin: impl Fn(&str) -> bool,
) -> ValidationReport {
    let mut errors = Vec::new();

    if profile.schema_version == 0
        || profile.schema_version > crate::config::SUPPORTED_SCHEMA_VERSION
    {
        errors.push(ValidationError {
            path: "schema_version".to_string(),
            code: ValidationCode::UnsupportedSchemaVersion,
            message: format!(
                "Unsupported profile schema_version {} (supported: 1..={})",
                profile.schema_version,
                crate::config::SUPPORTED_SCHEMA_VERSION
            ),
        });
    }

    if profile.profile_id.trim().is_empty() {
        errors.push(ValidationError {
            path: "profile_id".to_string(),
            code: ValidationCode::EmptyIdentifier,
            message: "Profile identifier must not be empty".to_string(),
        });
    }

    if !(1280..=9000).contains(&profile.mtu.tun_mtu) {
        errors.push(ValidationError {
            path: "mtu.tun_mtu".to_string(),
            code: ValidationCode::InvalidMtu,
            message: "TUN MTU must be between 1280 and 9000 bytes".to_string(),
        });
    }
    if !(1280..=profile.mtu.tun_mtu).contains(&profile.mtu.wireguard_mtu) {
        errors.push(ValidationError {
            path: "mtu.wireguard_mtu".to_string(),
            code: ValidationCode::InvalidMtu,
            message: "WireGuard MTU must be between 1280 and tun_mtu".to_string(),
        });
    }

    match &profile.scope {
        ScopeConfig::AllowList { packages } => {
            if packages.is_empty() {
                errors.push(ValidationError {
                    path: "scope.packages".to_string(),
                    code: ValidationCode::EmptyAllowList,
                    message: "Allow-list scope must contain at least one application".to_string(),
                });
            }
            if !own_package_name.is_empty() && packages.contains(own_package_name) {
                errors.push(ValidationError {
                    path: "scope.packages".to_string(),
                    code: ValidationCode::OwnPackageInAllowList,
                    message: "BootFI's own package cannot be included in VPN AllowList".to_string(),
                });
            }
        }
        ScopeConfig::AllApps | ScopeConfig::DenyList { .. } => {}
    }

    let mut seen_nodes = BTreeSet::new();

    let mut has_enabled_protected_tunnel = false;

    for (idx, node) in profile.nodes.iter().enumerate() {
        let prefix = format!("nodes[{idx}]");
        if node.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("{prefix}.id"),
                code: ValidationCode::EmptyIdentifier,
                message: "Node ID must not be empty".to_string(),
            });
            continue;
        }
        if !seen_nodes.insert(node.id.clone()) {
            errors.push(ValidationError {
                path: format!("{prefix}.id"),
                code: ValidationCode::DuplicateNodeId,
                message: format!("Duplicate node ID '{}'", node.id),
            });
        }
        if node.enabled
            && node
                .kind
                .is_protected_tunnel_verified(&is_trusted_signed_plugin)
        {
            has_enabled_protected_tunnel = true;
        }

        match &node.kind {
            NodeKind::Direct
            | NodeKind::LocalCompat(_)
            | NodeKind::WireGuard(_)
            | NodeKind::Socks5(_)
            | NodeKind::HttpProxy(_)
            | NodeKind::HttpsProxy(_)
            | NodeKind::WssRelay(_)
            | NodeKind::Vless(_)
            | NodeKind::Hysteria2(_)
            | NodeKind::Warp(_) => {
                validate_core_node(&node.id, &node.kind, &prefix, profile, &mut errors);
            }
            NodeKind::TrustTunnel(_)
            | NodeKind::AnyTls(_)
            | NodeKind::TurnRelay(_)
            | NodeKind::WebRtcSfu(_)
            | NodeKind::XhttpRelay(_)
            | NodeKind::XdriveRelay(_)
            | NodeKind::WasmTransport(_)
            | NodeKind::Plugin(_)
            | NodeKind::ProxyPool(_)
            | NodeKind::DnsTunnel(_) => {
                validate_extended_node(&node.kind, &prefix, &is_trusted_signed_plugin, &mut errors);
            }
        }
    }

    for (pkg, rule) in &profile.app_rules {
        validate_app_rule(
            &format!("app_rules.{pkg}"),
            rule,
            profile,
            &seen_nodes,
            &is_trusted_signed_plugin,
            &mut errors,
        );
    }

    for (dp_idx, dp) in profile.domain_profiles.iter().enumerate() {
        validate_domain_profile(dp, dp_idx, &seen_nodes, &mut errors);
    }

    for (sd_idx, sd) in profile.smart_dns_catalog.iter().enumerate() {
        dns_awg::validate_smart_dns_provider(sd, sd_idx, &mut errors);
    }

    if profile.kill_switch == KillSwitchMode::Strict && !has_enabled_protected_tunnel {
        errors.push(ValidationError {
            path: "kill_switch".to_string(),
            code: ValidationCode::NoTunnelForStrictRule,
            message: "Strict Kill Switch requires at least one enabled protected tunnel node"
                .to_string(),
        });
    }

    validate_plugins(profile, &mut errors);

    ValidationReport {
        valid: errors.is_empty(),
        errors,
    }
}

#[cfg(test)]
mod tests;
