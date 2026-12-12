use crate::config::{AppRuleKind, KillSwitchMode, NodeKind, ProfileConfig, ScopeConfig};
use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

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
    EmptyIdentifier,
    DuplicateNodeId,
    MissingNodeReference,
    NoTunnelForStrictRule,
    EmptyAllowList,
    OwnPackageInAllowList,
    InvalidMtu,
    InvalidAddress,
    InvalidKeyFormat,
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

/// Validates a complete `ProfileConfig` fail-closed before activation or persistence.
pub fn validate_profile(profile: &ProfileConfig, own_package_name: &str) -> ValidationReport {
    let mut errors = Vec::new();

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
    let mut enabled_nodes = BTreeSet::new();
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
        if node.enabled {
            enabled_nodes.insert(node.id.clone());
            if node.kind.is_protected_tunnel() {
                has_enabled_protected_tunnel = true;
            }
        }

        match &node.kind {
            NodeKind::Direct | NodeKind::LocalCompat(_) => {}
            NodeKind::WireGuard(wg) => {
                if wg.endpoint_host.trim().is_empty() || wg.endpoint_port == 0 {
                    errors.push(ValidationError {
                        path: format!("{prefix}.endpoint"),
                        code: ValidationCode::InvalidAddress,
                        message: "WireGuard endpoint host and port are required".to_string(),
                    });
                }
                if !(1280..=profile.mtu.tun_mtu).contains(&wg.mtu) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.mtu"),
                        code: ValidationCode::InvalidMtu,
                        message: "WireGuard node MTU must be between 1280 and tun_mtu".to_string(),
                    });
                }
                match base64::engine::general_purpose::STANDARD
                    .decode(wg.peer_public_key_b64.trim())
                {
                    Ok(bytes) if bytes.len() == 32 => {}
                    _ => errors.push(ValidationError {
                        path: format!("{prefix}.peer_public_key_b64"),
                        code: ValidationCode::InvalidKeyFormat,
                        message: "WireGuard peer public key must be 32-byte base64".to_string(),
                    }),
                }
                if wg.local_ipv4.is_none() && wg.local_ipv6.is_none() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.local_ip"),
                        code: ValidationCode::InvalidAddress,
                        message: "At least one local WireGuard tunnel IP is required".to_string(),
                    });
                }
                for cidr in &wg.allowed_ips {
                    if cidr.parse::<IpNet>().is_err() {
                        errors.push(ValidationError {
                            path: format!("{prefix}.allowed_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid AllowedIPs CIDR '{cidr}'"),
                        });
                    }
                }
            }
            NodeKind::Socks5(s5) => {
                if s5.host.trim().is_empty() || s5.port == 0 {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "SOCKS5 host and non-zero port are required".to_string(),
                    });
                }
                if (s5.username.is_some() || s5.password_ref.is_some())
                    && !s5.allow_insecure_plaintext_auth
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.allow_insecure_plaintext_auth"),
                        code: ValidationCode::InsecurePlaintextAuth,
                        message: "Password auth on unencrypted SOCKS5 requires explicit opt-in"
                            .to_string(),
                    });
                }
            }
            NodeKind::HttpProxy(hp) => {
                if hp.host.trim().is_empty() || hp.port == 0 {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "HTTP proxy host and non-zero port are required".to_string(),
                    });
                }
                if (hp.username.is_some() || hp.password_ref.is_some())
                    && !hp.allow_insecure_plaintext_auth
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.allow_insecure_plaintext_auth"),
                        code: ValidationCode::InsecurePlaintextAuth,
                        message: "Password auth on unencrypted HTTP proxy requires explicit opt-in"
                            .to_string(),
                    });
                }
            }
            NodeKind::HttpsProxy(hsp) => {
                if hsp.host.trim().is_empty() || hsp.port == 0 {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "HTTPS proxy host and non-zero port are required".to_string(),
                    });
                }
            }
        }
    }

    let mut check_rule = |path: &str, rule: &crate::config::AppRule| {
        for node_id in &rule.allowed_nodes {
            if !seen_nodes.contains(node_id) {
                errors.push(ValidationError {
                    path: format!("{path}.allowed_nodes"),
                    code: ValidationCode::MissingNodeReference,
                    message: format!("Referenced node '{node_id}' does not exist"),
                });
            }
        }
        if matches!(rule.kind, AppRuleKind::MandatoryNode) && rule.allowed_nodes.is_empty() {
            errors.push(ValidationError {
                path: format!("{path}.allowed_nodes"),
                code: ValidationCode::NoTunnelForStrictRule,
                message: "MandatoryNode rule requires at least one allowed node".to_string(),
            });
        }
        if matches!(rule.kind, AppRuleKind::MandatoryTunnel) {
            let has_named_tunnel = rule.allowed_nodes.iter().any(|id| {
                profile
                    .nodes
                    .iter()
                    .any(|n| &n.id == id && n.kind.is_protected_tunnel())
            });
            let has_any_tunnel = profile.nodes.iter().any(|n| n.kind.is_protected_tunnel());
            if !(has_named_tunnel || (rule.allowed_nodes.is_empty() && has_any_tunnel)) {
                errors.push(ValidationError {
                    path: path.to_string(),
                    code: ValidationCode::NoTunnelForStrictRule,
                    message: "MandatoryTunnel rule has no configured protected tunnel node"
                        .to_string(),
                });
            }
        }
    };

    check_rule("default_rule", &profile.default_rule);
    for (pkg, rule) in &profile.app_rules {
        check_rule(&format!("app_rules.{pkg}"), rule);
    }

    if profile.kill_switch == KillSwitchMode::Strict && !has_enabled_protected_tunnel {
        let has_any_external = profile
            .nodes
            .iter()
            .any(|n| n.enabled && n.kind.is_external_node());
        if !has_any_external {
            errors.push(ValidationError {
                path: "kill_switch".to_string(),
                code: ValidationCode::NoTunnelForStrictRule,
                message: "Strict Kill Switch requires at least one enabled external tunnel/proxy"
                    .to_string(),
            });
        }
    }

    match &profile.dns {
        crate::config::DnsConfig::PlainUdp { servers } => {
            if servers.is_empty() {
                errors.push(ValidationError {
                    path: "dns.servers".to_string(),
                    code: ValidationCode::EmptyDnsServers,
                    message: "Plain UDP DNS requires at least one resolver IP".to_string(),
                });
            }
            for s in servers {
                if s.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: "dns.servers".to_string(),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid DNS IP '{s}'"),
                    });
                }
            }
        }
        crate::config::DnsConfig::DoH { url, bootstrap_ips } => {
            if !url.starts_with("https://") {
                errors.push(ValidationError {
                    path: "dns.url".to_string(),
                    code: ValidationCode::InvalidAddress,
                    message: "DoH URL must start with https://".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if ip.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: "dns.bootstrap_ips".to_string(),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid bootstrap IP '{ip}'"),
                    });
                }
            }
        }
        crate::config::DnsConfig::DoT {
            host,
            port,
            bootstrap_ips,
        } => {
            if host.trim().is_empty() || *port == 0 {
                errors.push(ValidationError {
                    path: "dns.host".to_string(),
                    code: ValidationCode::InvalidAddress,
                    message: "DoT host and port must be set".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if ip.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: "dns.bootstrap_ips".to_string(),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid bootstrap IP '{ip}'"),
                    });
                }
            }
        }
        crate::config::DnsConfig::SystemTunnel => {}
    }

    ValidationReport {
        valid: errors.is_empty(),
        errors,
    }
}
