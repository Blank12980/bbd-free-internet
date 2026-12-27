use super::helpers::{
    has_control_chars, has_header_unsafe_chars, has_overlapping_u32_ranges,
    is_non_canonical_ipv4_or_private_literal, is_public_authority_host, is_valid_awg_cps_expr,
    is_valid_https_url, is_valid_public_bootstrap_ip,
};
use super::{ValidationCode, ValidationError};
use crate::config::{
    AppRule, AppRuleKind, DnsConfig, DomainDnsPolicy, DomainProfileConfig, DomainRouteAction,
    ProfileConfig, SmartDnsProvider,
};
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::IpAddr;

pub(super) fn validate_app_rule(
    path: &str,
    rule: &AppRule,
    profile: &ProfileConfig,
    seen_nodes: &BTreeSet<String>,
    is_trusted_signed_plugin: &impl Fn(&str) -> bool,
    errors: &mut Vec<ValidationError>,
) {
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
            profile.nodes.iter().any(|n| {
                n.enabled
                    && &n.id == id
                    && n.kind
                        .is_protected_tunnel_verified(is_trusted_signed_plugin)
            })
        });
        let has_any_tunnel = profile.nodes.iter().any(|n| {
            n.enabled
                && n.kind
                    .is_protected_tunnel_verified(is_trusted_signed_plugin)
        });
        if !(has_named_tunnel || (rule.allowed_nodes.is_empty() && has_any_tunnel)) {
            errors.push(ValidationError {
                path: path.to_string(),
                code: ValidationCode::NoTunnelForStrictRule,
                message: "MandatoryTunnel rule has no enabled protected tunnel node".to_string(),
            });
        }
    }
    if let Some(ref dns_override) = rule.dns_override {
        validate_dns_config(dns_override, &format!("{path}.dns_override"), errors);
    }
}

pub(super) fn validate_domain_profile(
    dp: &DomainProfileConfig,
    dp_idx: usize,
    seen_nodes: &BTreeSet<String>,
    errors: &mut Vec<ValidationError>,
) {
    let dp_prefix = format!("domain_profiles[{dp_idx}]");
    if dp.id.trim().is_empty() {
        errors.push(ValidationError {
            path: format!("{dp_prefix}.id"),
            code: ValidationCode::EmptyIdentifier,
            message: "Domain profile ID must not be empty".to_string(),
        });
    }
    for (r_idx, rule) in dp.rules.iter().enumerate() {
        let r_prefix = format!("{dp_prefix}.rules[{r_idx}]");
        if rule.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("{r_prefix}.id"),
                code: ValidationCode::EmptyIdentifier,
                message: "Domain rule ID must not be empty".to_string(),
            });
        }
        for cidr in &rule.cidrs {
            if cidr.parse::<IpNet>().is_err() {
                errors.push(ValidationError {
                    path: format!("{r_prefix}.cidrs"),
                    code: ValidationCode::InvalidAddress,
                    message: format!("Invalid domain rule CIDR '{cidr}'"),
                });
            }
        }
        for (p_idx, probe) in rule.probes.iter().enumerate() {
            if has_header_unsafe_chars(&probe.host) {
                errors.push(ValidationError {
                    path: format!("{r_prefix}.probes[{p_idx}].host"),
                    code: ValidationCode::InvalidAddress,
                    message: "Probe host must not contain whitespace or control characters"
                        .to_string(),
                });
            }
            if has_control_chars(&probe.http_path) {
                errors.push(ValidationError {
                    path: format!("{r_prefix}.probes[{p_idx}].http_path"),
                    code: ValidationCode::InvalidAddress,
                    message: "Probe http_path must not contain control characters".to_string(),
                });
            }
        }
        if let DomainRouteAction::Node { node_id } = &rule.action {
            if !seen_nodes.contains(node_id) {
                errors.push(ValidationError {
                    path: format!("{r_prefix}.action.node_id"),
                    code: ValidationCode::MissingNodeReference,
                    message: format!("Referenced node '{node_id}' does not exist"),
                });
            }
        }
        match &rule.dns_policy {
            DomainDnsPolicy::CustomDoh { url, bootstrap_ips } => {
                if !is_valid_https_url(url) {
                    errors.push(ValidationError {
                        path: format!("{r_prefix}.dns_policy.url"),
                        code: ValidationCode::InvalidAddress,
                        message: "Custom DoH URL must be a valid https:// URL".to_string(),
                    });
                }
                for ip in bootstrap_ips {
                    if !is_valid_public_bootstrap_ip(ip) {
                        errors.push(ValidationError {
                            path: format!("{r_prefix}.dns_policy.bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid or private bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
            DomainDnsPolicy::CustomDot {
                host,
                port,
                bootstrap_ips,
            } => {
                if host.trim().is_empty()
                    || *port == 0
                    || has_header_unsafe_chars(host)
                    || !is_public_authority_host(host.trim())
                {
                    errors.push(ValidationError {
                        path: format!("{r_prefix}.dns_policy.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "Custom DoT host must be a public hostname/IP and port > 0"
                            .to_string(),
                    });
                }
                for ip in bootstrap_ips {
                    if !is_valid_public_bootstrap_ip(ip) {
                        errors.push(ValidationError {
                            path: format!("{r_prefix}.dns_policy.bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid or private bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) fn validate_smart_dns_provider(
    sd: &SmartDnsProvider,
    sd_idx: usize,
    errors: &mut Vec<ValidationError>,
) {
    let sd_prefix = format!("smart_dns_catalog[{sd_idx}]");
    if sd.id.trim().is_empty() {
        errors.push(ValidationError {
            path: format!("{sd_prefix}.id"),
            code: ValidationCode::EmptyIdentifier,
            message: "Smart DNS provider ID must not be empty".to_string(),
        });
    }
    if sd.host.trim().is_empty()
        || sd.port == 0
        || has_header_unsafe_chars(&sd.host)
        || is_non_canonical_ipv4_or_private_literal(sd.host.trim())
        || sd
            .host
            .trim()
            .parse::<IpAddr>()
            .is_ok_and(crate::net::is_private_or_lan_ip)
    {
        errors.push(ValidationError {
            path: format!("{sd_prefix}.host"),
            code: ValidationCode::InvalidAddress,
            message: "Smart DNS host must be a non-private hostname/IP and port > 0".to_string(),
        });
    }
    if has_header_unsafe_chars(&sd.path) {
        errors.push(ValidationError {
            path: format!("{sd_prefix}.path"),
            code: ValidationCode::InvalidAddress,
            message: "Smart DNS path must not contain whitespace or control characters".to_string(),
        });
    }
    for ip in &sd.bootstrap_ips {
        if !is_valid_public_bootstrap_ip(ip) {
            errors.push(ValidationError {
                path: format!("{sd_prefix}.bootstrap_ips"),
                code: ValidationCode::InvalidAddress,
                message: format!("Invalid or private Smart DNS bootstrap IP '{ip}'"),
            });
        }
    }
}

pub(super) fn validate_plugins(profile: &ProfileConfig, errors: &mut Vec<ValidationError>) {
    if profile.plugins.len() > bootfi_plugin_api::MAX_PROFILE_PLUGIN_ATTACHMENTS {
        errors.push(ValidationError {
            path: "plugins".to_string(),
            code: ValidationCode::InvalidObfuscation,
            message: format!(
                "Profile exceeds max plugin attachments ({})",
                bootfi_plugin_api::MAX_PROFILE_PLUGIN_ATTACHMENTS
            ),
        });
    }
    for (p_idx, att) in profile.plugins.iter().enumerate() {
        let p_prefix = format!("plugins[{p_idx}]");
        if !bootfi_plugin_api::validate_plugin_id(&att.plugin_id) {
            errors.push(ValidationError {
                path: format!("{p_prefix}.plugin_id"),
                code: ValidationCode::EmptyIdentifier,
                message: format!("Invalid plugin attachment plugin_id '{}'", att.plugin_id),
            });
        }
        if let Err(e) = bootfi_plugin_api::validate_plugin_config_json(
            &att.config_json,
            bootfi_plugin_api::MAX_PLUGIN_CONFIG_JSON_BYTES,
            8,
        ) {
            errors.push(ValidationError {
                path: format!("{p_prefix}.config_json"),
                code: ValidationCode::InvalidObfuscation,
                message: e.to_string(),
            });
        }
        for (slot, ref_key) in &att.secret_refs {
            if slot.trim().is_empty()
                || has_header_unsafe_chars(slot)
                || ref_key.trim().is_empty()
                || has_header_unsafe_chars(ref_key)
            {
                errors.push(ValidationError {
                    path: format!("{p_prefix}.secret_refs"),
                    code: ValidationCode::EmptyIdentifier,
                    message: "Plugin attachment secret_refs must be non-empty safe strings"
                        .to_string(),
                });
            }
        }
        for dom in &att.target_domains {
            let trimmed = dom.trim();
            if trimmed.is_empty() || has_header_unsafe_chars(trimmed) || trimmed.contains('/') {
                errors.push(ValidationError {
                    path: format!("{p_prefix}.target_domains"),
                    code: ValidationCode::InvalidAddress,
                    message: format!("Invalid plugin target domain '{dom}'"),
                });
            }
        }
    }

    validate_dns_config(&profile.dns, "dns", errors);
}

pub(super) fn validate_dns_config(
    dns: &DnsConfig,
    prefix: &str,
    errors: &mut Vec<ValidationError>,
) {
    match dns {
        DnsConfig::PlainUdp { servers } => {
            if servers.is_empty() {
                errors.push(ValidationError {
                    path: format!("{prefix}.servers"),
                    code: ValidationCode::EmptyDnsServers,
                    message: "Plain UDP DNS requires at least one resolver IP".to_string(),
                });
            }
            for s in servers {
                if s.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.servers"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid DNS IP '{s}'"),
                    });
                }
            }
        }
        DnsConfig::DoH {
            url,
            bootstrap_ips,
            backup_doh,
            ..
        } => {
            if !is_valid_https_url(url) {
                errors.push(ValidationError {
                    path: format!("{prefix}.url"),
                    code: ValidationCode::InvalidAddress,
                    message: "DoH URL must be a valid https:// URL".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if !is_valid_public_bootstrap_ip(ip) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.bootstrap_ips"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid or private bootstrap IP '{ip}'"),
                    });
                }
            }
            for (idx, ep) in backup_doh.iter().enumerate() {
                if !is_valid_https_url(&ep.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.backup_doh[{idx}].url"),
                        code: ValidationCode::InvalidAddress,
                        message: "Backup DoH URL must be a valid https:// URL".to_string(),
                    });
                }
                for ip in &ep.bootstrap_ips {
                    if !is_valid_public_bootstrap_ip(ip) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_doh[{idx}].bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid or private backup bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
        }
        DnsConfig::DoT {
            host,
            port,
            bootstrap_ips,
            backup_doh,
            ..
        } => {
            if host.trim().is_empty()
                || *port == 0
                || has_header_unsafe_chars(host)
                || !is_public_authority_host(host.trim())
            {
                errors.push(ValidationError {
                    path: format!("{prefix}.host"),
                    code: ValidationCode::InvalidAddress,
                    message: "DoT host must be a public hostname/IP and port > 0".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if !is_valid_public_bootstrap_ip(ip) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.bootstrap_ips"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid or private bootstrap IP '{ip}'"),
                    });
                }
            }
            for (idx, ep) in backup_doh.iter().enumerate() {
                if !is_valid_https_url(&ep.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.backup_doh[{idx}].url"),
                        code: ValidationCode::InvalidAddress,
                        message: "Backup DoH URL must be a valid https:// URL".to_string(),
                    });
                }
                for ip in &ep.bootstrap_ips {
                    if !is_valid_public_bootstrap_ip(ip) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_doh[{idx}].bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid or private backup bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
        }
        DnsConfig::SystemTunnel => {}
    }
}

pub(super) fn validate_awg_config(
    awg: &crate::config::AmneziaWgConfig,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    if awg.jc > 128 {
        errors.push(ValidationError {
            path: format!("{path}.jc"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jc must be between 0 and 128".to_string(),
        });
    }
    if awg.jmax > 1280 || awg.jmin > awg.jmax {
        errors.push(ValidationError {
            path: format!("{path}.jmin"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280".to_string(),
        });
    }
    if awg.jc > 0 && awg.jmax == 0 {
        errors.push(ValidationError {
            path: format!("{path}.jmax"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jmax must be >= 1 when Jc > 0".to_string(),
        });
    }
    if awg.s1 > 1132 {
        errors.push(ValidationError {
            path: format!("{path}.s1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 must be between 0 and 1132".to_string(),
        });
    }
    if awg.s2 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s2"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S2 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s3 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S3 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s4 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s4"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S4 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s1.saturating_add(56) == awg.s2 {
        errors.push(ValidationError {
            path: format!("{path}.s2"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 + 56 must not equal S2 (handshake length collision)".to_string(),
        });
    }
    if awg.s3 > 0 && awg.s1.saturating_add(84) == awg.s3 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 + 84 must not equal S3 (handshake/cookie length collision)"
                .to_string(),
        });
    }
    if awg.s3 > 0 && awg.s2.saturating_add(28) == awg.s3 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S2 + 28 must not equal S3 (handshake/cookie length collision)"
                .to_string(),
        });
    }
    let ranges = [
        (awg.h1, awg.h1_max.unwrap_or(awg.h1)),
        (awg.h2, awg.h2_max.unwrap_or(awg.h2)),
        (awg.h3, awg.h3_max.unwrap_or(awg.h3)),
        (awg.h4, awg.h4_max.unwrap_or(awg.h4)),
    ];
    if ranges.iter().any(|&(lo, hi)| lo == 0 || hi < lo) {
        errors.push(ValidationError {
            path: format!("{path}.h1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG H1–H4 values/ranges must be non-zero with max >= min".to_string(),
        });
    } else if has_overlapping_u32_ranges(&ranges) {
        errors.push(ValidationError {
            path: format!("{path}.h1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG H1–H4 magic header ranges must not overlap".to_string(),
        });
    }
    for (idx, cps) in [
        (1usize, awg.i1.as_deref()),
        (2, awg.i2.as_deref()),
        (3, awg.i3.as_deref()),
        (4, awg.i4.as_deref()),
        (5, awg.i5.as_deref()),
    ] {
        if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_valid_awg_cps_expr(expr) {
                errors.push(ValidationError {
                    path: format!("{path}.i{idx}"),
                    code: ValidationCode::InvalidObfuscation,
                    message: format!("Invalid AmneziaWG CPS expression in I{idx}"),
                });
            }
        }
    }
}
