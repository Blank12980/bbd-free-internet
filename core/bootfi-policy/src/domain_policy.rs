use bootfi_model::{
    AppOwner, AppRule, AppRuleKind, DecisionReason, DomainDnsPolicy, DomainProfileConfig,
    DomainRouteAction, DomainServiceRule, DomainStrategyMethod, KillSwitchMode, NodeKind,
    ProfileConfig, ResolvedDomainStrategy, RulePrecedenceMode,
};
use ipnet::IpNet;
use std::net::IpAddr;

/// Normalizes a domain/pattern string for case-insensitive suffix matching.
pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed
        .strip_prefix("*.")
        .unwrap_or(&trimmed)
        .trim_start_matches('.')
        .to_string()
}

/// Returns true if `host` equals `pattern` or is a subdomain of `pattern`.
pub fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_domain(host);
    let p = normalize_domain(pattern);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    h == p || (h.len() > p.len() && h.ends_with(&p) && h.as_bytes()[h.len() - p.len() - 1] == b'.')
}

/// Winning domain rule matched across the ordered stack of enabled `DomainProfileConfig`s.
#[derive(Debug, Clone)]
pub struct DomainMatch<'a> {
    pub profile_index: usize,
    pub profile_id: &'a str,
    pub rule_index: usize,
    pub rule: &'a DomainServiceRule,
    pub binding: Option<&'a bootfi_model::ResolvedDomainStrategy>,
    pub profile: &'a DomainProfileConfig,
}

/// Finds the first matching rule for `host` across enabled profiles (index `0` = highest priority).
pub fn match_domain_in_profiles<'a>(
    profiles: &'a [DomainProfileConfig],
    host: &str,
) -> Option<DomainMatch<'a>> {
    let normalized = normalize_domain(host);
    if normalized.is_empty() {
        return None;
    }
    for (p_idx, prof) in profiles.iter().enumerate() {
        if !prof.enabled {
            continue;
        }
        for (r_idx, rule) in prof.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            if rule
                .domains
                .iter()
                .any(|pat| domain_matches_pattern(&normalized, pat))
            {
                return Some(DomainMatch {
                    binding: rule
                        .resolved_by_host
                        .get(&normalized)
                        .or(rule.resolved_binding.as_ref()),
                    profile_index: p_idx,
                    profile_id: &prof.id,
                    rule_index: r_idx,
                    rule,
                    profile: prof,
                });
            }
        }
    }
    None
}

/// Finds the first matching rule for `ip` via CIDR patterns across enabled profiles.
pub fn match_ip_in_profiles<'a>(
    profiles: &'a [DomainProfileConfig],
    ip: IpAddr,
) -> Option<DomainMatch<'a>> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        other => other,
    };
    for (p_idx, prof) in profiles.iter().enumerate() {
        if !prof.enabled {
            continue;
        }
        for (r_idx, rule) in prof.rules.iter().enumerate() {
            if !rule.enabled || rule.cidrs.is_empty() {
                continue;
            }
            let matched = rule
                .cidrs
                .iter()
                .filter_map(|c| c.trim().parse::<IpNet>().ok())
                .any(|net| net.contains(&ip));
            if matched {
                return Some(DomainMatch {
                    binding: rule.resolved_binding.as_ref(),
                    profile_index: p_idx,
                    profile_id: &prof.id,
                    rule_index: r_idx,
                    rule,
                    profile: prof,
                });
            }
        }
    }
    None
}

/// Winner after applying `RulePrecedenceMode` and mandatory safety invariants.
#[derive(Debug, Clone)]
pub enum PrecedenceWinner<'a> {
    SafetyBlock(DecisionReason),
    AppRule {
        rule: &'a AppRule,
        package_name: Option<String>,
    },
    DomainProfile(DomainMatch<'a>),
    DefaultRule(&'a AppRule),
}

fn is_policy_safe_domain_match(
    profile: &ProfileConfig,
    effective_rule: &AppRule,
    dm: &DomainMatch<'_>,
) -> bool {
    let mandatory_local_only = profile.kill_switch != KillSwitchMode::Strict
        && effective_rule.kind == AppRuleKind::MandatoryNode
        && !effective_rule.allowed_nodes.is_empty()
        && effective_rule.allowed_nodes.iter().all(|nid| {
            profile
                .nodes
                .iter()
                .any(|n| n.enabled && n.id == *nid && matches!(n.kind, NodeKind::LocalCompat(_)))
        });
    let needs_protected_tunnel = effective_rule.kind == AppRuleKind::MandatoryTunnel;
    let needs_allowed_node = effective_rule.kind == AppRuleKind::MandatoryNode
        || (effective_rule.kind == AppRuleKind::MandatoryTunnel
            && !effective_rule.allowed_nodes.is_empty())
        || (effective_rule.kind == AppRuleKind::Auto
            && !effective_rule.allow_direct
            && !effective_rule.allowed_nodes.is_empty());
    let forbids_direct = profile.kill_switch == KillSwitchMode::Strict
        || effective_rule.kind == AppRuleKind::MandatoryTunnel
        || effective_rule.kind == AppRuleKind::MandatoryNode
        || !effective_rule.allow_direct;

    if !forbids_direct && !needs_protected_tunnel && !needs_allowed_node {
        return true;
    }

    let node_satisfies = |nid: &String| {
        profile.nodes.iter().any(|n| {
            n.enabled
                && n.id == *nid
                && (!needs_allowed_node || effective_rule.allowed_nodes.iter().any(|a| a == nid))
                && if needs_protected_tunnel {
                    n.kind.is_protected_tunnel()
                } else if mandatory_local_only {
                    matches!(n.kind, NodeKind::LocalCompat(_)) || n.kind.is_external_node()
                } else {
                    n.kind.is_external_node()
                }
        })
    };

    match &dm.rule.action {
        DomainRouteAction::Block => true,
        DomainRouteAction::Node { node_id } => node_satisfies(node_id),
        DomainRouteAction::Auto => dm.binding.is_some_and(|rb| match rb.method {
            DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay => {
                rb.proxy_node_id.as_ref().is_some_and(node_satisfies)
            }
            DomainStrategyMethod::DpiDesync
            | DomainStrategyMethod::SmartDns
            | DomainStrategyMethod::SmartDnsWithDesync
            | DomainStrategyMethod::TelegramWs => mandatory_local_only,
            DomainStrategyMethod::Direct => false,
        }),
        DomainRouteAction::DpiDesync { .. } | DomainRouteAction::SmartDns { .. } => {
            mandatory_local_only
        }
        DomainRouteAction::Direct => false,
    }
}

/// Resolves precedence between manual per-application rules and stacked domain profiles
/// without ever bypassing explicit app blocks, `UnknownOwnerFailClosed`, or `Strict` Kill Switch.
pub fn resolve_precedence_for_flow<'a>(
    profile: &'a ProfileConfig,
    owner: &AppOwner,
    domain: Option<&str>,
    dst_ip: IpAddr,
) -> PrecedenceWinner<'a> {
    let (explicit_app_rule, pkg_opt) = match owner {
        AppOwner::Known { package_name, .. } => (
            profile.app_rules.get(package_name),
            Some(package_name.clone()),
        ),
        AppOwner::Unknown => {
            if profile.kill_switch != KillSwitchMode::AutoDirectAllowed {
                return PrecedenceWinner::SafetyBlock(DecisionReason::UnknownOwnerFailClosed);
            }
            (None, None)
        }
        AppOwner::LocalProxy { .. } => (None, None),
    };

    let effective_rule = explicit_app_rule.unwrap_or(&profile.default_rule);
    if effective_rule.kind == AppRuleKind::Blocked {
        return PrecedenceWinner::SafetyBlock(DecisionReason::ExplicitAppBlock);
    }

    let domain_match = domain
        .and_then(|d| match_domain_in_profiles(&profile.domain_profiles, d))
        .or_else(|| match_ip_in_profiles(&profile.domain_profiles, dst_ip))
        .filter(|dm| is_policy_safe_domain_match(profile, effective_rule, dm));

    match profile.rule_precedence {
        RulePrecedenceMode::AppRulesFirst => {
            if let Some(app_rule) = explicit_app_rule {
                PrecedenceWinner::AppRule {
                    rule: app_rule,
                    package_name: pkg_opt,
                }
            } else if let Some(dm) = domain_match {
                PrecedenceWinner::DomainProfile(dm)
            } else {
                PrecedenceWinner::DefaultRule(&profile.default_rule)
            }
        }
        RulePrecedenceMode::DomainProfilesFirst => {
            if let Some(dm) = domain_match {
                PrecedenceWinner::DomainProfile(dm)
            } else if let Some(app_rule) = explicit_app_rule {
                PrecedenceWinner::AppRule {
                    rule: app_rule,
                    package_name: pkg_opt,
                }
            } else {
                PrecedenceWinner::DefaultRule(&profile.default_rule)
            }
        }
    }
}

/// Summarizes the effective DNS label for a `DomainMatch` for diagnostics and route preview.
pub fn describe_domain_effective_dns_with_binding(
    rule: &DomainServiceRule,
    binding: Option<&ResolvedDomainStrategy>,
) -> String {
    match &rule.dns_policy {
        DomainDnsPolicy::Auto => binding
            .or(rule.resolved_binding.as_ref())
            .and_then(|rb| rb.smart_dns_id.as_ref())
            .map(|id| format!("smart_dns:{id}"))
            .unwrap_or_else(|| "clean_doh".to_string()),
        DomainDnsPolicy::CleanDoh => "clean_doh".to_string(),
        DomainDnsPolicy::SmartDns { provider_id } => provider_id
            .as_ref()
            .map(|id| format!("smart_dns:{id}"))
            .unwrap_or_else(|| "smart_dns:auto".to_string()),
        DomainDnsPolicy::CustomDoh { url, .. } => format!("doh:{url}"),
        DomainDnsPolicy::CustomDot { host, port, .. } => format!("dot:{host}:{port}"),
        DomainDnsPolicy::SystemTunnel => "system_tunnel".to_string(),
    }
}

pub fn describe_domain_effective_dns(rule: &DomainServiceRule) -> String {
    describe_domain_effective_dns_with_binding(rule, rule.resolved_binding.as_ref())
}
