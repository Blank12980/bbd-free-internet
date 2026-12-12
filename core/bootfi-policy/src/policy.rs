use bootfi_model::{
    is_private_or_lan_ip, AppOwner, AppRuleKind, CaptivePortalPolicy, DecisionReason, FlowKey,
    IpFamily, KillSwitchMode, LanPolicy, NetworkState, NodeConfig, NodeId, ProfileConfig,
    QualityProfile, SystemPrivateDnsMode,
};
use serde::{Deserialize, Serialize};

/// Extra flow metadata supplied by the packet/TUN dispatcher.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowContext {
    /// True when the flow targets BootFI's own virtual TUN DNS IP (e.g. `10.88.0.2:53`).
    pub is_tun_dns: bool,
}

/// Output of the deterministic policy engine before capability and health selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDecision {
    AllowCandidates {
        candidates: Vec<NodeId>,
        quality: QualityProfile,
        primary_reason: DecisionReason,
        private_dns_conflict: bool,
    },
    Block {
        reason: DecisionReason,
    },
}

/// Evaluates user policy, kill switch, LAN/captive-portal guard, and application owner
/// strictly before any transport capability or quality metric is consulted.
pub fn evaluate_policy(
    profile: &ProfileConfig,
    flow: &FlowKey,
    owner: &AppOwner,
    net: &NetworkState,
    ctx: FlowContext,
    now_ms: u64,
) -> PolicyDecision {
    if flow.ip_family() == IpFamily::V6 && !profile.allow_ipv6 {
        return PolicyDecision::Block {
            reason: DecisionReason::NoIpv6SupportOnRoute,
        };
    }

    // Enforce LAN private-subnet policy unless the destination is BootFI's internal TUN DNS sink.
    if !ctx.is_tun_dns && is_private_or_lan_ip(flow.dst_ip) {
        match profile.lan_policy {
            LanPolicy::Block => {
                return PolicyDecision::Block {
                    reason: DecisionReason::LanBlockedByPolicy,
                };
            }
            LanPolicy::AllowPrivateSubnets => {
                if profile.kill_switch == KillSwitchMode::Strict {
                    return PolicyDecision::Block {
                        reason: DecisionReason::LanBlockedByPolicy,
                    };
                }
                let direct_ids: Vec<NodeId> = profile
                    .nodes
                    .iter()
                    .filter(|n| n.enabled && !n.kind.is_external_node())
                    .map(|n| n.id.clone())
                    .collect();
                if direct_ids.is_empty() {
                    return PolicyDecision::Block {
                        reason: DecisionReason::LanBlockedByPolicy,
                    };
                }
                return PolicyDecision::AllowCandidates {
                    candidates: direct_ids,
                    quality: QualityProfile::Default,
                    primary_reason: DecisionReason::DirectAllowed,
                    private_dns_conflict: false,
                };
            }
        }
    }

    // Fail-closed on unknown Android UID to prevent silent device-wide or direct-path leaks (S13).
    let rule = match owner {
        AppOwner::Known { package_name, .. } => profile
            .app_rules
            .get(package_name)
            .unwrap_or(&profile.default_rule),
        AppOwner::Unknown => {
            return PolicyDecision::Block {
                reason: DecisionReason::UnknownOwnerFailClosed,
            };
        }
        AppOwner::LocalProxy { .. } => &profile.default_rule,
    };

    if rule.kind == AppRuleKind::Blocked {
        return PolicyDecision::Block {
            reason: DecisionReason::ExplicitAppBlock,
        };
    }

    // Captive portal handling: never silently drop Kill Switch; require explicit temporary action.
    let mut captive_bypass_active = false;
    if net.captive_portal {
        match profile.captive_portal_policy {
            CaptivePortalPolicy::BlockUntilUserAction => {
                if profile.kill_switch == KillSwitchMode::Strict
                    || matches!(
                        rule.kind,
                        AppRuleKind::MandatoryTunnel | AppRuleKind::MandatoryNode
                    )
                    || !rule.allow_direct
                {
                    return PolicyDecision::Block {
                        reason: DecisionReason::CaptivePortalBlocked,
                    };
                }
            }
            CaptivePortalPolicy::TemporaryBypass { expires_at_ms } => {
                if now_ms < expires_at_ms {
                    captive_bypass_active = true;
                } else if profile.kill_switch == KillSwitchMode::Strict
                    || matches!(
                        rule.kind,
                        AppRuleKind::MandatoryTunnel | AppRuleKind::MandatoryNode
                    )
                    || !rule.allow_direct
                {
                    return PolicyDecision::Block {
                        reason: DecisionReason::CaptivePortalBlocked,
                    };
                }
            }
        }
    }

    let mut ordered_nodes: Vec<&NodeConfig> = profile.nodes.iter().filter(|n| n.enabled).collect();
    ordered_nodes.sort_by_key(|n| n.priority);

    let candidates: Vec<NodeId> = if captive_bypass_active {
        ordered_nodes
            .iter()
            .filter(|n| !n.kind.is_external_node())
            .map(|n| n.id.clone())
            .collect()
    } else {
        match rule.kind {
            AppRuleKind::Blocked => Vec::new(),
            AppRuleKind::DirectOnly => {
                if profile.kill_switch == KillSwitchMode::Strict {
                    Vec::new()
                } else {
                    ordered_nodes
                        .into_iter()
                        .filter(|n| !n.kind.is_external_node())
                        .map(|n| n.id.clone())
                        .collect()
                }
            }
            AppRuleKind::MandatoryTunnel => ordered_nodes
                .into_iter()
                .filter(|n| n.kind.is_protected_tunnel())
                .filter(|n| {
                    rule.allowed_nodes.is_empty() || rule.allowed_nodes.iter().any(|id| id == &n.id)
                })
                .map(|n| n.id.clone())
                .collect(),
            AppRuleKind::MandatoryNode => ordered_nodes
                .into_iter()
                .filter(|n| rule.allowed_nodes.iter().any(|id| id == &n.id))
                .filter(|n| {
                    profile.kill_switch != KillSwitchMode::Strict || n.kind.is_external_node()
                })
                .map(|n| n.id.clone())
                .collect(),
            AppRuleKind::Auto => ordered_nodes
                .into_iter()
                .filter(|n| {
                    if profile.kill_switch == KillSwitchMode::Strict && !n.kind.is_external_node() {
                        return false;
                    }
                    if !rule.allow_direct && !n.kind.is_external_node() {
                        return false;
                    }
                    if rule.allowed_nodes.is_empty() {
                        true
                    } else {
                        rule.allowed_nodes.iter().any(|id| id == &n.id)
                            || (rule.allow_direct
                                && profile.kill_switch != KillSwitchMode::Strict
                                && !n.kind.is_external_node())
                    }
                })
                .map(|n| n.id.clone())
                .collect(),
        }
    };

    if candidates.is_empty() {
        let reason = if captive_bypass_active {
            DecisionReason::CaptivePortalBlocked
        } else {
            match rule.kind {
                AppRuleKind::MandatoryTunnel => DecisionReason::MandatoryTunnelRequired,
                AppRuleKind::MandatoryNode => DecisionReason::MandatoryNodeUnavailable,
                _ => DecisionReason::StrictKillSwitchNoPath,
            }
        };
        return PolicyDecision::Block { reason };
    }

    let primary_reason = if captive_bypass_active {
        DecisionReason::CaptivePortalBypass
    } else {
        match rule.kind {
            AppRuleKind::MandatoryTunnel => DecisionReason::MandatoryTunnelRequired,
            AppRuleKind::MandatoryNode => DecisionReason::ManualNodeSelected,
            AppRuleKind::DirectOnly => DecisionReason::DirectAllowed,
            AppRuleKind::Auto => DecisionReason::AutoVerifiedPreferred,
            AppRuleKind::Blocked => DecisionReason::ExplicitAppBlock,
        }
    };

    let private_dns_conflict = net.private_dns_mode == SystemPrivateDnsMode::Strict
        && flow.is_dns_port()
        && profile.kill_switch != KillSwitchMode::AutoDirectAllowed;

    PolicyDecision::AllowCandidates {
        candidates,
        quality: rule.quality,
        primary_reason,
        private_dns_conflict,
    }
}
