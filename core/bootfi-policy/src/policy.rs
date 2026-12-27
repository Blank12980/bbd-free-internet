use bootfi_model::{
    is_private_or_lan_ip, AppOwner, AppRuleKind, CaptivePortalPolicy, DecisionReason, FlowKey,
    IpFamily, KillSwitchMode, LanPolicy, NetworkState, NodeConfig, NodeId, NodeKind, ProfileConfig,
    QualityProfile, SystemPrivateDnsMode, TransportProto,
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

    // Resolve owner & rule BEFORE LAN handling so explicit app blocks and Unknown-UID fail-closed
    // invariants take precedence over permissive private-subnet shortcuts (D4).
    let auto_unknown_udp_compat = matches!(owner, AppOwner::Unknown)
        && !ctx.is_tun_dns
        && !flow.is_dns_port()
        && profile.kill_switch == KillSwitchMode::AutoDirectAllowed
        && flow.proto == TransportProto::Udp;

    let rule = match owner {
        AppOwner::Known { package_name, .. } => profile
            .app_rules
            .get(package_name)
            .unwrap_or(&profile.default_rule),
        AppOwner::Unknown => {
            if profile.kill_switch == KillSwitchMode::AutoDirectAllowed {
                &profile.default_rule
            } else {
                return PolicyDecision::Block {
                    reason: DecisionReason::UnknownOwnerFailClosed,
                };
            }
        }
        AppOwner::LocalProxy { .. } => &profile.default_rule,
    };

    if rule.kind == AppRuleKind::Blocked {
        return PolicyDecision::Block {
            reason: DecisionReason::ExplicitAppBlock,
        };
    }

    // Enforce LAN private-subnet policy unless targeting BootFI's internal TUN DNS sink.
    // MandatoryTunnel / MandatoryNode / allow_direct=false must NOT escape into Direct LAN.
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
                let direct_lan_permitted = matches!(rule.kind, AppRuleKind::DirectOnly)
                    || (rule.kind == AppRuleKind::Auto && rule.allow_direct);
                if direct_lan_permitted {
                    let mut direct_ids: Vec<NodeId> = profile
                        .nodes
                        .iter()
                        .filter(|n| n.enabled && matches!(n.kind, NodeKind::Direct))
                        .map(|n| n.id.clone())
                        .collect();
                    if direct_ids.is_empty() {
                        direct_ids = profile
                            .nodes
                            .iter()
                            .filter(|n| n.enabled && !n.kind.is_external_node())
                            .map(|n| n.id.clone())
                            .collect();
                    }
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

    let compat_cand = if auto_unknown_udp_compat
        && !captive_bypass_active
        && (matches!(rule.kind, AppRuleKind::DirectOnly)
            || (rule.kind == AppRuleKind::Auto && rule.allow_direct))
    {
        ordered_nodes.iter().find(|n| {
            (rule.allowed_nodes.is_empty() || rule.allowed_nodes.iter().any(|a| a == &n.id))
                && match &n.kind {
                    NodeKind::LocalCompat(c) => {
                        if flow.dst_port == 443 {
                            c.block_quic_443 || c.quic_upgrade_v2
                        } else {
                            c.udp_voice_compat
                        }
                    }
                    _ => false,
                }
        })
    } else {
        None
    };
    let unknown_udp_compat_id: Option<NodeId> = compat_cand.and_then(|compat| {
        let suppressed_by_ext = rule.kind == AppRuleKind::Auto
            && ordered_nodes.iter().any(|n| {
                n.kind.is_external_node()
                    && n.priority < compat.priority
                    && (rule.allowed_nodes.is_empty()
                        || rule.allowed_nodes.iter().any(|a| a == &n.id))
            });
        (!suppressed_by_ext).then(|| compat.id.clone())
    });

    if let Some(compat_id) = unknown_udp_compat_id {
        return PolicyDecision::AllowCandidates {
            candidates: vec![compat_id],
            quality: if flow.dst_port == 443 {
                QualityProfile::Video
            } else {
                QualityProfile::Voice
            },
            primary_reason: DecisionReason::LocalCompatSelected,
            private_dns_conflict: false,
        };
    }

    let candidates: Vec<NodeId> = if captive_bypass_active {
        let direct_only: Vec<NodeId> = ordered_nodes
            .iter()
            .filter(|n| matches!(n.kind, NodeKind::Direct))
            .map(|n| n.id.clone())
            .collect();
        if direct_only.is_empty() {
            ordered_nodes
                .iter()
                .filter(|n| !n.kind.is_external_node())
                .map(|n| n.id.clone())
                .collect()
        } else {
            direct_only
        }
    } else {
        match rule.kind {
            AppRuleKind::Blocked => Vec::new(),
            AppRuleKind::DirectOnly => {
                if profile.kill_switch == KillSwitchMode::Strict {
                    Vec::new()
                } else {
                    ordered_nodes
                        .into_iter()
                        .filter(|n| matches!(n.kind, NodeKind::Direct))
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
                                && matches!(n.kind, NodeKind::Direct))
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

/// Applies an advisory `PolicyHook` plugin response strictly subordinate to BootFI's
/// fail-closed policy invariants:
/// - Never unblocks a `PolicyDecision::Block`.
/// - Never introduces a node outside the already-approved `candidates` list.
/// - Allows tightening (`Block`) and reordering (`PreferNode` within `candidates`).
pub fn apply_plugin_policy_advisory(
    decision: PolicyDecision,
    advisory: &bootfi_plugin_api::PluginPolicyResponse,
) -> (PolicyDecision, Option<String>) {
    match decision {
        PolicyDecision::Block { .. } => (decision, None),
        PolicyDecision::AllowCandidates {
            mut candidates,
            mut quality,
            mut primary_reason,
            private_dns_conflict,
        } => match advisory {
            bootfi_plugin_api::PluginPolicyResponse::Pass => (
                PolicyDecision::AllowCandidates {
                    candidates,
                    quality,
                    primary_reason,
                    private_dns_conflict,
                },
                None,
            ),
            bootfi_plugin_api::PluginPolicyResponse::Block { .. } => (
                PolicyDecision::Block {
                    reason: DecisionReason::PluginBlocked,
                },
                None,
            ),
            bootfi_plugin_api::PluginPolicyResponse::PreferNode { node_id, .. } => {
                if let Some(pos) = candidates.iter().position(|c| c == node_id) {
                    let chosen = candidates.remove(pos);
                    candidates.insert(0, chosen);
                    primary_reason = DecisionReason::PluginRoutePreferred;
                }
                (
                    PolicyDecision::AllowCandidates {
                        candidates,
                        quality,
                        primary_reason,
                        private_dns_conflict,
                    },
                    None,
                )
            }
            bootfi_plugin_api::PluginPolicyResponse::Classify {
                quality_hint,
                strategy_hint,
                ..
            } => {
                if let Some(ref hint) = quality_hint {
                    quality = match hint.trim().to_ascii_lowercase().as_str() {
                        "voice" => QualityProfile::Voice,
                        "video" => QualityProfile::Video,
                        "files" => QualityProfile::Files,
                        "saver" => QualityProfile::Saver,
                        "default" => QualityProfile::Default,
                        _ => quality,
                    };
                }
                (
                    PolicyDecision::AllowCandidates {
                        candidates,
                        quality,
                        primary_reason,
                        private_dns_conflict,
                    },
                    strategy_hint.clone(),
                )
            }
        },
    }
}
