use bootfi_model::{DecisionReason, QualityProfile};
use bootfi_plugin_api::PluginPolicyResponse;
use bootfi_policy::{apply_plugin_policy_advisory, PolicyDecision};

#[test]
fn policy_hook_cannot_unblock_or_inject_unapproved_node() {
    let blocked = PolicyDecision::Block {
        reason: DecisionReason::StrictKillSwitchNoPath,
    };
    let (after_prefer, _) = apply_plugin_policy_advisory(
        blocked.clone(),
        &PluginPolicyResponse::PreferNode {
            node_id: "direct".to_string(),
            reason: Some("try bypass".to_string()),
        },
    );
    assert_eq!(after_prefer, blocked);

    let allowed = PolicyDecision::AllowCandidates {
        candidates: vec!["wg1".to_string(), "proxy1".to_string()],
        quality: QualityProfile::Default,
        primary_reason: DecisionReason::AutoVerifiedPreferred,
        private_dns_conflict: false,
    };
    // Unapproved node MUST be ignored.
    let (after_inject, _) = apply_plugin_policy_advisory(
        allowed.clone(),
        &PluginPolicyResponse::PreferNode {
            node_id: "direct".to_string(),
            reason: None,
        },
    );
    assert_eq!(after_inject, allowed);

    // Approved node IS promoted.
    let (after_promote, _) = apply_plugin_policy_advisory(
        allowed.clone(),
        &PluginPolicyResponse::PreferNode {
            node_id: "proxy1".to_string(),
            reason: None,
        },
    );
    match after_promote {
        PolicyDecision::AllowCandidates {
            candidates,
            primary_reason,
            ..
        } => {
            assert_eq!(candidates, vec!["proxy1", "wg1"]);
            assert_eq!(primary_reason, DecisionReason::PluginRoutePreferred);
        }
        other => panic!("expected AllowCandidates, got {other:?}"),
    }

    // Tightening (Block) IS allowed.
    let (after_block, _) = apply_plugin_policy_advisory(
        allowed,
        &PluginPolicyResponse::Block {
            reason: Some("tracker".to_string()),
        },
    );
    assert_eq!(
        after_block,
        PolicyDecision::Block {
            reason: DecisionReason::PluginBlocked
        }
    );
}
