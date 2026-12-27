use crate::config::NodeId;
use serde::{Deserialize, Serialize};

/// Observable route action for a flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DecisionAction {
    Allow { node_id: NodeId },
    Block,
}

/// Human-explainable machine code for why a decision or block occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    DirectAllowed,
    LocalCompatSelected,
    ManualNodeSelected,
    AutoVerifiedPreferred,
    AutoQualityWinner,
    MandatoryTunnelRequired,
    MandatoryNodeUnavailable,
    StrictKillSwitchNoPath,
    ExplicitAppBlock,
    UnknownOwnerFailClosed,
    CaptivePortalBlocked,
    CaptivePortalBypass,
    LanBlockedByPolicy,
    PrivateDnsConflict,
    NoIpv6SupportOnRoute,
    NoUdpSupportOnRoute,
    AuthNeedsFix,
    TlsCertError,
    BlackholeDetected,
    ResourceLimitExceeded,
    PluginBlocked,
    PluginRoutePreferred,
}

/// Root-cause failure classification for route health and cooldown accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    Network,
    NodeUnavailable,
    Auth,
    TlsCert,
    PolicyDenied,
    ClientCancelled,
    BaseNetworkLost,
    BlackholeZeroDownstream,
    MtuExceeded,
    UdpUnsupported,
}

impl FailureClass {
    /// Returns true if this failure must NOT penalize an otherwise healthy node.
    pub fn is_neutral_to_node(self) -> bool {
        matches!(
            self,
            Self::ClientCancelled
                | Self::PolicyDenied
                | Self::BaseNetworkLost
                | Self::UdpUnsupported
        )
    }

    /// Returns true if this failure locks the node into `NeedsFix` until user intervention.
    pub fn requires_user_fix(self) -> bool {
        matches!(self, Self::Auth | Self::TlsCert)
    }
}

/// Declared vs runtime-verified transport capabilities of a node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CapabilitySet {
    pub tcp: bool,
    pub udp: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub encrypted_to_node: bool,
    pub remote_dns: bool,
}

/// Combines static declared capabilities with verified probe/data capabilities and freshness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityState {
    pub declared: CapabilitySet,
    pub verified: Option<CapabilitySet>,
    pub verified_at_ms: Option<u64>,
    pub ttl_ms: u64,
}

impl CapabilityState {
    /// Returns true when verified capabilities exist and have not expired at `now_ms`.
    pub fn is_verified_fresh(&self, now_ms: u64) -> bool {
        match (self.verified.as_ref(), self.verified_at_ms) {
            (Some(_), Some(ts)) => now_ms.saturating_sub(ts) <= self.ttl_ms,
            _ => false,
        }
    }

    /// Returns verified capabilities if fresh, otherwise falls back to declared capabilities
    /// without treating unverified features as confirmed.
    pub fn effective(&self, now_ms: u64) -> &CapabilitySet {
        if self.is_verified_fresh(now_ms) {
            if let Some(v) = self.verified.as_ref() {
                return v;
            }
        }
        &self.declared
    }
}
