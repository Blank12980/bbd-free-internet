use crate::{
    NetworkGeneration, NetworkState, NodeId, PolicyVersion, ProfileConfig, TransportProto,
};
use serde::{Deserialize, Serialize};

/// Current schema version for `PreviewRouteRequest` / `PreviewRouteResponse`.
pub const SUPPORTED_PREVIEW_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewSource {
    ActiveSession,
    DraftProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreviewOwnerKind {
    KnownApp {
        package_name: String,
        #[serde(default = "default_true")]
        installed: bool,
    },
    UnknownUid,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewDestinationKind {
    PublicV4,
    PublicV6,
    LanV4,
    LanV6,
    VirtualDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewScopeStatus {
    CapturedByVpn,
    ExcludedByScope,
    OwnPackageExcluded,
    PackageNotInstalled,
    EmptyAllowListInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewRouteRequest {
    #[serde(default = "default_preview_schema")]
    pub preview_schema_version: u32,
    pub source: PreviewSource,
    #[serde(default)]
    pub own_package_name: String,
    pub owner: PreviewOwnerKind,
    pub proto: TransportProto,
    pub destination: PreviewDestinationKind,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub profile: Option<ProfileConfig>,
    #[serde(default)]
    pub network: NetworkState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

fn default_preview_schema() -> u32 {
    SUPPORTED_PREVIEW_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewRouteResponse {
    pub preview_schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub scope_status: PreviewScopeStatus,
    pub policy_decision: String,
    #[serde(default)]
    pub eligible_node_ids: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_node_id: Option<NodeId>,
    pub reason_code: String,
    pub evidence: String,
    pub policy_version: PolicyVersion,
    pub network_generation: NetworkGeneration,
    pub profile_revision: u64,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence_winner: Option<String>,
}
