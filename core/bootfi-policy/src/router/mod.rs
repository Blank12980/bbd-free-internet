mod engine;
mod node_runtime;

pub use engine::RouteEngine;

use bootfi_model::{
    DecisionAction, DecisionReason, FailureClass, IpFamily, NetworkGeneration, NodeId,
    PolicyVersion, QualityProfile, SessionId, TransportProto,
};

pub(super) const FAILURE_COALESCE_WINDOW_MS: u64 = 2_000;
pub(super) const COOLDOWN_SHORT_MS: u64 = 30_000;
pub(super) const COOLDOWN_LONG_MS: u64 = 300_000;
pub(super) const BLACKHOLE_THRESHOLD_BYTES: u64 = 16_384;
pub(super) const HYSTERESIS_WINDOW_LEN: usize = 5;
pub(super) const HYSTERESIS_IMPROVEMENT_NUM: u64 = 85; // 15% improvement threshold
pub(super) const HYSTERESIS_IMPROVEMENT_DEN: u64 = 100;
pub(super) const DEFAULT_CAPABILITY_TTL_MS: u64 = 600_000;

#[derive(Debug, Clone, Copy)]
pub struct RouteSample {
    pub success: bool,
    pub latency_ms: u32,
    pub jitter_ms: u32,
    pub throughput_kbps: u32,
}

/// Parameters for selecting a route for a flow.
pub struct RouteQuery<'a> {
    pub candidates: &'a [NodeId],
    pub proto: TransportProto,
    pub requested_family: IpFamily,
    pub quality: QualityProfile,
    pub auto_routing: bool,
    pub allow_v6_to_v4_fallback: bool,
    pub now_ms: u64,
}

/// Parameters for recording a connection or probe outcome.
#[derive(Debug, Clone)]
pub struct RouteOutcome<'a> {
    pub node_id: &'a str,
    pub session_id: SessionId,
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub proto: TransportProto,
    pub family: IpFamily,
    pub quality: QualityProfile,
    pub sample: Option<RouteSample>,
    pub failure: Option<FailureClass>,
    pub now_ms: u64,
}

/// Parameters for zero-downstream blackhole tracking on a completed or stalled flow.
#[derive(Debug, Clone)]
pub struct FlowTransferStats<'a> {
    pub node_id: &'a str,
    pub session_id: SessionId,
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub is_one_way: bool,
    pub now_ms: u64,
}

/// Result of route selection for an individual flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelection {
    pub action: DecisionAction,
    pub reason: DecisionReason,
    pub effective_family: IpFamily,
}
