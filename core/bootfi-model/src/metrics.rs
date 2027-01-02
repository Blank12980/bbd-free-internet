use crate::config::NodeId;
use crate::net::NetworkIdentity;
use crate::reason::{CapabilityState, DecisionAction, DecisionReason, FailureClass};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

pub type SessionId = u64;
pub type NetworkGeneration = u64;
pub type PolicyVersion = u64;

/// Compact sanitized runtime event emitted to UI/diagnostics (never contains secrets or URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEvent {
    pub timestamp_ms: u64,
    pub session_id: SessionId,
    pub network_generation: NetworkGeneration,
    pub policy_version: PolicyVersion,
    pub kind: EngineEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEventKind {
    Ready,
    Stopped,
    RouteDecision {
        app_id: String,
        action: DecisionAction,
        reason: DecisionReason,
    },
    ServiceHealthChanged,
    NodeHealthChanged {
        node_id: NodeId,
        health: NodeHealthState,
        failure_class: Option<FailureClass>,
    },
    PolicyUpdated {
        policy_version: PolicyVersion,
    },
    NetworkChanged {
        network_generation: NetworkGeneration,
        captive_portal: bool,
    },
    IngressStormSuppressed {
        reason: DecisionReason,
        total_count: u64,
    },
}

/// Bounded in-memory event ring buffer.
#[derive(Debug, Clone)]
pub struct EventRingBuffer {
    capacity: usize,
    items: VecDeque<EngineEvent>,
}

impl EventRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: VecDeque::with_capacity(capacity.max(1)),
        }
    }

    pub fn push(&mut self, event: EngineEvent) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(event);
    }

    pub fn snapshot(&self) -> Vec<EngineEvent> {
        self.items.iter().cloned().collect()
    }
}

/// Health classification of a configured node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeHealthState {
    Unknown,
    Healthy,
    Cooldown { until_ms: u64 },
    NeedsFix { reason: FailureClass },
}

/// Sanitized status snapshot of a single node for UI and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatusSnapshot {
    pub node_id: NodeId,
    pub health: NodeHealthState,
    pub capabilities: CapabilityState,
    pub consecutive_failures: u32,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_rtt_ms: Option<u32>,
}

/// Observed runtime DNS resolver status without queried domain names or URL parameters (`B06`, `U08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuntimeStatus {
    pub transport: String,
    pub provider_label: String,
    pub using_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    pub policy_version: PolicyVersion,
}

/// Observed runtime health for a single classified service category (`youtube`, `telegram`, `discord`, `whatsapp`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRuntimeHealth {
    /// Useful data delivered by a reserve, separate from primary-path successes.
    #[serde(default)]
    pub fallback_success_count: u64,
    #[serde(default)]
    pub success_count: u64,
    #[serde(default)]
    pub failure_count: u64,
    #[serde(default)]
    pub stall_count: u64,
    /// Stage 1.1 Level 2: Consecutive 12–40 KB record-boundary stall suspicions triggering targeted 64 KB probe.
    #[serde(default)]
    pub suspected_boundary_stall_count: u64,
    #[serde(default)]
    pub fallback_count: u64,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_strategy: Option<String>,
}

/// Aggregate sanitized diagnostic report safe to preview and export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSnapshot {
    pub session_id: SessionId,
    pub active: bool,
    pub network_generation: NetworkGeneration,
    pub policy_version: PolicyVersion,
    pub network_identity: NetworkIdentity,
    pub active_flows: u64,
    pub blocked_flows: u64,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub nodes: BTreeMap<NodeId, NodeStatusSnapshot>,
    pub recent_events: Vec<EngineEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_status: Option<DnsRuntimeStatus>,
    #[serde(default)]
    pub direct_up_bytes: u64,
    #[serde(default)]
    pub direct_down_bytes: u64,
    #[serde(default)]
    pub tunnel_up_bytes: u64,
    #[serde(default)]
    pub tunnel_down_bytes: u64,
    #[serde(default)]
    pub direct_established_flows: u64,
    #[serde(default)]
    pub tunnel_established_flows: u64,
    #[serde(default)]
    pub local_compat_up_bytes: u64,
    #[serde(default)]
    pub local_compat_down_bytes: u64,
    #[serde(default)]
    pub local_compat_established_flows: u64,
    #[serde(default)]
    pub cancelled_flows: u64,
    #[serde(default)]
    pub queue_drop_full: u64,
    #[serde(default)]
    pub queue_drop_closed: u64,
    #[serde(default)]
    pub queue_drop_tun_rx: u64,
    #[serde(default)]
    pub dns_failed_flows: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_health: BTreeMap<String, ServiceRuntimeHealth>,
    /// Stage 5 metric: count of truncated (< 64 KB) flows mistakenly recorded as strategy success (target: 0).
    #[serde(default)]
    pub false_success_truncated_count: u64,
    /// Stage 5 metric: peak observed handshakes to any single host within a 10 s sliding window (target: <= 10).
    #[serde(default)]
    pub max_handshakes_per_host_10s: u32,
    /// Stage 5 metric: count of provisional/confirmed host winners revoked after failure or stall suspicion.
    #[serde(default)]
    pub revoked_winners_count: u64,
    /// Stage 5 metric: latency (ms) to first working server reply on the latest blocked-host discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_first_working_answer_ms: Option<u32>,
}
