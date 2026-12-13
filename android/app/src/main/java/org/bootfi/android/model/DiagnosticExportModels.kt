package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class DiagnosticReportLevel {
    @SerialName("minimal")
    MINIMAL,

    @SerialName("standard")
    STANDARD,

    @SerialName("extended")
    EXTENDED,
}

@Serializable
data class SanitizedNodeAggregateDto(
    val alias: String,
    @SerialName("kind_class") val kindClass: String,
    val health: String,
    @SerialName("success_count") val successCount: Long,
    @SerialName("failure_count") val failureCount: Long,
    @SerialName("last_rtt_ms") val lastRttMs: Int? = null,
)

@Serializable
data class SanitizedEventEntryDto(
    @SerialName("offset_sec") val offsetSec: Long,
    @SerialName("event_type") val eventType: String,
    val reason: String? = null,
    @SerialName("action_kind") val actionKind: String? = null,
    @SerialName("node_alias") val nodeAlias: String? = null,
    @SerialName("app_alias") val appAlias: String? = null,
)

@Serializable
data class SanitizedExtendedProfileSummaryDto(
    @SerialName("schema_version") val schemaVersion: Int,
    @SerialName("kill_switch") val killSwitch: String,
    @SerialName("scope_mode") val scopeMode: String,
    @SerialName("scope_package_count") val scopePackageCount: Int,
    @SerialName("lan_policy") val lanPolicy: String,
    @SerialName("allow_ipv6") val allowIpv6: Boolean,
    @SerialName("dns_mode") val dnsMode: String,
    @SerialName("tun_mtu") val tunMtu: Int,
    @SerialName("wg_mtu") val wgMtu: Int,
    @SerialName("node_count") val nodeCount: Int,
    @SerialName("app_rule_counts") val appRuleCounts: Map<String, Int>,
    @SerialName("strategy_control_mode") val strategyControlMode: String,
    @SerialName("desired_revision") val desiredRevision: Long,
    @SerialName("applied_revision") val appliedRevision: Long? = null,
    @SerialName("confirmed_revision") val confirmedRevision: Long? = null,
)

@Serializable
data class SanitizedDiagnosticReportDto(
    @SerialName("report_schema_version") val reportSchemaVersion: Int = 1,
    val level: DiagnosticReportLevel,
    @SerialName("generated_at_epoch_sec") val generatedAtEpochSec: Long,
    @SerialName("app_version") val appVersion: String,
    @SerialName("session_active") val sessionActive: Boolean,
    @SerialName("status_note") val statusNote: String,
    @SerialName("vpn_run_state") val vpnRunState: String,
    @SerialName("apply_phase") val applyPhase: String,
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("network_generation") val networkGeneration: Long,
    @SerialName("network_transport") val networkTransport: String,
    @SerialName("private_dns_mode") val privateDnsMode: String,
    @SerialName("captive_portal") val captivePortal: Boolean,
    @SerialName("is_always_on") val isAlwaysOn: Boolean,
    @SerialName("is_lockdown_enabled") val isLockdownEnabled: Boolean,
    @SerialName("error_codes") val errorCodes: List<String> = emptyList(),
    @SerialName("truncated_events_count") val truncatedEventsCount: Int = 0,
    @SerialName("active_flows") val activeFlows: Long? = null,
    @SerialName("blocked_flows") val blockedFlows: Long? = null,
    @SerialName("total_up_bytes") val totalUpBytes: Long? = null,
    @SerialName("total_down_bytes") val totalDownBytes: Long? = null,
    @SerialName("node_aggregates") val nodeAggregates: List<SanitizedNodeAggregateDto>? = null,
    @SerialName("recent_transitions") val recentTransitions: List<SanitizedEventEntryDto>? = null,
    @SerialName("profile_summary") val profileSummary: SanitizedExtendedProfileSummaryDto? = null,
)

data class DiagnosticReportArtifact(
    val artifactId: String,
    val requestId: Long,
    val generatedAtMs: Long,
    val level: DiagnosticReportLevel,
    val sessionActive: Boolean,
    val contentJson: String,
    val byteSize: Int,
    val truncatedEventsCount: Int,
    val contextFingerprint: String,
)

sealed class DiagnosticExportState {
    data object Idle : DiagnosticExportState()
    data class Building(val requestId: Long, val level: DiagnosticReportLevel) : DiagnosticExportState()
    data class Ready(val artifact: DiagnosticReportArtifact) : DiagnosticExportState()
    data class Failed(
        val requestId: Long,
        val level: DiagnosticReportLevel,
        val reasonCode: String,
    ) : DiagnosticExportState()

    data object Cancelled : DiagnosticExportState()
}
