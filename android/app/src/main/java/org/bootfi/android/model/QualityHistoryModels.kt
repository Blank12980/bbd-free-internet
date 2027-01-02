package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class QualityEventCategory {
    @SerialName("network")
    NETWORK,

    @SerialName("policy")
    POLICY,

    @SerialName("probes")
    PROBES,

    @SerialName("override")
    OVERRIDE,

    @SerialName("lifecycle")
    LIFECYCLE,
}

/**
 * Anonymized quality timeline event (`B14`, `U11`).
 * Never contains domains, raw IPs, SSID/BSSID, or application package names.
 */
@Serializable
data class QualityHistoryEntry(
    val id: Long,
    @SerialName("timestamp_ms") val timestampMs: Long,
    val category: QualityEventCategory,
    val outcome: String,
    @SerialName("reason_code") val reasonCode: String? = null,
    @SerialName("detail_key") val detailKey: String? = null,
)

@Serializable
data class QualityHistoryEnvelope(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val entries: List<QualityHistoryEntry> = emptyList(),
)

data class TrafficShareSummary(
    val hasByteData: Boolean,
    val directBytes: Long,
    val tunnelBytes: Long,
    val directBytePct: Int,
    val tunnelBytePct: Int,
    val hasFlowData: Boolean,
    val directFlows: Long,
    val tunnelFlows: Long,
    val blockedFlows: Long,
    val cancelledFlows: Long,
    val queueDropsFull: Long,
    val queueDropsClosed: Long,
    val dnsFailedFlows: Long,
)

object TrafficShareCalculator {
    /**
     * Computes observable byte and flow shares strictly over succeeded/transferred traffic,
     * keeping blocked, cancelled, DNS-failed, and queue-dropped events strictly separated (`B14`, `T14`).
     */
    fun compute(diag: DiagnosticSnapshotDto): TrafficShareSummary {
        val directBytes = (diag.directUpBytes.coerceAtLeast(0L) + diag.directDownBytes.coerceAtLeast(0L))
        val tunnelBytes = (diag.tunnelUpBytes.coerceAtLeast(0L) + diag.tunnelDownBytes.coerceAtLeast(0L))
        val sumBytes = directBytes + tunnelBytes
        val hasBytes = sumBytes > 0L
        val directPct = if (hasBytes) {
            ((directBytes.toDouble() / sumBytes.toDouble()) * 100.0).toInt().coerceIn(0, 100)
        } else {
            0
        }
        val tunnelPct = if (hasBytes) (100 - directPct).coerceIn(0, 100) else 0

        val directFlows = diag.directEstablishedFlows.coerceAtLeast(0L)
        val tunnelFlows = diag.tunnelEstablishedFlows.coerceAtLeast(0L)
        val hasFlows = (directFlows + tunnelFlows) > 0L

        return TrafficShareSummary(
            hasByteData = hasBytes,
            directBytes = directBytes,
            tunnelBytes = tunnelBytes,
            directBytePct = directPct,
            tunnelBytePct = tunnelPct,
            hasFlowData = hasFlows,
            directFlows = directFlows,
            tunnelFlows = tunnelFlows,
            blockedFlows = diag.blockedFlows.coerceAtLeast(0L),
            cancelledFlows = diag.cancelledFlows.coerceAtLeast(0L),
            queueDropsFull = diag.queueDropFull.coerceAtLeast(0L),
            queueDropsClosed = diag.queueDropClosed.coerceAtLeast(0L),
            dnsFailedFlows = diag.dnsFailedFlows.coerceAtLeast(0L),
        )
    }
}

@Serializable
enum class AutoTuneOverlaySource {
    @SerialName("measured_now")
    MEASURED_NOW,

    @SerialName("similar_network_hypothesis")
    SIMILAR_NETWORK_HYPOTHESIS,

    @SerialName("manual_session_override")
    MANUAL_SESSION_OVERRIDE,
}

@Serializable
data class AutoTuneRuntimeOverlay(
    @SerialName("desync_mode") val desyncMode: TcpDesyncMode,
    @SerialName("category_modes") val categoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    @SerialName("tcp_mss") val tcpMss: Int? = null,
    @SerialName("telegram_dc_ips") val telegramDcIps: Map<Int, String> = emptyMap(),
    val source: AutoTuneOverlaySource,
    @SerialName("applied_at_ms") val appliedAtMs: Long,
    @SerialName("profile_id") val profileId: String,
    @SerialName("user_revision") val userRevision: Long,
    @SerialName("consent_revision") val consentRevision: Long,
    @SerialName("network_generation") val networkGeneration: Long,
    @SerialName("network_key") val networkKey: String? = null,
    @SerialName("resolved_service_strategies") val resolvedServiceStrategies: Map<String, ResolvedDomainStrategy> = emptyMap(),
    @SerialName("working_smart_dns") val workingSmartDns: List<String> = emptyList(),
    @SerialName("verified_quic_services") val verifiedQuicServices: List<String> = emptyList(),
    @SerialName("recommended_fake_sni") val recommendedFakeSni: String? = null,
    @kotlinx.serialization.Transient val preferredAddresses: Map<String, List<String>> = emptyMap(),
)

data class EffectiveFieldDiff(
    val fieldKey: String,
    val userValue: String,
    val effectiveValue: String,
    val source: AutoTuneOverlaySource,
)

@Serializable
enum class NetworkConfidence {
    @SerialName("continuous_link")
    CONTINUOUS_LINK,

    @SerialName("similar_hypothesis")
    SIMILAR_HYPOTHESIS,

    @SerialName("unverified")
    UNVERIFIED,
}

@Serializable
data class NetworkKnowledgeEntryV2(
    @SerialName("schema_version") val schemaVersion: Int = 2,
    @SerialName("network_key") val networkKey: String,
    @SerialName("desync_mode") val desyncMode: TcpDesyncMode,
    @SerialName("category_modes") val categoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    @SerialName("tcp_mss") val tcpMss: Int? = null,
    @SerialName("telegram_dc_ips") val telegramDcIps: Map<Int, String> = emptyMap(),
    @SerialName("updated_at_ms") val updatedAtMs: Long,
    @SerialName("elapsed_ms") val elapsedMs: Long = 0L,
    @SerialName("direct_ok_count") val directOkCount: Int = 0,
    @SerialName("bypass_ok_count") val bypassOkCount: Int = 0,
    @SerialName("blocked_count") val blockedCount: Int = 0,
    @SerialName("service_statuses") val serviceStatuses: Map<String, String> = emptyMap(),
    @SerialName("resolved_service_strategies") val resolvedServiceStrategies: Map<String, ResolvedDomainStrategy> = emptyMap(),
    @SerialName("working_smart_dns") val workingSmartDns: List<String> = emptyList(),
    val confidence: NetworkConfidence = NetworkConfidence.SIMILAR_HYPOTHESIS,
    @SerialName("tuning_context") val tuningContext: String? = null,
    @SerialName("strategy_stats") val strategyStats: Map<String, List<Int>> = emptyMap(),
    @SerialName("verified_quic_services") val verifiedQuicServices: List<String> = emptyList(),
    @SerialName("recommended_fake_sni") val recommendedFakeSni: String? = null,
)

@Serializable
data class NetworkKnowledgeEnvelopeV2(
    @SerialName("schema_version") val schemaVersion: Int = 2,
    val entries: Map<String, NetworkKnowledgeEntryV2> = emptyMap(),
)
