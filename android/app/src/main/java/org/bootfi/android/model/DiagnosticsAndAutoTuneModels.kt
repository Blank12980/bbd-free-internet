package org.bootfi.android.model

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNames
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

@Serializable
enum class AvailabilityDiagMode {
    @SerialName("quick")
    QUICK,

    @SerialName("full")
    FULL,

    @SerialName("verify_only")
    VERIFY_ONLY,
}

@Serializable
data class AvailabilityDiagRequestDto(
    val focused: Boolean = false,
    val mode: AvailabilityDiagMode = AvailabilityDiagMode.QUICK,
    @SerialName("compat_profile") val compatProfile: NodeKind.LocalCompat = NodeKind.LocalCompat(),
    @SerialName("domain_profiles") val domainProfiles: List<DomainProfileConfig> = emptyList(),
    @SerialName("smart_dns_catalog") val smartDnsCatalog: List<SmartDnsProvider> = emptyList(),
    @SerialName("external_nodes") val externalNodes: List<NodeConfig> = emptyList(),
    @SerialName("allow_smart_dns") val allowSmartDns: Boolean = false,
    @SerialName("cached_desync_hint") val cachedDesyncHint: TcpDesyncMode? = null,
    @SerialName("penalized_strategies") val penalizedStrategies: Map<String, List<String>> = emptyMap(),
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("strategy_stats") val strategyStats: Map<String, List<Int>> = emptyMap(),
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("strategy_stats_updated_ms") val strategyStatsUpdatedMs: Long? = null,
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("provider_priors") val providerPriors: Map<String, List<Int>> = emptyMap(),
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("research_exploration") val researchExploration: Boolean = false,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
enum class ServiceCheckStatus {
    @SerialName("ok_direct")
    OK_DIRECT,

    @SerialName("ok_with_desync")
    OK_WITH_DESYNC,

    @SerialName("ok_via_smart_dns")
    OK_VIA_SMART_DNS,

    @SerialName("ok_via_proxy")
    OK_VIA_PROXY,

    @SerialName("ok_via_relay")
    OK_VIA_RELAY,

    @SerialName("dpi_tls_block")
    DPI_TLS_BLOCK,

    @JsonNames("dpi_throttle16k")
    @SerialName("dpi_throttle_16k")
    DPI_THROTTLE_16K,

    @SerialName("ip_tcp_blocked")
    IP_TCP_BLOCKED,

    @SerialName("dns_blocked")
    DNS_BLOCKED,

    @SerialName("cert_mitm")
    CERT_MITM,

    @SerialName("geo_blocked")
    GEO_BLOCKED,

    @SerialName("waf_blocked")
    WAF_BLOCKED,

    @SerialName("both_path_and_geo_blocked")
    BOTH_PATH_AND_GEO_BLOCKED,

    @SerialName("service_unavailable")
    SERVICE_UNAVAILABLE,

    @SerialName("network_offline")
    NETWORK_OFFLINE,
}

@Serializable
data class StrategyProbeResultDto(
    val strategy: String,
    val ok: Boolean,
    @SerialName("tls_rtt_ms") val tlsRttMs: Int? = null,
    @SerialName("ttfb_ms") val ttfbMs: Int? = null,
    @SerialName("throughput_kbps") val throughputKbps: Int? = null,
    @SerialName("body_ok") val bodyOk: Boolean? = null,
    @SerialName("body_verified_64kb") val bodyVerified64kb: Boolean? = null,
    @SerialName("pq_hello_ok") val pqHelloOk: Boolean? = null,
    val error: String? = null,
)

@Serializable
data class QuicEvidenceDto(
    val version: Int,
    @SerialName("udp_reply") val udpReply: Boolean = false,
    @SerialName("version_negotiation") val versionNegotiation: Boolean = false,
    @SerialName("verified_ms") val verifiedMs: Long? = null,
    @SerialName("http_status") val httpStatus: Int? = null,
    @SerialName("ooo_crypto_ok") val oooCryptoOk: Boolean? = null,
    @SerialName("decoy_v2_ok") val decoyV2Ok: Boolean? = null,
    @SerialName("fake_crypto_ok") val fakeCryptoOk: Boolean? = null,
)

@Serializable
data class ServiceTargetReportDto(
    val id: String,
    val category: String,
    val label: String,
    val host: String,
    val port: Int,
    val status: ServiceCheckStatus,
    @SerialName("resolved_ip") val resolvedIp: String? = null,
    @SerialName("dns_ms") val dnsMs: Int? = null,
    @SerialName("dns_hijacked") val dnsHijacked: Boolean = false,
    @SerialName("tcp_ok") val tcpOk: Boolean = false,
    @SerialName("tcp_rtt_ms") val tcpRttMs: Int? = null,
    @SerialName("tls_ok") val tlsOk: Boolean? = null,
    @SerialName("tls_rtt_ms") val tlsRttMs: Int? = null,
    @SerialName("ttfb_ms") val ttfbMs: Int? = null,
    @SerialName("throughput_kbps") val throughputKbps: Int? = null,
    @SerialName("http_status") val httpStatus: Int? = null,
    @SerialName("http_dpi_redirect") val httpDpiRedirect: Boolean = false,
    @SerialName("retry_after") val retryAfter: String? = null,
    @SerialName("body_probe_kb") val bodyProbeKb: Int? = null,
    @SerialName("quic_probes") val quicProbes: List<QuicEvidenceDto> = emptyList(),
    @SerialName("quic_ok") val quicOk: Boolean? = null,
    @SerialName("quic_rtt_ms") val quicRttMs: Int? = null,
    @SerialName("best_desync") val bestDesync: String? = null,
    val strategies: List<StrategyProbeResultDto> = emptyList(),
    val detail: String? = null,
    @SerialName("profile_id") val profileId: String? = null,
    @SerialName("service_id") val serviceId: String? = null,
    @SerialName("root_cause") val rootCause: BlockRootCause = BlockRootCause.NONE,
    @SerialName("winning_method") val winningMethod: DomainStrategyMethod? = null,
    @SerialName("smart_dns_id") val smartDnsId: String? = null,
    @SerialName("backup_smart_dns_id") val backupSmartDnsId: String? = null,
    @SerialName("proxy_node_id") val proxyNodeId: String? = null,
    @SerialName("lock_diagnosis") val lockDiagnosis: LockLayerStateDto? = null,
)

@Serializable
data class AvailabilityDiagSummaryDto(
    @SerialName("base_internet_ok") val baseInternetOk: Boolean = false,
    @SerialName("whitelist_active") val whitelistActive: Boolean = false,
    @SerialName("working_doh_servers") val workingDohServers: List<String> = emptyList(),
    @SerialName("quic_blocked") val quicBlocked: Boolean = false,
    @SerialName("telegram_ip_blocked") val telegramIpBlocked: Boolean = false,
    @SerialName("recommended_desync_mode") val recommendedDesyncMode: TcpDesyncMode? = null,
    @SerialName("recommended_strategy_label") val recommendedStrategyLabel: String? = null,
    @SerialName("recommended_category_modes") val recommendedCategoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    @SerialName("recommended_telegram_dc_ips") val recommendedTelegramDcIps: Map<Int, String> = emptyMap(),
    @SerialName("direct_ok_count") val directOkCount: Int = 0,
    @SerialName("bypass_ok_count") val bypassOkCount: Int = 0,
    @SerialName("blocked_count") val blockedCount: Int = 0,
    @SerialName("layered_unlock_count") val layeredUnlockCount: Int = 0,
    @SerialName("verdict_code") val verdictCode: String = "",
    @SerialName("resolved_service_strategies") val resolvedServiceStrategies: Map<String, ResolvedDomainStrategy> = emptyMap(),
    @SerialName("working_smart_dns") val workingSmartDns: List<String> = emptyList(),
    @SerialName("strategy_stats_delta") val strategyStatsDelta: Map<String, List<Int>> = emptyMap(),
    @SerialName("verified_quic_services") val verifiedQuicServices: List<String> = emptyList(),
    @SerialName("recommended_fake_sni") val recommendedFakeSni: String? = null,
)

@Serializable
data class DiagProgressEventDto(
    val event: String = "diag_progress",
    val stage: String = "",
    @SerialName("progress_pct") val progressPct: Int = 0,
    @SerialName("elapsed_ms") val elapsedMs: Int = 0,
    val category: String? = null,
    @SerialName("target_id") val targetId: String? = null,
    @SerialName("target_label") val targetLabel: String? = null,
    val status: String? = null,
    val strategy: String? = null,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val detail: String? = null,
    @SerialName("profile_id") val profileId: String? = null,
    @SerialName("root_cause") val rootCause: String? = null,
)

@Serializable
data class AvailabilityDiagReportDto(
    val ok: Boolean = false,
    val mode: AvailabilityDiagMode = AvailabilityDiagMode.QUICK,
    @SerialName("elapsed_ms") val elapsedMs: Int = 0,
    val summary: AvailabilityDiagSummaryDto = AvailabilityDiagSummaryDto(),
    val targets: List<ServiceTargetReportDto> = emptyList(),
    val partial: Boolean = false,
    val error: String? = null,
)

/**
 * Pure formatters for `LocalCompat` map/override UI fields (JVM-testable).
 */
object LocalCompatFormatters {
    fun parseTelegramDcIps(raw: String): Map<Int, String> {
        val out = linkedMapOf<Int, String>()
        for (token in raw.split(',', '\n', ';')) {
            val trimmed = token.trim()
            if (trimmed.isEmpty()) continue
            val colonIdx = trimmed.indexOf(':')
            if (colonIdx <= 0) continue
            val dc = trimmed.substring(0, colonIdx).trim().toIntOrNull() ?: continue
            val ip = trimmed.substring(colonIdx + 1).trim()
            if (dc in 1..5 && ip.isNotEmpty() && !ip.any { it.isWhitespace() }) {
                out[dc] = ip
            }
        }
        return out
    }

    fun formatTelegramDcIps(map: Map<Int, String>): String =
        map.entries
            .sortedBy { it.key }
            .joinToString(", ") { (dc, ip) -> "$dc:$ip" }

    private val ipv4LiteralRegex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun normalizeCfProxyDomain(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.isEmpty() || s.any { it.isWhitespace() || it.code < 0x20 }) return null
        if (s.startsWith("https://")) s = s.removePrefix("https://")
        else if (s.startsWith("http://")) s = s.removePrefix("http://")
        else if ("://" in s) return null
        s = s.substringBefore('/').substringBefore('?').substringBefore('#').trimEnd('.')
        if (s.isEmpty() || s.length > 253 || ':' in s || '@' in s) return null
        if (ipv4LiteralRegex.matches(s)) return null
        if (s == "web.telegram.org" || s.endsWith(".web.telegram.org")) return null
        val labels = s.split('.')
        if (labels.size < 2) return null
        val valid = labels.all { label ->
            label.isNotEmpty() &&
                label.length <= 63 &&
                !label.startsWith('-') &&
                !label.endsWith('-') &&
                label.all { ch -> (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-' }
        }
        return if (valid) s else null
    }

    fun parseCfProxyDomains(raw: String): List<String> {
        val out = linkedSetOf<String>()
        for (token in raw.split(',', ';', '\n', '\r', ' ', '\t')) {
            normalizeCfProxyDomain(token)?.let { out += it }
        }
        return out.toList()
    }

    fun formatCfProxyDomains(domains: List<String>): String =
        domains.mapNotNull(::normalizeCfProxyDomain).distinct().joinToString(", ")
}

@Serializable
enum class StrategyControlMode {
    @SerialName("autonomous")
    AUTONOMOUS,

    @SerialName("manual")
    MANUAL,
}

enum class AutoTunePhase {
    IDLE,
    PROBING,
    APPLIED,
    PARTIAL,
    RESTORED_CACHE,
    DEGRADED_RETRY,
    MANUAL_OVERRIDE,
    OFFLINE,
    EXTERNAL_PROXY,
}

data class AutoTuneServiceBadge(
    val category: String,
    val label: String,
    val status: String,
    val strategy: String? = null,
    val rttMs: Int? = null,
    val ttfbMs: Int? = null,
    val throughputKbps: Int? = null,
    val isProbing: Boolean = false,
    val detail: String? = null,
    val gatewayIp: String? = null,
    val profileId: String? = null,
    val rootCause: BlockRootCause = BlockRootCause.NONE,
    val smartDnsHost: String? = null,
    val runtimeDegraded: Boolean = false,
    val confirmed: Boolean = false,
    val usingReserve: Boolean = false,
    val role: String? = null,
    val httpCode: Int? = null,
    val checkedAtMs: Long? = null,
    val lockDiagnosis: LockLayerStateDto? = null,
)

data class AutoTuneSnapshot(
    val controlMode: StrategyControlMode = StrategyControlMode.AUTONOMOUS,
    val phase: AutoTunePhase = AutoTunePhase.IDLE,
    val networkTransport: String = "other",
    val networkKey: String? = null,
    val activeGlobalMode: TcpDesyncMode = TcpDesyncMode.AUTO,
    val activeCategoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    val services: List<AutoTuneServiceBadge> = emptyList(),
    val lastRunElapsedMs: Int? = null,
    val lastUpdatedMs: Long = 0L,
    val lastReport: AvailabilityDiagReportDto? = null,
    val nextRetryAtMs: Long? = null,
    val retryDeadlineMonoMs: Long? = null,
    val retryAttempt: Int = 0,
    val retryLimit: Int = 0,
    val retryService: String? = null,
    val retryProfile: String? = null,
    val retryRole: String? = null,
    val retryHttpCode: Int? = null,
    val pauseReason: String? = null,
    val pendingApply: Boolean = false,
    val progressPass: Int = 0,
    val lastPassElapsedMs: Int = 0,
    val learnedNetworksCount: Int = 0,
    val progressPct: Int = 0,
    val currentStage: String = "",
    val probingElapsedMs: Int = 0,
    val discoveredTelegramDcIps: Map<Int, String> = emptyMap(),
    val workingSmartDns: List<String> = emptyList(),
)
