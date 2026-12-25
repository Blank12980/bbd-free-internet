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

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class ProfileConfig(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    @SerialName("profile_id") val profileId: String = "default",
    val name: String = "Default",
    val revision: Long = 1L,
    @SerialName("kill_switch") val killSwitch: KillSwitchMode = KillSwitchMode.SELECTIVE,
    val scope: ScopeConfig = ScopeConfig.AllApps,
    @SerialName("default_rule") val defaultRule: AppRule = AppRule(),
    @SerialName("app_rules") val appRules: Map<String, AppRule> = emptyMap(),
    val nodes: List<NodeConfig> = listOf(NodeConfig.directDefault()),
    val dns: DnsConfig = DnsConfig.SystemTunnel,
    @SerialName("lan_policy") val lanPolicy: LanPolicy = LanPolicy.BLOCK,
    @SerialName("captive_portal_policy")
    val captivePortalPolicy: CaptivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
    val mtu: MtuConfig = MtuConfig(),
    @SerialName("auto_routing") val autoRouting: Boolean = true,
    @SerialName("allow_ipv6") val allowIpv6: Boolean = true,
    @SerialName("rule_precedence") val rulePrecedence: RulePrecedenceMode = RulePrecedenceMode.APP_RULES_FIRST,
    @SerialName("domain_profiles") val domainProfiles: List<DomainProfileConfig> = emptyList(),
    @SerialName("smart_dns_catalog") val smartDnsCatalog: List<SmartDnsProvider> = emptyList(),
) {
    fun hasEnabledExternalNode(): Boolean =
        nodes.any { it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat }
}

@Serializable
enum class RulePrecedenceMode {
    @SerialName("app_rules_first")
    APP_RULES_FIRST,

    @SerialName("domain_profiles_first")
    DOMAIN_PROFILES_FIRST,
}

@Serializable
enum class DomainStrategyMethod {
    @SerialName("direct")
    DIRECT,

    @SerialName("dpi_desync")
    DPI_DESYNC,

    @SerialName("smart_dns")
    SMART_DNS,

    @SerialName("smart_dns_with_desync")
    SMART_DNS_WITH_DESYNC,

    @SerialName("user_proxy")
    USER_PROXY,

    @SerialName("wss_relay")
    WSS_RELAY,

    @SerialName("telegram_ws")
    TELEGRAM_WS,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
enum class BlockRootCause {
    @SerialName("none")
    NONE,

    @SerialName("dns_poisoned")
    DNS_POISONED,

    @SerialName("path_dpi_tls")
    PATH_DPI_TLS,

    @JsonNames("path_dpi16k_throttle")
    @SerialName("path_dpi_16k_throttle")
    PATH_DPI_16K_THROTTLE,

    @SerialName("path_ip_blocked")
    PATH_IP_BLOCKED,

    @SerialName("path_cert_mitm")
    PATH_CERT_MITM,

    @SerialName("service_geo_blocked")
    SERVICE_GEO_BLOCKED,

    @SerialName("service_waf_challenge")
    SERVICE_WAF_CHALLENGE,

    @SerialName("both_path_and_service")
    BOTH_PATH_AND_SERVICE,

    @SerialName("service_outage")
    SERVICE_OUTAGE,
    @SerialName("service_rate_limited")
    SERVICE_RATE_LIMITED,
    @SerialName("service_access_denied")
    SERVICE_ACCESS_DENIED,
    @SerialName("inconclusive")
    INCONCLUSIVE,

    @SerialName("network_offline")
    NETWORK_OFFLINE,
}

@Serializable
enum class SmartDnsProtocol {
    @SerialName("doh")
    DOH,

    @SerialName("dot")
    DOT,
}

@Serializable
data class SmartDnsProvider(
    val id: String,
    val label: String,
    val host: String,
    val port: Int = 443,
    val path: String = "/dns-query",
    val protocol: SmartDnsProtocol = SmartDnsProtocol.DOH,
    @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
    val enabled: Boolean = true,
    @SerialName("prefer_ipv4") val preferIpv4: Boolean = true,
    @SerialName("is_custom") val isCustom: Boolean = false,
)

@Serializable
data class DomainProbeSpec(
    val host: String,
    val port: Int = 443,
    @SerialName("http_path") val httpPath: String = "/",
    @SerialName("ok_http_statuses") val okHttpStatuses: List<Int> = emptyList(),
    @SerialName("geo_block_markers") val geoBlockMarkers: List<String> = emptyList(),
    @SerialName("check_geo_block") val checkGeoBlock: Boolean = false,
    @SerialName("check_body_20kb") val checkBody20kb: Boolean = false,
    @SerialName("check_quic") val checkQuic: Boolean = false,
    @SerialName("check_ws_upgrade") val checkWsUpgrade: Boolean = false,
    @SerialName("is_tls") val isTls: Boolean = true,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("type")
sealed class DomainRouteAction {
    @Serializable
    @SerialName("auto")
    data object Auto : DomainRouteAction()

    @Serializable
    @SerialName("direct")
    data object Direct : DomainRouteAction()

    @Serializable
    @SerialName("dpi_desync")
    data class DpiDesync(
        val mode: TcpDesyncMode = TcpDesyncMode.AUTO,
    ) : DomainRouteAction()

    @Serializable
    @SerialName("smart_dns")
    data class SmartDns(
        @SerialName("provider_id") val providerId: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode? = null,
    ) : DomainRouteAction()

    @Serializable
    @SerialName("node")
    data class Node(
        @SerialName("node_id") val nodeId: String,
    ) : DomainRouteAction()

    @Serializable
    @SerialName("block")
    data object Block : DomainRouteAction()
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("mode")
sealed class DomainDnsPolicy {
    @Serializable
    @SerialName("auto")
    data object Auto : DomainDnsPolicy()

    @Serializable
    @SerialName("clean_doh")
    data object CleanDoh : DomainDnsPolicy()

    @Serializable
    @SerialName("smart_dns")
    data class SmartDns(
        @SerialName("provider_id") val providerId: String? = null,
    ) : DomainDnsPolicy()

    @Serializable
    @SerialName("custom_doh")
    data class CustomDoh(
        val url: String,
        @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
    ) : DomainDnsPolicy()

    @Serializable
    @SerialName("custom_dot")
    data class CustomDot(
        val host: String,
        val port: Int = 853,
        @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
    ) : DomainDnsPolicy()

    @Serializable
    @SerialName("system_tunnel")
    data object SystemTunnel : DomainDnsPolicy()
}

@Serializable
enum class LockLayer {
    @SerialName("whitelist")
    WHITELIST,

    @SerialName("tspu")
    TSPU,

    @SerialName("target_site")
    TARGET_SITE,
}

@Serializable
data class LockLayerStateDto(
    @SerialName("whitelist_blocked") val whitelistBlocked: Boolean = false,
    @SerialName("whitelist_bypass") val whitelistBypass: String? = null,
    @SerialName("tspu_blocked") val tspuBlocked: Boolean = false,
    @SerialName("tspu_kind") val tspuKind: String? = null,
    @SerialName("tspu_bypass") val tspuBypass: String? = null,
    @SerialName("target_site_blocked") val targetSiteBlocked: Boolean = false,
    @SerialName("target_site_kind") val targetSiteKind: String? = null,
    @SerialName("target_site_bypass") val targetSiteBypass: String? = null,
    val unlocked: Boolean = false,
) {
    val activeLayersCount: Int
        get() = (if (whitelistBlocked) 1 else 0) +
            (if (tspuBlocked) 1 else 0) +
            (if (targetSiteBlocked) 1 else 0)

    val allThreeLayers: Boolean
        get() = whitelistBlocked && tspuBlocked && targetSiteBlocked
}

@Serializable
data class ResolvedDomainStrategy(
    val method: DomainStrategyMethod = DomainStrategyMethod.DIRECT,
    @SerialName("root_cause") val rootCause: BlockRootCause = BlockRootCause.NONE,
    @SerialName("desync_mode") val desyncMode: TcpDesyncMode? = null,
    @SerialName("tcp_mss") val tcpMss: Int? = null,
    @SerialName("smart_dns_id") val smartDnsId: String? = null,
    @SerialName("backup_smart_dns_id") val backupSmartDnsId: String? = null,
    @SerialName("proxy_node_id") val proxyNodeId: String? = null,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val detail: String? = null,
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("active_layers") val activeLayers: List<LockLayer> = emptyList(),
    @SerialName("outer_desync_mode") val outerDesyncMode: TcpDesyncMode? = null,
    @SerialName("edge_ip_override") val edgeIpOverride: String? = null,
    @SerialName("edge_port_override") val edgePortOverride: Int? = null,
)

@Serializable
data class DomainServiceRule(
    val id: String,
    val label: String,
    val enabled: Boolean = true,
    val domains: List<String> = emptyList(),
    val cidrs: List<String> = emptyList(),
    val action: DomainRouteAction = DomainRouteAction.Auto,
    @SerialName("dns_policy") val dnsPolicy: DomainDnsPolicy = DomainDnsPolicy.Auto,
    @SerialName("block_quic_443") val blockQuic443: Boolean = false,
    @SerialName("udp_voice_compat") val udpVoiceCompat: Boolean = false,
    @SerialName("telegram_ws_bridge") val telegramWsBridge: Boolean = false,
    val probes: List<DomainProbeSpec> = emptyList(),
    @SerialName("resolved_binding") val resolvedBinding: ResolvedDomainStrategy? = null,
    @OptIn(ExperimentalSerializationApi::class)
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("resolved_by_host") val resolvedByHost: Map<String, ResolvedDomainStrategy> = emptyMap(),
)

@Serializable
data class DomainProfileConfig(
    val id: String,
    val name: String,
    val description: String = "",
    val enabled: Boolean = true,
    val builtin: Boolean = false,
    @SerialName("strategy_chain") val strategyChain: List<DomainStrategyMethod> = emptyList(),
    val rules: List<DomainServiceRule> = emptyList(),
)

@Serializable
enum class KillSwitchMode {
    @SerialName("auto_direct_allowed")
    AUTO_DIRECT_ALLOWED,

    @SerialName("selective")
    SELECTIVE,

    @SerialName("strict")
    STRICT,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("mode")
sealed class ScopeConfig {
    @Serializable
    @SerialName("all_apps")
    data object AllApps : ScopeConfig()

    @Serializable
    @SerialName("allow_list")
    data class AllowList(val packages: Set<String> = emptySet()) : ScopeConfig()

    @Serializable
    @SerialName("deny_list")
    data class DenyList(val packages: Set<String> = emptySet()) : ScopeConfig()
}

@Serializable
data class AppRule(
    val kind: AppRuleKind = AppRuleKind.AUTO,
    val quality: QualityProfile = QualityProfile.DEFAULT,
    @SerialName("allow_direct") val allowDirect: Boolean = true,
    @SerialName("allowed_nodes") val allowedNodes: List<String> = emptyList(),
    @SerialName("dns_override") val dnsOverride: DnsConfig? = null,
)

@Serializable
enum class AppRuleKind {
    @SerialName("auto")
    AUTO,

    @SerialName("direct_only")
    DIRECT_ONLY,

    @SerialName("mandatory_node")
    MANDATORY_NODE,

    @SerialName("mandatory_tunnel")
    MANDATORY_TUNNEL,

    @SerialName("blocked")
    BLOCKED,
}

@Serializable
enum class QualityProfile {
    @SerialName("default")
    DEFAULT,

    @SerialName("voice")
    VOICE,

    @SerialName("video")
    VIDEO,

    @SerialName("files")
    FILES,

    @SerialName("saver")
    SAVER,
}

@Serializable
data class NodeConfig(
    val id: String,
    val name: String,
    val enabled: Boolean = true,
    val priority: Int = 100,
    val kind: NodeKind,
) {
    companion object {
        fun directDefault(): NodeConfig =
            NodeConfig(
                id = "direct",
                name = "Direct",
                enabled = true,
                priority = 100,
                kind = NodeKind.Direct,
            )
    }
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
enum class TcpDesyncMode {
    @SerialName("auto")
    AUTO,

    @SerialName("raw_split")
    RAW_SPLIT,

    @JsonNames("raw_multi_split")
    @SerialName("raw_multisplit")
    RAW_MULTI_SPLIT,

    @SerialName("mss_split")
    MSS_SPLIT,

    @SerialName("disorder")
    DISORDER,

    @SerialName("split")
    SPLIT,

    @SerialName("oob")
    OOB,

    @SerialName("dis_oob")
    DIS_OOB,

    @SerialName("hybrid_tlsrec_oob")
    HYBRID_TLSREC_OOB,

    @SerialName("hybrid_mss_oob")
    HYBRID_MSS_OOB,

    @SerialName("hybrid_disorder_tlsrec")
    HYBRID_DISORDER_TLSREC,

    @SerialName("oob_multisplit")
    OOB_MULTISPLIT,

    @SerialName("ttl2_disorder_mss")
    TTL2_DISORDER_MSS,

    @SerialName("ttl3_disorder_oob")
    TTL3_DISORDER_OOB,

    @SerialName("tlsrec_ver_fuzz")
    TLSREC_VER_FUZZ,

    @SerialName("sni_micro_ladder")
    SNI_MICRO_LADDER,

    @SerialName("hybrid_winclamp_oob")
    HYBRID_WINCLAMP_OOB,

    @SerialName("split1_oob_sni")
    SPLIT1_OOB_SNI,

    @SerialName("oob_pos1")
    OOB_POS1,

    @SerialName("fake_ttl_tlsrec")
    FAKE_TTL_TLSREC,

    @SerialName("fake_ttl_oob")
    FAKE_TTL_OOB,

    @SerialName("split1_disorder_sni")
    SPLIT1_DISORDER_SNI,

    @SerialName("disorder1_tlsrec_sni")
    DISORDER1_TLSREC_SNI,

    @SerialName("host_fake_split")
    HOST_FAKE_SPLIT,

    @SerialName("fake_ttl3_tlsrec_oob")
    FAKE_TTL3_TLSREC_OOB,

    @SerialName("multi_disorder_sni")
    MULTI_DISORDER_SNI,

    @SerialName("winclamp_mss_disorder")
    WINCLAMP_MSS_DISORDER,

    @SerialName("early_two")
    EARLY_TWO,

    @SerialName("early_four")
    EARLY_FOUR,

    @SerialName("early_name")
    EARLY_NAME,

    @SerialName("early_two_paced")
    EARLY_TWO_PACED,

    @SerialName("early_four_paced")
    EARLY_FOUR_PACED,

    @SerialName("early_name_paced")
    EARLY_NAME_PACED,

    @SerialName("early_two_hold")
    EARLY_TWO_HOLD,

    @SerialName("early_name_hold")
    EARLY_NAME_HOLD,

    @SerialName("tlsrec_micro_16")
    TLSREC_MICRO_16,

    @SerialName("tlsrec_micro_sni_oob")
    TLSREC_MICRO_SNI_OOB,

    @SerialName("disorder_sni_hold")
    DISORDER_SNI_HOLD,

    @SerialName("fake_ttl_early_name")
    FAKE_TTL_EARLY_NAME,

    @SerialName("early_two_oob")
    EARLY_TWO_OOB,

    @SerialName("tlsrec_micro_8")
    TLSREC_MICRO_8,

    @SerialName("tlsrec_rand_micro")
    TLSREC_RAND_MICRO,

    @SerialName("tlsrec_sni_split_hold")
    TLSREC_SNI_SPLIT_HOLD,

    @SerialName("fake_ttl_micro_sni")
    FAKE_TTL_MICRO_SNI,

    @SerialName("stms_tiny_split")
    STMS_TINY_SPLIT,

    @SerialName("disorder_early_two_oob")
    DISORDER_EARLY_TWO_OOB,

    @SerialName("http_host_micro_split")
    HTTP_HOST_MICRO_SPLIT,
    ;

    fun wireName(): String = when (this) {
        RAW_MULTI_SPLIT -> "raw_multisplit"
        else -> name.lowercase()
    }

    fun matchesRustStrategy(token: String): Boolean = fromRustStrategy(token) == this

    companion object {
        fun fromRustStrategy(token: String): TcpDesyncMode? {
            val norm = token.trim().lowercase()
            if (norm.isEmpty()) return null
            return when (norm) {
                "raw_split_sni", "split_sni" -> RAW_SPLIT
                "raw_multisplit", "raw_multi_split" -> RAW_MULTI_SPLIT
                "dis_oob", "disoob" -> DIS_OOB
                "oob", "raw_oob" -> OOB
                "disorder", "raw_disorder" -> DISORDER
                "geneva_composite" -> FAKE_TTL_TLSREC
                "sni_padding_split" -> SNI_MICRO_LADDER
                else -> entries.firstOrNull { it.wireName() == norm }
            }
        }
    }
}

@Serializable
sealed class NodeKind {
    @Serializable
    @SerialName("direct")
    data object Direct : NodeKind()

    @Serializable
    @SerialName("local_compat")
    data class LocalCompat(
        @SerialName("tcp_split_pos") val tcpSplitPos: Int? = 2,
        @SerialName("tls_record_split") val tlsRecordSplit: Boolean = true,
        @SerialName("udp_decoy_count") val udpDecoyCount: Int = 1,
        @SerialName("quic_upgrade_v2") val quicUpgradeV2: Boolean = false,
        @SerialName("udplen_padding") val udplenPadding: Int = 0,
        @SerialName("prefer_ipv4") val preferIpv4: Boolean = false,
        @SerialName("split_delay_ms") val splitDelayMs: Int = 0,
        @SerialName("block_quic_443") val blockQuic443: Boolean = false,
        @SerialName("udp_voice_compat") val udpVoiceCompat: Boolean = false,
        @SerialName("http_host_mix") val httpHostMix: Boolean = false,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("fake_ttl") val fakeTtl: Int = 6,
        @SerialName("telegram_ws_bridge") val telegramWsBridge: Boolean = false,
        @SerialName("tcp_mss") val tcpMss: Int? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("preferred_addresses") val preferredAddresses: Map<String, List<String>> = emptyMap(),
        @SerialName("sni_strategy_map") val sniStrategyMap: Map<String, TcpDesyncMode> = emptyMap(),
        @SerialName("telegram_dc_ips") val telegramDcIps: Map<Int, String> = emptyMap(),
        @SerialName("telegram_ws_relay_url") val telegramWsRelayUrl: String? = null,
        @SerialName("telegram_cf_proxy_enabled") val telegramCfProxyEnabled: Boolean = true,
        @SerialName("telegram_cf_proxy_ws80") val telegramCfProxyWs80: Boolean = true,
        @SerialName("telegram_cf_proxy_domains") val telegramCfProxyDomains: List<String> = emptyList(),
    ) : NodeKind()

    @Serializable
    data class AmneziaWgConfig(
        val jc: Int = 4,
        val jmin: Int = 40,
        val jmax: Int = 70,
        val s1: Int = 0,
        val s2: Int = 0,
        val s3: Int = 0,
        val s4: Int = 0,
        val h1: Long = 1L,
        @SerialName("h1_max") val h1Max: Long? = null,
        val h2: Long = 2L,
        @SerialName("h2_max") val h2Max: Long? = null,
        val h3: Long = 3L,
        @SerialName("h3_max") val h3Max: Long? = null,
        val h4: Long = 4L,
        @SerialName("h4_max") val h4Max: Long? = null,
        val i1: String? = null,
        val i2: String? = null,
        val i3: String? = null,
        val i4: String? = null,
        val i5: String? = null,
    ) {
        fun validate(): String? {
            if (jc !in 0..128) return "Jc must be 0..128"
            if (jmin !in 0..1280 || jmax !in 0..1280 || jmin > jmax) {
                return "Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280"
            }
            if (jc > 0 && jmax < 1) return "Jmax must be >= 1 when Jc > 0"
            if (s1 !in 0..1132) return "S1 must be 0..1132"
            if (s2 !in 0..1188 || s3 !in 0..1188 || s4 !in 0..1188) {
                return "S2-S4 must be 0..1188"
            }
            if (s1 + 56 == s2) return "S1 + 56 must not equal S2"
            if (s1 + 84 == s3) return "S1 + 84 must not equal S3"
            if (s2 + 28 == s3) return "S2 + 28 must not equal S3"
            val ranges = listOf(
                h1 to (h1Max ?: h1),
                h2 to (h2Max ?: h2),
                h3 to (h3Max ?: h3),
                h4 to (h4Max ?: h4),
            )
            if (ranges.any { (lo, hi) -> lo !in 1L..4_294_967_295L || hi !in lo..4_294_967_295L }) {
                return "H1-H4 ranges must be within 1..4294967295 with max >= min"
            }
            val sorted = ranges.sortedBy { it.first }
            for (i in 0 until sorted.lastIndex) {
                if (sorted[i + 1].first <= sorted[i].second) {
                    return "H1-H4 ranges must not overlap"
                }
            }
            for ((label, expr) in listOf("I1" to i1, "I2" to i2, "I3" to i3, "I4" to i4, "I5" to i5)) {
                val trimmed = expr?.trim().orEmpty()
                if (trimmed.isNotEmpty()) {
                    val err = validateCpsExpr(trimmed)
                    if (err != null) return "$label: $err"
                }
            }
            return null
        }

        private fun validateCpsExpr(expr: String): String? {
            var pos = 0
            var totalBytes = 0
            while (pos < expr.length) {
                while (pos < expr.length && expr[pos].isWhitespace()) pos++
                if (pos >= expr.length) break
                if (expr[pos] != '<') return "unexpected character outside CPS tag"
                val close = expr.indexOf('>', pos + 1)
                if (close < 0) return "unclosed CPS tag"
                val tag = expr.substring(pos + 1, close).trim()
                if (tag.isEmpty()) return "empty CPS tag"
                val parts = tag.split(Regex("\\s+"))
                when (parts[0]) {
                    "b" -> {
                        if (parts.size != 2) {
                            return "invalid <b> hex tag"
                        }
                        val rawHex = parts[1]
                        val hex = if (rawHex.startsWith("0x", ignoreCase = true)) rawHex.substring(2) else rawHex
                        if (hex.isEmpty() || hex.length % 2 != 0 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                            return "invalid <b> hex payload"
                        }
                        totalBytes += hex.length / 2
                    }
                    "c", "t" -> {
                        if (parts.size != 1) return "invalid <${parts[0]}> tag"
                        totalBytes += 4
                    }
                    "r", "rc", "rd" -> {
                        if (parts.size != 2) return "invalid <${parts[0]}> tag"
                        val n = parts[1].toIntOrNull() ?: return "invalid <${parts[0]}> length"
                        if (n !in 1..1400) return "<${parts[0]}> length must be 1..1400"
                        totalBytes += n
                    }
                    else -> return "unknown CPS tag <${parts[0]}>"
                }
                if (totalBytes > 1400) return "CPS expression exceeds 1400 bytes"
                pos = close + 1
            }
            return null
        }

        companion object {
            fun generateRandom(rng: java.util.Random = java.security.SecureRandom()): AmneziaWgConfig {
                val jc = 3 + rng.nextInt(5)
                val jmin = 40 + rng.nextInt(21)
                val jmax = jmin + 30 + rng.nextInt(71)
                val s1 = 15 + rng.nextInt(136)
                var s2 = 15 + rng.nextInt(136)
                while (s1 + 56 == s2) {
                    s2 = 15 + rng.nextInt(136)
                }
                val hs = linkedSetOf<Long>()
                while (hs.size < 4) {
                    hs += (5L + rng.nextInt(Int.MAX_VALUE - 5).toLong())
                }
                val list = hs.toList()
                return AmneziaWgConfig(
                    jc = jc,
                    jmin = jmin,
                    jmax = jmax,
                    s1 = s1,
                    s2 = s2,
                    h1 = list[0],
                    h2 = list[1],
                    h3 = list[2],
                    h4 = list[3],
                )
            }
        }
    }

    @Serializable
    @SerialName("wire_guard")
    data class WireGuard(
        @SerialName("endpoint_host") val endpointHost: String,
        @SerialName("endpoint_port") val endpointPort: Int,
        @SerialName("local_ipv4") val localIpv4: String? = "10.0.0.2/32",
        @SerialName("local_ipv6") val localIpv6: String? = null,
        @SerialName("peer_public_key_b64") val peerPublicKeyB64: String,
        @SerialName("private_key_ref") val privateKeyRef: String,
        @SerialName("preshared_key_ref") val presharedKeyRef: String? = null,
        @SerialName("allowed_ips") val allowedIps: List<String> = listOf("0.0.0.0/0"),
        @SerialName("keepalive_secs") val keepaliveSecs: Int? = 25,
        val mtu: Int = 1280,
        val obfuscation: AmneziaWgConfig? = null,
    ) : NodeKind()

    @Serializable
    @SerialName("socks5")
    data class Socks5(
        val host: String,
        val port: Int,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("udp_associate") val udpAssociate: Boolean = true,
        @SerialName("remote_dns") val remoteDns: Boolean = true,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_insecure_plaintext_auth") val allowInsecurePlaintextAuth: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("http_proxy")
    data class HttpProxy(
        val host: String,
        val port: Int,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_insecure_plaintext_auth") val allowInsecurePlaintextAuth: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("https_proxy")
    data class HttpsProxy(
        val host: String,
        val port: Int,
        @SerialName("sni_override") val sniOverride: String? = null,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_classical_curves_fallback") val allowClassicalCurvesFallback: Boolean = true,
        // Preserve the canonical JSON and checksum of existing profile containers.
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("connect_udp") val connectUdp: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("wss_relay")
    data class WssRelay(
        val url: String,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("backup_urls") val backupUrls: List<String> = emptyList(),
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class TlsFingerprintPreset {
        @SerialName("default")
        DEFAULT,

        @SerialName("firefox")
        FIREFOX,

        @SerialName("okhttp")
        OKHTTP,

        @SerialName("chrome")
        CHROME,
    }

    @Serializable
    enum class VlessTransport {
        @SerialName("tcp")
        TCP,

        @SerialName("ws")
        WS,

        @SerialName("xhttp")
        XHTTP,
    }

    @Serializable
    enum class XhttpMode {
        @SerialName("packet_up")
        PACKET_UP,

        @SerialName("stream_one")
        STREAM_ONE,
    }

    @Serializable
    @SerialName("vless")
    data class Vless(
        val host: String,
        val port: Int,
        @SerialName("uuid_ref") val uuidRef: String,
        val transport: VlessTransport = VlessTransport.TCP,
        @SerialName("xhttp_mode") val xhttpMode: XhttpMode = XhttpMode.PACKET_UP,
        val path: String? = null,
        @SerialName("host_header") val hostHeader: String? = null,
        @SerialName("download_url") val downloadUrl: String? = null,
        val tls: Boolean = true,
        val sni: String = "",
        val fingerprint: TlsFingerprintPreset = TlsFingerprintPreset.DEFAULT,
        @SerialName("sni_push_out") val sniPushOut: Boolean = false,
        @SerialName("reality_public_key_b64") val realityPublicKeyB64: String? = null,
        @SerialName("reality_short_id_hex") val realityShortIdHex: String? = null,
        val flow: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("xmux_max_connections") val xmuxMaxConnections: Int = 2,
        @SerialName("xmux_max_requests") val xmuxMaxRequests: Int = 600,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("hysteria2")
    data class Hysteria2(
        val host: String,
        val port: Int,
        @SerialName("port_hopping") val portHopping: String? = null,
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("salamander_password_ref") val salamanderPasswordRef: String? = null,
        val sni: String = "",
        @SerialName("pin_sha256_hex") val pinSha256Hex: String? = null,
        val insecure: Boolean = false,
        @SerialName("up_mbps") val upMbps: Int = 0,
        @SerialName("down_mbps") val downMbps: Int = 0,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    enum class WarpMode {
        @SerialName("wire_guard_awg")
        WIRE_GUARD_AWG,

        @SerialName("masque_h3")
        MASQUE_H3,
    }

    @Serializable
    @SerialName("warp")
    data class Warp(
        val mode: WarpMode = WarpMode.WIRE_GUARD_AWG,
        @SerialName("endpoint_host") val endpointHost: String,
        @SerialName("endpoint_port") val endpointPort: Int,
        @SerialName("private_key_ref") val privateKeyRef: String? = null,
        @SerialName("peer_public_key_b64") val peerPublicKeyB64: String? = null,
        @SerialName("client_id_b64") val clientIdB64: String? = null,
        @SerialName("local_ipv4") val localIpv4: String? = null,
        @SerialName("local_ipv6") val localIpv6: String? = null,
        val mtu: Int = 1280,
        val obfuscation: AmneziaWgConfig? = null,
        @SerialName("chain_node_id") val chainNodeId: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    enum class TrustTunnelProtocol {
        @SerialName("auto")
        AUTO,

        @SerialName("http3")
        HTTP3,

        @SerialName("http2")
        HTTP2,
    }

    @Serializable
    @SerialName("trust_tunnel")
    data class TrustTunnel(
        val host: String,
        val port: Int,
        val sni: String = "",
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        val protocol: TrustTunnelProtocol = TrustTunnelProtocol.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("any_tls")
    data class AnyTls(
        val host: String,
        val port: Int,
        val sni: String = "",
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("padding_scheme") val paddingScheme: String? = null,
        @SerialName("idle_session_check_interval_secs") val idleSessionCheckIntervalSecs: Int = 30,
        @SerialName("idle_session_timeout_secs") val idleSessionTimeoutSecs: Int = 30,
        @SerialName("min_idle_session") val minIdleSession: Int = 1,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("xhttp_relay")
    data class XhttpRelay(
        val url: String,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("backup_urls") val backupUrls: List<String> = emptyList(),
        @SerialName("download_url") val downloadUrl: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("max_packet_up_bytes") val maxPacketUpBytes: Int = 12_288,
        @SerialName("xmux_max_connections") val xmuxMaxConnections: Int = 2,
        @SerialName("xmux_max_requests") val xmuxMaxRequests: Int = 600,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val http2: Boolean = false,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("h2_header_fragmentation") val h2HeaderFragmentation: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class XdriveStorageMode {
        @SerialName("raw_template")
        RAW_TEMPLATE,

        @SerialName("s3_sigv4")
        S3_SIGV4,
    }

    @Serializable
    @SerialName("xdrive_relay")
    data class XdriveRelay(
        @SerialName("put_url_template") val putUrlTemplate: String,
        @SerialName("get_url_template") val getUrlTemplate: String,
        @SerialName("delete_url_template") val deleteUrlTemplate: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("slot_count") val slotCount: Int = 8,
        @SerialName("max_chunk_bytes") val maxChunkBytes: Int = 12_288,
        @SerialName("poll_interval_ms") val pollIntervalMs: Int = 150,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("storage_mode") val storageMode: XdriveStorageMode = XdriveStorageMode.RAW_TEMPLATE,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_region") val s3Region: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_access_key_id") val s3AccessKeyId: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_secret_key_ref") val s3SecretKeyRef: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("server_pubkey_hex") val serverPubkeyHex: String? = null,
    ) : NodeKind()

    @Serializable
    enum class ProxyPoolKind {
        @SerialName("proxy_ip")
        PROXY_IP,

        @SerialName("edge_tunnel")
        EDGE_TUNNEL,

        @SerialName("http_proxy_list")
        HTTP_PROXY_LIST,

        @SerialName("subscription_uri_list")
        SUBSCRIPTION_URI_LIST,
    }

    @Serializable
    enum class DnsTunnelTransport {
        @SerialName("doh")
        DOH,

        @SerialName("dot")
        DOT,

        @SerialName("udp")
        UDP,

        @SerialName("tcp")
        TCP,
    }

    @Serializable
    enum class DnsTunnelRecordType {
        @SerialName("txt")
        TXT,

        @SerialName("https_svc")
        HTTPS_SVC,

        @SerialName("aaaa")
        AAAA,
    }

    @Serializable
    enum class DnsTunnelProtocol {
        @SerialName("bootfi_arq")
        BOOTFI_ARQ,

        @SerialName("dnstt_compat")
        DNSTT_COMPAT,
    }

    @Serializable
    enum class TurnTransport {
        @SerialName("udp")
        UDP,

        @SerialName("tcp")
        TCP,

        @SerialName("tls")
        TLS,
    }

    @Serializable
    @SerialName("turn_relay")
    data class TurnRelay(
        val host: String,
        val port: Int,
        val transport: TurnTransport = TurnTransport.UDP,
        val sni: String = "",
        val username: String,
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("peer_addr") val peerAddr: String,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class WebRtcSfuMode {
        @SerialName("live_kit_ws")
        LIVE_KIT_WS,

        @SerialName("generic_web_socket")
        GENERIC_WEB_SOCKET,
    }

    @Serializable
    @SerialName("web_rtc_sfu")
    data class WebRtcSfu(
        @SerialName("signaling_url") val signalingUrl: String,
        val mode: WebRtcSfuMode = WebRtcSfuMode.LIVE_KIT_WS,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("peer_pubkey_hex") val peerPubkeyHex: String? = null,
        @SerialName("frame_pacing_ms") val framePacingMs: Int = 0,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class WasmAbiMode {
        @SerialName("byte_filter") BYTE_FILTER,
        @SerialName("water_v1") WATER_V1,
    }

    @Serializable
    @SerialName("wasm_transport")
    data class WasmTransport(
        @SerialName("upstream_url") val upstreamUrl: String,
        @SerialName("module_base64") val moduleBase64: String,
        @SerialName("signature_hex") val signatureHex: String,
        @SerialName("trusted_signer_pubkeys_hex") val trustedSignerPubkeysHex: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("abi_mode") val abiMode: WasmAbiMode = WasmAbiMode.BYTE_FILTER,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("max_memory_bytes") val maxMemoryBytes: Int = 4 * 1024 * 1024,
        @SerialName("fuel_per_call") val fuelPerCall: Long = 1_000_000L,
    ) : NodeKind()

    @Serializable
    @SerialName("proxy_pool")
    data class ProxyPool(
        @SerialName("source_url") val sourceUrl: String,
        @SerialName("pool_kind") val poolKind: ProxyPoolKind = ProxyPoolKind.PROXY_IP,
        @SerialName("worker_url") val workerUrl: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("vless_uuid_ref") val vlessUuidRef: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("refresh_interval_secs") val refreshIntervalSecs: Int = 1800,
        @SerialName("max_entries") val maxEntries: Int = 64,
    ) : NodeKind()

    @Serializable
    @SerialName("dns_tunnel")
    data class DnsTunnel(
        val domain: String,
        val resolver: String,
        val transport: DnsTunnelTransport = DnsTunnelTransport.DOH,
        @SerialName("server_pubkey_hex") val serverPubkeyHex: String,
        @SerialName("max_label_bytes") val maxLabelBytes: Int = 63,
        @SerialName("max_qname_bytes") val maxQnameBytes: Int = 220,
        @SerialName("poll_interval_ms") val pollIntervalMs: Int = 120,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val resolvers: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("record_type") val recordType: DnsTunnelRecordType = DnsTunnelRecordType.TXT,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val protocol: DnsTunnelProtocol = DnsTunnelProtocol.BOOTFI_ARQ,
    ) : NodeKind()

    fun isExternalTunnel(): Boolean = this !is Direct && this !is LocalCompat
}

@Serializable
enum class DnsFallbackMode {
    @SerialName("strict")
    STRICT,

    @SerialName("balanced")
    BALANCED,

    @SerialName("max_availability")
    MAX_AVAILABILITY,
}

@Serializable
data class DnsBackupEndpoint(
    val url: String,
    @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
)

fun defaultBackupDohEndpoints(): List<DnsBackupEndpoint> = listOf(
    DnsBackupEndpoint(
        url = "https://dns.quad9.net/dns-query",
        bootstrapIps = listOf("9.9.9.9", "149.112.112.112"),
    ),
    DnsBackupEndpoint(
        url = "https://one.one.one.one/dns-query",
        bootstrapIps = listOf("1.1.1.1", "1.0.0.1"),
    ),
    DnsBackupEndpoint(
        url = "https://dns.google/dns-query",
        bootstrapIps = listOf("8.8.8.8", "8.8.4.4"),
    ),
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("mode")
sealed class DnsConfig {
    @Serializable
    @SerialName("system_tunnel")
    data object SystemTunnel : DnsConfig()

    @Serializable
    @SerialName("doh")
    data class DoH(
        val url: String,
        @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
        @SerialName("fallback_mode") val fallbackMode: DnsFallbackMode = DnsFallbackMode.BALANCED,
        @SerialName("backup_doh") val backupDoh: List<DnsBackupEndpoint> = defaultBackupDohEndpoints(),
        @SerialName("allow_plain_udp_fallback") val allowPlainUdpFallback: Boolean = false,
    ) : DnsConfig()

    @Serializable
    @SerialName("dot")
    data class DoT(
        val host: String,
        val port: Int = 853,
        @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
        @SerialName("fallback_mode") val fallbackMode: DnsFallbackMode = DnsFallbackMode.BALANCED,
        @SerialName("backup_doh") val backupDoh: List<DnsBackupEndpoint> = defaultBackupDohEndpoints(),
        @SerialName("allow_plain_udp_fallback") val allowPlainUdpFallback: Boolean = false,
    ) : DnsConfig()

    @Serializable
    @SerialName("plain_udp")
    data class PlainUdp(val servers: List<String> = listOf("1.1.1.1")) : DnsConfig()
}

@Serializable
enum class LanPolicy {
    @SerialName("block")
    BLOCK,

    @SerialName("allow_private_subnets")
    ALLOW_PRIVATE_SUBNETS,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("mode")
sealed class CaptivePortalPolicy {
    @Serializable
    @SerialName("block_until_user_action")
    data object BlockUntilUserAction : CaptivePortalPolicy()

    @Serializable
    @SerialName("temporary_bypass")
    data class TemporaryBypass(@SerialName("expires_at_ms") val expiresAtMs: Long) :
        CaptivePortalPolicy()
}

@Serializable
data class MtuConfig(
    @SerialName("tun_mtu") val tunMtu: Int = 1420,
    @SerialName("wireguard_mtu") val wireguardMtu: Int = 1280,
)

@Serializable
data class SecretBundleDto(
    val secrets: Map<String, String> = emptyMap(),
)

@Serializable
data class NetworkStateDto(
    val generation: Long = 1L,
    val identity: String = "default",
    val transport: String = "other",
    @SerialName("has_ipv4") val hasIpv4: Boolean = true,
    @SerialName("has_ipv6") val hasIpv6: Boolean = false,
    @SerialName("has_nat64") val hasNat64: Boolean = false,
    @SerialName("is_metered") val isMetered: Boolean = false,
    @SerialName("captive_portal") val captivePortal: Boolean = false,
    @SerialName("private_dns_mode") val privateDnsMode: String = "off",
    @SerialName("private_dns_server") val privateDnsServer: String? = null,
    @SerialName("dns_servers") val dnsServers: List<String> = emptyList(),
)

@Serializable
data class ValidationErrorDto(
    val path: String,
    val code: String,
    val message: String,
)

@Serializable
data class ValidationReportDto(
    val valid: Boolean,
    val errors: List<ValidationErrorDto> = emptyList(),
)

@Serializable
data class StartSessionResponseDto(
    val ok: Boolean,
    @SerialName("session_id") val sessionId: Long? = null,
    val error: String? = null,
)

@Serializable
data class UpdatePolicyResponseDto(
    val ok: Boolean,
    @SerialName("policy_version") val policyVersion: Long? = null,
    val error: String? = null,
)

@Serializable
data class NodeServiceCheckDto(
    val service: String,
    val host: String,
    val ok: Boolean,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val strategy: String? = null,
    val detail: String? = null,
)

@Serializable
data class ProbeNodeResponseDto(
    val ok: Boolean,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val tcp: Boolean = false,
    val udp: Boolean = false,
    val ipv4: Boolean = false,
    val ipv6: Boolean = false,
    val encrypted: Boolean = false,
    @SerialName("remote_dns") val remoteDns: Boolean = false,
    @SerialName("failure_class") val failureClass: String? = null,
    val error: String? = null,
    @SerialName("service_checks") val serviceChecks: List<NodeServiceCheckDto> = emptyList(),
)

enum class NodeHealthBadge {
    UNKNOWN,
    HEALTHY,
    COOLDOWN,
    NEEDS_FIX,
}

@Serializable
data class CapabilitySetDto(
    val tcp: Boolean = false,
    val udp: Boolean = false,
    val ipv4: Boolean = false,
    val ipv6: Boolean = false,
    @SerialName("encrypted_to_node") val encryptedToNode: Boolean = false,
    @SerialName("remote_dns") val remoteDns: Boolean = false,
)

@Serializable
data class CapabilityStateDto(
    val declared: CapabilitySetDto = CapabilitySetDto(),
    val verified: CapabilitySetDto? = null,
    @SerialName("verified_at_ms") val verifiedAtMs: Long? = null,
)

@Serializable
data class NodeStatusSnapshotDto(
    @SerialName("node_id") val nodeId: String,
    val health: JsonElement? = null,
    val capabilities: CapabilityStateDto = CapabilityStateDto(),
    @SerialName("consecutive_failures") val consecutiveFailures: Int = 0,
    @SerialName("success_count") val successCount: Long = 0,
    @SerialName("failure_count") val failureCount: Long = 0,
    @SerialName("last_rtt_ms") val lastRttMs: Int? = null,
) {
    fun parsedHealth(): Pair<NodeHealthBadge, String?> {
        val el = health ?: return NodeHealthBadge.UNKNOWN to null
        if (el is JsonPrimitive && el.isString) {
            return when (el.content) {
                "healthy" -> NodeHealthBadge.HEALTHY to null
                else -> NodeHealthBadge.UNKNOWN to null
            }
        }
        if (el is JsonObject) {
            if ("cooldown" in el) {
                val until = el["cooldown"]?.jsonObject?.get("until_ms")?.jsonPrimitive?.longOrNull
                return NodeHealthBadge.COOLDOWN to until?.toString()
            }
            if ("needs_fix" in el) {
                val reason = el["needs_fix"]?.jsonObject?.get("reason")?.jsonPrimitive?.content
                return NodeHealthBadge.NEEDS_FIX to reason
            }
        }
        return NodeHealthBadge.UNKNOWN to null
    }
}

@Serializable
data class EngineEventDto(
    @SerialName("timestamp_ms") val timestampMs: Long = 0L,
    @SerialName("session_id") val sessionId: Long = 0L,
    @SerialName("network_generation") val networkGeneration: Long = 0L,
    @SerialName("policy_version") val policyVersion: Long = 0L,
    val kind: JsonObject = JsonObject(emptyMap()),
) {
    val eventType: String
        get() = kind["event"]?.jsonPrimitive?.content ?: "unknown"

    val reason: String?
        get() = kind["reason"]?.jsonPrimitive?.content

    val appId: String?
        get() = kind["app_id"]?.jsonPrimitive?.content

    val isBlockAction: Boolean
        get() {
            val act = kind["action"]
            return act is JsonObject && act["action"]?.jsonPrimitive?.content == "block"
        }

    val isHealthyNodeEvent: Boolean
        get() {
            if (eventType != "node_health_changed") return false
            val h = kind["health"]
            return h is JsonPrimitive && h.content == "healthy"
        }
}

@Serializable
data class DnsRuntimeStatusDto(
    val transport: String = "unknown",
    @SerialName("provider_label") val providerLabel: String = "",
    @SerialName("using_fallback") val usingFallback: Boolean = false,
    @SerialName("fallback_reason") val fallbackReason: String? = null,
    @SerialName("last_success_ms") val lastSuccessMs: Long? = null,
    @SerialName("last_error_code") val lastErrorCode: String? = null,
    @SerialName("policy_version") val policyVersion: Long = 0L,
)

@Serializable
data class ServiceRuntimeHealthDto(
    @SerialName("success_count") val successCount: Long = 0L,
    @SerialName("failure_count") val failureCount: Long = 0L,
    @SerialName("stall_count") val stallCount: Long = 0L,
    @SerialName("fallback_count") val fallbackCount: Long = 0L,
    @SerialName("consecutive_failures") val consecutiveFailures: Int = 0,
    @SerialName("active_strategy") val activeStrategy: String? = null,
    @SerialName("last_failed_strategy") val lastFailedStrategy: String? = null,
    @SerialName("fallback_success_count") val fallbackSuccessCount: Long = 0L,
)

@Serializable
data class DiagnosticSnapshotDto(
    @SerialName("session_id") val sessionId: Long = 0,
    val active: Boolean = false,
    @SerialName("network_generation") val networkGeneration: Long = 0,
    @SerialName("policy_version") val policyVersion: Long = 0,
    @SerialName("network_identity") val networkIdentity: String = "",
    @SerialName("active_flows") val activeFlows: Long = 0,
    @SerialName("blocked_flows") val blockedFlows: Long = 0,
    @SerialName("total_up_bytes") val totalUpBytes: Long = 0,
    @SerialName("total_down_bytes") val totalDownBytes: Long = 0,
    val nodes: Map<String, NodeStatusSnapshotDto> = emptyMap(),
    @SerialName("recent_events") val recentEvents: List<EngineEventDto> = emptyList(),
    @SerialName("dns_status") val dnsStatus: DnsRuntimeStatusDto? = null,
    @SerialName("direct_up_bytes") val directUpBytes: Long = 0L,
    @SerialName("direct_down_bytes") val directDownBytes: Long = 0L,
    @SerialName("tunnel_up_bytes") val tunnelUpBytes: Long = 0L,
    @SerialName("tunnel_down_bytes") val tunnelDownBytes: Long = 0L,
    @SerialName("direct_established_flows") val directEstablishedFlows: Long = 0L,
    @SerialName("tunnel_established_flows") val tunnelEstablishedFlows: Long = 0L,
    @SerialName("cancelled_flows") val cancelledFlows: Long = 0L,
    @SerialName("queue_drop_full") val queueDropFull: Long = 0L,
    @SerialName("queue_drop_closed") val queueDropClosed: Long = 0L,
    @SerialName("dns_failed_flows") val dnsFailedFlows: Long = 0L,
    @SerialName("service_health") val serviceHealth: Map<String, ServiceRuntimeHealthDto> = emptyMap(),
)

@Serializable
data class NamedProfileSummary(
    val id: String,
    val name: String,
)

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
    @SerialName("body_ok") val bodyOk: Boolean? = null,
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
