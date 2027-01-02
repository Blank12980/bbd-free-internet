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
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val plugins: List<PluginAttachmentConfig> = emptyList(),
    @SerialName("power_settings") val powerSettings: PowerSettings = PowerSettings(),
) {
    fun hasEnabledExternalNode(): Boolean =
        nodes.any { it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat }
}

@Serializable
enum class PowerSaveMode {
    @SerialName("performance")
    PERFORMANCE,

    @SerialName("balanced")
    BALANCED,

    @SerialName("eco")
    ECO,
}

@Serializable
enum class AppPowerPolicy {
    @SerialName("balanced")
    BALANCED,

    @SerialName("eco")
    ECO,

    @SerialName("always_active")
    ALWAYS_ACTIVE,
}

@Serializable
data class PowerSettings(
    val mode: PowerSaveMode = PowerSaveMode.BALANCED,
    @SerialName("pause_probes_on_screen_off") val pauseProbesOnScreenOff: Boolean = true,
    @SerialName("adaptive_sleep_enabled") val adaptiveSleepEnabled: Boolean = true,
    @SerialName("exclude_eco_apps_from_vpn") val excludeEcoAppsFromVpn: Boolean = false,
    @SerialName("exclude_banking_apps") val excludeBankingApps: Boolean = true,
    @SerialName("auto_pause_on_bank_apps") val autoPauseOnBankApps: Boolean = false,
    @SerialName("custom_bank_packages") val customBankPackages: Set<String> = emptySet(),
    @SerialName("app_policies") val appPolicies: Map<String, AppPowerPolicy> = emptyMap(),
)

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

    @SerialName("disorder_tlsrec")
    DISORDER_TLSREC,

    @SerialName("split")
    SPLIT,

    @SerialName("oob")
    OOB,

    @SerialName("oob_tlsrec")
    OOB_TLSREC,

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

    @SerialName("fake_ttl_whitelist")
    FAKE_TTL_WHITELIST,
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
                "oob_tlsrec" -> OOB_TLSREC
                "disorder", "raw_disorder" -> DISORDER
                "disorder_tlsrec" -> DISORDER_TLSREC
                "fake_ttl_whitelist" -> FAKE_TTL_WHITELIST
                "geneva_composite" -> FAKE_TTL_TLSREC
                "sni_padding_split" -> SNI_MICRO_LADDER
                else -> entries.firstOrNull { it.wireName() == norm }
            }
        }
    }
}
