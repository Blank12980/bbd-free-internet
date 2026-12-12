package org.bootfi.android.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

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
    ) : NodeKind()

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
    ) : NodeKind()
}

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
    ) : DnsConfig()

    @Serializable
    @SerialName("dot")
    data class DoT(
        val host: String,
        val port: Int = 853,
        @SerialName("bootstrap_ips") val bootstrapIps: List<String> = emptyList(),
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
)

@Serializable
data class NamedProfileSummary(
    val id: String,
    val name: String,
)
