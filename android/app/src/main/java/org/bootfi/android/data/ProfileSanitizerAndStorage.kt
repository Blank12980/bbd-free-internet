package org.bootfi.android.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bootfi.android.BuildConfig
import org.bootfi.android.model.CURRENT_CONTAINER_VERSION
import org.bootfi.android.model.CURRENT_PRESET_BASE_VERSION
import org.bootfi.android.model.ConfirmedProfileSnapshot
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.OperationJournalEntry
import org.bootfi.android.model.PresetUpgradeProposal
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileContainerV2
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.ProfilePresetOrigin
import org.bootfi.android.model.RecoveryReason
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.SUPPORTED_PROFILE_SCHEMA_VERSION
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StoredProfileRecord
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import java.security.MessageDigest

val BootfiJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    prettyPrint = false
}

val BootfiPrettyJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    prettyPrint = true
}

/**
 * Pure policy/self-loop helper testable on JVM without Android Context.
 */
object ProfileSanitizer {
    fun stripOwnPackage(profile: ProfileConfig, ownPackage: String): ProfileConfig {
        val scope = when (val s = profile.scope) {
            is ScopeConfig.AllowList -> s.copy(packages = s.packages - ownPackage)
            is ScopeConfig.DenyList -> s.copy(packages = s.packages + ownPackage)
            ScopeConfig.AllApps -> ScopeConfig.AllApps
        }
        return profile.copy(scope = scope)
    }

    /**
     * Masks external CF proxy relay and Smart DNS usage unless local consent explicitly allows them (`B07`).
     * Does not mutate stored profiles or imported drafts on disk.
     */
    fun applyConsentMask(profile: ProfileConfig, consents: PrivacyConsentState): ProfileConfig {
        var next = profile
        if (!consents.allowExternalCfProxyRelay) {
            val needsCfMask = next.nodes.any {
                (it.kind as? NodeKind.LocalCompat)?.telegramCfProxyEnabled == true
            }
            if (needsCfMask) {
                next = next.copy(
                    nodes = next.nodes.map { node ->
                        val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
                        if (!compat.telegramCfProxyEnabled) {
                            node
                        } else {
                            node.copy(kind = compat.copy(telegramCfProxyEnabled = false))
                        }
                    },
                )
            }
        }
        if (next.smartDnsCatalog.isNotEmpty()) {
            next = next.copy(smartDnsCatalog = emptyList())
        }
        val needsConsentNodeMask = next.nodes.any { node ->
            node.enabled && when (node.kind) {
                is NodeKind.WasmTransport -> !consents.allowSignedWasmTransports
                is NodeKind.Plugin -> !consents.allowRustPlugins
                is NodeKind.ProxyPool -> !consents.allowExternalProxyScrapers
                is NodeKind.DnsTunnel -> !consents.allowDnsTunneling
                else -> false
            }
        }
        if (needsConsentNodeMask) {
            next = next.copy(
                nodes = next.nodes.map { node ->
                    val disable = when (node.kind) {
                        is NodeKind.WasmTransport -> !consents.allowSignedWasmTransports
                        is NodeKind.Plugin -> !consents.allowRustPlugins
                        is NodeKind.ProxyPool -> !consents.allowExternalProxyScrapers
                        is NodeKind.DnsTunnel -> !consents.allowDnsTunneling
                        else -> false
                    }
                    if (disable && node.enabled) node.copy(enabled = false) else node
                },
            )
        }
        if (!consents.allowRustPlugins && next.plugins.isNotEmpty()) {
            next = next.copy(plugins = emptyList())
        }
        return next
    }

    fun collectSecretRefs(profile: ProfileConfig): Set<String> {
        val refs = linkedSetOf<String>()
        for (node in profile.nodes) {
            refs += collectSecretRefsForNode(node)
        }
        for (att in profile.plugins) {
            refs += att.secretRefs.values
        }
        return refs
    }

    fun collectEnabledSecretRefs(profile: ProfileConfig): Set<String> {
        val refs = linkedSetOf<String>()
        for (node in profile.nodes) {
            if (node.enabled) {
                refs += collectSecretRefsForNode(node)
            }
        }
        for (att in profile.plugins) {
            if (att.enabled) {
                refs += att.secretRefs.values
            }
        }
        return refs
    }

    fun collectSecretRefsForNode(node: NodeConfig): Set<String> {
        val refs = linkedSetOf<String>()
        when (val k = node.kind) {
            is NodeKind.WireGuard -> {
                refs += k.privateKeyRef
                k.presharedKeyRef?.let { refs += it }
            }
            is NodeKind.Socks5 -> k.passwordRef?.let { refs += it }
            is NodeKind.HttpProxy -> k.passwordRef?.let { refs += it }
            is NodeKind.HttpsProxy -> k.passwordRef?.let { refs += it }
            is NodeKind.WssRelay -> k.authTokenRef?.let { refs += it }
            is NodeKind.Vless -> refs += k.uuidRef
            is NodeKind.Hysteria2 -> {
                refs += k.passwordRef
                k.salamanderPasswordRef?.let { refs += it }
            }
            is NodeKind.Warp -> k.privateKeyRef?.let { refs += it }
            is NodeKind.TrustTunnel -> k.passwordRef?.let { refs += it }
            is NodeKind.AnyTls -> refs += k.passwordRef
            is NodeKind.TurnRelay -> refs += k.passwordRef
            is NodeKind.WebRtcSfu -> k.authTokenRef?.let { refs += it }
            is NodeKind.XdriveRelay -> {
                k.authTokenRef?.let { refs += it }
                k.s3SecretKeyRef?.let { refs += it }
            }
            is NodeKind.XhttpRelay -> k.authTokenRef?.let { refs += it }
            is NodeKind.WasmTransport -> k.authTokenRef?.let { refs += it }
            is NodeKind.Plugin -> refs += k.secretRefs.values
            is NodeKind.ProxyPool -> {
                k.authTokenRef?.let { refs += it }
                k.vlessUuidRef?.let { refs += it }
            }
            is NodeKind.DnsTunnel -> {}
            NodeKind.Direct, is NodeKind.LocalCompat -> {}
        }
        return refs
    }
}

@Serializable
data class LearnedNetworkStrategy(
    @SerialName("desync_mode") val desyncMode: TcpDesyncMode,
    @SerialName("category_modes") val categoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    @SerialName("tcp_mss") val tcpMss: Int? = null,
    @SerialName("telegram_dc_ips") val telegramDcIps: Map<Int, String> = emptyMap(),
    @SerialName("updated_at_ms") val updatedAtMs: Long = 0L,
    @SerialName("elapsed_ms") val elapsedMs: Int = 0,
    @SerialName("direct_ok_count") val directOkCount: Int = 0,
    @SerialName("bypass_ok_count") val bypassOkCount: Int = 0,
    @SerialName("blocked_count") val blockedCount: Int = 0,
    @SerialName("service_statuses") val serviceStatuses: Map<String, String> = emptyMap(),
    @SerialName("resolved_service_strategies") val resolvedServiceStrategies: Map<String, ResolvedDomainStrategy> = emptyMap(),
    @SerialName("working_smart_dns") val workingSmartDns: List<String> = emptyList(),
    @SerialName("whitelist_active") val whitelistActive: Boolean = false,
    @SerialName("layered_unlock_count") val layeredUnlockCount: Int = 0,
    @kotlinx.serialization.Transient val preferredAddresses: Map<String, List<String>> = emptyMap(),
    @SerialName("tuning_context") val tuningContext: String? = null,
    @SerialName("strategy_stats") val strategyStats: Map<String, List<Int>> = emptyMap(),
    @SerialName("verified_quic_services") val verifiedQuicServices: List<String> = emptyList(),
    @SerialName("recommended_fake_sni") val recommendedFakeSni: String? = null,
)

/**
 * Computes a reconnect-stable, privacy-preserving key for per-network strategy memory without raw SSID/BSSID.
 */
object NetworkStrategyKey {
    fun fromNetworkState(transport: String, dnsServers: List<String>): String? {
        val normTransport = transport.trim().lowercase()
        val normDns = dnsServers.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.sorted()
        if (normTransport.isEmpty() || (normTransport == "other" && normDns.isEmpty())) {
            return null
        }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$normTransport:${normDns.joinToString(",")}".toByteArray())
        val hash = digest.take(8).joinToString("") { "%02x".format(it) }
        return "$normTransport:$hash"
    }
}

interface ProfileStorage {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun getBoolean(key: String, default: Boolean): Boolean
    fun putBoolean(key: String, value: Boolean)
    fun remove(key: String) {}
    fun contains(key: String): Boolean = getString(key) != null
    fun allKeys(): Set<String> = emptySet()
    fun commitAll(writes: Map<String, String?>): Boolean {
        for ((k, v) in writes) {
            if (v == null) remove(k) else putString(k, v)
        }
        return true
    }
}

class SharedPrefsProfileStorage(private val prefs: SharedPreferences) : ProfileStorage {
    override fun getString(key: String): String? = prefs.getString(key, null)

    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    override fun getBoolean(key: String, default: Boolean): Boolean = prefs.getBoolean(key, default)

    override fun putBoolean(key: String, value: Boolean) {
        prefs.edit().putBoolean(key, value).apply()
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }

    override fun contains(key: String): Boolean = prefs.contains(key)

    override fun allKeys(): Set<String> = prefs.all.keys.toSet()

    override fun commitAll(writes: Map<String, String?>): Boolean {
        val editor = prefs.edit()
        for ((k, v) in writes) {
            if (v == null) editor.remove(k) else editor.putString(k, v)
        }
        return editor.commit()
    }
}

class InMemoryProfileStorage : ProfileStorage {
    private val strings = linkedMapOf<String, String>()
    private val bools = linkedMapOf<String, Boolean>()
    var failCommit: Boolean = false
    val failOnWriteKeys = mutableSetOf<String>()
    var throwOnRead: Boolean = false

    override fun getString(key: String): String? {
        if (throwOnRead) throw IllegalStateException("storage_read_unavailable")
        return strings[key]
    }

    override fun putString(key: String, value: String) {
        if (failCommit || key in failOnWriteKeys) return
        strings[key] = value
    }

    override fun getBoolean(key: String, default: Boolean): Boolean {
        if (throwOnRead) throw IllegalStateException("storage_read_unavailable")
        return bools[key] ?: default
    }

    override fun putBoolean(key: String, value: Boolean) {
        if (failCommit) return
        bools[key] = value
    }

    override fun remove(key: String) {
        if (failCommit) return
        strings.remove(key)
        bools.remove(key)
    }

    override fun contains(key: String): Boolean {
        if (throwOnRead) throw IllegalStateException("storage_read_unavailable")
        return key in strings || key in bools
    }

    override fun allKeys(): Set<String> {
        if (throwOnRead) throw IllegalStateException("storage_read_unavailable")
        return (strings.keys + bools.keys).toSet()
    }

    override fun commitAll(writes: Map<String, String?>): Boolean {
        if (failCommit) return false
        for ((k, v) in writes) {
            if (k in failOnWriteKeys) return false
            if (v == null) {
                strings.remove(k)
            } else {
                strings[k] = v
            }
        }
        return true
    }
}
