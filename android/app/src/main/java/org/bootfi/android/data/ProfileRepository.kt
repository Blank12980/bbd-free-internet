package org.bootfi.android.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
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

    fun collectSecretRefs(profile: ProfileConfig): Set<String> {
        val refs = linkedSetOf<String>()
        for (node in profile.nodes) {
            when (val k = node.kind) {
                is NodeKind.WireGuard -> {
                    refs += k.privateKeyRef
                    k.presharedKeyRef?.let { refs += it }
                }
                is NodeKind.Socks5 -> k.passwordRef?.let { refs += it }
                is NodeKind.HttpProxy -> k.passwordRef?.let { refs += it }
                is NodeKind.HttpsProxy -> k.passwordRef?.let { refs += it }
                NodeKind.Direct, is NodeKind.LocalCompat -> {}
            }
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
}

class InMemoryProfileStorage : ProfileStorage {
    private val strings = linkedMapOf<String, String>()
    private val bools = linkedMapOf<String, Boolean>()

    override fun getString(key: String): String? = strings[key]
    override fun putString(key: String, value: String) {
        strings[key] = value
    }

    override fun getBoolean(key: String, default: Boolean): Boolean = bools[key] ?: default
    override fun putBoolean(key: String, value: Boolean) {
        bools[key] = value
    }
}

/**
 * Manages active and last-known-good `ProfileConfig` snapshots independently of `SecretStore`.
 */
class ProfileRepository(
    private val storage: ProfileStorage,
    private val ownPackageName: String,
) {
    constructor(context: Context) : this(
        SharedPrefsProfileStorage(
            context.getSharedPreferences("bootfi_profiles", Context.MODE_PRIVATE),
        ),
        context.packageName,
    )

    private fun isExternalNodeKind(kind: NodeKind): Boolean =
        kind !is NodeKind.Direct && kind !is NodeKind.LocalCompat

    private fun ensureBuiltInPresetsMigrated() {
        if (storage.getString(KEY_PRESET_MIGRATION_VER) == TARGET_PRESET_MIGRATION_VER) {
            return
        }
        val activeRaw = storage.getString(KEY_ACTIVE_PROFILE)
        if (activeRaw != null) {
            runCatching { BootfiJson.decodeFromString<ProfileConfig>(activeRaw) }.getOrNull()?.let { prof ->
                val spec = BootfiDefaultPresets.findById(prof.profileId)
                if (spec != null && prof.nodes.none { isExternalNodeKind(it.kind) }) {
                    val upgraded = ProfileSanitizer.stripOwnPackage(
                        spec.profile.copy(revision = prof.revision + 1),
                        ownPackageName,
                    )
                    storage.putString(KEY_ACTIVE_PROFILE, BootfiJson.encodeToString(upgraded))
                }
            }
        }
        val listRaw = storage.getString(KEY_SAVED_PROFILES_LIST)
        if (listRaw != null) {
            runCatching { BootfiJson.decodeFromString<List<ProfileConfig>>(listRaw) }.getOrNull()?.let { list ->
                val updatedList = list.map { prof ->
                    val spec = BootfiDefaultPresets.findById(prof.profileId)
                    if (spec != null && prof.nodes.none { isExternalNodeKind(it.kind) }) {
                        ProfileSanitizer.stripOwnPackage(
                            spec.profile.copy(revision = prof.revision + 1),
                            ownPackageName,
                        )
                    } else {
                        prof
                    }
                }
                storage.putString(KEY_SAVED_PROFILES_LIST, BootfiJson.encodeToString(updatedList))
            }
        }
        storage.putString(KEY_PRESET_MIGRATION_VER, TARGET_PRESET_MIGRATION_VER)
    }

    fun loadActive(): ProfileConfig {
        ensureBuiltInPresetsMigrated()
        val raw = storage.getString(KEY_ACTIVE_PROFILE)
            ?: return BootfiDefaultPresets.defaultServicesProfile()
        return runCatching {
            ProfileSanitizer.stripOwnPackage(
                BootfiJson.decodeFromString<ProfileConfig>(raw),
                ownPackageName,
            )
        }.getOrElse { BootfiDefaultPresets.defaultServicesProfile() }
    }

    fun loadLastKnownGood(): ProfileConfig? {
        val raw = storage.getString(KEY_LAST_GOOD_PROFILE) ?: return null
        return runCatching {
            ProfileSanitizer.stripOwnPackage(
                BootfiJson.decodeFromString<ProfileConfig>(raw),
                ownPackageName,
            )
        }.getOrNull()
    }

    fun saveActive(profile: ProfileConfig, markLastKnownGood: Boolean = false): ProfileConfig {
        val sanitized = ProfileSanitizer.stripOwnPackage(
            profile.copy(revision = profile.revision + 1),
            ownPackageName,
        )
        val encoded = BootfiJson.encodeToString(sanitized)
        storage.putString(KEY_ACTIVE_PROFILE, encoded)
        if (markLastKnownGood) {
            storage.putString(KEY_LAST_GOOD_PROFILE, encoded)
        }
        return sanitized
    }

    fun markCurrentAsLastKnownGood() {
        storage.getString(KEY_ACTIVE_PROFILE)?.let { encoded ->
            storage.putString(KEY_LAST_GOOD_PROFILE, encoded)
        }
    }

    fun rollbackToLastKnownGood(): ProfileConfig? {
        val good = loadLastKnownGood() ?: return null
        val encoded = BootfiJson.encodeToString(good)
        storage.putString(KEY_ACTIVE_PROFILE, encoded)
        return good
    }

    fun exportProfileJson(profile: ProfileConfig): String =
        BootfiPrettyJson.encodeToString(ProfileSanitizer.stripOwnPackage(profile, ownPackageName))

    fun parseImportedProfile(json: String): Result<ProfileConfig> = runCatching {
        ProfileSanitizer.stripOwnPackage(
            BootfiJson.decodeFromString<ProfileConfig>(json),
            ownPackageName,
        )
    }

    fun isOnboardingDone(): Boolean = storage.getBoolean(KEY_ONBOARDING_DONE, false)

    fun setOnboardingDone(done: Boolean) {
        storage.putBoolean(KEY_ONBOARDING_DONE, done)
    }

    fun isStartOnBootEnabled(): Boolean = storage.getBoolean(KEY_START_ON_BOOT, false)

    fun setStartOnBootEnabled(enabled: Boolean) {
        storage.putBoolean(KEY_START_ON_BOOT, enabled)
    }

    fun isAutoCheckUpdatesEnabled(): Boolean = storage.getBoolean(KEY_AUTO_CHECK_UPDATES, true)

    fun setAutoCheckUpdatesEnabled(enabled: Boolean) {
        storage.putBoolean(KEY_AUTO_CHECK_UPDATES, enabled)
    }

    fun getThemeMode(): String = storage.getString(KEY_THEME_MODE) ?: "system"

    fun setThemeMode(mode: String) {
        storage.putString(KEY_THEME_MODE, mode)
    }

    fun getAccentHex(): String = storage.getString(KEY_ACCENT_HEX) ?: "#6366F1"

    fun setAccentHex(hex: String) {
        storage.putString(KEY_ACCENT_HEX, hex)
    }

    fun getAppLanguage(): AppLanguage =
        AppLanguage.fromCode(storage.getString(KEY_APP_LANGUAGE))

    fun setAppLanguage(lang: AppLanguage) {
        storage.putString(KEY_APP_LANGUAGE, lang.code)
    }

    fun isDevModeEnabled(defaultValue: Boolean): Boolean =
        storage.getBoolean(KEY_DEV_MODE_ENABLED, defaultValue)

    fun setDevModeEnabled(enabled: Boolean) {
        storage.putBoolean(KEY_DEV_MODE_ENABLED, enabled)
    }

    fun getStrategyControlMode(): StrategyControlMode {
        val raw = storage.getString(KEY_STRATEGY_CONTROL_MODE) ?: return StrategyControlMode.AUTONOMOUS
        return StrategyControlMode.entries.firstOrNull {
            it.name.equals(raw, ignoreCase = true)
        } ?: StrategyControlMode.AUTONOMOUS
    }

    fun setStrategyControlMode(mode: StrategyControlMode) {
        storage.putString(KEY_STRATEGY_CONTROL_MODE, mode.name.lowercase())
    }

    fun listSavedProfiles(): List<ProfileConfig> {
        ensureBuiltInPresetsMigrated()
        val raw = storage.getString(KEY_SAVED_PROFILES_LIST)
        val parsed = raw?.let {
            runCatching { BootfiJson.decodeFromString<List<ProfileConfig>>(it) }.getOrNull()
        }.orEmpty()
        val active = loadActive()
        return if (parsed.any { it.profileId == active.profileId }) {
            parsed.map { if (it.profileId == active.profileId) active else it }
        } else {
            listOf(active) + parsed
        }
    }

    fun saveNamedProfile(profile: ProfileConfig) {
        val clean = ProfileSanitizer.stripOwnPackage(profile, ownPackageName)
        val current = listSavedProfiles().filterNot { it.profileId == clean.profileId } + clean
        storage.putString(KEY_SAVED_PROFILES_LIST, BootfiJson.encodeToString(current))
    }

    fun switchToProfile(profileId: String): ProfileConfig? {
        val found = listSavedProfiles().firstOrNull { it.profileId == profileId } ?: return null
        return saveActive(found, markLastKnownGood = false)
    }

    fun deleteSavedProfile(profileId: String) {
        val active = loadActive()
        if (profileId == active.profileId) return
        val remaining = listSavedProfiles().filterNot { it.profileId == profileId }
        storage.putString(KEY_SAVED_PROFILES_LIST, BootfiJson.encodeToString(remaining))
    }

    fun saveLearnedNetworkStrategy(networkKey: String, strategy: LearnedNetworkStrategy) {
        val raw = storage.getString(KEY_LEARNED_NET_STRATEGIES)
        val current = raw?.let {
            runCatching { BootfiJson.decodeFromString<LinkedHashMap<String, LearnedNetworkStrategy>>(it) }
                .getOrNull()
        } ?: linkedMapOf()
        current.remove(networkKey)
        current[networkKey] = strategy
        while (current.size > MAX_LEARNED_NET_STRATEGIES) {
            val oldest = current.keys.firstOrNull() ?: break
            current.remove(oldest)
        }
        storage.putString(KEY_LEARNED_NET_STRATEGIES, BootfiJson.encodeToString(current))
    }

    fun loadLearnedNetworkStrategy(networkKey: String): LearnedNetworkStrategy? =
        listLearnedNetworkStrategies()[networkKey]

    fun listLearnedNetworkStrategies(): Map<String, LearnedNetworkStrategy> {
        val raw = storage.getString(KEY_LEARNED_NET_STRATEGIES) ?: return emptyMap()
        return runCatching {
            BootfiJson.decodeFromString<Map<String, LearnedNetworkStrategy>>(raw)
        }.getOrDefault(emptyMap())
    }

    fun clearLearnedNetworkStrategies() {
        storage.putString(KEY_LEARNED_NET_STRATEGIES, "{}")
    }

    private companion object {
        const val KEY_ACTIVE_PROFILE = "active_profile_v1"
        const val KEY_LAST_GOOD_PROFILE = "last_good_profile_v1"
        const val KEY_ONBOARDING_DONE = "onboarding_done_v1"
        const val KEY_START_ON_BOOT = "start_on_boot_v1"
        const val KEY_AUTO_CHECK_UPDATES = "auto_check_updates_v1"
        const val KEY_SAVED_PROFILES_LIST = "saved_profiles_v1"
        const val KEY_THEME_MODE = "ui_theme_mode_v1"
        const val KEY_ACCENT_HEX = "ui_accent_hex_v1"
        const val KEY_APP_LANGUAGE = "ui_language_v1"
        const val KEY_DEV_MODE_ENABLED = "dev_mode_enabled_v1"
        const val KEY_STRATEGY_CONTROL_MODE = "strategy_control_mode_v1"
        const val KEY_PRESET_MIGRATION_VER = "preset_migration_ver"
        const val TARGET_PRESET_MIGRATION_VER = "3"
        const val KEY_LEARNED_NET_STRATEGIES = "learned_net_strategies_v1"
        const val MAX_LEARNED_NET_STRATEGIES = 16
    }
}
