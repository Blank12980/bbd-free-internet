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

/**
 * Manages versioned `ProfileContainerV2` storage, safe 3-way preset migrations, per-profile
 * confirmed snapshots, and corruption recovery independently of `SecretStore`.
 */
class ProfileRepository(
    internal val storage: ProfileStorage,
    internal val ownPackageName: String,
    internal val clockMs: () -> Long = System::currentTimeMillis,
    internal val defaultTelemetryEnabled: Boolean = false,
) {
    constructor(context: Context) : this(
        storage = SharedPrefsProfileStorage(
            context.getSharedPreferences("bootfi_profiles", Context.MODE_PRIVATE),
        ),
        ownPackageName = context.packageName,
        defaultTelemetryEnabled = BuildConfig.DEFAULT_TELEMETRY_ENABLED,
    )

    fun exposeStorage(): ProfileStorage = storage

    @Volatile
    internal var cachedUpgradeProposal: PresetUpgradeProposal? = null
    internal val containerLock = Any()
    internal val privacyConsentLock = Any()
    internal val learnedNetLock = Any()

    fun <T> withContainerLock(block: () -> T): T = synchronized(containerLock, block)

    /**
     * Pure read of current storage state with zero writes or silent defaults on corruption.
     */
    fun loadState(secretStore: SecretStore? = null): ProfileLoadResult {
        return try {
            val containerRaw = storage.getString(KEY_CONTAINER_V2)
            if (containerRaw != null) {
                return evaluateExistingContainer(containerRaw, secretStore)
            }
            // Do not silently fall back to legacy prefs if v2 backup/quarantine indicates corruption or unsupported version.
            val keys = storage.allKeys()
            val hasAnyV2Backup = KEY_CONTAINER_V2_PREV in keys ||
                storage.contains(KEY_CONTAINER_V2_PREV) ||
                KEY_QUARANTINE_CORRUPT_RAW in keys ||
                storage.contains(KEY_QUARANTINE_CORRUPT_RAW)
            if (hasAnyV2Backup) {
                return recoverOrRequestUserForCorruptContainer("missing_container_v2", "")
            }

            val hasAnyLegacyMarker = listOf(
                KEY_ACTIVE_PROFILE,
                KEY_SAVED_PROFILES_LIST,
                KEY_LAST_GOOD_PROFILE,
                KEY_PRESET_MIGRATION_VER,
                KEY_ONBOARDING_DONE,
                KEY_CONTAINER_V2_PREV,
            ).any { it in keys || storage.contains(it) }

            if (!hasAnyLegacyMarker) {
                return ProfileLoadResult.FirstRun
            }

            val legacyActiveRaw = storage.getString(KEY_ACTIVE_PROFILE)
            if (legacyActiveRaw.isNullOrBlank()) {
                return buildLegacyNeedsRecovery(
                    reason = RecoveryReason.MISSING_ACTIVE_PROFILE,
                    detailCode = "active_profile_missing",
                )
            }

            when (val decoded = ProfileSchemaCodec.decodePortableProfile(legacyActiveRaw, ownPackageName)) {
                is ProfileDecodeResult.UnsupportedVersion ->
                    ProfileLoadResult.UnsupportedVersion(
                        foundVersion = decoded.foundVersion,
                        supportedVersion = decoded.maxSupported,
                        preservedRawBackup = true,
                    )
                is ProfileDecodeResult.TooLarge,
                is ProfileDecodeResult.Invalid,
                -> buildLegacyNeedsRecovery(
                    reason = RecoveryReason.CORRUPT_ACTIVE_PROFILE,
                    detailCode = when (decoded) {
                        is ProfileDecodeResult.Invalid -> decoded.code
                        is ProfileDecodeResult.TooLarge -> "document_too_large"
                        else -> "corrupt_active_profile"
                    },
                )
                is ProfileDecodeResult.Ok -> {
                    val savedRaw = storage.getString(KEY_SAVED_PROFILES_LIST)
                    if (savedRaw != null) {
                        val listDecoded = runCatching {
                            BootfiStrictJson.decodeFromString<List<ProfileConfig>>(savedRaw)
                        }.getOrNull()
                        if (listDecoded == null) {
                            return buildLegacyNeedsRecovery(
                                reason = RecoveryReason.CORRUPT_CONTAINER,
                                detailCode = "corrupt_saved_profiles_list",
                                candidateFallback = decoded.profile,
                                originalKnown = true,
                            )
                        }
                    }
                    val migrated = computeLegacyMigrationContainer(decoded.profile)
                    buildReadyFromContainer(migrated.container, migrated.proposal, secretStore, autoRecovered = false)
                }
            }
        } catch (_: Throwable) {
            ProfileLoadResult.StorageUnavailable("storage_read_error")
        }
    }

    /**
     * Explicit idempotent initialization step that creates initial container on true first run
     * or persists migrated v2 container using atomic write + read-back verification.
     */
    fun initialize(secretStore: SecretStore? = null): ProfileLoadResult = synchronized(containerLock) {
        val current = loadState(secretStore)
        when (current) {
            ProfileLoadResult.FirstRun -> {
                val initialProfile = ProfileSanitizer.stripOwnPackage(
                    BootfiDefaultPresets.defaultServicesProfile(),
                    ownPackageName,
                )
                val initialRecord = StoredProfileRecord(
                    profile = initialProfile,
                    userRevision = initialProfile.revision,
                    presetOrigin = ProfilePresetOrigin(
                        presetId = BootfiDefaultPresets.PRESET_SERVICES_ID,
                        basePresetVersion = CURRENT_PRESET_BASE_VERSION,
                    ),
                    updatedAtMs = clockMs(),
                )
                val container = ProfileContainerV2(
                    containerVersion = CURRENT_CONTAINER_VERSION,
                    generation = 1L,
                    activeProfileId = initialProfile.profileId,
                    profiles = listOf(initialRecord),
                )
                val ok = commitContainerAtomically(
                    container,
                    prevContainerRaw = null,
                    preservePrevious = false,
                )
                if (!ok) {
                    ProfileLoadResult.StorageUnavailable("initial_container_commit_failed")
                } else {
                    loadState(secretStore)
                }
            }
            is ProfileLoadResult.Ready -> {
                if (storage.getString(KEY_CONTAINER_V2) == null) {
                    val legacyActiveRaw = storage.getString(KEY_ACTIVE_PROFILE)
                    if (legacyActiveRaw != null) {
                        val decoded = ProfileSchemaCodec.decodePortableProfile(legacyActiveRaw, ownPackageName)
                        if (decoded is ProfileDecodeResult.Ok) {
                            val migrated = computeLegacyMigrationContainer(decoded.profile)
                            cachedUpgradeProposal = migrated.proposal
                            val committed = commitContainerAtomically(
                                migrated.container,
                                prevContainerRaw = null,
                                preservePrevious = false,
                                extraWrites = mapOf(
                                    KEY_PRESET_MIGRATION_VER to CURRENT_PRESET_BASE_VERSION.toString(),
                                ),
                            )
                            if (!committed) {
                                return@synchronized ProfileLoadResult.StorageUnavailable("migration_commit_failed")
                            }
                        }
                    }
                }
                loadState(secretStore)
            }
            else -> current
        }
    }



    fun loadContainerOrNull(): ProfileContainerV2? {
        val raw = storage.getString(KEY_CONTAINER_V2) ?: return null
        val parsed = runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(raw) }.getOrNull()
            ?: return null
        return parsed.takeIf {
            it.containerVersion in 1..CURRENT_CONTAINER_VERSION &&
                ProfileSchemaCodec.verifyContainerChecksum(it)
        }
    }

    fun commitContainerAtomically(
        nextContainer: ProfileContainerV2,
        prevContainerRaw: String? = null,
        preservePrevious: Boolean = true,
        extraWrites: Map<String, String?> = emptyMap(),
    ): Boolean = synchronized(containerLock) {
        val effectivePrevRaw = if (preservePrevious) {
            prevContainerRaw ?: storage.getString(KEY_CONTAINER_V2)
        } else {
            null
        }
        val signed = nextContainer.copy(
            checksumSha256 = ProfileSchemaCodec.computeContainerChecksum(nextContainer),
        )
        val encoded = BootfiStrictJson.encodeToString(signed)
        val stageWrites = linkedMapOf<String, String?>(
            KEY_CONTAINER_V2_TMP to encoded,
        )
        if (!storage.commitAll(stageWrites)) {
            return@synchronized false
        }
        val stageCheck = storage.getString(KEY_CONTAINER_V2_TMP)
        if (stageCheck != encoded) {
            return@synchronized false
        }

        val publishWrites = linkedMapOf<String, String?>(
            KEY_CONTAINER_V2 to encoded,
            KEY_CONTAINER_V2_TMP to null,
        )
        if (effectivePrevRaw != null) {
            publishWrites[KEY_CONTAINER_V2_PREV] = effectivePrevRaw
        }
        publishWrites.putAll(extraWrites)
        if (!storage.commitAll(publishWrites)) {
            return@synchronized false
        }
        val readBack = storage.getString(KEY_CONTAINER_V2) ?: return@synchronized false
        val verified = runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(readBack) }.getOrNull()
            ?: return@synchronized false
        ProfileSchemaCodec.verifyContainerChecksum(verified) &&
            verified.generation == signed.generation
    }

    fun readOperationJournal(): OperationJournalEntry? {
        val raw = storage.getString(KEY_OP_JOURNAL) ?: return null
        return runCatching { BootfiStrictJson.decodeFromString<OperationJournalEntry>(raw) }.getOrNull()
    }

    fun writeOperationJournal(entry: OperationJournalEntry?): Boolean =
        storage.commitAll(
            mapOf(
                KEY_OP_JOURNAL to entry?.let { BootfiStrictJson.encodeToString(it) },
            ),
        )

    fun collectAllLiveSecretRefs(extraProfiles: List<ProfileConfig> = emptyList()): Pair<Set<String>, Boolean> =
        synchronized(containerLock) {
            val container = loadContainerOrNull()
                ?: return@synchronized emptySet<String>() to false
            val refs = linkedSetOf<String>()
            container.profiles.forEach { refs += ProfileSanitizer.collectSecretRefs(it.profile) }
            container.lastKnownGoodByProfileId.values.forEach { refs += it.secretRefs }
            storage.getString(KEY_CONTAINER_V2_PREV)?.let { prevRaw ->
                val prev = runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(prevRaw) }.getOrNull()
                prev?.profiles?.forEach { refs += ProfileSanitizer.collectSecretRefs(it.profile) }
                prev?.lastKnownGoodByProfileId?.values?.forEach { refs += it.secretRefs }
            }
            extraProfiles.forEach { refs += ProfileSanitizer.collectSecretRefs(it) }
            refs += PersonalWorkerStore(storage).liveSecretRefs()
            refs to true
        }

    fun dismissUpgradeProposal() {
        cachedUpgradeProposal = null
    }

    fun loadActive(): ProfileConfig {
        val res = initialize()
        return when (res) {
            is ProfileLoadResult.Ready -> res.activeProfile
            else -> ProfileSanitizer.stripOwnPackage(BootfiDefaultPresets.defaultServicesProfile(), ownPackageName)
        }
    }

    fun loadLastKnownGood(profileId: String? = null): ProfileConfig? {
        val container = loadContainerOrNull()
        if (container != null) {
            val targetId = profileId ?: container.activeProfileId
            return container.lastKnownGoodByProfileId[targetId]?.profile
        }
        val raw = storage.getString(KEY_LAST_GOOD_PROFILE) ?: return null
        val parsed = (ProfileSchemaCodec.decodePortableProfile(raw, ownPackageName) as? ProfileDecodeResult.Ok)?.profile
            ?: return null
        return if (profileId == null || parsed.profileId == profileId) parsed else null
    }

    fun loadConfirmedSnapshot(profileId: String? = null): ConfirmedProfileSnapshot? {
        val container = loadContainerOrNull() ?: return null
        val targetId = profileId ?: container.activeProfileId
        return container.lastKnownGoodByProfileId[targetId]
    }

    fun saveActive(profile: ProfileConfig, markLastKnownGood: Boolean = false): ProfileConfig =
        synchronized(containerLock) {
            val existing = loadContainerOrNull()
            if (existing == null) {
                val initState = initialize()
                check(initState is ProfileLoadResult.Ready) { "profile_storage_unavailable" }
            }
            val base = loadContainerOrNull()
                ?: error("profile_container_unavailable")
            val sanitized = ProfileSanitizer.stripOwnPackage(
                profile.copy(revision = profile.revision + 1),
                ownPackageName,
            )
            val idx = base.profiles.indexOfFirst { it.profile.profileId == sanitized.profileId }
            val existingOrigin = if (idx >= 0) base.profiles[idx].presetOrigin else null
            val record = StoredProfileRecord(
                profile = sanitized,
                userRevision = sanitized.revision,
                presetOrigin = existingOrigin,
                updatedAtMs = clockMs(),
            )
            val updatedProfiles = if (idx >= 0) {
                base.profiles.toMutableList().apply { this[idx] = record }
            } else {
                base.profiles + record
            }
            val updatedGood = if (markLastKnownGood) {
                base.lastKnownGoodByProfileId + (
                    sanitized.profileId to ConfirmedProfileSnapshot(
                        profileId = sanitized.profileId,
                        userRevision = sanitized.revision,
                        policyVersion = 0L,
                        confirmedAtMs = clockMs(),
                        profile = sanitized,
                        secretRefs = ProfileSanitizer.collectSecretRefs(sanitized),
                    )
                )
            } else {
                base.lastKnownGoodByProfileId
            }
            val next = base.copy(
                generation = base.generation + 1,
                activeProfileId = sanitized.profileId,
                profiles = updatedProfiles,
                lastKnownGoodByProfileId = updatedGood,
            )
            check(commitContainerAtomically(next)) { "profile_container_commit_failed" }
            sanitized
        }

    fun markProfileAsLastKnownGood(
        confirmedProfile: ProfileConfig,
        policyVersion: Long,
        confirmedAtMs: Long = clockMs(),
    ): Boolean = synchronized(containerLock) {
        val container = loadContainerOrNull() ?: return@synchronized false
        val clean = ProfileSanitizer.stripOwnPackage(confirmedProfile, ownPackageName)
        val snap = ConfirmedProfileSnapshot(
            profileId = clean.profileId,
            userRevision = clean.revision,
            policyVersion = policyVersion,
            confirmedAtMs = confirmedAtMs,
            profile = clean,
            secretRefs = ProfileSanitizer.collectSecretRefs(clean),
        )
        val next = container.copy(
            generation = container.generation + 1,
            lastKnownGoodByProfileId = container.lastKnownGoodByProfileId + (clean.profileId to snap),
        )
        commitContainerAtomically(next)
    }

    fun markCurrentAsLastKnownGood() = synchronized(containerLock) {
        val container = loadContainerOrNull() ?: return@synchronized
        val active = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }?.profile ?: return@synchronized
        markProfileAsLastKnownGood(active, policyVersion = 0L)
    }

    fun rollbackToLastKnownGood(profileId: String? = null): ProfileConfig? =
        synchronized(containerLock) {
            val container = loadContainerOrNull()
            if (container != null) {
                val targetId = profileId ?: container.activeProfileId
                val snap = container.lastKnownGoodByProfileId[targetId] ?: return@synchronized null
                val restored = ProfileSanitizer.stripOwnPackage(
                    snap.profile.copy(revision = maxOf(snap.profile.revision, snap.userRevision) + 1),
                    ownPackageName,
                )
                val idx = container.profiles.indexOfFirst { it.profile.profileId == targetId }
                val nextRecord = StoredProfileRecord(
                    profile = restored,
                    userRevision = restored.revision,
                    presetOrigin = if (idx >= 0) container.profiles[idx].presetOrigin else null,
                    updatedAtMs = clockMs(),
                )
                val nextProfiles = if (idx >= 0) {
                    container.profiles.toMutableList().apply { this[idx] = nextRecord }
                } else {
                    container.profiles + nextRecord
                }
                val ok = commitContainerAtomically(
                    container.copy(
                        generation = container.generation + 1,
                        activeProfileId = restored.profileId,
                        profiles = nextProfiles,
                    ),
                )
                return@synchronized if (ok) restored else null
            }
            val good = loadLastKnownGood(profileId) ?: return@synchronized null
            val encoded = BootfiJson.encodeToString(good)
            storage.putString(KEY_ACTIVE_PROFILE, encoded)
            good
        }

    fun restoreCandidateAfterCorruption(
        candidate: ProfileConfig,
        clearQuarantine: Boolean = true,
    ): Result<ProfileConfig> = synchronized(containerLock) {
        val clean = ProfileSanitizer.stripOwnPackage(candidate, ownPackageName)
        val existing = loadContainerOrNull()
        val prevRaw = storage.getString(KEY_CONTAINER_V2)
        val quarantineWrites = if (clearQuarantine) {
            mapOf(KEY_QUARANTINE_CORRUPT_RAW to null)
        } else {
            emptyMap()
        }
        val nextRecord = StoredProfileRecord(
            profile = clean,
            userRevision = clean.revision,
            presetOrigin = null,
            updatedAtMs = clockMs(),
        )
        val nextContainer = if (existing != null) {
            val others = existing.profiles.filterNot { it.profile.profileId == clean.profileId }
            existing.copy(
                generation = existing.generation + 1,
                activeProfileId = clean.profileId,
                profiles = others + nextRecord,
            )
        } else {
            ProfileContainerV2(
                containerVersion = CURRENT_CONTAINER_VERSION,
                generation = 1L,
                activeProfileId = clean.profileId,
                profiles = listOf(nextRecord),
                legacyBackupPreserved = true,
            )
        }
        val committed = commitContainerAtomically(
            nextContainer = nextContainer,
            prevContainerRaw = if (existing != null) prevRaw else null,
            preservePrevious = existing != null,
            extraWrites = quarantineWrites + mapOf(
                KEY_PRESET_MIGRATION_VER to CURRENT_PRESET_BASE_VERSION.toString(),
            ),
        )
        if (committed) {
            Result.success(clean)
        } else {
            Result.failure(IllegalStateException("recovery_commit_failed"))
        }
    }

    fun exportProfileJson(profile: ProfileConfig): String =
        BootfiPrettyJson.encodeToString(ProfileSanitizer.stripOwnPackage(profile, ownPackageName))

    fun parseImportedProfile(json: String): Result<ProfileConfig> =
        when (val decoded = ProfileSchemaCodec.decodePortableProfile(json, ownPackageName)) {
            is ProfileDecodeResult.Ok -> Result.success(decoded.profile)
            is ProfileDecodeResult.UnsupportedVersion -> Result.failure(
                IllegalArgumentException("Unsupported profile schema_version ${decoded.foundVersion}"),
            )
            is ProfileDecodeResult.TooLarge -> Result.failure(
                IllegalArgumentException("Profile exceeds max size (${decoded.maxBytes} bytes)"),
            )
            is ProfileDecodeResult.Invalid -> Result.failure(
                IllegalArgumentException(decoded.message),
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

    fun getPrivacyConsents(): PrivacyConsentState = synchronized(privacyConsentLock) {
        val raw = storage.getString(KEY_PRIVACY_CONSENTS_V1)
        if (!raw.isNullOrBlank()) {
            val decoded = runCatching { BootfiJson.decodeFromString<PrivacyConsentState>(raw) }.getOrNull()
            if (decoded != null) return@synchronized decoded
            // Fail closed on corrupt consent JSON without overwriting the stored blob so user can inspect/recover.
            return@synchronized PrivacyConsentState(
                autoCheckUpdates = false,
                allowAnonymousTelemetry = false,
            )
        }
        val legacyAutoUpdates = storage.getBoolean(KEY_AUTO_CHECK_UPDATES, true)
        val initial = PrivacyConsentState(
            autoCheckUpdates = legacyAutoUpdates,
            allowAnonymousTelemetry = defaultTelemetryEnabled,
        )
        savePrivacyConsents(initial)
        initial
    }

    fun savePrivacyConsents(state: PrivacyConsentState) = synchronized(privacyConsentLock) {
        storage.putString(KEY_PRIVACY_CONSENTS_V1, BootfiJson.encodeToString(state))
        storage.putBoolean(KEY_AUTO_CHECK_UPDATES, state.autoCheckUpdates)
    }

    fun updatePrivacyConsents(transform: (PrivacyConsentState) -> PrivacyConsentState): PrivacyConsentState =
        synchronized(privacyConsentLock) {
            val current = getPrivacyConsents()
            val updatedRaw = transform(current)
            val policyChanged = updatedRaw.autoCheckUpdates != current.autoCheckUpdates ||
                updatedRaw.backgroundAutoTuneProbes != current.backgroundAutoTuneProbes ||
                updatedRaw.allowExternalCfProxyRelay != current.allowExternalCfProxyRelay ||
                updatedRaw.allowSignedWasmTransports != current.allowSignedWasmTransports ||
                updatedRaw.allowRustPlugins != current.allowRustPlugins ||
                updatedRaw.allowUnsignedLocalPlugins != current.allowUnsignedLocalPlugins ||
                updatedRaw.allowExternalProxyScrapers != current.allowExternalProxyScrapers ||
                updatedRaw.allowDnsTunneling != current.allowDnsTunneling ||
                updatedRaw.allowUnifiedPushBootstrap != current.allowUnifiedPushBootstrap ||
                updatedRaw.allowExternalUrnetworkSdk != current.allowExternalUrnetworkSdk ||
                updatedRaw.allowAnonymousTelemetry != current.allowAnonymousTelemetry ||
                updatedRaw.allowSmartDnsRelay != current.allowSmartDnsRelay ||
                updatedRaw.telemetryEndpointUrl != current.telemetryEndpointUrl ||
                updatedRaw.telemetryManifestUrl != current.telemetryManifestUrl ||
                updatedRaw.rememberNetworkStrategies != current.rememberNetworkStrategies ||
                updatedRaw.historyRetention != current.historyRetention
            val finalState = if (policyChanged && updatedRaw.consentRevision == current.consentRevision) {
                updatedRaw.copy(consentRevision = current.consentRevision + 1L)
            } else {
                updatedRaw
            }
            savePrivacyConsents(finalState)
            finalState
        }

    fun isAutoCheckUpdatesEnabled(): Boolean = getPrivacyConsents().autoCheckUpdates

    fun setAutoCheckUpdatesEnabled(enabled: Boolean) {
        updatePrivacyConsents { it.copy(autoCheckUpdates = enabled) }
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
        val state = initialize()
        return when (state) {
            is ProfileLoadResult.Ready -> state.allProfiles.map { it.profile }
            is ProfileLoadResult.NeedsRecovery -> state.availableSavedProfiles
            else -> emptyList()
        }
    }

    fun saveNamedProfile(profile: ProfileConfig) = synchronized(containerLock) {
        val clean = ProfileSanitizer.stripOwnPackage(profile, ownPackageName)
        val base = loadContainerOrNull() ?: run {
            initialize()
            loadContainerOrNull()
        } ?: return@synchronized
        val idx = base.profiles.indexOfFirst { it.profile.profileId == clean.profileId }
        val existingOrigin = if (idx >= 0) base.profiles[idx].presetOrigin else null
        val rec = StoredProfileRecord(
            profile = clean,
            userRevision = clean.revision,
            presetOrigin = existingOrigin,
            updatedAtMs = clockMs(),
        )
        val nextProfiles = if (idx >= 0) {
            base.profiles.toMutableList().apply { this[idx] = rec }
        } else {
            base.profiles + rec
        }
        check(
            commitContainerAtomically(
                base.copy(
                    generation = base.generation + 1,
                    profiles = nextProfiles,
                ),
            ),
        ) { "save_named_profile_commit_failed" }
    }

    fun switchToProfile(profileId: String): ProfileConfig? = synchronized(containerLock) {
        val base = loadContainerOrNull() ?: return@synchronized null
        val target = base.profiles.firstOrNull { it.profile.profileId == profileId }?.profile ?: return@synchronized null
        saveActive(target, markLastKnownGood = false)
    }

    fun deleteSavedProfile(profileId: String) = synchronized(containerLock) {
        val base = loadContainerOrNull() ?: return@synchronized
        if (profileId == base.activeProfileId) return@synchronized
        val nextProfiles = base.profiles.filterNot { it.profile.profileId == profileId }
        val nextLkg = base.lastKnownGoodByProfileId - profileId
        check(
            commitContainerAtomically(
                base.copy(
                    generation = base.generation + 1,
                    profiles = nextProfiles,
                    lastKnownGoodByProfileId = nextLkg,
                ),
            ),
        ) { "delete_saved_profile_commit_failed" }
    }

    fun saveLearnedNetworkStrategy(networkKey: String, strategy: LearnedNetworkStrategy) = synchronized(learnedNetLock) {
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

    fun listLearnedNetworkStrategies(): Map<String, LearnedNetworkStrategy> = synchronized(learnedNetLock) {
        val raw = storage.getString(KEY_LEARNED_NET_STRATEGIES) ?: return@synchronized emptyMap()
        runCatching {
            BootfiJson.decodeFromString<Map<String, LearnedNetworkStrategy>>(raw)
        }.getOrDefault(emptyMap())
    }

    fun clearLearnedNetworkStrategies() = synchronized(learnedNetLock) {
        storage.putString(KEY_LEARNED_NET_STRATEGIES, "{}")
    }

    fun removeLearnedNetworkStrategy(networkKey: String) = synchronized(learnedNetLock) {
        val raw = storage.getString(KEY_LEARNED_NET_STRATEGIES) ?: return@synchronized
        val current = runCatching {
            BootfiJson.decodeFromString<LinkedHashMap<String, LearnedNetworkStrategy>>(raw)
        }.getOrNull() ?: return@synchronized
        if (current.remove(networkKey) != null) {
            storage.putString(KEY_LEARNED_NET_STRATEGIES, BootfiJson.encodeToString(current))
        }
    }

    fun getLastPromptedUpdateTag(): String? =
        storage.getString(KEY_LAST_PROMPTED_UPDATE_TAG)?.trim()?.takeIf { it.isNotEmpty() }

    fun setLastPromptedUpdateTag(tag: String) {
        storage.putString(KEY_LAST_PROMPTED_UPDATE_TAG, tag.trim())
    }

    fun isVpnDesiredRunning(): Boolean = storage.getBoolean(KEY_VPN_DESIRED_RUNNING, false)

    fun setVpnDesiredRunning(desired: Boolean) {
        storage.putBoolean(KEY_VPN_DESIRED_RUNNING, desired)
    }

    fun recordLifecycleBreadcrumb(tag: String, nowMs: Long = System.currentTimeMillis()) {
        val clean = tag.trim().take(120)
        if (clean.isEmpty()) return
        storage.putString(KEY_LAST_LIFECYCLE_BREADCRUMB, "$nowMs|$clean")
    }

    fun getLastLifecycleBreadcrumb(): String? =
        storage.getString(KEY_LAST_LIFECYCLE_BREADCRUMB)?.trim()?.takeIf { it.isNotEmpty() }

    fun getCachedUpdateInfo(): AppUpdateInfo? {
        val raw = storage.getString(KEY_CACHED_UPDATE_INFO) ?: return null
        return runCatching { BootfiJson.decodeFromString<AppUpdateInfo>(raw) }.getOrNull()
    }

    fun saveCachedUpdateInfo(info: AppUpdateInfo?) {
        if (info == null) {
            storage.remove(KEY_CACHED_UPDATE_INFO)
        } else {
            storage.putString(KEY_CACHED_UPDATE_INFO, BootfiJson.encodeToString(info))
        }
    }

    companion object {
        const val KEY_CONTAINER_V2 = "profile_container_v2"
        const val KEY_CONTAINER_V2_PREV = "profile_container_v2_prev"
        const val KEY_CONTAINER_V2_TMP = "profile_container_v2_tmp"
        const val KEY_QUARANTINE_CORRUPT_RAW = "corrupt_profile_quarantine_v1"
        const val KEY_OP_JOURNAL = "profile_op_journal_v1"
        const val KEY_ACTIVE_PROFILE = "active_profile_v1"
        const val KEY_LAST_GOOD_PROFILE = "last_good_profile_v1"
        const val KEY_ONBOARDING_DONE = "onboarding_done_v1"
        const val KEY_START_ON_BOOT = "start_on_boot_v1"
        const val KEY_VPN_DESIRED_RUNNING = "vpn_desired_running_v1"
        const val KEY_AUTO_CHECK_UPDATES = "auto_check_updates_v1"
        const val KEY_PRIVACY_CONSENTS_V1 = "privacy_consents_v1"
        const val KEY_SAVED_PROFILES_LIST = "saved_profiles_v1"
        const val KEY_THEME_MODE = "ui_theme_mode_v1"
        const val KEY_ACCENT_HEX = "ui_accent_hex_v1"
        const val KEY_APP_LANGUAGE = "ui_language_v1"
        const val KEY_DEV_MODE_ENABLED = "dev_mode_enabled_v1"
        const val KEY_STRATEGY_CONTROL_MODE = "strategy_control_mode_v1"
        const val KEY_PRESET_MIGRATION_VER = "preset_migration_ver"
        const val TARGET_PRESET_MIGRATION_VER = "4"
        const val KEY_LEARNED_NET_STRATEGIES = "learned_net_strategies_v1"
        const val KEY_LAST_PROMPTED_UPDATE_TAG = "last_prompted_update_tag_v1"
        const val KEY_CACHED_UPDATE_INFO = "cached_update_info_v1"
        const val KEY_LAST_LIFECYCLE_BREADCRUMB = "last_lifecycle_breadcrumb_v1"
        const val MAX_LEARNED_NET_STRATEGIES = 16
    }
}
