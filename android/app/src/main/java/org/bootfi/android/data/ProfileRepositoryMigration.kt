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

internal fun ProfileRepository.evaluateExistingContainer(
    raw: String,
    secretStore: SecretStore?,
): ProfileLoadResult {
    val parsed = runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(raw) }.getOrNull()
        ?: return recoverOrRequestUserForCorruptContainer("corrupt_container_json", raw)

    if (parsed.containerVersion > CURRENT_CONTAINER_VERSION || parsed.containerVersion < 1) {
        return ProfileLoadResult.UnsupportedVersion(
            foundVersion = parsed.containerVersion,
            supportedVersion = CURRENT_CONTAINER_VERSION,
            preservedRawBackup = true,
        )
    }
    if (!ProfileSchemaCodec.verifyContainerChecksum(parsed)) {
        return recoverOrRequestUserForCorruptContainer("checksum_mismatch", raw)
    }

    val activeRec = parsed.profiles.firstOrNull { it.profile.profileId == parsed.activeProfileId }
        ?: return recoverOrRequestUserForCorruptContainer("missing_active_profile", raw)

    if (activeRec.profile.schemaVersion > SUPPORTED_PROFILE_SCHEMA_VERSION || activeRec.profile.schemaVersion < 1) {
        return ProfileLoadResult.UnsupportedVersion(
            foundVersion = activeRec.profile.schemaVersion,
            supportedVersion = SUPPORTED_PROFILE_SCHEMA_VERSION,
            preservedRawBackup = true,
        )
    }

    return buildReadyFromContainer(parsed, cachedUpgradeProposal, secretStore, autoRecovered = false)
}

internal fun ProfileRepository.recoverOrRequestUserForCorruptContainer(
    detailCode: String,
    rawCorrupt: String,
): ProfileLoadResult {
    val prevRaw = storage.getString(ProfileRepository.KEY_CONTAINER_V2_PREV)
    val prevContainer = prevRaw?.let {
        runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(it) }.getOrNull()
    }?.takeIf { ProfileSchemaCodec.verifyContainerChecksum(it) }

    val tmpRaw = storage.getString(ProfileRepository.KEY_CONTAINER_V2_TMP)
    val tmpContainer = tmpRaw?.let {
        runCatching { BootfiStrictJson.decodeFromString<ProfileContainerV2>(it) }.getOrNull()
    }?.takeIf { ProfileSchemaCodec.verifyContainerChecksum(it) }

    // If an atomic commit crashed while writing ProfileRepository.KEY_CONTAINER_V2 after validating tmpContainer,
    // only auto-restore if tmpContainer was a verified equivalent/valid pending commit;
    // otherwise require explicit user decision via RecoveryScreen (D3).
    val prevActive = prevContainer?.profiles?.firstOrNull {
        it.profile.profileId == prevContainer.activeProfileId
    }?.profile
    val legacyGood = readReadableLegacyLastGood()
    val tmpActive = tmpContainer?.profiles?.firstOrNull {
        it.profile.profileId == tmpContainer.activeProfileId
    }?.profile
    val candidate = prevActive ?: tmpActive ?: legacyGood

    val available = prevContainer?.profiles?.map { it.profile }.orEmpty()
        .ifEmpty { readReadableLegacyList() }

    val reason = if (detailCode == "checksum_mismatch") {
        RecoveryReason.CHECKSUM_MISMATCH
    } else if (detailCode == "missing_active_profile") {
        RecoveryReason.MISSING_ACTIVE_PROFILE
    } else {
        RecoveryReason.CORRUPT_CONTAINER
    }
    return ProfileLoadResult.NeedsRecovery(
        reason = reason,
        detailCode = detailCode,
        candidateCopy = candidate,
        candidateSource = when {
            prevActive != null -> "previous_container_generation"
            tmpActive != null -> "pending_container_commit"
            legacyGood != null -> "last_known_good"
            else -> null
        },
        differences = emptyList(),
        originalRestrictionKnown = false,
        availableSavedProfiles = available,
        preservedRawBackup = rawCorrupt.isNotEmpty(),
    )
}

internal fun ProfileRepository.buildLegacyNeedsRecovery(
    reason: RecoveryReason,
    detailCode: String,
    candidateFallback: ProfileConfig? = null,
    originalKnown: Boolean = false,
): ProfileLoadResult.NeedsRecovery {
    val lastGood = readReadableLegacyLastGood()
    val savedList = readReadableLegacyList()
    val candidate = candidateFallback ?: lastGood ?: savedList.firstOrNull()
    val candidateSource = when {
        candidateFallback != null -> "active_profile"
        lastGood != null -> "last_known_good"
        savedList.isNotEmpty() -> "saved_profiles"
        else -> null
    }
    return ProfileLoadResult.NeedsRecovery(
        reason = reason,
        detailCode = detailCode,
        candidateCopy = candidate,
        candidateSource = candidateSource,
        differences = emptyList(),
        originalRestrictionKnown = originalKnown,
        availableSavedProfiles = savedList,
        preservedRawBackup = true,
    )
}

internal fun ProfileRepository.readReadableLegacyLastGood(): ProfileConfig? {
    val raw = storage.getString(ProfileRepository.KEY_LAST_GOOD_PROFILE) ?: return null
    return (ProfileSchemaCodec.decodePortableProfile(raw, ownPackageName) as? ProfileDecodeResult.Ok)?.profile
}

internal fun ProfileRepository.readReadableLegacyList(): List<ProfileConfig> {
    val raw = storage.getString(ProfileRepository.KEY_SAVED_PROFILES_LIST) ?: return emptyList()
    val list = runCatching { BootfiJson.decodeFromString<List<ProfileConfig>>(raw) }.getOrNull()
        ?: return emptyList()
    return list.map { ProfileSanitizer.stripOwnPackage(it, ownPackageName) }
}

internal data class LegacyMigrationBundle(
    val container: ProfileContainerV2,
    val proposal: PresetUpgradeProposal?,
)

internal fun ProfileRepository.computeLegacyMigrationContainer(activeRawProfile: ProfileConfig): LegacyMigrationBundle {
    val prevVer = storage.getString(ProfileRepository.KEY_PRESET_MIGRATION_VER)?.toIntOrNull()
    val savedListRaw = readReadableLegacyList()
    val legacyLastGood = readReadableLegacyLastGood()

    val allRawProfiles = buildList {
        add(ProfileSanitizer.stripOwnPackage(activeRawProfile, ownPackageName))
        for (p in savedListRaw) {
            if (none { it.profileId == p.profileId }) {
                add(p)
            }
        }
    }

    var activeProposal: PresetUpgradeProposal? = null
    val records = allRawProfiles.map { prof ->
        val presetSpec = BootfiDefaultPresets.findById(prof.profileId)
        if (presetSpec != null) {
            val baseVer = prevVer ?: 1
            val oldBase = PresetMigrationEngine.knownOldBaseFor(prof.profileId, baseVer)
            val outcome = PresetMigrationEngine.threeWayMigrateBuiltinPreset(
                current = prof,
                oldBase = oldBase,
                newBase = presetSpec.profile,
                existingOrigin = null,
            )
            if (prof.profileId == activeRawProfile.profileId) {
                activeProposal = outcome.proposal
            }
            StoredProfileRecord(
                profile = ProfileSanitizer.stripOwnPackage(outcome.profile, ownPackageName),
                userRevision = outcome.profile.revision,
                presetOrigin = outcome.origin,
                updatedAtMs = clockMs(),
            )
        } else {
            StoredProfileRecord(
                profile = prof,
                userRevision = prof.revision,
                presetOrigin = null,
                updatedAtMs = clockMs(),
            )
        }
    }

    val lastGoodMap = linkedMapOf<String, ConfirmedProfileSnapshot>()
    if (legacyLastGood != null) {
        val matching = records.firstOrNull { it.profile.profileId == legacyLastGood.profileId }
        if (matching != null) {
            lastGoodMap[legacyLastGood.profileId] = ConfirmedProfileSnapshot(
                profileId = legacyLastGood.profileId,
                userRevision = legacyLastGood.revision,
                policyVersion = 0L,
                confirmedAtMs = 0L,
                profile = legacyLastGood,
                secretRefs = ProfileSanitizer.collectSecretRefs(legacyLastGood),
            )
        }
    }

    val container = ProfileContainerV2(
        containerVersion = CURRENT_CONTAINER_VERSION,
        generation = 1L,
        activeProfileId = activeRawProfile.profileId,
        profiles = records,
        lastKnownGoodByProfileId = lastGoodMap,
        legacyBackupPreserved = true,
    )
    return LegacyMigrationBundle(container, activeProposal)
}

internal fun ProfileRepository.buildReadyFromContainer(
    container: ProfileContainerV2,
    proposal: PresetUpgradeProposal?,
    secretStore: SecretStore?,
    autoRecovered: Boolean,
): ProfileLoadResult.Ready {
    val activeRec = container.profiles.first { it.profile.profileId == container.activeProfileId }
    val sanitizedActive = ProfileSanitizer.stripOwnPackage(activeRec.profile, ownPackageName)
    val missingRefs = if (secretStore != null) {
        val refs = ProfileSanitizer.collectSecretRefs(sanitizedActive)
        when (val res = secretStore.exportForNativeChecked(refs)) {
            is SecretExportResult.Ok -> emptySet()
            is SecretExportResult.Incomplete ->
                res.missingRefs + res.temporarilyUnavailableRefs + res.corruptedRefs
        }
    } else {
        emptySet()
    }
    return ProfileLoadResult.Ready(
        activeProfile = sanitizedActive,
        activeRecord = activeRec.copy(profile = sanitizedActive),
        allProfiles = container.profiles.map {
            it.copy(profile = ProfileSanitizer.stripOwnPackage(it.profile, ownPackageName))
        },
        lastKnownGood = container.lastKnownGoodByProfileId[sanitizedActive.profileId],
        upgradeProposal = proposal,
        autoRecoveredFromBackup = autoRecovered,
        missingSecretRefs = missingRefs,
    )
}
