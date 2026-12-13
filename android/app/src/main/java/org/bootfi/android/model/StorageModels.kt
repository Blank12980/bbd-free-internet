package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

const val SUPPORTED_PROFILE_SCHEMA_VERSION = 1
const val CURRENT_CONTAINER_VERSION = 2
const val CURRENT_PRESET_BASE_VERSION = 4

@Serializable
data class ProfilePresetOrigin(
    @SerialName("preset_id") val presetId: String,
    @SerialName("base_preset_version") val basePresetVersion: Int,
    @SerialName("pinned_fields") val pinnedFields: Set<String> = emptySet(),
    @SerialName("deleted_factory_node_ids") val deletedFactoryNodeIds: Set<String> = emptySet(),
    @SerialName("deleted_factory_app_rules") val deletedFactoryAppRules: Set<String> = emptySet(),
)

@Serializable
data class StoredProfileRecord(
    val profile: ProfileConfig,
    @SerialName("user_revision") val userRevision: Long,
    @SerialName("preset_origin") val presetOrigin: ProfilePresetOrigin? = null,
    @SerialName("updated_at_ms") val updatedAtMs: Long = 0L,
)

@Serializable
data class ConfirmedProfileSnapshot(
    @SerialName("profile_id") val profileId: String,
    @SerialName("user_revision") val userRevision: Long,
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("confirmed_at_ms") val confirmedAtMs: Long,
    val profile: ProfileConfig,
    @SerialName("secret_refs") val secretRefs: Set<String> = emptySet(),
)

@Serializable
enum class OperationPhase {
    @SerialName("preparing")
    PREPARING,

    @SerialName("secrets_written")
    SECRETS_WRITTEN,

    @SerialName("snapshot_committed")
    SNAPSHOT_COMMITTED,

    @SerialName("committed")
    COMMITTED,

    @SerialName("rolled_back")
    ROLLED_BACK,
}

@Serializable
data class OperationJournalEntry(
    @SerialName("op_id") val opId: String,
    @SerialName("op_type") val opType: String,
    val phase: OperationPhase,
    @SerialName("prev_generation") val prevGeneration: Long,
    @SerialName("next_generation") val nextGeneration: Long,
    @SerialName("staged_secret_refs") val stagedSecretRefs: Set<String> = emptySet(),
    @SerialName("replaced_secret_refs") val replacedSecretRefs: Set<String> = emptySet(),
    @SerialName("created_at_ms") val createdAtMs: Long = 0L,
)

@Serializable
data class ProfileContainerV2(
    @SerialName("container_version") val containerVersion: Int = CURRENT_CONTAINER_VERSION,
    val generation: Long = 1L,
    @SerialName("checksum_sha256") val checksumSha256: String = "",
    @SerialName("active_profile_id") val activeProfileId: String,
    val profiles: List<StoredProfileRecord>,
    @SerialName("last_known_good_by_profile_id")
    val lastKnownGoodByProfileId: Map<String, ConfirmedProfileSnapshot> = emptyMap(),
    @SerialName("legacy_backup_preserved") val legacyBackupPreserved: Boolean = false,
)

data class ProfileDifferenceItem(
    val section: String,
    val fieldKey: String,
    val currentValue: String,
    val candidateValue: String,
    val affectsPrivacy: Boolean,
)

data class PresetUpgradeProposal(
    val profileId: String,
    val presetId: String,
    val proposedProfile: ProfileConfig,
    val differences: List<ProfileDifferenceItem>,
)

enum class RecoveryReason {
    CORRUPT_ACTIVE_PROFILE,
    CORRUPT_CONTAINER,
    CHECKSUM_MISMATCH,
    MISSING_ACTIVE_PROFILE,
    UNSUPPORTED_SCHEMA_VERSION,
    STORAGE_UNAVAILABLE,
    SECRET_UNAVAILABLE,
}

sealed class ProfileLoadResult {
    data object FirstRun : ProfileLoadResult()

    data class Ready(
        val activeProfile: ProfileConfig,
        val activeRecord: StoredProfileRecord,
        val allProfiles: List<StoredProfileRecord>,
        val lastKnownGood: ConfirmedProfileSnapshot?,
        val upgradeProposal: PresetUpgradeProposal? = null,
        val autoRecoveredFromBackup: Boolean = false,
        val missingSecretRefs: Set<String> = emptySet(),
    ) : ProfileLoadResult()

    data class NeedsRecovery(
        val reason: RecoveryReason,
        val detailCode: String,
        val candidateCopy: ProfileConfig? = null,
        val candidateSource: String? = null,
        val differences: List<ProfileDifferenceItem> = emptyList(),
        val originalRestrictionKnown: Boolean = false,
        val availableSavedProfiles: List<ProfileConfig> = emptyList(),
        val preservedRawBackup: Boolean = true,
    ) : ProfileLoadResult()

    data class UnsupportedVersion(
        val foundVersion: Int,
        val supportedVersion: Int,
        val preservedRawBackup: Boolean = true,
    ) : ProfileLoadResult()

    data class StorageUnavailable(
        val reasonCode: String,
    ) : ProfileLoadResult()
}
