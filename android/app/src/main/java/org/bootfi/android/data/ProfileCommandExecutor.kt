package org.bootfi.android.data

import org.bootfi.android.model.CURRENT_CONTAINER_VERSION
import org.bootfi.android.model.CURRENT_PRESET_BASE_VERSION
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.OperationJournalEntry
import org.bootfi.android.model.OperationPhase
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileContainerV2
import org.bootfi.android.model.ProfilePresetOrigin
import org.bootfi.android.model.StoredProfileRecord
import org.bootfi.android.model.ValidationErrorDto
import org.bootfi.android.model.ValidationReportDto
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Serialized transactional coordinator for all profile & secret mutations (`B03`).
 * Never holds its lock across network calls and never logs or persists raw secret values in journals/undo.
 */
class ProfileCommandExecutor(
    internal val profileRepo: ProfileRepository,
    internal val secretStore: SecretStore,
    internal val ownPackageName: String,
    internal val validator: (ProfileConfig) -> ValidationReportDto,
    internal val clockMs: () -> Long = System::currentTimeMillis,
    internal val undoTtlMs: Long = 15_000L,
) {
    internal val lock = ReentrantLock()
    internal val undoRecords = linkedMapOf<String, UndoRecord>()
    @Volatile
    internal var liveAppliedProfileProvider: (() -> ProfileConfig?)? = null

    fun attachLiveAppliedProfileProvider(provider: () -> ProfileConfig?) {
        liveAppliedProfileProvider = provider
    }

    /**
     * Idempotent crash recovery for any interrupted journaled operation (`T03`).
     */
    fun recoverPendingJournal(): Boolean = lock.withLock {
        profileRepo.withContainerLock {
            val journal = profileRepo.readOperationJournal() ?: return@withContainerLock true
            val liveExtras = buildLiveExtras()
            val (liveRefs, complete) = profileRepo.collectAllLiveSecretRefs(liveExtras)
            if (!complete) {
                return@withContainerLock false
            }
            when (journal.phase) {
                OperationPhase.PREPARING, OperationPhase.SECRETS_WRITTEN -> {
                    for (staged in journal.stagedSecretRefs) {
                        if (staged !in liveRefs) {
                            secretStore.deleteSecret(staged)
                        }
                    }
                    profileRepo.writeOperationJournal(null)
                    true
                }
                OperationPhase.SNAPSHOT_COMMITTED, OperationPhase.COMMITTED -> {
                    for (oldRef in journal.replacedSecretRefs) {
                        if (oldRef !in liveRefs) {
                            secretStore.deleteSecret(oldRef)
                        }
                    }
                    profileRepo.writeOperationJournal(null)
                    true
                }
                OperationPhase.ROLLED_BACK -> {
                    profileRepo.writeOperationJournal(null)
                    true
                }
            }
        }
    }

    fun pruneExpiredUndoAndOrphans(): Unit = lock.withLock {
        profileRepo.withContainerLock {
            val now = clockMs()
            val expiredKeys = undoRecords.entries
                .filter { it.value.expiresAtMs <= now }
                .map { it.key }
            expiredKeys.forEach { undoRecords.remove(it) }
            val (liveRefs, complete) = profileRepo.collectAllLiveSecretRefs(buildLiveExtras())
            secretStore.pruneUnreferenced(liveRefs, storageComplete = complete)
        }
    }

    fun editActiveProfile(
        expectedRevision: Long? = null,
        opType: String = "edit_active",
        allowUndo: Boolean = false,
        transform: (ProfileConfig) -> ProfileConfig,
    ): ProfileCommandResult = lock.withLock {
        profileRepo.withContainerLock {
            recoverPendingJournal()
            val container = ensureContainer()
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
            val currentRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
            if (expectedRevision != null && currentRec.profile.revision != expectedRevision) {
                return@withContainerLock ProfileCommandResult.RevisionConflict(expectedRevision, currentRec.profile.revision)
            }

            val candidate = ProfileSanitizer.stripOwnPackage(transform(currentRec.profile), ownPackageName)
            commitActiveChange(
                container = container,
                previousProfile = currentRec.profile,
                candidateProfile = candidate,
                opType = opType,
                stagedSecretRefs = emptySet(),
                replacedSecretRefs = emptySet(),
                allowUndo = allowUndo,
                presetOriginOverride = currentRec.presetOrigin,
            )
        }
    }


    fun rollbackToLastKnownGood(profileId: String): ProfileConfig? = lock.withLock {
        profileRepo.withContainerLock {
            recoverPendingJournal()
            profileRepo.rollbackToLastKnownGood(profileId)
        }
    }

    fun upsertNode(
        node: NodeConfig,
        newSecrets: Map<SecretSlot, String> = emptyMap(),
        clearSecrets: Set<SecretSlot> = emptySet(),
        expectedRevision: Long? = null,
        newPluginSecrets: Map<String, String> = emptyMap(),
        clearPluginSecretSlots: Set<String> = emptySet(),
    ): ProfileCommandResult  = upsertNodeImpl(node, newSecrets, clearSecrets, expectedRevision, newPluginSecrets, clearPluginSecretSlots)

    fun deleteNode(
        nodeId: String,
        expectedRevision: Long? = null,
        postTransform: ((ProfileConfig) -> ProfileConfig)? = null,
    ): ProfileCommandResult  = deleteNodeImpl(nodeId, expectedRevision, postTransform)

    fun importNode(
        parsed: ParsedNodeImport,
        expectedRevision: Long? = null,
    ): ProfileCommandResult  = importNodeImpl(parsed, expectedRevision)

    fun savePluginAttachment(
        attachment: org.bootfi.android.model.PluginAttachmentConfig,
        newPluginSecrets: Map<String, String> = emptyMap(),
        clearPluginSecretSlots: Set<String> = emptySet(),
        expectedRevision: Long? = null,
    ): ProfileCommandResult  = savePluginAttachmentImpl(attachment, newPluginSecrets, clearPluginSecretSlots, expectedRevision)

    fun applyBuiltinPreset(
        presetId: String,
        expectedRevision: Long? = null,
    ): ProfileCommandResult  = applyBuiltinPresetImpl(presetId, expectedRevision)

    fun createNamedProfile(name: String): ProfileCommandResult  = createNamedProfileImpl(name)

    fun switchProfile(profileId: String): ProfileCommandResult  = switchProfileImpl(profileId)

    fun deleteNamedProfile(profileId: String): ProfileCommandResult  = deleteNamedProfileImpl(profileId)

    fun importProfile(
        importedProfile: ProfileConfig,
        mode: ImportApplyMode,
        expectedRevision: Long? = null,
    ): ProfileCommandResult  = importProfileImpl(importedProfile, mode, expectedRevision)

    fun undo(undoOpId: String): ProfileCommandResult = lock.withLock {
        profileRepo.withContainerLock {
            recoverPendingJournal()
            val now = clockMs()
            val record = undoRecords[undoOpId]
                ?: return@withContainerLock ProfileCommandResult.UndoExpired
            if (record.expiresAtMs <= now) {
                undoRecords.remove(undoOpId)
                pruneExpiredUndoAndOrphans()
                return@withContainerLock ProfileCommandResult.UndoExpired
            }
            val container = ensureContainer()
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")

            if (record.isPresetApply) {
                val activeRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
                    ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
                if (activeRec.profile.profileId != record.expectedActiveProfileIdAfterOp) {
                    return@withContainerLock ProfileCommandResult.UndoConflict("profile_switched")
                }
                if (activeRec.profile.revision != record.expectedRevisionAfterOp) {
                    return@withContainerLock ProfileCommandResult.UndoConflict("revision_changed")
                }
                val prevActiveId = record.previousActiveProfileId ?: record.previousProfile.profileId
                val updatedProfiles = container.profiles.toMutableList()
                val targetId = record.expectedActiveProfileIdAfterOp
                if (targetId != prevActiveId) {
                    val targetIdx = updatedProfiles.indexOfFirst { it.profile.profileId == targetId }
                    if (record.overwrittenTargetRecord != null) {
                        if (targetIdx >= 0) {
                            updatedProfiles[targetIdx] = record.overwrittenTargetRecord
                        } else {
                            updatedProfiles.add(record.overwrittenTargetRecord)
                        }
                    } else if (targetIdx >= 0) {
                        updatedProfiles.removeAt(targetIdx)
                    }
                }
                val prevActiveIdx = updatedProfiles.indexOfFirst { it.profile.profileId == prevActiveId }
                val restoredPrevProfile = ProfileSanitizer.stripOwnPackage(record.previousProfile, ownPackageName)
                val restoredPrevRec = StoredProfileRecord(
                    profile = restoredPrevProfile,
                    userRevision = restoredPrevProfile.revision,
                    presetOrigin = record.previousPresetOrigin,
                    updatedAtMs = now,
                )
                if (prevActiveIdx >= 0) {
                    updatedProfiles[prevActiveIdx] = restoredPrevRec
                } else {
                    updatedProfiles.add(restoredPrevRec)
                }
                val nextContainer = container.copy(
                    generation = container.generation + 1,
                    activeProfileId = prevActiveId,
                    profiles = updatedProfiles,
                )
                if (!profileRepo.commitContainerAtomically(nextContainer)) {
                    return@withContainerLock ProfileCommandResult.StorageOrSecretError("undo_commit_failed", "Failed to undo preset")
                }
                undoRecords.remove(undoOpId)
                return@withContainerLock ProfileCommandResult.Success(
                    activeProfile = restoredPrevProfile,
                    savedProfiles = updatedProfiles.map { it.profile },
                    opId = "undo_$undoOpId",
                )
            }

            if (record.isDeletedProfileRestore) {
                if (container.profiles.any { it.profile.profileId == record.profileId }) {
                    return@withContainerLock ProfileCommandResult.UndoConflict("profile_already_exists")
                }
                val restoredRec = StoredProfileRecord(
                    profile = record.previousProfile,
                    userRevision = record.previousProfile.revision,
                    presetOrigin = null,
                    updatedAtMs = now,
                )
                val nextProfiles = container.profiles + restoredRec
                val nextContainer = container.copy(
                    generation = container.generation + 1,
                    profiles = nextProfiles,
                )
                if (!profileRepo.commitContainerAtomically(nextContainer)) {
                    return@withContainerLock ProfileCommandResult.StorageOrSecretError("undo_commit_failed", "Failed to restore profile")
                }
                undoRecords.remove(undoOpId)
                val active = nextProfiles.first { it.profile.profileId == nextContainer.activeProfileId }.profile
                return@withContainerLock ProfileCommandResult.Success(
                    activeProfile = active,
                    savedProfiles = nextProfiles.map { it.profile },
                    opId = "undo_$undoOpId",
                )
            }

            val currentRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
            if (currentRec.profile.profileId != record.profileId) {
                return@withContainerLock ProfileCommandResult.UndoConflict("profile_switched")
            }
            if (currentRec.profile.revision != record.expectedRevisionAfterOp) {
                return@withContainerLock ProfileCommandResult.UndoConflict("revision_changed")
            }

            val restoredProfile = ProfileSanitizer.stripOwnPackage(
                record.previousProfile.copy(revision = currentRec.profile.revision + 1L),
                ownPackageName,
            )
            val validation = validator(restoredProfile)
            if (!validation.valid) {
                return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
            }
            val nextRec = currentRec.copy(
                profile = restoredProfile,
                userRevision = restoredProfile.revision,
                updatedAtMs = now,
            )
            val nextProfiles = container.profiles.map {
                if (it.profile.profileId == restoredProfile.profileId) nextRec else it
            }
            val nextContainer = container.copy(
                generation = container.generation + 1,
                profiles = nextProfiles,
            )
            if (!profileRepo.commitContainerAtomically(nextContainer)) {
                return@withContainerLock ProfileCommandResult.StorageOrSecretError("undo_commit_failed", "Failed to apply undo")
            }
            undoRecords.remove(undoOpId)
            ProfileCommandResult.Success(
                activeProfile = restoredProfile,
                savedProfiles = nextProfiles.map { it.profile },
                opId = "undo_$undoOpId",
            )
        }
    }

    internal fun resolvePasswordRef(
        nodeId: String,
        currentRefInModel: String?,
        oldRef: String?,
        newSecrets: Map<SecretSlot, String>,
        clearSecrets: Set<SecretSlot>,
        stagedRefs: MutableSet<String>,
        replacedRefs: MutableSet<String>,
        stagedValues: MutableMap<String, String>,
    ): String? {
        val newPw = newSecrets[SecretSlot.PROXY_PASSWORD]?.takeIf { it.isNotEmpty() }
        return when {
            SecretSlot.PROXY_PASSWORD in clearSecrets -> {
                oldRef?.let { replacedRefs += it }
                null
            }
            newPw != null -> {
                val fresh = secretStore.generateOpaqueRef("${nodeId}_pw")
                stagedRefs += fresh
                stagedValues[fresh] = newPw
                oldRef?.let { replacedRefs += it }
                fresh
            }
            else -> currentRefInModel
        }
    }

    internal fun commitActiveChange(
        container: ProfileContainerV2,
        previousProfile: ProfileConfig,
        candidateProfile: ProfileConfig,
        opType: String,
        stagedSecretRefs: Set<String>,
        replacedSecretRefs: Set<String>,
        allowUndo: Boolean,
        presetOriginOverride: ProfilePresetOrigin?,
        existingOpId: String? = null,
    ): ProfileCommandResult {
        val validation = validator(candidateProfile)
        if (!validation.valid) {
            if (stagedSecretRefs.isNotEmpty()) {
                rollbackStagedSecrets(stagedSecretRefs)
                profileRepo.writeOperationJournal(null)
            }
            return ProfileCommandResult.ValidationFailed(validation.errors)
        }

        val nextProfile = candidateProfile.copy(revision = previousProfile.revision + 1L)
        val opId = existingOpId ?: ("op_" + UUID.randomUUID().toString().replace("-", "").take(12))
        val nextGen = container.generation + 1L
        val nextRec = StoredProfileRecord(
            profile = nextProfile,
            userRevision = nextProfile.revision,
            presetOrigin = presetOriginOverride,
            updatedAtMs = clockMs(),
        )
        val nextProfiles = container.profiles.map {
            if (it.profile.profileId == nextProfile.profileId) nextRec else it
        }
        val nextContainer = container.copy(
            containerVersion = CURRENT_CONTAINER_VERSION,
            generation = nextGen,
            activeProfileId = nextProfile.profileId,
            profiles = nextProfiles,
        )

        val committed = profileRepo.commitContainerAtomically(nextContainer)
        if (!committed) {
            if (stagedSecretRefs.isNotEmpty()) {
                rollbackStagedSecrets(stagedSecretRefs)
                profileRepo.writeOperationJournal(null)
            }
            return ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to save profile container")
        }

        if (stagedSecretRefs.isNotEmpty() || replacedSecretRefs.isNotEmpty()) {
            profileRepo.writeOperationJournal(
                OperationJournalEntry(
                    opId = opId,
                    opType = opType,
                    phase = OperationPhase.SNAPSHOT_COMMITTED,
                    prevGeneration = container.generation,
                    nextGeneration = nextGen,
                    stagedSecretRefs = stagedSecretRefs,
                    replacedSecretRefs = replacedSecretRefs,
                    createdAtMs = clockMs(),
                ),
            )
        }

        val undoId = if (allowUndo) {
            registerUndo(opId, previousProfile, nextProfile)
        } else {
            null
        }

        val (liveRefs, complete) = profileRepo.collectAllLiveSecretRefs(buildLiveExtras())
        if (complete) {
            for (oldRef in replacedSecretRefs) {
                if (oldRef !in liveRefs) {
                    secretStore.deleteSecret(oldRef)
                }
            }
            profileRepo.writeOperationJournal(null)
        }

        return ProfileCommandResult.Success(
            activeProfile = nextProfile,
            savedProfiles = nextProfiles.map { it.profile },
            opId = opId,
            undoOpId = undoId,
        )
    }

    internal fun registerPresetUndo(
        opId: String,
        previousActiveRecord: StoredProfileRecord,
        resultingActiveProfile: ProfileConfig,
        overwrittenTargetRecord: StoredProfileRecord?,
    ): String {
        val now = clockMs()
        val expired = undoRecords.entries.filter { it.value.expiresAtMs <= now }.map { it.key }
        expired.forEach { undoRecords.remove(it) }
        val undoId = "undo_$opId"
        undoRecords[undoId] = UndoRecord(
            opId = undoId,
            profileId = previousActiveRecord.profile.profileId,
            expectedRevisionAfterOp = resultingActiveProfile.revision,
            previousProfile = previousActiveRecord.profile,
            expiresAtMs = now + undoTtlMs,
            expectedActiveProfileIdAfterOp = resultingActiveProfile.profileId,
            previousActiveProfileId = previousActiveRecord.profile.profileId,
            previousPresetOrigin = previousActiveRecord.presetOrigin,
            overwrittenTargetRecord = overwrittenTargetRecord,
            isPresetApply = true,
        )
        return undoId
    }

    internal fun registerUndo(
        opId: String,
        previousProfile: ProfileConfig,
        resultingActiveProfile: ProfileConfig,
        isDeletedProfileRestore: ProfileConfig? = null,
    ): String {
        val now = clockMs()
        val expired = undoRecords.entries.filter { it.value.expiresAtMs <= now }.map { it.key }
        expired.forEach { undoRecords.remove(it) }
        val undoId = "undo_$opId"
        val targetProfile = isDeletedProfileRestore ?: previousProfile
        undoRecords[undoId] = UndoRecord(
            opId = undoId,
            profileId = targetProfile.profileId,
            expectedRevisionAfterOp = resultingActiveProfile.revision,
            previousProfile = targetProfile,
            expiresAtMs = now + undoTtlMs,
            isDeletedProfileRestore = isDeletedProfileRestore != null,
        )
        return undoId
    }

    internal fun rollbackStagedSecrets(stagedRefs: Set<String>) {
        val (liveRefs, complete) = profileRepo.collectAllLiveSecretRefs(buildLiveExtras())
        if (!complete) return
        for (ref in stagedRefs) {
            if (ref !in liveRefs) {
                secretStore.deleteSecret(ref)
            }
        }
    }

    internal fun buildLiveExtras(): List<ProfileConfig> = buildList {
        liveAppliedProfileProvider?.invoke()?.let { add(it) }
        val now = clockMs()
        undoRecords.values.filter { it.expiresAtMs > now }.forEach { rec ->
            add(rec.previousProfile)
            rec.overwrittenTargetRecord?.profile?.let(::add)
        }
    }

    internal fun ensureContainer(): ProfileContainerV2? {
        profileRepo.loadContainerOrNull()?.let { return it }
        profileRepo.initialize(secretStore)
        return profileRepo.loadContainerOrNull()
    }
}
