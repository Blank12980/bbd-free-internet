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

internal fun ProfileCommandExecutor.savePluginAttachmentImpl(
    attachment: org.bootfi.android.model.PluginAttachmentConfig,
    newPluginSecrets: Map<String, String> = emptyMap(),
    clearPluginSecretSlots: Set<String> = emptySet(),
    expectedRevision: Long? = null,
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
        val existingAtt = currentRec.profile.plugins.firstOrNull { it.pluginId == attachment.pluginId }
        val oldRefs = existingAtt?.secretRefs.orEmpty()
        val nextRefs = attachment.secretRefs.toMutableMap()
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val stagedRefs = linkedSetOf<String>()
        val replacedRefs = linkedSetOf<String>()
        val stagedValues = linkedMapOf<String, String>()
        for (slot in clearPluginSecretSlots) {
            oldRefs[slot]?.let { replacedRefs += it }
            nextRefs.remove(slot)
        }
        for ((slot, secretVal) in newPluginSecrets) {
            val cleanSlot = slot.trim()
            if (cleanSlot.isEmpty() || secretVal.isBlank()) continue
            val safeSlot = cleanSlot.filter { it.isLetterOrDigit() || it == '_' || it == '-' }.take(24).ifEmpty { "sec" }
            val fresh = secretStore.generateOpaqueRef("att_${attachment.pluginId}_${safeSlot}")
            stagedRefs += fresh
            stagedValues[fresh] = secretVal
            oldRefs[cleanSlot]?.takeIf { it != fresh }?.let { replacedRefs += it }
            nextRefs[cleanSlot] = fresh
        }
        val resolvedAtt = attachment.copy(secretRefs = nextRefs)
        val nextPlugins = currentRec.profile.plugins.filterNot { it.pluginId == resolvedAtt.pluginId } + resolvedAtt
        val candidate = ProfileSanitizer.stripOwnPackage(currentRec.profile.copy(plugins = nextPlugins), ownPackageName)
        val validation = validator(candidate)
        if (!validation.valid) {
            return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
        }
        if (stagedValues.isNotEmpty()) {
            val prepOk = profileRepo.writeOperationJournal(
                OperationJournalEntry(
                    opId = opId,
                    opType = "save_plugin_attachment",
                    phase = OperationPhase.PREPARING,
                    prevGeneration = container.generation,
                    nextGeneration = container.generation + 1,
                    stagedSecretRefs = stagedRefs,
                    replacedSecretRefs = replacedRefs,
                    createdAtMs = clockMs(),
                ),
            )
            if (!prepOk) {
                return@withContainerLock ProfileCommandResult.StorageOrSecretError("journal_write_failed", "Failed to write operation journal")
            }
            for ((ref, secretVal) in stagedValues) {
                if (!secretStore.saveSecretChecked(ref, secretVal)) {
                    rollbackStagedSecrets(stagedRefs)
                    profileRepo.writeOperationJournal(null)
                    return@withContainerLock ProfileCommandResult.StorageOrSecretError("secret_write_failed", "Failed to store encrypted plugin secret")
                }
            }
            profileRepo.writeOperationJournal(
                OperationJournalEntry(
                    opId = opId,
                    opType = "save_plugin_attachment",
                    phase = OperationPhase.SECRETS_WRITTEN,
                    prevGeneration = container.generation,
                    nextGeneration = container.generation + 1,
                    stagedSecretRefs = stagedRefs,
                    replacedSecretRefs = replacedRefs,
                    createdAtMs = clockMs(),
                ),
            )
        }
        commitActiveChange(
            container = container,
            previousProfile = currentRec.profile,
            candidateProfile = candidate,
            opType = "save_plugin_attachment",
            stagedSecretRefs = stagedRefs,
            replacedSecretRefs = replacedRefs,
            allowUndo = false,
            presetOriginOverride = currentRec.presetOrigin,
            existingOpId = opId,
        )
    }
}

internal fun ProfileCommandExecutor.applyBuiltinPresetImpl(
    presetId: String,
    expectedRevision: Long? = null,
): ProfileCommandResult = lock.withLock {
    val spec = BootfiDefaultPresets.findById(presetId)
        ?: return@withLock ProfileCommandResult.StorageOrSecretError("preset_not_found", "Preset not found")
    profileRepo.withContainerLock {
        recoverPendingJournal()
        val container = ensureContainer()
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
        val currentRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
        if (expectedRevision != null && currentRec.profile.revision != expectedRevision) {
            return@withContainerLock ProfileCommandResult.RevisionConflict(expectedRevision, currentRec.profile.revision)
        }
        val clean = ProfileSanitizer.stripOwnPackage(spec.profile, ownPackageName)
        val validation = validator(clean)
        if (!validation.valid) {
            return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
        }
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val nextRec = StoredProfileRecord(
            profile = clean,
            userRevision = clean.revision,
            presetOrigin = ProfilePresetOrigin(
                presetId = presetId,
                basePresetVersion = CURRENT_PRESET_BASE_VERSION,
            ),
            updatedAtMs = clockMs(),
        )
        val idx = container.profiles.indexOfFirst { it.profile.profileId == clean.profileId }
        val overwrittenTarget = if (idx >= 0) container.profiles[idx] else null
        val nextProfiles = if (idx >= 0) {
            container.profiles.toMutableList().apply { this[idx] = nextRec }
        } else {
            container.profiles + nextRec
        }
        val nextContainer = container.copy(
            generation = container.generation + 1,
            activeProfileId = clean.profileId,
            profiles = nextProfiles,
        )
        if (!profileRepo.commitContainerAtomically(nextContainer)) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to save preset")
        }
        val undoId = registerPresetUndo(
            opId = opId,
            previousActiveRecord = currentRec,
            resultingActiveProfile = clean,
            overwrittenTargetRecord = overwrittenTarget,
        )
        ProfileCommandResult.Success(
            activeProfile = clean,
            savedProfiles = nextProfiles.map { it.profile },
            opId = opId,
            undoOpId = undoId,
        )
    }
}

internal fun ProfileCommandExecutor.createNamedProfileImpl(name: String): ProfileCommandResult = lock.withLock {
    val trimmed = name.trim()
    if (trimmed.isEmpty()) {
        return@withLock ProfileCommandResult.StorageOrSecretError("empty_name", "Profile name must not be empty")
    }
    profileRepo.withContainerLock {
        recoverPendingJournal()
        val container = ensureContainer()
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
        val currentRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
        val newProf = currentRec.profile.copy(
            profileId = "prof_" + UUID.randomUUID().toString().take(8),
            name = trimmed,
            revision = 1L,
        )
        val validation = validator(newProf)
        if (!validation.valid) {
            return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
        }
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val newRec = StoredProfileRecord(
            profile = newProf,
            userRevision = newProf.revision,
            presetOrigin = null,
            updatedAtMs = clockMs(),
        )
        val nextProfiles = container.profiles + newRec
        val nextContainer = container.copy(
            generation = container.generation + 1,
            activeProfileId = newProf.profileId,
            profiles = nextProfiles,
        )
        if (!profileRepo.commitContainerAtomically(nextContainer)) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to create profile")
        }
        ProfileCommandResult.Success(
            activeProfile = newProf,
            savedProfiles = nextProfiles.map { it.profile },
            opId = opId,
        )
    }
}

internal fun ProfileCommandExecutor.switchProfileImpl(profileId: String): ProfileCommandResult = lock.withLock {
    profileRepo.withContainerLock {
        recoverPendingJournal()
        val container = ensureContainer()
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
        val target = container.profiles.firstOrNull { it.profile.profileId == profileId }
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("profile_not_found", "Profile not found")
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val nextContainer = container.copy(
            generation = container.generation + 1,
            activeProfileId = target.profile.profileId,
        )
        if (!profileRepo.commitContainerAtomically(nextContainer)) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to switch profile")
        }
        ProfileCommandResult.Success(
            activeProfile = target.profile,
            savedProfiles = nextContainer.profiles.map { it.profile },
            opId = opId,
        )
    }
}

internal fun ProfileCommandExecutor.deleteNamedProfileImpl(profileId: String): ProfileCommandResult = lock.withLock {
    profileRepo.withContainerLock {
        recoverPendingJournal()
        val container = ensureContainer()
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
        if (profileId == container.activeProfileId) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("cannot_delete_active", "Cannot delete active profile")
        }
        val target = container.profiles.firstOrNull { it.profile.profileId == profileId }
            ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("profile_not_found", "Profile not found")
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val nextProfiles = container.profiles.filterNot { it.profile.profileId == profileId }
        val nextContainer = container.copy(
            generation = container.generation + 1,
            profiles = nextProfiles,
            lastKnownGoodByProfileId = container.lastKnownGoodByProfileId - profileId,
        )
        if (!profileRepo.commitContainerAtomically(nextContainer)) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to delete profile")
        }
        val active = nextProfiles.first { it.profile.profileId == nextContainer.activeProfileId }.profile
        val undoId = registerUndo(opId, target.profile, active, isDeletedProfileRestore = target.profile)
        ProfileCommandResult.Success(
            activeProfile = active,
            savedProfiles = nextProfiles.map { it.profile },
            opId = opId,
            undoOpId = undoId,
        )
    }
}

internal fun ProfileCommandExecutor.importProfileImpl(
    importedProfile: ProfileConfig,
    mode: ImportApplyMode,
    expectedRevision: Long? = null,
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

        val isolated = ProfileSchemaCodec.isolateImportedSecretRefs(
            ProfileSanitizer.stripOwnPackage(importedProfile, ownPackageName),
        )
        val validation = validator(isolated.profile)
        if (!validation.valid) {
            return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
        }

        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val targetId = when (mode) {
            ImportApplyMode.CREATE_NEW -> {
                if (container.profiles.any { it.profile.profileId == isolated.profile.profileId }) {
                    "imp_" + UUID.randomUUID().toString().take(8)
                } else {
                    isolated.profile.profileId
                }
            }
            ImportApplyMode.REPLACE_SELECTED -> currentRec.profile.profileId
        }
        val nextRev = when (mode) {
            ImportApplyMode.CREATE_NEW -> 1L
            ImportApplyMode.REPLACE_SELECTED -> currentRec.profile.revision + 1L
        }
        val finalProfile = isolated.profile.copy(profileId = targetId, revision = nextRev)
        val nextRec = StoredProfileRecord(
            profile = finalProfile,
            userRevision = finalProfile.revision,
            presetOrigin = null,
            updatedAtMs = clockMs(),
        )
        val nextProfiles = when (mode) {
            ImportApplyMode.CREATE_NEW -> container.profiles + nextRec
            ImportApplyMode.REPLACE_SELECTED -> container.profiles.map {
                if (it.profile.profileId == targetId) nextRec else it
            }
        }
        val nextContainer = container.copy(
            generation = container.generation + 1,
            activeProfileId = finalProfile.profileId,
            profiles = nextProfiles,
        )
        if (!profileRepo.commitContainerAtomically(nextContainer)) {
            return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_commit_failed", "Failed to save imported profile")
        }
        ProfileCommandResult.Success(
            activeProfile = finalProfile,
            savedProfiles = nextProfiles.map { it.profile },
            opId = opId,
            nodesRequiringKeys = isolated.nodesRequiringKeys,
        )
    }
}
