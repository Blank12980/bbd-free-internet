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

enum class SecretSlot {
    WG_PRIVATE_KEY,
    WG_PRESHARED_KEY,
    PROXY_PASSWORD,
    WSS_AUTH_TOKEN,
    XDRIVE_S3_SECRET_KEY,
    PROXY_POOL_VLESS_UUID,
}

enum class ImportApplyMode {
    CREATE_NEW,
    REPLACE_SELECTED,
}

data class UndoRecord(
    val opId: String,
    val profileId: String,
    val expectedRevisionAfterOp: Long,
    val previousProfile: ProfileConfig,
    val expiresAtMs: Long,
    val expectedActiveProfileIdAfterOp: String = profileId,
    val previousActiveProfileId: String? = null,
    val previousPresetOrigin: ProfilePresetOrigin? = null,
    val overwrittenTargetRecord: StoredProfileRecord? = null,
    val isPresetApply: Boolean = false,
    val isDeletedProfileRestore: Boolean = false,
)

sealed class ProfileCommandResult {
    data class Success(
        val activeProfile: ProfileConfig,
        val savedProfiles: List<ProfileConfig>,
        val opId: String,
        val undoOpId: String? = null,
        val nodesRequiringKeys: List<String> = emptyList(),
    ) : ProfileCommandResult()

    data class ValidationFailed(val errors: List<ValidationErrorDto>) : ProfileCommandResult()
    data class RevisionConflict(val expectedRevision: Long, val actualRevision: Long) : ProfileCommandResult()
    data class UndoConflict(val reasonCode: String) : ProfileCommandResult()
    data object UndoExpired : ProfileCommandResult()
    data class StorageOrSecretError(val code: String, val message: String) : ProfileCommandResult()
}

/**
 * Serialized transactional coordinator for all profile & secret mutations (`B03`).
 * Never holds its lock across network calls and never logs or persists raw secret values in journals/undo.
 */
class ProfileCommandExecutor(
    private val profileRepo: ProfileRepository,
    private val secretStore: SecretStore,
    private val ownPackageName: String,
    private val validator: (ProfileConfig) -> ValidationReportDto,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val undoTtlMs: Long = 15_000L,
) {
    private val lock = ReentrantLock()
    private val undoRecords = linkedMapOf<String, UndoRecord>()
    @Volatile
    private var liveAppliedProfileProvider: (() -> ProfileConfig?)? = null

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

    fun upsertNode(
        node: NodeConfig,
        newSecrets: Map<SecretSlot, String> = emptyMap(),
        clearSecrets: Set<SecretSlot> = emptySet(),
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

        val existingNode = currentRec.profile.nodes.firstOrNull { it.id == node.id }
        val opId = "op_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val stagedRefs = linkedSetOf<String>()
        val replacedRefs = linkedSetOf<String>()
        val stagedValues = linkedMapOf<String, String>()

        val resolvedNode = when (val k = node.kind) {
            is NodeKind.WireGuard -> {
                val oldWg = existingNode?.kind as? NodeKind.WireGuard
                val newPriv = newSecrets[SecretSlot.WG_PRIVATE_KEY]?.takeIf { it.isNotBlank() }
                val privRef = if (newPriv != null) {
                    val fresh = secretStore.generateOpaqueRef("${node.id}_priv")
                    stagedRefs += fresh
                    stagedValues[fresh] = newPriv
                    oldWg?.privateKeyRef?.let { replacedRefs += it }
                    fresh
                } else {
                    k.privateKeyRef
                }

                val newPsk = newSecrets[SecretSlot.WG_PRESHARED_KEY]?.takeIf { it.isNotBlank() }
                val pskRef = when {
                    SecretSlot.WG_PRESHARED_KEY in clearSecrets -> {
                        oldWg?.presharedKeyRef?.let { replacedRefs += it }
                        null
                    }
                    newPsk != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_psk")
                        stagedRefs += fresh
                        stagedValues[fresh] = newPsk
                        oldWg?.presharedKeyRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.presharedKeyRef
                }
                node.copy(kind = k.copy(privateKeyRef = privRef, presharedKeyRef = pskRef))
            }
            is NodeKind.Socks5 -> {
                val oldRef = (existingNode?.kind as? NodeKind.Socks5)?.passwordRef
                val nextRef = resolvePasswordRef(node.id, k.passwordRef, oldRef, newSecrets, clearSecrets, stagedRefs, replacedRefs, stagedValues)
                node.copy(kind = k.copy(passwordRef = nextRef))
            }
            is NodeKind.HttpProxy -> {
                val oldRef = (existingNode?.kind as? NodeKind.HttpProxy)?.passwordRef
                val nextRef = resolvePasswordRef(node.id, k.passwordRef, oldRef, newSecrets, clearSecrets, stagedRefs, replacedRefs, stagedValues)
                node.copy(kind = k.copy(passwordRef = nextRef))
            }
            is NodeKind.HttpsProxy -> {
                val oldRef = (existingNode?.kind as? NodeKind.HttpsProxy)?.passwordRef
                val nextRef = resolvePasswordRef(node.id, k.passwordRef, oldRef, newSecrets, clearSecrets, stagedRefs, replacedRefs, stagedValues)
                node.copy(kind = k.copy(passwordRef = nextRef))
            }
            is NodeKind.WssRelay -> {
                val oldRef = (existingNode?.kind as? NodeKind.WssRelay)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldRef?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_wss_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                node.copy(kind = k.copy(authTokenRef = nextRef))
            }
            is NodeKind.Vless -> {
                val oldRef = (existingNode?.kind as? NodeKind.Vless)?.uuidRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_vless_uuid")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.uuidRef
                }
                node.copy(kind = k.copy(uuidRef = nextRef))
            }
            is NodeKind.Hysteria2 -> {
                val oldPw = (existingNode?.kind as? NodeKind.Hysteria2)?.passwordRef
                val newPw = newSecrets[SecretSlot.PROXY_PASSWORD]?.takeIf { it.isNotBlank() }
                    ?: newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextPw = if (newPw != null) {
                    val fresh = secretStore.generateOpaqueRef("${node.id}_hy2_pw")
                    stagedRefs += fresh
                    stagedValues[fresh] = newPw
                    oldPw?.takeIf { it != fresh }?.let { replacedRefs += it }
                    fresh
                } else {
                    k.passwordRef
                }
                val oldSal = (existingNode?.kind as? NodeKind.Hysteria2)?.salamanderPasswordRef
                val newSal = newSecrets[SecretSlot.WG_PRESHARED_KEY]?.takeIf { it.isNotBlank() }
                val nextSal = when {
                    SecretSlot.WG_PRESHARED_KEY in clearSecrets -> {
                        oldSal?.let { replacedRefs += it }
                        null
                    }
                    newSal != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_hy2_sal")
                        stagedRefs += fresh
                        stagedValues[fresh] = newSal
                        oldSal?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.salamanderPasswordRef
                }
                node.copy(kind = k.copy(passwordRef = nextPw, salamanderPasswordRef = nextSal))
            }
            is NodeKind.Warp -> {
                val oldPriv = (existingNode?.kind as? NodeKind.Warp)?.privateKeyRef
                val newPriv = newSecrets[SecretSlot.WG_PRIVATE_KEY]?.takeIf { it.isNotBlank() }
                val nextPriv = when {
                    SecretSlot.WG_PRIVATE_KEY in clearSecrets -> {
                        oldPriv?.let { replacedRefs += it }
                        null
                    }
                    newPriv != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_warp_priv")
                        stagedRefs += fresh
                        stagedValues[fresh] = newPriv
                        oldPriv?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.privateKeyRef
                }
                node.copy(kind = k.copy(privateKeyRef = nextPriv))
            }
            is NodeKind.TrustTunnel -> {
                val oldPw = (existingNode?.kind as? NodeKind.TrustTunnel)?.passwordRef
                val newPw = newSecrets[SecretSlot.PROXY_PASSWORD]?.takeIf { it.isNotBlank() }
                val nextPw = when {
                    SecretSlot.PROXY_PASSWORD in clearSecrets -> {
                        oldPw?.let { replacedRefs += it }
                        null
                    }
                    newPw != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_tt_pw")
                        stagedRefs += fresh
                        stagedValues[fresh] = newPw
                        oldPw?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.passwordRef
                }
                node.copy(kind = k.copy(passwordRef = nextPw))
            }
            is NodeKind.AnyTls -> {
                val oldPw = (existingNode?.kind as? NodeKind.AnyTls)?.passwordRef
                val newPw = newSecrets[SecretSlot.PROXY_PASSWORD]?.takeIf { it.isNotBlank() }
                    ?: newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextPw = if (newPw != null) {
                    val fresh = secretStore.generateOpaqueRef("${node.id}_anytls_pw")
                    stagedRefs += fresh
                    stagedValues[fresh] = newPw
                    oldPw?.takeIf { it != fresh }?.let { replacedRefs += it }
                    fresh
                } else {
                    k.passwordRef
                }
                node.copy(kind = k.copy(passwordRef = nextPw))
            }
            is NodeKind.TurnRelay -> {
                val oldPw = (existingNode?.kind as? NodeKind.TurnRelay)?.passwordRef
                val newPw = newSecrets[SecretSlot.PROXY_PASSWORD]?.takeIf { it.isNotBlank() }
                    ?: newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextPw = if (newPw != null) {
                    val fresh = secretStore.generateOpaqueRef("${node.id}_turn_pw")
                    stagedRefs += fresh
                    stagedValues[fresh] = newPw
                    oldPw?.takeIf { it != fresh }?.let { replacedRefs += it }
                    fresh
                } else {
                    k.passwordRef
                }
                node.copy(kind = k.copy(passwordRef = nextPw))
            }
            is NodeKind.WebRtcSfu -> {
                val oldTok = (existingNode?.kind as? NodeKind.WebRtcSfu)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextTok = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldTok?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_sfu_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldTok?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                node.copy(kind = k.copy(authTokenRef = nextTok))
            }
            is NodeKind.XhttpRelay -> {
                val oldRef = (existingNode?.kind as? NodeKind.XhttpRelay)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldRef?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_xhttp_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                node.copy(kind = k.copy(authTokenRef = nextRef))
            }
            is NodeKind.XdriveRelay -> {
                val oldRef = (existingNode?.kind as? NodeKind.XdriveRelay)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldRef?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_xdrive_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                val oldS3 = (existingNode?.kind as? NodeKind.XdriveRelay)?.s3SecretKeyRef
                val newS3 = newSecrets[SecretSlot.XDRIVE_S3_SECRET_KEY]?.takeIf { it.isNotBlank() }
                val nextS3 = when {
                    SecretSlot.XDRIVE_S3_SECRET_KEY in clearSecrets -> {
                        oldS3?.let { replacedRefs += it }
                        null
                    }
                    newS3 != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_xdrive_s3")
                        stagedRefs += fresh
                        stagedValues[fresh] = newS3
                        oldS3?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.s3SecretKeyRef
                }
                node.copy(kind = k.copy(authTokenRef = nextRef, s3SecretKeyRef = nextS3))
            }
            is NodeKind.WasmTransport -> {
                val oldRef = (existingNode?.kind as? NodeKind.WasmTransport)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldRef?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_wasm_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                node.copy(kind = k.copy(authTokenRef = nextRef))
            }
            is NodeKind.ProxyPool -> {
                val oldRef = (existingNode?.kind as? NodeKind.ProxyPool)?.authTokenRef
                val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
                val nextRef = when {
                    SecretSlot.WSS_AUTH_TOKEN in clearSecrets -> {
                        oldRef?.let { replacedRefs += it }
                        null
                    }
                    newTok != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_pool_tok")
                        stagedRefs += fresh
                        stagedValues[fresh] = newTok
                        oldRef?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.authTokenRef
                }
                val oldUuid = (existingNode?.kind as? NodeKind.ProxyPool)?.vlessUuidRef
                val newUuid = newSecrets[SecretSlot.PROXY_POOL_VLESS_UUID]?.takeIf { it.isNotBlank() }
                val nextUuid = when {
                    SecretSlot.PROXY_POOL_VLESS_UUID in clearSecrets -> {
                        oldUuid?.let { replacedRefs += it }
                        null
                    }
                    newUuid != null -> {
                        val fresh = secretStore.generateOpaqueRef("${node.id}_pool_uuid")
                        stagedRefs += fresh
                        stagedValues[fresh] = newUuid
                        oldUuid?.takeIf { it != fresh }?.let { replacedRefs += it }
                        fresh
                    }
                    else -> k.vlessUuidRef
                }
                node.copy(kind = k.copy(authTokenRef = nextRef, vlessUuidRef = nextUuid))
            }
            is NodeKind.DnsTunnel -> node
            NodeKind.Direct, is NodeKind.LocalCompat -> node
        }

        val nextNodes = currentRec.profile.nodes.toMutableList()
        val idx = nextNodes.indexOfFirst { it.id == resolvedNode.id }
        if (idx >= 0) nextNodes[idx] = resolvedNode else nextNodes.add(resolvedNode)
        val candidate = ProfileSanitizer.stripOwnPackage(currentRec.profile.copy(nodes = nextNodes), ownPackageName)

        // Phase 1: Validate BEFORE mutating SecretStore or container!
        val validation = validator(candidate)
        if (!validation.valid) {
            return@withContainerLock ProfileCommandResult.ValidationFailed(validation.errors)
        }

        // Phase 2: Write journal PREPARING -> write & verify staged secrets -> SECRETS_WRITTEN.
        if (stagedValues.isNotEmpty()) {
            val prepOk = profileRepo.writeOperationJournal(
                OperationJournalEntry(
                    opId = opId,
                    opType = "upsert_node",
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
                    return@withContainerLock ProfileCommandResult.StorageOrSecretError("secret_write_failed", "Failed to store encrypted secret")
                }
            }
            profileRepo.writeOperationJournal(
                OperationJournalEntry(
                    opId = opId,
                    opType = "upsert_node",
                    phase = OperationPhase.SECRETS_WRITTEN,
                    prevGeneration = container.generation,
                    nextGeneration = container.generation + 1,
                    stagedSecretRefs = stagedRefs,
                    replacedSecretRefs = replacedRefs,
                    createdAtMs = clockMs(),
                ),
            )
        }

        return@withContainerLock commitActiveChange(
            container = container,
            previousProfile = currentRec.profile,
            candidateProfile = candidate,
            opType = "upsert_node",
            stagedSecretRefs = stagedRefs,
            replacedSecretRefs = replacedRefs,
            allowUndo = false,
            presetOriginOverride = currentRec.presetOrigin,
            existingOpId = opId,
        )
        }
    }

    fun deleteNode(
        nodeId: String,
        expectedRevision: Long? = null,
        postTransform: ((ProfileConfig) -> ProfileConfig)? = null,
    ): ProfileCommandResult = lock.withLock {
        if (nodeId == "direct") {
            return@withLock ProfileCommandResult.StorageOrSecretError("cannot_delete_direct", "Direct node cannot be deleted")
        }
        profileRepo.withContainerLock {
            recoverPendingJournal()
            val container = ensureContainer()
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("container_unavailable", "Profile storage unavailable")
            val currentRec = container.profiles.firstOrNull { it.profile.profileId == container.activeProfileId }
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("missing_active", "Active profile missing")
            if (expectedRevision != null && currentRec.profile.revision != expectedRevision) {
                return@withContainerLock ProfileCommandResult.RevisionConflict(expectedRevision, currentRec.profile.revision)
            }
            val targetNode = currentRec.profile.nodes.firstOrNull { it.id == nodeId }
                ?: return@withContainerLock ProfileCommandResult.StorageOrSecretError("node_not_found", "Node not found")

            val removedRefs = ProfileSanitizer.collectSecretRefs(ProfileConfig(nodes = listOf(targetNode)))
            val nextNodes = currentRec.profile.nodes.filterNot { it.id == nodeId }
            val baseCandidate = currentRec.profile.copy(nodes = nextNodes)
            val candidate = postTransform?.invoke(baseCandidate) ?: baseCandidate

            // Note: removedRefs stay protected by active UndoRecord until Undo expires or is cleared!
            commitActiveChange(
                container = container,
                previousProfile = currentRec.profile,
                candidateProfile = candidate,
                opType = "delete_node",
                stagedSecretRefs = emptySet(),
                replacedSecretRefs = removedRefs,
                allowUndo = true,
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

    fun importNode(
        parsed: ParsedNodeImport,
        expectedRevision: Long? = null,
    ): ProfileCommandResult = lock.withLock {
        val slots = linkedMapOf<SecretSlot, String>()
        when (val k = parsed.node.kind) {
            is NodeKind.WireGuard -> {
                parsed.secrets[k.privateKeyRef]?.let { slots[SecretSlot.WG_PRIVATE_KEY] = it }
                k.presharedKeyRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WG_PRESHARED_KEY] = it } }
            }
            is NodeKind.Socks5 -> k.passwordRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_PASSWORD] = it } }
            is NodeKind.HttpProxy -> k.passwordRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_PASSWORD] = it } }
            is NodeKind.HttpsProxy -> k.passwordRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_PASSWORD] = it } }
            is NodeKind.WssRelay -> k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
            is NodeKind.Vless -> parsed.secrets[k.uuidRef]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            is NodeKind.Hysteria2 -> {
                parsed.secrets[k.passwordRef]?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
                k.salamanderPasswordRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WG_PRESHARED_KEY] = it } }
            }
            is NodeKind.Warp -> k.privateKeyRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WG_PRIVATE_KEY] = it } }
            is NodeKind.TrustTunnel -> k.passwordRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_PASSWORD] = it } }
            is NodeKind.AnyTls -> parsed.secrets[k.passwordRef]?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            is NodeKind.TurnRelay -> parsed.secrets[k.passwordRef]?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            is NodeKind.WebRtcSfu -> k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
            is NodeKind.XhttpRelay -> k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
            is NodeKind.XdriveRelay -> {
                k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
                k.s3SecretKeyRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.XDRIVE_S3_SECRET_KEY] = it } }
            }
            is NodeKind.WasmTransport -> k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
            is NodeKind.ProxyPool -> {
                k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
                k.vlessUuidRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_POOL_VLESS_UUID] = it } }
            }
            is NodeKind.DnsTunnel -> {}
            NodeKind.Direct, is NodeKind.LocalCompat -> {}
        }
        upsertNode(parsed.node, newSecrets = slots, expectedRevision = expectedRevision)
    }

    fun applyBuiltinPreset(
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

    fun createNamedProfile(name: String): ProfileCommandResult = lock.withLock {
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

    fun switchProfile(profileId: String): ProfileCommandResult = lock.withLock {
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

    fun deleteNamedProfile(profileId: String): ProfileCommandResult = lock.withLock {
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

    fun importProfile(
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

    private fun resolvePasswordRef(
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

    private fun commitActiveChange(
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

    private fun registerPresetUndo(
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

    private fun registerUndo(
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

    private fun rollbackStagedSecrets(stagedRefs: Set<String>) {
        val (liveRefs, complete) = profileRepo.collectAllLiveSecretRefs(buildLiveExtras())
        if (!complete) return
        for (ref in stagedRefs) {
            if (ref !in liveRefs) {
                secretStore.deleteSecret(ref)
            }
        }
    }

    private fun buildLiveExtras(): List<ProfileConfig> = buildList {
        liveAppliedProfileProvider?.invoke()?.let { add(it) }
        val now = clockMs()
        undoRecords.values.filter { it.expiresAtMs > now }.forEach { rec ->
            add(rec.previousProfile)
            rec.overwrittenTargetRecord?.profile?.let(::add)
        }
    }

    private fun ensureContainer(): ProfileContainerV2? {
        profileRepo.loadContainerOrNull()?.let { return it }
        profileRepo.initialize(secretStore)
        return profileRepo.loadContainerOrNull()
    }
}
