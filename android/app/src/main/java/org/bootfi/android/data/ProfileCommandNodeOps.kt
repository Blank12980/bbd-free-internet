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

internal fun ProfileCommandExecutor.upsertNodeImpl(
    node: NodeConfig,
    newSecrets: Map<SecretSlot, String> = emptyMap(),
    clearSecrets: Set<SecretSlot> = emptySet(),
    expectedRevision: Long? = null,
    newPluginSecrets: Map<String, String> = emptyMap(),
    clearPluginSecretSlots: Set<String> = emptySet(),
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
        is NodeKind.Plugin -> {
            val oldRefs = (existingNode?.kind as? NodeKind.Plugin)?.secretRefs.orEmpty()
            val nextRefs = k.secretRefs.toMutableMap()
            if (SecretSlot.WSS_AUTH_TOKEN in clearSecrets) {
                oldRefs["token"]?.let { replacedRefs += it }
                nextRefs.remove("token")
            }
            for (slot in clearPluginSecretSlots) {
                oldRefs[slot]?.let { replacedRefs += it }
                nextRefs.remove(slot)
            }
            val newTok = newSecrets[SecretSlot.WSS_AUTH_TOKEN]?.takeIf { it.isNotBlank() }
            if (newTok != null) {
                val fresh = secretStore.generateOpaqueRef("${node.id}_plug_tok")
                stagedRefs += fresh
                stagedValues[fresh] = newTok
                oldRefs["token"]?.takeIf { it != fresh }?.let { replacedRefs += it }
                nextRefs["token"] = fresh
            }
            for ((slot, secretVal) in newPluginSecrets) {
                val cleanSlot = slot.trim()
                if (cleanSlot.isEmpty() || secretVal.isBlank()) continue
                val safeSlot = cleanSlot.filter { it.isLetterOrDigit() || it == '_' || it == '-' }.take(24).ifEmpty { "sec" }
                val fresh = secretStore.generateOpaqueRef("${node.id}_plug_${safeSlot}")
                stagedRefs += fresh
                stagedValues[fresh] = secretVal
                oldRefs[cleanSlot]?.takeIf { it != fresh }?.let { replacedRefs += it }
                nextRefs[cleanSlot] = fresh
            }
            node.copy(kind = k.copy(secretRefs = nextRefs))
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

internal fun ProfileCommandExecutor.deleteNodeImpl(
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

internal fun ProfileCommandExecutor.importNodeImpl(
    parsed: ParsedNodeImport,
    expectedRevision: Long? = null,
): ProfileCommandResult = lock.withLock {
    val slots = linkedMapOf<SecretSlot, String>()
    val pluginSlots = linkedMapOf<String, String>()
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
        is NodeKind.Plugin -> k.secretRefs.forEach { (slot, ref) ->
            parsed.secrets[ref]?.let { pluginSlots[slot] = it }
        }
        is NodeKind.ProxyPool -> {
            k.authTokenRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it } }
            k.vlessUuidRef?.let { ref -> parsed.secrets[ref]?.let { slots[SecretSlot.PROXY_POOL_VLESS_UUID] = it } }
        }
        is NodeKind.DnsTunnel -> {}
        NodeKind.Direct, is NodeKind.LocalCompat -> {}
    }
    upsertNode(
        parsed.node,
        newSecrets = slots,
        expectedRevision = expectedRevision,
        newPluginSecrets = pluginSlots,
    )
}
