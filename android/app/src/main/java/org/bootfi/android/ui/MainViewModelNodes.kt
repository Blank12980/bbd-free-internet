package org.bootfi.android.ui

import android.app.Application
import android.net.Uri
import android.os.CancellationSignal
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BoundedDocumentIo
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DocumentReadResult
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.ParsedNodeImport
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.SecretSlot
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.ui.components.ToastTone
import java.util.UUID

internal fun MainViewModel.openNodeEditorImpl(nodeId: String?) {
    _requestedNodeEditorId.value = nodeId ?: "__new__"
}

internal fun MainViewModel.clearRequestedNodeEditorImpl() {
    _requestedNodeEditorId.value = null
}

internal suspend fun MainViewModel.loadNodeSecretStatesImpl(refs: List<String>) : Map<String, SecretReadResult> =
    withContext(Dispatchers.IO) {
        refs.distinct().associateWith { secretStore.readSecret(it) }
    }

internal fun MainViewModel.duplicateNodeImpl(nodeId: String) {
    val original = _profile.value.nodes.firstOrNull { it.id == nodeId } ?: return
    val copyId = "${original.id}_copy_${UUID.randomUUID().toString().take(6)}"
    val maxPrio = _profile.value.nodes.maxOfOrNull { it.priority } ?: original.priority
    val copyPrio = (maxOf(original.priority + 1, maxPrio + 1)).coerceAtMost(999)
    val slots = linkedMapOf<SecretSlot, String>()
    val pluginSlots = linkedMapOf<String, String>()
    val clonedKind: NodeKind = when (val k = original.kind) {
        is NodeKind.WireGuard -> {
            secretStore.getSecret(k.privateKeyRef)?.let { slots[SecretSlot.WG_PRIVATE_KEY] = it }
            k.presharedKeyRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WG_PRESHARED_KEY] = it }
            k.copy(privateKeyRef = "${copyId}_priv", presharedKeyRef = k.presharedKeyRef?.let { "${copyId}_psk" })
        }
        is NodeKind.Socks5 -> {
            k.passwordRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = k.passwordRef?.let { "${copyId}_pw" })
        }
        is NodeKind.HttpProxy -> {
            k.passwordRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = k.passwordRef?.let { "${copyId}_pw" })
        }
        is NodeKind.HttpsProxy -> {
            k.passwordRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = k.passwordRef?.let { "${copyId}_pw" })
        }
        is NodeKind.WssRelay -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.copy(authTokenRef = k.authTokenRef?.let { "${copyId}_wss_tok" })
        }
        is NodeKind.Vless -> {
            secretStore.getSecret(k.uuidRef)?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.copy(uuidRef = "${copyId}_vless_uuid")
        }
        is NodeKind.Hysteria2 -> {
            secretStore.getSecret(k.passwordRef)?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.salamanderPasswordRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WG_PRESHARED_KEY] = it }
            k.copy(passwordRef = "${copyId}_hy2_pw", salamanderPasswordRef = k.salamanderPasswordRef?.let { "${copyId}_hy2_sal" })
        }
        is NodeKind.Warp -> {
            k.privateKeyRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WG_PRIVATE_KEY] = it }
            k.copy(privateKeyRef = k.privateKeyRef?.let { "${copyId}_warp_priv" })
        }
        is NodeKind.TrustTunnel -> {
            k.passwordRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = k.passwordRef?.let { "${copyId}_tt_pw" })
        }
        is NodeKind.AnyTls -> {
            secretStore.getSecret(k.passwordRef)?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = "${copyId}_anytls_pw")
        }
        is NodeKind.TurnRelay -> {
            secretStore.getSecret(k.passwordRef)?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
            k.copy(passwordRef = "${copyId}_turn_pw")
        }
        is NodeKind.WebRtcSfu -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.copy(authTokenRef = k.authTokenRef?.let { "${copyId}_sfu_tok" })
        }
        is NodeKind.XhttpRelay -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.copy(authTokenRef = k.authTokenRef?.let { "${copyId}_xhttp_tok" })
        }
        is NodeKind.XdriveRelay -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.s3SecretKeyRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.XDRIVE_S3_SECRET_KEY] = it }
            k.copy(
                authTokenRef = k.authTokenRef?.let { "${copyId}_xdrive_tok" },
                s3SecretKeyRef = k.s3SecretKeyRef?.let { "${copyId}_xdrive_s3" },
            )
        }
        is NodeKind.WasmTransport -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.copy(authTokenRef = k.authTokenRef?.let { "${copyId}_wasm_tok" })
        }
        is NodeKind.Plugin -> {
            k.secretRefs.forEach { (slot, ref) ->
                secretStore.getSecret(ref)?.takeIf { it.isNotEmpty() }?.let { pluginSlots[slot] = it }
            }
            k.copy(secretRefs = emptyMap())
        }
        is NodeKind.ProxyPool -> {
            k.authTokenRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            k.vlessUuidRef?.let { secretStore.getSecret(it) }?.let { slots[SecretSlot.PROXY_POOL_VLESS_UUID] = it }
            k.copy(
                authTokenRef = k.authTokenRef?.let { "${copyId}_pool_tok" },
                vlessUuidRef = k.vlessUuidRef?.let { "${copyId}_pool_uuid" },
            )
        }
        is NodeKind.DnsTunnel, NodeKind.Direct, is NodeKind.LocalCompat -> k
    }
    val cloned = original.copy(
        id = copyId,
        name = "${original.name} (Copy)",
        priority = copyPrio,
        kind = clonedKind,
    )
    val res = commandExecutor.upsertNode(
        node = cloned,
        newSecrets = slots,
        expectedRevision = _profile.value.revision,
        newPluginSecrets = pluginSlots,
    )
    if (handleCommandResult(res)) {
        pushToast(appStr(R.string.toast_node_saved), detail = cloned.name, tone = ToastTone.OK)
    }
}

internal fun MainViewModel.buildSafeNodeSummaryImpl(nodeId: String) : String? {
    val node = _profile.value.nodes.firstOrNull { it.id == nodeId } ?: return null
    val (proto, endpoint) = when (val k = node.kind) {
        NodeKind.Direct -> "Direct" to "isp-direct"
        is NodeKind.LocalCompat -> "LocalCompat" to "local:${k.desyncMode.name}"
        is NodeKind.WireGuard -> (if (k.obfuscation != null) "AmneziaWG" else "WireGuard") to "${k.endpointHost}:${k.endpointPort}"
        is NodeKind.Socks5 -> "SOCKS5" to "${k.host}:${k.port}"
        is NodeKind.HttpProxy -> "HTTP" to "${k.host}:${k.port}"
        is NodeKind.HttpsProxy -> "HTTPS" to "${k.host}:${k.port}"
        is NodeKind.WssRelay -> "WSS Relay" to k.url
        is NodeKind.XhttpRelay -> "XHTTP Relay" to k.url
        is NodeKind.XdriveRelay -> "XDRIVE Relay" to k.putUrlTemplate
        is NodeKind.Vless -> "VLESS" to "${k.host}:${k.port}"
        is NodeKind.Hysteria2 -> "Hysteria2" to "${k.host}:${k.port}"
        is NodeKind.Warp -> "WARP" to "${k.endpointHost}:${k.endpointPort}"
        is NodeKind.TrustTunnel -> "TrustTunnel" to "${k.host}:${k.port}"
        is NodeKind.AnyTls -> "AnyTLS" to "${k.host}:${k.port}"
        is NodeKind.TurnRelay -> "TURN Relay" to "${k.host}:${k.port}"
        is NodeKind.WebRtcSfu -> "WebRTC SFU" to k.signalingUrl
        is NodeKind.WasmTransport -> "WASM" to k.upstreamUrl
        is NodeKind.Plugin -> "Plugin" to k.pluginId
        is NodeKind.ProxyPool -> "ProxyPool" to k.sourceUrl
        is NodeKind.DnsTunnel -> "DnsTunnel" to k.domain
    }
    return org.bootfi.android.data.formatSafeNodeSummaryJson(
        name = node.name,
        protocol = proto,
        endpoint = endpoint,
        priority = node.priority,
        enabled = node.enabled,
    )
}

internal fun MainViewModel.addOrUpdateNodeImpl(node: NodeConfig, secretsMap: Map<String, String>) {
    val slots = linkedMapOf<SecretSlot, String>()
    val pluginSlots = linkedMapOf<String, String>()
    when (val k = node.kind) {
        is NodeKind.WireGuard -> {
            secretsMap[k.privateKeyRef]?.takeIf { it.isNotBlank() }?.let {
                slots[SecretSlot.WG_PRIVATE_KEY] = it
            }
            k.presharedKeyRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotBlank() }?.let {
                    slots[SecretSlot.WG_PRESHARED_KEY] = it
                }
            }
        }
        is NodeKind.Socks5 -> k.passwordRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
        }
        is NodeKind.HttpProxy -> k.passwordRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
        }
        is NodeKind.HttpsProxy -> k.passwordRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.PROXY_PASSWORD] = it }
        }
        is NodeKind.WssRelay -> k.authTokenRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
        }
        is NodeKind.Vless -> secretsMap[k.uuidRef]?.takeIf { it.isNotEmpty() }?.let {
            slots[SecretSlot.WSS_AUTH_TOKEN] = it
        }
        is NodeKind.Hysteria2 -> {
            secretsMap[k.passwordRef]?.takeIf { it.isNotEmpty() }?.let {
                slots[SecretSlot.PROXY_PASSWORD] = it
            }
            k.salamanderPasswordRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let {
                    slots[SecretSlot.WG_PRESHARED_KEY] = it
                }
            }
        }
        is NodeKind.Warp -> k.privateKeyRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let {
                slots[SecretSlot.WG_PRIVATE_KEY] = it
            }
        }
        is NodeKind.TrustTunnel -> k.passwordRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let {
                slots[SecretSlot.PROXY_PASSWORD] = it
            }
        }
        is NodeKind.AnyTls -> secretsMap[k.passwordRef]?.takeIf { it.isNotEmpty() }?.let {
            slots[SecretSlot.PROXY_PASSWORD] = it
        }
        is NodeKind.TurnRelay -> secretsMap[k.passwordRef]?.takeIf { it.isNotEmpty() }?.let {
            slots[SecretSlot.PROXY_PASSWORD] = it
        }
        is NodeKind.WebRtcSfu -> k.authTokenRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let {
                slots[SecretSlot.WSS_AUTH_TOKEN] = it
            }
        }
        is NodeKind.XhttpRelay -> k.authTokenRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
        }
        is NodeKind.XdriveRelay -> {
            k.authTokenRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            }
            k.s3SecretKeyRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.XDRIVE_S3_SECRET_KEY] = it }
            }
        }
        is NodeKind.WasmTransport -> k.authTokenRef?.let { ref ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
        }
        is NodeKind.Plugin -> k.secretRefs.forEach { (slot, ref) ->
            secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { pluginSlots[slot] = it }
        }
        is NodeKind.ProxyPool -> {
            k.authTokenRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.WSS_AUTH_TOKEN] = it }
            }
            k.vlessUuidRef?.let { ref ->
                secretsMap[ref]?.takeIf { it.isNotEmpty() }?.let { slots[SecretSlot.PROXY_POOL_VLESS_UUID] = it }
            }
        }
        is NodeKind.DnsTunnel -> {}
        NodeKind.Direct, is NodeKind.LocalCompat -> {}
    }
    val expectedRev = _profile.value.revision
    val res = commandExecutor.upsertNode(
        node,
        newSecrets = slots,
        expectedRevision = expectedRev,
        newPluginSecrets = pluginSlots,
    )
    if (handleCommandResult(res)) {
        pushToast(appStr(R.string.toast_node_saved), detail = node.name, tone = ToastTone.OK)
    }
}

internal fun MainViewModel.getSecretValueImpl(ref: String?) : String =
    if (ref.isNullOrBlank()) "" else secretStore.getSecret(ref).orEmpty()

internal fun MainViewModel.getSecretReadResultImpl(ref: String?) : SecretReadResult =
    if (ref.isNullOrBlank()) SecretReadResult.Missing else secretStore.readSecret(ref)

internal fun MainViewModel.moveNodePriorityImpl(nodeId: String, delta: Int) {
    val list = _profile.value.nodes.sortedBy { it.priority }.toMutableList()
    val idx = list.indexOfFirst { it.id == nodeId }
    val targetIdx = idx + delta
    if (idx < 0 || targetIdx !in list.indices) return
    val item = list.removeAt(idx)
    list.add(targetIdx, item)
    val renumbered = list.mapIndexed { i, n ->
        n.copy(priority = (i + 1) * 10)
    }
    applyProfileUpdate(_profile.value.copy(nodes = renumbered))
}

internal fun MainViewModel.toggleNodeEnabledImpl(nodeId: String) {
    val cur = _profile.value
    val list = cur.nodes.map {
        if (it.id == nodeId) it.copy(enabled = !it.enabled) else it
    }
    val withNodes = cur.copy(nodes = list)
    val gated = DomainProfileDefaults.enforceExternalNodeGate(withNodes)
    applyProfileUpdate(gated)
    if (gated != withNodes) {
        pushToast(
            title = appStr(R.string.profiles_need_external_node_title),
            detail = appStr(R.string.toast_extra_profiles_paused_no_node),
            tone = ToastTone.WARN,
        )
    }
}

internal fun MainViewModel.deleteNodeImpl(nodeId: String) {
    if (nodeId == "direct") return
    val snapshot = _profile.value.nodes.firstOrNull { it.id == nodeId } ?: return
    val res = commandExecutor.deleteNode(
        nodeId,
        expectedRevision = _profile.value.revision,
        postTransform = { after -> DomainProfileDefaults.enforceExternalNodeGate(after) },
    )
    if (res is ProfileCommandResult.Success) {
        val prevHadExtra = _profile.value.domainProfiles.any { it.enabled && it.id != DomainProfileDefaults.PACK_BASE_ID }
        handleCommandResult(res)
        val extraPaused = prevHadExtra && res.activeProfile.domainProfiles.none { it.enabled && it.id != DomainProfileDefaults.PACK_BASE_ID }
        val undoOpId = res.undoOpId
        pushToast(
            title = appStr(R.string.toast_node_deleted),
            detail = if (extraPaused) {
                "${snapshot.name} · ${appStr(R.string.toast_extra_profiles_paused_no_node)}"
            } else {
                snapshot.name
            },
            tone = ToastTone.WARN,
            actionLabel = if (undoOpId != null) appStr(R.string.action_undo) else null,
            onAction = undoOpId?.let { id ->
                {
                    val undoRes = commandExecutor.undo(id)
                    if (!handleCommandResult(undoRes)) {
                        pushToast(appStr(R.string.banner_validation_title), tone = ToastTone.WARN)
                    }
                }
            },
        )
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.importNodeFromTextImpl(rawText: String) : Boolean {
    val parsed = ConfigParsers.parseImportText(rawText)
    val importRes: Result<ParsedNodeImport> = if (parsed.isSuccess) {
        parsed
    } else {
        val consents = _privacyConsents.value
        val hasSubParser = consents.allowRustPlugins && _installedPlugins.value.any {
            it.enabled && org.bootfi.android.model.PluginHookKind.SUBSCRIPTION_PARSER in it.manifest.hooks
        }
        if (hasSubParser) {
            val pluginsJson = pluginRepo.buildRuntimeSpecJson(consents)
            val pluginRaw = runCatching {
                NativeEngine.nativeParseSubscriptionWithPlugins(rawText, "", pluginsJson)
            }.getOrNull()
            val subDto = pluginRaw?.let {
                runCatching {
                    BootfiJson.decodeFromString<org.bootfi.android.model.PluginSubscriptionParseResultDto>(it)
                }.getOrNull()
            }
            val firstParsed = subDto?.uris.orEmpty().firstNotNullOfOrNull { uri ->
                ConfigParsers.parseImportText(uri).getOrNull()
            }
            if (firstParsed != null) {
                if ((subDto?.uris?.size ?: 0) > 1) {
                    pushToast(
                        title = appStr(R.string.plugins_imported_toast),
                        detail = "${firstParsed.node.name} (1/${subDto?.uris?.size})",
                        tone = ToastTone.OK,
                    )
                }
                Result.success(firstParsed)
            } else {
                parsed
            }
        } else {
            parsed
        }
    }
    return importRes.fold(
        onSuccess = { res ->
            if (ConfigParsers.requiresPlaintextAuthConsent(res) ||
                ConfigParsers.requiresInsecureTlsConsent(res)
            ) {
                _pendingPlaintextAuthImport.value = res
                return@fold true
            }
            val cmdRes = commandExecutor.importNode(res, expectedRevision = _profile.value.revision)
            if (handleCommandResult(cmdRes)) {
                pushToast(appStr(R.string.toast_node_saved), detail = res.node.name, tone = ToastTone.OK)
                true
            } else {
                false
            }
        },
        onFailure = { err ->
            val msg = BootfiErrorTranslator.translateError(err.message ?: "Import failed", isRussianUi())
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            false
        },
    )
}

internal fun MainViewModel.confirmPendingPlaintextAuthImportImpl() {
    val pending = _pendingPlaintextAuthImport.value ?: return
    _pendingPlaintextAuthImport.value = null
    val approved = ConfigParsers.withInsecureTlsApproved(
        ConfigParsers.withPlaintextAuthApproved(pending),
    )
    val cmdRes = commandExecutor.importNode(approved, expectedRevision = _profile.value.revision)
    if (handleCommandResult(cmdRes)) {
        pushToast(appStr(R.string.toast_node_saved), detail = approved.node.name, tone = ToastTone.OK)
    }
}

internal fun MainViewModel.dismissPendingPlaintextAuthImportImpl() {
    _pendingPlaintextAuthImport.value = null
}

internal fun MainViewModel.importNodeFromUriImpl(uri: Uri, onComplete: (Boolean, String?) -> Unit) {
    importJob?.cancel()
    importCancelSignal?.cancel()
    val sig = CancellationSignal()
    importCancelSignal = sig
    _importBusy.value = true
    importJob = viewModelScope.launch {
        val readRes = withContext(Dispatchers.IO) {
            BoundedDocumentIo.readFromUri(
                getApplication<Application>().contentResolver,
                uri,
                BoundedDocumentIo.MAX_IMPORT_TEXT_BYTES,
                sig,
            )
        }
        _importBusy.value = false
        when (readRes) {
            is DocumentReadResult.Success -> {
                val ok = importNodeFromText(readRes.text)
                onComplete(ok, if (ok) null else readRes.text)
            }
            is DocumentReadResult.TooLarge -> {
                val msg = appStr(R.string.io_too_large)
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
                onComplete(false, null)
            }
            DocumentReadResult.InvalidUtf8 -> {
                val msg = appStr(R.string.io_invalid_utf8)
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
                onComplete(false, null)
            }
            DocumentReadResult.Cancelled -> {
                pushToast(appStr(R.string.io_read_cancelled), tone = ToastTone.NEUTRAL)
                onComplete(false, null)
            }
            is DocumentReadResult.IoError -> {
                val msg = BootfiErrorTranslator.translateError(readRes.code, isRussianUi())
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
                onComplete(false, null)
            }
        }
    }
}

internal fun MainViewModel.saveWssRelayNodeImpl(existingId: String?, name: String, url: String, authToken: String?, clearToken: Boolean, sniOverride: String?, desyncMode: TcpDesyncMode, allowIpv6: Boolean, backupUrls: List<String>?, priority: Int?) {
    val id = existingId ?: ("wss_" + UUID.randomUUID().toString().take(8))
    val existing = _profile.value.nodes.firstOrNull { it.id == id }
    val existingRelay = existing?.kind as? NodeKind.WssRelay
    val node = NodeConfig(
        id = id,
        name = name.ifBlank { "WSS Relay" },
        enabled = existing?.enabled ?: true,
        priority = priority ?: existing?.priority ?: 15,
        kind = NodeKind.WssRelay(
            url = url.trim(),
            backupUrls = (backupUrls ?: existingRelay?.backupUrls.orEmpty()).map { it.trim() }.filter { it.isNotEmpty() },
            sniOverride = sniOverride?.trim()?.takeIf { it.isNotEmpty() },
            authTokenRef = if (clearToken) null else existingRelay?.authTokenRef,
            desyncMode = desyncMode,
            allowIpv6 = allowIpv6,
        ),
    )
    val slots = linkedMapOf<SecretSlot, String>()
    if (!clearToken && !authToken.isNullOrBlank()) {
        slots[SecretSlot.WSS_AUTH_TOKEN] = authToken.trim()
    }
    val clears = if (clearToken) setOf(SecretSlot.WSS_AUTH_TOKEN) else emptySet()
    val res = commandExecutor.upsertNode(
        node = node,
        newSecrets = slots,
        clearSecrets = clears,
        expectedRevision = _profile.value.revision,
    )
    if (handleCommandResult(res)) {
        pushToast(appStr(R.string.toast_node_saved), detail = node.name, tone = ToastTone.OK)
    }
}

internal fun MainViewModel.isPrivateIpv4Literal(raw: String): Boolean {
    val parts = raw.split('.')
    if (parts.size != 4) return false
    val octets = parts.map { it.toIntOrNull() ?: return false }
    if (octets.any { it !in 0..255 }) return false
    val a = octets[0]
    val b = octets[1]
    return a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b in 16..31) || (a == 169 && b == 254)
}

internal fun MainViewModel.isPrivateIpv6Literal(raw: String): Boolean {
    val s = raw.removePrefix("[").removeSuffix("]").lowercase()
    return s == "::1" || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("fe80:")
}
