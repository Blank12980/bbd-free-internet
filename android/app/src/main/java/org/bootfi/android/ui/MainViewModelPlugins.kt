package org.bootfi.android.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.ui.components.ToastTone
import java.util.UUID

internal fun MainViewModel.setAllowSignedWasmTransportsImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowSignedWasmTransports = enabled) }
    controller.reloadPolicy()
}

internal fun MainViewModel.setAllowRustPluginsImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents {
        it.copy(
            allowRustPlugins = enabled,
            allowUnsignedLocalPlugins = if (!enabled) false else it.allowUnsignedLocalPlugins,
        )
    }
    controller.reloadPolicy()
}

internal fun MainViewModel.setAllowUnsignedLocalPluginsImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents {
        it.copy(allowUnsignedLocalPlugins = enabled && it.allowRustPlugins)
    }
    controller.reloadPolicy()
}

internal fun MainViewModel.importPluginBundleFromUriImpl(uri: Uri) {
    viewModelScope.launch(Dispatchers.IO) {
        val ctx = getApplication<Application>()
        val raw = runCatching {
            ctx.contentResolver.openInputStream(uri)?.use { stream ->
                val maxBytes = org.bootfi.android.data.PluginRepository.MAX_BUNDLE_BYTES
                val out = java.io.ByteArrayOutputStream()
                val chunk = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val read = stream.read(chunk)
                    if (read < 0) break
                    total += read
                    if (total > maxBytes) {
                        throw IllegalArgumentException("bundle_too_large")
                    }
                    out.write(chunk, 0, read)
                }
                java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(out.toByteArray()))
                    .toString()
            }
        }.getOrElse { err ->
            pushToast(
                title = appStr(R.string.plugins_import_failed),
                detail = err.message,
                tone = ToastTone.ERR,
            )
            return@launch
        }
        if (raw.isNullOrBlank()) {
            pushToast(title = appStr(R.string.plugins_import_failed), tone = ToastTone.ERR)
            return@launch
        }
        when (val res = pluginRepo.importBundle(raw, _privacyConsents.value)) {
            is org.bootfi.android.data.PluginImportResult.Ok -> {
                _installedPlugins.value = pluginRepo.listInstalled()
                pushToast(
                    title = appStr(R.string.plugins_imported_toast),
                    detail = "${res.record.manifest.name} v${res.record.manifest.version}",
                    tone = ToastTone.OK,
                )
                controller.reloadPolicy()
            }
            is org.bootfi.android.data.PluginImportResult.Rejected -> {
                pushToast(
                    title = appStr(R.string.plugins_import_failed),
                    detail = res.message,
                    tone = ToastTone.ERR,
                )
            }
        }
    }
}

internal fun MainViewModel.setPluginEnabledImpl(pluginId: String, enabled: Boolean) {
    viewModelScope.launch(Dispatchers.IO) {
        _installedPlugins.value = pluginRepo.setPluginEnabled(pluginId, enabled)
        controller.reloadPolicy()
    }
}

internal fun MainViewModel.removePluginImpl(pluginId: String) {
    viewModelScope.launch(Dispatchers.IO) {
        _installedPlugins.value = pluginRepo.removePlugin(pluginId)
        val currentProfile = _profile.value
        if (currentProfile.plugins.any { it.pluginId == pluginId } ||
            currentProfile.nodes.any { (it.kind as? NodeKind.Plugin)?.pluginId == pluginId }
        ) {
            commandExecutor.editActiveProfile(
                expectedRevision = currentProfile.revision,
                opType = "remove_plugin_attachment",
            ) { p ->
                p.copy(
                    plugins = p.plugins.filterNot { it.pluginId == pluginId },
                    nodes = p.nodes.filterNot { (it.kind as? NodeKind.Plugin)?.pluginId == pluginId },
                )
            }.also { handleCommandResult(it) }
        }
        _pluginProbeResults.value = _pluginProbeResults.value - pluginId
        controller.reloadPolicy()
        pushToast(title = appStr(R.string.plugins_removed_toast), detail = pluginId, tone = ToastTone.NEUTRAL)
    }
}

internal fun MainViewModel.addTrustedPluginSignerImpl(pubkeyHex: String) : Boolean {
    val clean = pubkeyHex.trim().lowercase()
    val valid = clean.length == 64 && clean.all { it in '0'..'9' || it in 'a'..'f' }
    if (!valid) {
        pushToast(title = appStr(R.string.plugins_signer_invalid), tone = ToastTone.ERR)
        return false
    }
    viewModelScope.launch(Dispatchers.IO) {
        val ok = pluginRepo.addTrustedSigner(clean)
        if (ok) {
            _trustedPluginSigners.value = pluginRepo.listTrustedSigners()
            pushToast(title = appStr(R.string.plugins_signer_added), tone = ToastTone.OK)
            controller.reloadPolicy()
        } else {
            pushToast(title = appStr(R.string.plugins_signer_invalid), tone = ToastTone.ERR)
        }
    }
    return true
}

internal fun MainViewModel.removeTrustedPluginSignerImpl(pubkeyHex: String) {
    viewModelScope.launch(Dispatchers.IO) {
        pluginRepo.removeTrustedSigner(pubkeyHex)
        _trustedPluginSigners.value = pluginRepo.listTrustedSigners()
        controller.reloadPolicy()
    }
}

internal fun MainViewModel.savePluginAttachmentImpl(attachment: org.bootfi.android.model.PluginAttachmentConfig, newSecretValues: Map<String, String>, clearSecretSlots: Set<String>) {
    viewModelScope.launch(Dispatchers.IO) {
        val current = _profile.value
        val res = commandExecutor.savePluginAttachment(
            attachment = attachment,
            newPluginSecrets = newSecretValues,
            clearPluginSecretSlots = clearSecretSlots,
            expectedRevision = current.revision,
        )
        if (handleCommandResult(res)) {
            pushToast(title = appStr(R.string.plugins_config_saved), detail = attachment.pluginId, tone = ToastTone.OK)
            controller.reloadPolicy()
        }
    }
}

internal fun MainViewModel.createNodeFromPluginImpl(plugin: org.bootfi.android.model.InstalledPluginRecord) {
    viewModelScope.launch(Dispatchers.IO) {
        val current = _profile.value
        val att = current.plugins.find { it.pluginId == plugin.id }
        val clonedSecrets = linkedMapOf<String, String>()
        att?.secretRefs?.forEach { (slot, ref) ->
            secretStore.getSecret(ref)?.takeIf { it.isNotEmpty() }?.let { clonedSecrets[slot] = it }
        }
        val nodeId = "plug_${plugin.id.replace('.', '_').take(20)}_${UUID.randomUUID().toString().take(4)}"
        val node = NodeConfig(
            id = nodeId,
            name = plugin.manifest.name,
            enabled = true,
            priority = 40,
            kind = NodeKind.Plugin(
                pluginId = plugin.id,
                configJson = att?.configJson.orEmpty(),
                secretRefs = emptyMap(),
                supportsTcp = org.bootfi.android.model.PluginHookKind.TRANSPORT_TCP in plugin.manifest.hooks,
                supportsUdp = org.bootfi.android.model.PluginHookKind.TRANSPORT_UDP in plugin.manifest.hooks,
                isEncryptedTunnel = false,
                allowIpv6 = plugin.manifest.networkScope.allowIpv6,
                remoteDns = org.bootfi.android.model.PluginHookKind.DNS_HOOK in plugin.manifest.hooks,
            ),
        )
        if (handleCommandResult(
                commandExecutor.upsertNode(
                    node = node,
                    newPluginSecrets = clonedSecrets,
                    expectedRevision = current.revision,
                ),
            )
        ) {
            pushToast(title = appStr(R.string.toast_node_saved), detail = node.name, tone = ToastTone.OK)
        }
    }
}

internal fun MainViewModel.probePluginImpl(pluginId: String) {
    viewModelScope.launch(Dispatchers.IO) {
        val att = _profile.value.plugins.find { it.pluginId == pluginId }
        val cfgJson = att?.configJson.orEmpty()
        val secBundle = if (att != null && att.secretRefs.isNotEmpty()) {
            val mapped = mutableMapOf<String, String>()
            att.secretRefs.forEach { (slot, ref) ->
                secretStore.getSecret(ref)?.let { mapped[slot] = it }
            }
            org.bootfi.android.model.SecretBundleDto(secrets = mapped)
        } else {
            org.bootfi.android.model.SecretBundleDto()
        }
        val pluginsJson = pluginRepo.buildRuntimeSpecJson(_privacyConsents.value)
        val callbacks = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean = BootfiVpnService.protectSocketIfRunning(fd)
            override fun getConnectionOwnerUid(protocol: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Int = -1
            override fun getPackageForUid(uid: Int): String = ""
            override fun onEngineEvent(eventJson: String) {}
        }
        val raw = runCatching {
            NativeEngine.nativeProbePlugin(
                pluginId,
                cfgJson,
                BootfiJson.encodeToString(secBundle),
                pluginsJson,
                callbacks,
            )
        }.getOrElse {
            BootfiJson.encodeToString(
                org.bootfi.android.model.PluginProbeResultDto(
                    ok = false,
                    error = it.message ?: "probe failed",
                ),
            )
        }
        val parsed = runCatching {
            BootfiJson.decodeFromString<org.bootfi.android.model.PluginProbeResultDto>(raw)
        }.getOrDefault(org.bootfi.android.model.PluginProbeResultDto(ok = false, error = raw))
        _pluginProbeResults.value = _pluginProbeResults.value + (pluginId to parsed)
        pushToast(
            title = pluginId,
            detail = if (parsed.ok) (parsed.detail ?: "OK") else (parsed.error ?: appStr(R.string.probe_failed)),
            tone = if (parsed.ok) ToastTone.OK else ToastTone.ERR,
        )
    }
}
