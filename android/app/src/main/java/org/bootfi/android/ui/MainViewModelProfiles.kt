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
import org.bootfi.android.data.BoundedDocumentIo
import org.bootfi.android.data.CfProxyDomainUpdater
import org.bootfi.android.data.CfProxyRefreshDraft
import org.bootfi.android.data.DocumentReadResult
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.PolicyStrictnessGuard
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.updateLocalCompatConfigImpl(enabled: Boolean, updated: NodeKind.LocalCompat) {
    val clean = updated.copy(
        tcpSplitPos = updated.tcpSplitPos?.coerceIn(1, 64),
        udpDecoyCount = updated.udpDecoyCount.coerceIn(0, 8),
        udplenPadding = updated.udplenPadding.coerceIn(0, 512),
        splitDelayMs = updated.splitDelayMs.coerceIn(0, 50),
        fakeTtl = updated.fakeTtl.coerceIn(0, 32),
        tcpMss = updated.tcpMss?.coerceIn(88, 1460),
    )
    val hasAnyCompat = _profile.value.nodes.any { it.kind is NodeKind.LocalCompat }
    val nextNodes = if (hasAnyCompat) {
        _profile.value.nodes.map { node ->
            if (node.kind is NodeKind.LocalCompat) {
                node.copy(enabled = enabled, kind = clean)
            } else {
                node
            }
        }
    } else {
        _profile.value.nodes + NodeConfig(
            id = "local_compat",
            name = "Local Compatibility",
            enabled = enabled,
            priority = 90,
            kind = clean,
        )
    }
    if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
        pushToast(appStr(R.string.toast_node_saved), tone = ToastTone.OK)
    }
}

internal fun MainViewModel.updateTelegramWsRelayUrlImpl(rawUrl: String) {
    val cleanUrl = rawUrl.trim().ifEmpty { null }
    val hasAnyCompat = _profile.value.nodes.any { it.kind is NodeKind.LocalCompat }
    if (!hasAnyCompat) {
        pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
        return
    }
    val nextNodes = _profile.value.nodes.map { node ->
        val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
        node.copy(
            kind = compat.copy(
                telegramWsBridge = if (cleanUrl != null) true else compat.telegramWsBridge,
                telegramWsRelayUrl = cleanUrl,
            ),
        )
    }
    if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
        pushToast(appStr(R.string.net_tg_relay_saved), detail = cleanUrl, tone = ToastTone.OK)
    }
}

internal fun MainViewModel.updateTelegramCfProxyConfigImpl(enabled: Boolean, ws80: Boolean, rawDomains: String) {
    val parsedDomains = LocalCompatFormatters.parseCfProxyDomains(rawDomains)
    val hasAnyCompat = _profile.value.nodes.any { it.kind is NodeKind.LocalCompat }
    if (!hasAnyCompat) {
        pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
        return
    }
    val nextNodes = _profile.value.nodes.map { node ->
        val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
        node.copy(
            kind = compat.copy(
                telegramWsBridge = if (enabled) true else compat.telegramWsBridge,
                telegramCfProxyEnabled = enabled,
                telegramCfProxyWs80 = ws80,
                telegramCfProxyDomains = parsedDomains,
            ),
        )
    }
    if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
        pushToast(appStr(R.string.net_tg_cf_proxy_saved), tone = ToastTone.OK)
    }
}

/**
 * Fetches the CF proxy domain directory into a read-only `CfProxyRefreshDraft` without mutating
 * active nodes, enabling CF Proxy, creating `LocalCompat`, or triggering `AutoTune` (`B07`).
 */
internal fun MainViewModel.refreshTelegramCfProxyDomainsImpl() {
    if (_cfProxyRefreshing.value) return
    val baseProfile = _profile.value
    val existingDomains = baseProfile.nodes
        .firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }
        ?.telegramCfProxyDomains
        .orEmpty()

    _cfProxyRefreshing.value = true
    viewModelScope.launch {
        val result = withContext(Dispatchers.IO) { CfProxyDomainUpdater.fetchUpstreamDomains() }
        _cfProxyRefreshing.value = false
        result.fold(
            onSuccess = { fetched ->
                val updatedConsent = profileRepo.updatePrivacyConsents {
                    it.copy(lastCfDirectoryFetchMs = System.currentTimeMillis())
                }
                _privacyConsents.value = updatedConsent
                _cfProxyDraft.value = CfProxyDomainUpdater.buildDraft(
                    previousDomains = existingDomains,
                    fetchedDomains = fetched,
                    baseProfileId = baseProfile.profileId,
                    baseProfileRevision = baseProfile.revision,
                )
            },
            onFailure = { err ->
                val ru = isRussianUi()
                pushToast(
                    title = appStr(R.string.net_tg_cf_proxy_refresh_failed),
                    detail = BootfiErrorTranslator.translateError(err.message, ru),
                    tone = ToastTone.ERR,
                )
            },
        )
    }
}

internal fun MainViewModel.applyCfProxyDraftImpl(preserveCustomDomains: Boolean) {
    val draft = _cfProxyDraft.value ?: return
    val current = _profile.value
    if (draft.baseProfileId != current.profileId || draft.baseProfileRevision != current.revision) {
        pushToast(appStr(R.string.cf_draft_stale), tone = ToastTone.WARN)
        return
    }
    val hasCompat = current.nodes.any { it.kind is NodeKind.LocalCompat }
    if (!hasCompat) {
        pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
        return
    }
    val nextNodes = current.nodes.map { node ->
        val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
        val merged = CfProxyDomainUpdater.mergeDomainsForApply(
            existingDomains = compat.telegramCfProxyDomains,
            draft = draft,
            preserveCustomDomains = preserveCustomDomains,
        )
        // Update ONLY the domain list; never flip telegramCfProxyEnabled or telegramWsBridge.
        node.copy(kind = compat.copy(telegramCfProxyDomains = merged))
    }
    if (applyProfileUpdate(current.copy(nodes = nextNodes))) {
        _cfProxyDraft.value = null
        pushToast(
            appStr(R.string.net_tg_cf_proxy_refreshed_fmt, draft.fetchedDomains.size),
            tone = ToastTone.OK,
        )
    }
}

internal fun MainViewModel.dismissCfProxyDraftImpl() {
    _cfProxyDraft.value = null
}

internal fun MainViewModel.applyBuiltinPresetImpl(presetId: String) {
    val res = commandExecutor.applyBuiltinPreset(presetId, expectedRevision = _profile.value.revision)
    if (res is ProfileCommandResult.Success) {
        handleCommandResult(res)
        val undoOpId = res.undoOpId
        pushToast(
            title = appStr(R.string.toast_profile_applied),
            detail = res.activeProfile.name,
            tone = ToastTone.OK,
            actionLabel = if (undoOpId != null) appStr(R.string.action_undo) else null,
            onAction = undoOpId?.let { id ->
                {
                    handleCommandResult(commandExecutor.undo(id))
                }
            },
        )
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.saveCurrentAsNamedProfileImpl(name: String) {
    val res = commandExecutor.createNamedProfile(name)
    if (res is ProfileCommandResult.Success) {
        handleCommandResult(res)
        pushToast(appStr(R.string.feedback_saved), detail = res.activeProfile.name, tone = ToastTone.OK)
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.switchNamedProfileImpl(profileId: String) {
    val res = commandExecutor.switchProfile(profileId)
    if (res is ProfileCommandResult.Success) {
        handleCommandResult(res)
        pushToast(appStr(R.string.toast_profile_applied), detail = res.activeProfile.name, tone = ToastTone.OK)
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.deleteNamedProfileImpl(profileId: String) {
    val snapshot = _savedProfiles.value.firstOrNull { it.profileId == profileId } ?: return
    val res = commandExecutor.deleteNamedProfile(profileId)
    if (res is ProfileCommandResult.Success) {
        handleCommandResult(res)
        val undoOpId = res.undoOpId
        pushToast(
            title = appStr(R.string.toast_profile_deleted),
            detail = snapshot.name,
            tone = ToastTone.WARN,
            actionLabel = if (undoOpId != null) appStr(R.string.action_undo) else null,
            onAction = undoOpId?.let { id ->
                {
                    val undoRes = commandExecutor.undo(id)
                    if (handleCommandResult(undoRes)) {
                        pushToast(appStr(R.string.toast_profile_restored), detail = snapshot.name, tone = ToastTone.OK)
                    }
                }
            },
        )
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.previewImportJsonImpl(rawJson: String) {
    val parsed = profileRepo.parseImportedProfile(rawJson)
    parsed.onSuccess { prof ->
        _importPreview.value = prof
        _importValidation.value = validateProfileWithCore(prof)
    }.onFailure { err ->
        _importPreview.value = null
        _importValidation.value = null
        val msg = BootfiErrorTranslator.translateError("Import parse failed: ${err.message}", isRussianUi())
        _validationBanner.value = msg
        pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
    }
}

internal fun MainViewModel.previewImportFromUriImpl(uri: Uri, onTextLoaded: (String) -> Unit) {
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
                BoundedDocumentIo.MAX_PROFILE_JSON_BYTES,
                sig,
            )
        }
        _importBusy.value = false
        when (readRes) {
            is DocumentReadResult.Success -> {
                onTextLoaded(readRes.text)
                previewImportJson(readRes.text)
            }
            is DocumentReadResult.TooLarge -> {
                val msg = appStr(R.string.io_too_large)
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            }
            DocumentReadResult.InvalidUtf8 -> {
                val msg = appStr(R.string.io_invalid_utf8)
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            }
            DocumentReadResult.Cancelled -> {
                pushToast(appStr(R.string.io_read_cancelled), tone = ToastTone.NEUTRAL)
            }
            is DocumentReadResult.IoError -> {
                val msg = BootfiErrorTranslator.translateError(readRes.code, isRussianUi())
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            }
        }
    }
}

internal fun MainViewModel.cancelActiveImportImpl() {
    importCancelSignal?.cancel()
    importJob?.cancel()
    _importBusy.value = false
}

internal fun MainViewModel.applyImportedPreviewImpl(mode: ImportApplyMode) {
    val prof = _importPreview.value ?: return
    if (_importValidation.value?.valid != true) return
    val res = commandExecutor.importProfile(prof, mode = mode, expectedRevision = _profile.value.revision)
    if (res is ProfileCommandResult.Success) {
        _importPreview.value = null
        _importValidation.value = null
        handleCommandResult(res)
        pushToast(appStr(R.string.toast_profile_applied), detail = res.activeProfile.name, tone = ToastTone.OK)
        if (res.nodesRequiringKeys.isNotEmpty()) {
            pushToast(
                title = appStr(R.string.import_needs_keys_fmt, res.nodesRequiringKeys.size),
                tone = ToastTone.WARN,
            )
        }
    } else {
        handleCommandResult(res)
    }
}

internal fun MainViewModel.dismissImportPreviewImpl() {
    _importPreview.value = null
    _importValidation.value = null
}

internal fun MainViewModel.exportProfileToUriImpl(uri: Uri) {
    val snapshotJson = exportProfileJson()
    viewModelScope.launch {
        val res = withContext(Dispatchers.IO) {
            BoundedDocumentIo.writeUtf8ToUri(
                getApplication<Application>().contentResolver,
                uri,
                snapshotJson,
            )
        }
        res.fold(
            onSuccess = { pushToast(appStr(R.string.feedback_saved), tone = ToastTone.OK) },
            onFailure = { pushToast(appStr(R.string.io_write_failed), tone = ToastTone.ERR) },
        )
    }
}

internal fun MainViewModel.rollbackLastKnownGoodImpl(confirmRelaxation: Boolean) : RollbackAttemptResult {
    val confirmed = profileRepo.loadLastKnownGood(_profile.value.profileId)
        ?: return RollbackAttemptResult.UNAVAILABLE
    val relaxations = PolicyStrictnessGuard.findRelaxations(confirmed, _profile.value)
    if (relaxations.isNotEmpty() && !confirmRelaxation) {
        _pendingRollback.value = PendingRollbackConfirmation(
            profileId = confirmed.profileId,
            confirmedRevision = confirmed.revision,
            relaxations = relaxations,
        )
        return RollbackAttemptResult.NEEDS_CONFIRMATION
    }
    _pendingRollback.value = null
    commandExecutor.rollbackToLastKnownGood(_profile.value.profileId)
        ?: return RollbackAttemptResult.UNAVAILABLE
    val refreshed = profileRepo.loadState(secretStore)
    applyLoadedState(refreshed)
    _validationBanner.value = null
    controller.reloadPolicy()
    return RollbackAttemptResult.APPLIED
}

internal fun MainViewModel.confirmPendingRollbackImpl() : Boolean =
    rollbackLastKnownGood(confirmRelaxation = true) == RollbackAttemptResult.APPLIED

internal fun MainViewModel.dismissPendingRollbackImpl() {
    _pendingRollback.value = null
}

internal fun MainViewModel.exportProfileJsonImpl() : String = profileRepo.exportProfileJson(_profile.value)
