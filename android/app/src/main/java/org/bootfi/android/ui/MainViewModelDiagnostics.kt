package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.SystemClock
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BoundedDocumentIo
import org.bootfi.android.data.DiagnosticReportBuilder
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.selectDiagnosticLevelImpl(level: DiagnosticReportLevel) {
    if (_selectedDiagLevel.value != level) {
        _selectedDiagLevel.value = level
        diagCoordinator.invalidateForContext(currentDiagContextFingerprint())
    }
}

internal fun MainViewModel.refreshDiagnosticsPreviewImpl(level: DiagnosticReportLevel) {
    _selectedDiagLevel.value = level
    val fingerprint = currentDiagContextFingerprint()
    val capturedService = BootfiVpnService.globalState.value
    val capturedProfile = _profile.value
    val capturedStrategyMode = _strategyControlMode.value

    diagCoordinator.requestBuild(level, fingerprint) { reqId, nowMs ->
        val delayMs = _dev.value.artificialDelayMs
        if (delayMs > 0L) delay(delayMs)
        val rawNative = if (capturedService.sessionId != null) {
            BootfiVpnService.exportDiagnosticsReportRaw()
        } else {
            null
        }
        val applySnap = capturedService.applyStatus
        DiagnosticReportBuilder.build(
            requestId = reqId,
            level = level,
            appVersion = BuildConfig.VERSION_NAME,
            serviceSnapshot = capturedService,
            rawNativeJson = rawNative,
            profile = capturedProfile,
            strategyControlMode = capturedStrategyMode,
            applyPhase = applySnap.phase.name,
            desiredRevision = capturedProfile.revision,
            appliedRevision = applySnap.appliedRevision,
            confirmedRevision = applySnap.confirmedRevision,
            contextFingerprint = fingerprint,
            generatedAtMs = nowMs,
        )
    }
}

internal fun MainViewModel.cancelDiagnosticReportImpl() {
    diagCoordinator.cancel()
}

internal fun MainViewModel.saveDiagnosticArtifactToUriImpl(uri: Uri, expectedArtifactId: String) {
    val currentState = uiState.value.diagnosticExport
    val artifact = (currentState as? DiagnosticExportState.Ready)?.artifact
    if (artifact == null || artifact.artifactId != expectedArtifactId) {
        pushToast(appStr(R.string.diag_report_failed), tone = ToastTone.WARN)
        return
    }
    viewModelScope.launch {
        val res = withContext(Dispatchers.IO) {
            BoundedDocumentIo.writeUtf8ToUri(
                getApplication<Application>().contentResolver,
                uri,
                artifact.contentJson,
            )
        }
        res.fold(
            onSuccess = { pushToast(appStr(R.string.feedback_saved), tone = ToastTone.OK) },
            onFailure = { pushToast(appStr(R.string.io_write_failed), tone = ToastTone.ERR) },
        )
    }
}

internal fun MainViewModel.runAvailabilityDiagnosticsImpl(mode: AvailabilityDiagMode, consentConfirmed: Boolean, role: String?, pack: String?) {
    if (_availabilityDiagRunning.value != null) return
    if (!consentConfirmed && !_privacyConsents.value.backgroundAutoTuneProbes) {
        _pendingProbeConsent.value = mode to {
            runAvailabilityDiagnostics(mode = mode, consentConfirmed = true, role = role, pack = pack)
        }
        return
    }
    val updatedConsent = profileRepo.updatePrivacyConsents {
        it.copy(lastActiveProbeMs = System.currentTimeMillis())
    }
    _privacyConsents.value = updatedConsent
    val seq = localProbeSeq.incrementAndGet()
    _availabilityDiagRunning.value = mode
    viewModelScope.launch(Dispatchers.IO) {
        val delayMs = _dev.value.artificialDelayMs
        if (delayMs > 0L) delay(delayMs)
        val profileSnap = _profile.value
        val consentsSnap = _privacyConsents.value
        val scope = role?.let { ProbeScope.forRole(profileSnap, it, pack) }
        val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(profileSnap, consentsSnap)
        val req = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = profileSnap,
            consents = consentsSnap,
            compat = compat,
            mode = mode,
            cachedHint = null,
        )
        val secretsJson = when (val exp = secretStore.exportForNativeChecked(ProfileSanitizer.collectEnabledSecretRefs(profileSnap))) {
            is SecretExportResult.Ok -> BootfiJson.encodeToString(exp.bundle)
            is SecretExportResult.Incomplete -> BootfiJson.encodeToString(exp.partialBundle)
        }
        val callbacks = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean =
                BootfiVpnService.protectSocketIfRunning(fd)

            override fun getConnectionOwnerUid(
                protocol: Int,
                srcIp: String,
                srcPort: Int,
                dstIp: String,
                dstPort: Int,
            ): Int = -1

            override fun getPackageForUid(uid: Int): String = ""
            override fun onEngineEvent(eventJson: String) {}
        }
        var diagErr: String? = null
        val raw = runCatching {
            val selected = ProbeLimits.shared.select(req, scope, SystemClock.elapsedRealtime())
            if (selected == null) {
                BootfiJson.encodeToString(AvailabilityDiagReportDto(mode = req.mode, error = "no_selected_targets"))
            } else {
                localDiagnostics.run(selected, secretsJson, callbacks) { localProbeSeq.get() == seq }
            }
        }.getOrElse { err ->
            diagErr = err.message ?: err.javaClass.simpleName
            android.util.Log.w("MainViewModel", "Native diagnostics call failed ($mode): $diagErr", err)
            null
        }
        val parsed = raw?.let { jsonStr ->
            runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(jsonStr) }
                .getOrElse { err ->
                    diagErr = "Decode error: ${err.message ?: err.javaClass.simpleName}"
                    android.util.Log.w("MainViewModel", "Failed to decode diagnostics ($mode): $diagErr", err)
                    null
                }
        } ?: AvailabilityDiagReportDto(
            ok = false,
            mode = mode,
            error = diagErr ?: appStr(R.string.avail_diag_failed),
        )
        if (localProbeSeq.get() != seq) return@launch
        _availabilityDiagReport.value = parsed
        _availabilityDiagRunning.value = null
        recordTelemetryAsync(parsed)
        if (parsed.ok) {
            val s = parsed.summary
            pushToast(
                title = appStr(R.string.avail_diag_done_fmt, parsed.elapsedMs),
                detail = appStr(
                    R.string.avail_diag_counts_fmt,
                    s.directOkCount,
                    s.bypassOkCount,
                    s.blockedCount,
                ),
                tone = if (s.blockedCount == 0) ToastTone.OK else ToastTone.WARN,
            )
        } else {
            val errMsg = BootfiErrorTranslator.translateError(
                parsed.error ?: appStr(R.string.avail_diag_failed),
                isRussianUi(),
            )
            pushToast(
                title = appStr(R.string.avail_diag_title),
                detail = errMsg,
                tone = ToastTone.ERR,
            )
        }
    }
}

internal fun MainViewModel.resolveCurrentNetworkStrategyKey(): String? {
    val ns = BootfiVpnService.globalState.value.networkState
    NetworkStrategyKey.fromNetworkState(ns.transport, ns.dnsServers)?.let { return it }

    val ctx = getApplication<Application>()
    val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
    val net = cm.activeNetwork ?: return null
    val caps = cm.getNetworkCapabilities(net) ?: return null
    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
    val transport = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> "other"
    }
    val dnsServers = cm.getLinkProperties(net)?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') }.orEmpty()
    return NetworkStrategyKey.fromNetworkState(transport, dnsServers)
}

internal fun MainViewModel.applyRecommendedDesyncImpl(mode: TcpDesyncMode, categoryModes: Map<String, TcpDesyncMode>) {
    fun isMessengerKey(rawKey: String): Boolean {
        val k = rawKey.trim().lowercase()
        return k == "telegram" || k == "whatsapp" || k == "discord" ||
            k.contains("telegram") || k.contains("whatsapp") || k.contains("discord") ||
            k.startsWith("kws") || k.startsWith("zws") || k == "t.me" || k == "wa.me"
    }
    val autoMss = AutonomousStrategyPlanner.requiredTcpMssForMode(mode)
        ?: categoryModes.values.firstNotNullOfOrNull(AutonomousStrategyPlanner::requiredTcpMssForMode)
    val diagTgIps = _availabilityDiagReport.value?.summary?.recommendedTelegramDcIps.orEmpty()
    val nextNodes = _profile.value.nodes.map { node ->
        val cur = node.kind as? NodeKind.LocalCompat ?: return@map node
        if (node.id == "compat_messengers") {
            val messengerModes = categoryModes.filterKeys(::isMessengerKey)
            val nextMode = if (mode == TcpDesyncMode.AUTO) TcpDesyncMode.AUTO else cur.desyncMode
            val nextMss = autoMss ?: cur.tcpMss?.takeUnless { it == 88 || it == 104 }
            node.copy(
                kind = cur.copy(
                    desyncMode = nextMode,
                    sniStrategyMap = cur.sniStrategyMap + messengerModes,
                    tcpMss = if (nextMode == cur.desyncMode && messengerModes.isEmpty()) cur.tcpMss else nextMss,
                    telegramDcIps = if (diagTgIps.isNotEmpty()) cur.telegramDcIps + diagTgIps else cur.telegramDcIps,
                ),
            )
        } else {
            val nextMss = autoMss ?: cur.tcpMss?.takeUnless { it == 88 || it == 104 }
            node.copy(
                kind = cur.copy(
                    desyncMode = mode,
                    sniStrategyMap = cur.sniStrategyMap + categoryModes,
                    tcpMss = nextMss,
                    telegramDcIps = if (diagTgIps.isNotEmpty()) cur.telegramDcIps + diagTgIps else cur.telegramDcIps,
                ),
            )
        }
    }
    if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
        val updatedCompat = nextNodes
            .firstOrNull { it.id != "compat_messengers" && it.kind is NodeKind.LocalCompat }
            ?.kind as? NodeKind.LocalCompat
            ?: nextNodes.firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }
        val netKey = resolveCurrentNetworkStrategyKey()
        if (netKey != null && updatedCompat != null && _privacyConsents.value.rememberNetworkStrategies) {
            val nowMs = System.currentTimeMillis()
            val ctx = AutonomousStrategyPlanner.tuningContext(_profile.value, _privacyConsents.value.consentRevision)
            val existingV2 = knowledgeStore.get(netKey, true, nowMs)
            val existingLegacy = profileRepo.loadLearnedNetworkStrategy(netKey)
            val mergedCatModes = (existingV2?.categoryModes ?: existingLegacy?.categoryModes).orEmpty() + categoryModes
            val mergedTgIps = (existingV2?.telegramDcIps ?: existingLegacy?.telegramDcIps).orEmpty() + diagTgIps
            val learnedStrategy = LearnedNetworkStrategy(
                desyncMode = updatedCompat.desyncMode,
                categoryModes = mergedCatModes,
                tcpMss = updatedCompat.tcpMss,
                telegramDcIps = mergedTgIps,
                updatedAtMs = nowMs,
                tuningContext = ctx,
                elapsedMs = existingV2?.elapsedMs?.toInt() ?: existingLegacy?.elapsedMs ?: 0,
                directOkCount = existingV2?.directOkCount ?: existingLegacy?.directOkCount ?: 0,
                bypassOkCount = existingV2?.bypassOkCount ?: existingLegacy?.bypassOkCount ?: 0,
                blockedCount = existingV2?.blockedCount ?: existingLegacy?.blockedCount ?: 0,
                serviceStatuses = existingV2?.serviceStatuses ?: existingLegacy?.serviceStatuses.orEmpty(),
                resolvedServiceStrategies = existingV2?.resolvedServiceStrategies
                    ?: existingLegacy?.resolvedServiceStrategies.orEmpty(),
                workingSmartDns = existingV2?.workingSmartDns ?: existingLegacy?.workingSmartDns.orEmpty(),
                preferredAddresses = existingLegacy?.preferredAddresses.orEmpty(),
            )
            profileRepo.saveLearnedNetworkStrategy(netKey, learnedStrategy)
            knowledgeStore.setPersistenceEnabled(true)
            knowledgeStore.put(
                entry = NetworkKnowledgeEntryV2(
                    networkKey = netKey,
                    tuningContext = ctx,
                    desyncMode = learnedStrategy.desyncMode,
                    categoryModes = learnedStrategy.categoryModes,
                    tcpMss = learnedStrategy.tcpMss,
                    telegramDcIps = learnedStrategy.telegramDcIps,
                    updatedAtMs = nowMs,
                    elapsedMs = learnedStrategy.elapsedMs.toLong(),
                    directOkCount = learnedStrategy.directOkCount,
                    bypassOkCount = learnedStrategy.bypassOkCount,
                    blockedCount = learnedStrategy.blockedCount,
                    serviceStatuses = learnedStrategy.serviceStatuses,
                    resolvedServiceStrategies = learnedStrategy.resolvedServiceStrategies,
                    workingSmartDns = learnedStrategy.workingSmartDns,
                    confidence = NetworkConfidence.CONTINUOUS_LINK,
                ),
                rememberPersistent = true,
                nowMs = nowMs,
            )
            _learnedNetworksCount.value = knowledgeStore.count(true, nowMs)
        }
        val catSummary = categoryModes.entries
            .sortedBy { it.key }
            .joinToString(", ") { "${it.key}→${it.value.name.lowercase()}" }
            .ifEmpty { null }
        pushToast(
            title = appStr(R.string.avail_diag_applied_fmt, mode.name),
            detail = catSummary,
            tone = ToastTone.OK,
        )
    }
}

internal fun MainViewModel.clearSniStrategyMapImpl() {
    val nextNodes = _profile.value.nodes.map { node ->
        val cur = node.kind as? NodeKind.LocalCompat ?: return@map node
        node.copy(kind = cur.copy(sniStrategyMap = emptyMap()))
    }
    if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
        pushToast(title = appStr(R.string.feedback_saved), tone = ToastTone.OK)
    }
}
