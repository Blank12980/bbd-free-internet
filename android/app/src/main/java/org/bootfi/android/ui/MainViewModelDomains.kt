package org.bootfi.android.ui

import android.content.Intent
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.NativeRoutePreviewBridge
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.RoutePreviewEvaluator
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.setRulePrecedenceImpl(mode: RulePrecedenceMode) {
    val cur = _profile.value
    if (cur.rulePrecedence == mode) return
    applyProfileUpdate(cur.copy(rulePrecedence = mode))
}

internal fun MainViewModel.toggleDomainProfileImpl(profileId: String) {
    val cur = _profile.value
    val target = cur.domainProfiles.firstOrNull { it.id == profileId } ?: return
    val willEnable = !target.enabled
    if (willEnable && profileId != DomainProfileDefaults.PACK_BASE_ID && !cur.hasEnabledExternalNode()) {
        pushToast(
            title = appStr(R.string.profiles_need_external_node_title),
            detail = appStr(R.string.toast_need_external_node_for_profile),
            tone = ToastTone.WARN,
        )
        return
    }
    val next = cur.domainProfiles.map { dp ->
        if (dp.id == profileId) dp.copy(enabled = willEnable) else dp
    }
    applyProfileUpdate(cur.copy(domainProfiles = next))
}

internal fun MainViewModel.moveDomainProfileImpl(profileId: String, delta: Int) {
    val cur = _profile.value
    val list = cur.domainProfiles.toMutableList()
    val idx = list.indexOfFirst { it.id == profileId }
    val targetIdx = (idx + delta).coerceIn(0, list.lastIndex.coerceAtLeast(0))
    if (idx >= 0 && idx != targetIdx) {
        val item = list.removeAt(idx)
        list.add(targetIdx, item)
        applyProfileUpdate(cur.copy(domainProfiles = list))
    }
}

internal fun MainViewModel.upsertDomainProfileImpl(domainProfile: DomainProfileConfig) {
    val cur = _profile.value
    val gatedItem = if (domainProfile.id != DomainProfileDefaults.PACK_BASE_ID &&
        domainProfile.enabled &&
        !cur.hasEnabledExternalNode()
    ) {
        pushToast(
            title = appStr(R.string.profiles_need_external_node_title),
            detail = appStr(R.string.toast_need_external_node_for_profile),
            tone = ToastTone.WARN,
        )
        domainProfile.copy(enabled = false)
    } else {
        domainProfile
    }
    val list = cur.domainProfiles.toMutableList()
    val idx = list.indexOfFirst { it.id == gatedItem.id }
    if (idx >= 0) {
        list[idx] = gatedItem
    } else {
        list.add(0, gatedItem)
    }
    applyProfileUpdate(cur.copy(domainProfiles = list))
}

internal fun MainViewModel.deleteDomainProfileImpl(profileId: String) {
    val cur = _profile.value
    val target = cur.domainProfiles.firstOrNull { it.id == profileId } ?: return
    if (target.builtin) return
    applyProfileUpdate(cur.copy(domainProfiles = cur.domainProfiles.filterNot { it.id == profileId }))
}

internal fun MainViewModel.toggleDomainRuleImpl(profileId: String, ruleId: String) {
    val cur = _profile.value
    val next = cur.domainProfiles.map { dp ->
        if (dp.id != profileId) dp
        else dp.copy(rules = dp.rules.map { r -> if (r.id == ruleId) r.copy(enabled = !r.enabled) else r })
    }
    applyProfileUpdate(cur.copy(domainProfiles = next))
}

internal fun MainViewModel.moveDomainRuleImpl(profileId: String, ruleId: String, delta: Int) {
    val cur = _profile.value
    val next = cur.domainProfiles.map { dp ->
        if (dp.id != profileId) dp
        else {
            val list = dp.rules.toMutableList()
            val idx = list.indexOfFirst { it.id == ruleId }
            val dst = (idx + delta).coerceIn(0, list.lastIndex.coerceAtLeast(0))
            if (idx >= 0 && idx != dst) {
                val item = list.removeAt(idx)
                list.add(dst, item)
                dp.copy(rules = list)
            } else dp
        }
    }
    applyProfileUpdate(cur.copy(domainProfiles = next))
}

internal fun MainViewModel.upsertDomainRuleImpl(profileId: String, rule: DomainServiceRule) {
    val cur = _profile.value
    val next = cur.domainProfiles.map { dp ->
        if (dp.id != profileId) dp
        else {
            val list = dp.rules.toMutableList()
            val idx = list.indexOfFirst { it.id == rule.id }
            if (idx >= 0) list[idx] = rule else list.add(0, rule)
            dp.copy(rules = list)
        }
    }
    applyProfileUpdate(cur.copy(domainProfiles = next))
}

internal fun MainViewModel.deleteDomainRuleImpl(profileId: String, ruleId: String) {
    val cur = _profile.value
    val next = cur.domainProfiles.map { dp ->
        if (dp.id != profileId) dp
        else dp.copy(rules = dp.rules.filterNot { it.id == ruleId })
    }
    applyProfileUpdate(cur.copy(domainProfiles = next))
}

internal fun MainViewModel.setAppDnsOverrideImpl(packageName: String, dnsOverride: DnsConfig?) {
    val cur = _profile.value
    val existing = cur.appRules[packageName] ?: AppRule(
        kind = AppRuleKind.AUTO,
        allowDirect = cur.defaultRule.allowDirect,
        allowedNodes = emptyList(),
    )
    val updated = existing.copy(dnsOverride = dnsOverride)
    val nextRules = cur.appRules.toMutableMap()
    val isDefaultRule = updated.dnsOverride == null &&
        updated.kind == AppRuleKind.AUTO &&
        updated.allowDirect == cur.defaultRule.allowDirect &&
        updated.allowedNodes.isEmpty() &&
        updated.quality == QualityProfile.DEFAULT
    if (isDefaultRule) {
        nextRules.remove(packageName)
    } else {
        nextRules[packageName] = updated
    }
    applyProfileUpdate(cur.copy(appRules = nextRules))
}

internal fun MainViewModel.previewDomainRouteImpl(domain: String, packageName: String?) {
    val cleanDomain = domain.trim().lowercase()
    if (cleanDomain.isEmpty()) {
        _domainPreview.value = RoutePreviewState.Idle
        return
    }
    SecretEasterEggDomains[cleanDomain]?.let { msg ->
        unlockEasterEgg("secret_domain", msg)
    }
    val svc = BootfiVpnService.globalState.value
    val capturedProfile = _profile.value
    val netState = svc.networkState
    viewModelScope.launch(Dispatchers.IO) {
        val owner = if (packageName.isNullOrBlank()) {
            PreviewOwnerKindDto.UnknownUid
        } else {
            PreviewOwnerKindDto.KnownApp(packageName = packageName, installed = true)
        }
        val dest = when {
            isPrivateIpv4Literal(cleanDomain) -> PreviewDestinationKindDto.LAN_V4
            isPrivateIpv6Literal(cleanDomain) -> PreviewDestinationKindDto.LAN_V6
            else -> PreviewDestinationKindDto.PUBLIC_V4
        }
        val result = RoutePreviewEvaluator.preview(
            bridge = NativeRoutePreviewBridge,
            sessionId = null,
            ownPackageName = ownPackage,
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = capturedProfile,
            networkState = netState,
            owner = owner,
            protocol = "tcp",
            destination = dest,
            domain = cleanDomain,
        )
        _domainPreview.value = result
    }
}

internal fun MainViewModel.cancelNetworkCalibrationImpl() {
    calibrationSeq.incrementAndGet()
    runCatching { calibrationDiagnostics.cancel() }.onFailure { android.util.Log.w("MainViewModel", "Cancel failed", it) }
    calibrationJob?.cancel()
    calibrationJob = null
    val cur = _calibration.value
    _calibration.value = cur.copy(
        inProgress = false,
        progressPct = 0,
        stage = "cancelled",
        services = cur.services.map { badge ->
            if (badge.isProbing || badge.status == "probing") {
                badge.copy(isProbing = false, status = "unchecked", confirmed = false)
            } else {
                badge
            }
        },
        errorMessage = null,
    )
}

internal fun MainViewModel.runNetworkCalibrationImpl(mode: AvailabilityDiagMode, overrideProfile: ProfileConfig?, overrideConsents: PrivacyConsentState?, onFinished: ((Boolean) -> Unit)?) {
    if (_calibration.value.inProgress) return
    val phys = detectPhysicalNetworkNow()
    _livePhysicalNetwork.value = phys
    calibrationJob?.cancel()
    val profileSnapInit = DomainProfileDefaults.enforceExternalNodeGate(overrideProfile ?: _profile.value)
    val initialBadges = AutonomousStrategyPlanner.buildServiceBadges(
        report = null,
        learned = null,
        profile = profileSnapInit,
        isProbing = true,
    )
    _calibration.value = _calibration.value.copy(
        inProgress = true,
        progressPct = 3,
        stage = "doh",
        services = initialBadges,
        activeNetworkKind = phys.kind,
        errorMessage = null,
    )
    val seq = calibrationSeq.incrementAndGet()
    calibrationJob = viewModelScope.launch(Dispatchers.IO) {
        val profileSnap = DomainProfileDefaults.enforceExternalNodeGate(overrideProfile ?: _profile.value)
        val consentsSnap = overrideConsents ?: _privacyConsents.value
        val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(profileSnap, consentsSnap)
        val req = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = profileSnap,
            consents = consentsSnap,
            compat = compat,
            mode = mode,
            cachedHint = null,
        )
        val secretsJson = when (
            val exp = secretStore.exportForNativeChecked(ProfileSanitizer.collectEnabledSecretRefs(profileSnap))
        ) {
            is SecretExportResult.Ok -> BootfiJson.encodeToString(exp.bundle)
            is SecretExportResult.Incomplete -> BootfiJson.encodeToString(exp.partialBundle)
        }
        var calPass = 0
        var calOffsetMs = 0
        var calElapsedMs = 0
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
            override fun onEngineEvent(eventJson: String) {
                val prog = runCatching {
                    BootfiJson.decodeFromString<DiagProgressEventDto>(eventJson)
                }.getOrNull() ?: return
                if (prog.event == "diag_progress") {
                    if (calibrationSeq.get() != seq) return
                    val curCal = _calibration.value
                    val tempSnap = AutoTuneSnapshot(
                        phase = AutoTunePhase.PROBING,
                        services = curCal.services,
                        progressPct = curCal.progressPct,
                        currentStage = curCal.stage,
                        progressPass = calPass,
                        lastPassElapsedMs = calOffsetMs,
                        probingElapsedMs = calElapsedMs,
                    )
                    val updatedSnap = AutonomousStrategyPlanner.applyProgressEvent(tempSnap, prog, mode)
                    calPass = updatedSnap.progressPass
                    calOffsetMs = updatedSnap.lastPassElapsedMs
                    calElapsedMs = updatedSnap.probingElapsedMs
                    _calibration.value = curCal.copy(
                        progressPct = updatedSnap.progressPct,
                        stage = updatedSnap.currentStage,
                        services = updatedSnap.services,
                    )
                }
            }
        }
        var nativeErr: String? = null
        var raw = runCatching {
            calibrationDiagnostics.run(req, secretsJson, callbacks) { calibrationSeq.get() == seq }
        }.getOrElse { err ->
            nativeErr = err.message ?: err.javaClass.simpleName
            null
        }
        var parsed = raw?.let { rawStr ->
            runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rawStr) }
                .getOrElse { err ->
                    nativeErr = "Decode error: ${err.message ?: err.javaClass.simpleName}"
                    null
                }
        }
        if (seq != calibrationSeq.get()) return@launch
        var currentNetwork = detectPhysicalNetworkNow()
        val linkChanged = phys.kind != currentNetwork.kind || phys.networkKey != currentNetwork.networkKey
        val transientFailure = linkChanged || (parsed == null) || (!parsed.ok && parsed.error != "cancelled")
        if (transientFailure && overrideProfile != null && seq == calibrationSeq.get()) {
            // Give a flapping mobile/Wi-Fi transition one automatic settle + retry during onboarding.
            kotlinx.coroutines.delay(1_500L)
            if (seq != calibrationSeq.get()) return@launch
            val retryPhys = detectPhysicalNetworkNow()
            if (retryPhys.kind != PhysicalNetworkKind.NONE) {
                currentNetwork = retryPhys
                nativeErr = null
                raw = runCatching {
                    calibrationDiagnostics.run(req, secretsJson, callbacks) { calibrationSeq.get() == seq }
                }.getOrElse { err ->
                    nativeErr = err.message ?: err.javaClass.simpleName
                    null
                }
                parsed = raw?.let { rawStr ->
                    runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rawStr) }
                        .getOrElse { err ->
                            nativeErr = "Decode error: ${err.message ?: err.javaClass.simpleName}"
                            null
                        }
                }
                if (seq != calibrationSeq.get()) return@launch
            }
        }
        val nowMs = System.currentTimeMillis()
        currentNetwork = detectPhysicalNetworkNow()
        val usablePartialOnLinkChange = parsed != null && parsed.ok && parsed.targets.isNotEmpty()
        if (!usablePartialOnLinkChange && (phys.kind != currentNetwork.kind || phys.networkKey != currentNetwork.networkKey ||
                (overrideProfile == null && profileSnap != DomainProfileDefaults.enforceExternalNodeGate(_profile.value)))
        ) {
            _calibration.value = _calibration.value.copy(inProgress = false, errorMessage = appStr(R.string.tune_wait_link))
            withContext(Dispatchers.Main) { onFinished?.invoke(false) }
            return@launch
        }
        if (parsed != null && (parsed.ok || parsed.targets.isNotEmpty())) {
            _availabilityDiagReport.value = parsed
            val learned = AutoTuneResult.from(parsed, mode).learn(profileSnap, null, nowMs)?.copy(
                tuningContext = AutonomousStrategyPlanner.tuningContext(profileSnap, consentsSnap.consentRevision),
            )
            val netKey = currentNetwork.networkKey?.takeIf { it.isNotBlank() }
                ?: phys.networkKey?.takeIf { it.isNotBlank() }
                ?: NetworkStrategyKey.fromNetworkState(currentNetwork.transport, currentNetwork.dnsServers)
            val remember = consentsSnap.rememberNetworkStrategies
            val shouldPersist = !netKey.isNullOrBlank() && learned != null &&
                (mode == AvailabilityDiagMode.FULL || overrideProfile != null)
            if (shouldPersist && netKey != null && learned != null) {
                val updatedConsents = profileRepo.updatePrivacyConsents {
                    it.copy(lastActiveProbeMs = nowMs)
                }
                _privacyConsents.value = updatedConsents
                knowledgeStore.setPersistenceEnabled(remember)
                knowledgeStore.put(
                    entry = NetworkKnowledgeEntryV2(
                        networkKey = netKey,
                        tuningContext = learned.tuningContext,
                        desyncMode = learned.desyncMode,
                        categoryModes = learned.categoryModes,
                        tcpMss = learned.tcpMss,
                        telegramDcIps = learned.telegramDcIps,
                        updatedAtMs = nowMs,
                        elapsedMs = parsed.elapsedMs.toLong(),
                        directOkCount = learned.directOkCount,
                        bypassOkCount = learned.bypassOkCount,
                        blockedCount = learned.blockedCount,
                        serviceStatuses = learned.serviceStatuses,
                        resolvedServiceStrategies = learned.resolvedServiceStrategies,
                        workingSmartDns = emptyList(),
                        confidence = if (parsed.partial) NetworkConfidence.SIMILAR_HYPOTHESIS else NetworkConfidence.CONTINUOUS_LINK,
                    ),
                    rememberPersistent = remember,
                    nowMs = nowMs,
                )
                if (remember) {
                    profileRepo.saveLearnedNetworkStrategy(netKey, learned)
                }
                _learnedNetworksCount.value = knowledgeStore.count(remember, nowMs)
            }
            val finalBadges = AutonomousStrategyPlanner.buildServiceBadges(
                report = parsed,
                learned = learned,
                profile = profileSnap,
                isProbing = false,
            )
            val okServices = finalBadges.count { it.confirmed }
            val uncheckedServices = finalBadges.count {
                !it.confirmed && it.status in setOf("unchecked", "cancelled", "auto", "ws+auto")
            }
            val failedServices = (finalBadges.size - okServices - uncheckedServices).coerceAtLeast(0)
            val healthy = parsed.summary.baseInternetOk && okServices > 0 && okServices == finalBadges.size
            val netSummary = when {
                !parsed.summary.baseInternetOk -> appStr(R.string.avail_status_offline)
                healthy -> appStr(R.string.tune_checks_complete, okServices, finalBadges.size)
                else -> buildList {
                    add(appStr(R.string.tune_checks_complete, okServices, finalBadges.size))
                    if (failedServices > 0) add(appStr(R.string.tune_summary_failed_fmt, failedServices))
                    if (uncheckedServices > 0) add(appStr(R.string.tune_summary_unchecked_fmt, uncheckedServices))
                }.joinToString(" · ")
            }
            val pendingLabels = if (!healthy && parsed.summary.baseInternetOk) {
                finalBadges.filter { !it.confirmed }.map { it.label }
            } else emptyList()
            _calibration.value = _calibration.value.copy(
                inProgress = false,
                progressPct = 100,
                stage = "done",
                services = finalBadges,
                lastReport = parsed,
                wifiHealthy = if (phys.kind == PhysicalNetworkKind.WIFI) healthy else _calibration.value.wifiHealthy,
                cellularHealthy = if (phys.kind == PhysicalNetworkKind.CELLULAR) healthy else _calibration.value.cellularHealthy,
                partialPendingLabels = pendingLabels,
                calibratedWifiAtMs = if (healthy && phys.kind == PhysicalNetworkKind.WIFI) nowMs else _calibration.value.calibratedWifiAtMs,
                calibratedCellularAtMs = if (healthy && phys.kind == PhysicalNetworkKind.CELLULAR) nowMs else _calibration.value.calibratedCellularAtMs,
                wifiSummary = if (phys.kind == PhysicalNetworkKind.WIFI) netSummary else _calibration.value.wifiSummary,
                cellularSummary = if (phys.kind == PhysicalNetworkKind.CELLULAR) netSummary else _calibration.value.cellularSummary,
                activeNetworkKind = phys.kind,
                errorMessage = null,
            )
            withContext(Dispatchers.Main) {
                pushToast(
                    title = appStr(R.string.calibration_done_title),
                    detail = appStr(
                        R.string.avail_diag_counts_fmt,
                        parsed.summary.directOkCount,
                        parsed.summary.bypassOkCount,
                        parsed.summary.blockedCount,
                    ),
                    tone = if (healthy) ToastTone.OK else ToastTone.WARN,
                )
                onFinished?.invoke(healthy)
            }
        } else {
            val errText = nativeErr
                ?: parsed?.error?.let { BootfiErrorTranslator.translateError(it, isRussianUi()) }
                ?: appStr(R.string.calibration_failed_title)
            _calibration.value = _calibration.value.copy(
                inProgress = false,
                progressPct = 0,
                stage = "error",
                services = _calibration.value.services.map { it.copy(isProbing = false) },
                lastReport = parsed,
                errorMessage = errText,
            )
            withContext(Dispatchers.Main) {
                pushToast(
                    title = appStr(R.string.calibration_failed_title),
                    detail = errText,
                    tone = ToastTone.ERR,
                )
                onFinished?.invoke(false)
            }
        }
    }
}

internal fun MainViewModel.completeOnboardingWithProfilesImpl(enabledProfileIds: Set<String>, startVpn: Boolean, onRequestPermission: (Intent) -> Unit) {
    val cur = _profile.value
    val updatedProfiles = cur.domainProfiles.map { dp ->
        dp.copy(enabled = dp.id in enabledProfileIds)
    }
    val gated = DomainProfileDefaults.enforceExternalNodeGate(
        cur.copy(domainProfiles = updatedProfiles, smartDnsCatalog = emptyList()),
    )
    completeOnboardingDraft(
        draftProfile = gated,
        draftConsents = _privacyConsents.value.copy(allowSmartDnsRelay = false),
        startVpn = startVpn,
        onRequestPermission = onRequestPermission,
    )
}
