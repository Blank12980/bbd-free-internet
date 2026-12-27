package org.bootfi.android.ui

import android.os.SystemClock
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.NetworkPartialCooldownRegistry
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.resetAutoTunePenaltiesImpl() {
    BootfiVpnService.partialCooldownRegistry.clearAll()
    pushToast(title = appStr(R.string.v2_autotune_center_title), detail = "Penalties reset", tone = ToastTone.OK)
}

internal fun MainViewModel.revertAutoTuneOverrideImpl() {
    val sessionActive = BootfiVpnService.globalState.value.sessionId != null
    _localRuntimeOverlay.value = null
    if (!sessionActive) {
        cancelAutoTuneNow()
        _localAutoTuneOverride.value = null
        qualityHistoryStore.record(
            category = QualityEventCategory.OVERRIDE,
            outcome = "reverted",
            reasonCode = "user_action",
            retention = _privacyConsents.value.historyRetention,
            nowMs = System.currentTimeMillis(),
        )
        _qualityHistory.value = qualityHistoryStore.list(
            _privacyConsents.value.historyRetention,
            System.currentTimeMillis(),
        )
        pushToast(appStr(R.string.override_reverted_toast), tone = ToastTone.OK)
    } else {
        controller.revertAutoTuneOverride()
    }
}

internal fun MainViewModel.promoteAutoTuneOverrideToProfileImpl() {
    val overlay = uiState.value.activeAutoOverride ?: return
    val updatedProfile = EffectiveConfigurationResolver.applyOverlayToUserProfile(
        _profile.value,
        overlay,
    )
    if (applyProfileUpdate(updatedProfile)) {
        _localRuntimeOverlay.value = null
        qualityHistoryStore.record(
            category = QualityEventCategory.OVERRIDE,
            outcome = "promoted_to_profile",
            reasonCode = overlay.desyncMode.name.lowercase(),
            retention = _privacyConsents.value.historyRetention,
            nowMs = System.currentTimeMillis(),
        )
        _qualityHistory.value = qualityHistoryStore.list(
            _privacyConsents.value.historyRetention,
            System.currentTimeMillis(),
        )
        pushToast(appStr(R.string.override_promoted_toast), tone = ToastTone.OK)
    }
}

internal fun MainViewModel.setStrategyControlModeImpl(mode: StrategyControlMode) {
    profileRepo.setStrategyControlMode(mode)
    _strategyControlMode.value = mode
    controller.syncStrategyControlMode()
    if (mode == StrategyControlMode.AUTONOMOUS) {
        pushToast(title = appStr(R.string.toast_autotune_enabled), tone = ToastTone.OK)
    } else {
        pushToast(title = appStr(R.string.toast_manual_mode_enabled), tone = ToastTone.WARN)
    }
}

internal fun MainViewModel.cancelAutoTuneNowImpl() {
    if (_availabilityDiagRunning.value == null && BootfiVpnService.globalState.value.sessionId != null) {
        controller.cancelAutoTuneNow()
        return
    }
    localProbeSeq.incrementAndGet()
    runCatching { localDiagnostics.cancel() }.onFailure { android.util.Log.w("MainViewModel", "Cancel failed", it) }
    _availabilityDiagRunning.value = null
    val restore = beforeLocalAutoTune ?: _localAutoTuneOverride.value
    beforeLocalAutoTune = null
    _localAutoTuneOverride.value = restore?.copy(
        phase = AutoTunePhase.IDLE,
        currentStage = "cancelled",
        pauseReason = "user",
        progressPct = 0,
        services = restore.services.map {
            it.copy(isProbing = false, status = if (it.status == "probing") "unchecked" else it.status)
        },
    )
}

internal fun MainViewModel.triggerAutoTuneNowImpl(consentConfirmed: Boolean, role: String?, pack: String?) {
    if (!consentConfirmed && !_privacyConsents.value.backgroundAutoTuneProbes) {
        _pendingProbeConsent.value = AvailabilityDiagMode.FULL to {
            triggerAutoTuneNow(consentConfirmed = true, role = role, pack = pack)
        }
        return
    }
    val updatedConsent = profileRepo.updatePrivacyConsents {
        it.copy(lastActiveProbeMs = System.currentTimeMillis())
    }
    _privacyConsents.value = updatedConsent
    if (BootfiVpnService.globalState.value.sessionId != null) {
        controller.triggerAutoTuneNow(role, pack)
        return
    }
    if (_availabilityDiagRunning.value != null) return
    val scope = role?.let { ProbeScope.forRole(_profile.value, it, pack) ?: return }
    val seq = localProbeSeq.incrementAndGet()
    val old = _localAutoTuneOverride.value
    beforeLocalAutoTune = old
    _availabilityDiagRunning.value = AvailabilityDiagMode.FULL
    _localAutoTuneOverride.value = AutoTuneSnapshot(
        controlMode = _strategyControlMode.value,
        phase = AutoTunePhase.PROBING,
        services = old?.services.orEmpty().ifEmpty {
            AutonomousStrategyPlanner.buildServiceBadges(null, null, _profile.value)
        }.map { badge ->
            if (scope == null || (badge.profileId == scope.profile && badge.category == scope.service))
                badge.copy(isProbing = true) else badge
        },
        progressPct = 4,
        retryService = scope?.service, retryRole = scope?.role, retryProfile = scope?.profile,
        currentStage = "doh",
        learnedNetworksCount = _learnedNetworksCount.value,
    )
    viewModelScope.launch(Dispatchers.IO) {
        val profileSnap = _profile.value
        val consentsSnap = _privacyConsents.value
        val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(profileSnap, consentsSnap)
        val req = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = profileSnap,
            consents = consentsSnap,
            compat = compat,
            mode = AvailabilityDiagMode.FULL,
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
            override fun onEngineEvent(eventJson: String) {
                if (localProbeSeq.get() != seq) return
                val prog = runCatching {
                    BootfiJson.decodeFromString<DiagProgressEventDto>(eventJson)
                }.getOrNull() ?: return
                if (prog.event == "diag_progress") {
                    _localAutoTuneOverride.value?.let { cur ->
                        if (cur.phase == AutoTunePhase.PROBING) {
                            _localAutoTuneOverride.value =
                                AutonomousStrategyPlanner.applyProgressEvent(cur, prog, AvailabilityDiagMode.FULL)
                        }
                    }
                }
            }
        }
        var diagErr: String? = null
        val raw = runCatching {
            val selected = ProbeLimits.shared.select(req, scope, SystemClock.elapsedRealtime())
            if (selected == null) {
                BootfiJson.encodeToString(AvailabilityDiagReportDto(mode = req.mode, error = "no_selected_targets"))
            } else localDiagnostics.run(selected, secretsJson, callbacks) { localProbeSeq.get() == seq }
        }.getOrElse { err ->
            diagErr = err.message ?: err.javaClass.simpleName
            android.util.Log.w("MainViewModel", "Native auto-tune diagnostics call failed: $diagErr", err)
            null
        }
        val parsed = raw?.let { jsonStr ->
            runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(jsonStr) }
                .getOrElse { err ->
                    diagErr = "Decode error: ${err.message ?: err.javaClass.simpleName}"
                    android.util.Log.w("MainViewModel", "Failed to decode auto-tune diagnostics: $diagErr", err)
                    null
                }
        }
        if (localProbeSeq.get() != seq) return@launch
        _availabilityDiagRunning.value = null
        beforeLocalAutoTune = null
        if (profileSnap != _profile.value || consentsSnap.consentRevision != _privacyConsents.value.consentRevision ||
            BootfiVpnService.globalState.value.sessionId != null
        ) {
            _localAutoTuneOverride.value = null
            return@launch
        }
        if (parsed != null) {
            recordTelemetryAsync(parsed)
        }
        if (parsed == null) {
            _localAutoTuneOverride.value = _localAutoTuneOverride.value?.copy(
                phase = AutoTunePhase.IDLE,
                currentStage = "incomplete",
                progressPct = 0,
                services = _localAutoTuneOverride.value?.services?.map {
                    it.copy(isProbing = false, status = if (it.status == "probing") "unchecked" else it.status)
                }.orEmpty(),
            )
            pushToast(
                title = appStr(R.string.avail_diag_title),
                detail = BootfiErrorTranslator.translateError(
                    diagErr ?: appStr(R.string.avail_diag_failed),
                    isRussianUi(),
                ),
                tone = ToastTone.ERR,
            )
        } else if (parsed.error == "cancelled") {
            _localAutoTuneOverride.value = _localAutoTuneOverride.value?.copy(
                phase = AutoTunePhase.IDLE,
                lastReport = parsed,
                lastRunElapsedMs = parsed.elapsedMs,
                progressPct = 0,
                currentStage = "cancelled",
                services = _localAutoTuneOverride.value?.services?.map {
                    it.copy(isProbing = false, status = if (it.status == "probing") "unchecked" else it.status)
                }.orEmpty(),
            )
            pushToast(appStr(R.string.autotune_stage_cancelled), tone = ToastTone.NEUTRAL)
        } else if (!parsed.ok) {
            _localAutoTuneOverride.value = _localAutoTuneOverride.value?.copy(
                phase = AutoTunePhase.IDLE,
                lastReport = parsed,
                lastRunElapsedMs = parsed.elapsedMs,
                progressPct = 0,
                currentStage = parsed.error ?: "incomplete",
                services = _localAutoTuneOverride.value?.services?.map {
                    it.copy(isProbing = false, status = if (it.status == "probing") "unchecked" else it.status)
                }.orEmpty(),
            )
            pushToast(
                title = appStr(R.string.avail_diag_title),
                detail = BootfiErrorTranslator.translateError(
                    parsed.error ?: diagErr ?: appStr(R.string.avail_diag_failed),
                    isRussianUi(),
                ),
                tone = ToastTone.ERR,
            )
        } else if (!parsed.summary.baseInternetOk) {
            _availabilityDiagReport.value = parsed
            _localAutoTuneOverride.value = _localAutoTuneOverride.value?.copy(
                phase = AutoTunePhase.OFFLINE,
                lastReport = parsed,
                lastRunElapsedMs = parsed.elapsedMs,
                progressPct = 100,
                currentStage = "done",
                services = AutonomousStrategyPlanner.buildServiceBadges(
                    report = parsed,
                    learned = null,
                    profile = _profile.value,
                ),
            )
            pushToast(
                title = appStr(R.string.avail_diag_title),
                detail = appStr(R.string.avail_verdict_offline_fmt, parsed.elapsedMs),
                tone = ToastTone.WARN,
            )
        } else {
            val baseTargets = (old?.lastReport ?: _availabilityDiagReport.value)?.targets.orEmpty()
            val visible = if (scope == null) parsed else parsed.copy(
                targets = baseTargets.filter { !scope.matches(it) } + parsed.targets,
            )
            _availabilityDiagReport.value = visible
            val nowMs = System.currentTimeMillis()
            val netKey = resolveCurrentNetworkStrategyKey()
            val configKey = AutonomousStrategyPlanner.tuningContext(profileSnap, consentsSnap.consentRevision)
            val previous = if (netKey != null) {
                val v2 = knowledgeStore.get(netKey, consentsSnap.rememberNetworkStrategies, nowMs)
                    ?.takeIf { it.tuningContext == configKey }
                    ?.let {
                        LearnedNetworkStrategy(
                            desyncMode = it.desyncMode,
                            tuningContext = configKey,
                            categoryModes = it.categoryModes,
                            tcpMss = it.tcpMss,
                            telegramDcIps = it.telegramDcIps,
                            updatedAtMs = if (it.confidence == NetworkConfidence.UNVERIFIED) 0L else it.updatedAtMs,
                            elapsedMs = it.elapsedMs.toInt(),
                            directOkCount = it.directOkCount,
                            bypassOkCount = it.bypassOkCount,
                            blockedCount = it.blockedCount,
                            serviceStatuses = it.serviceStatuses,
                            resolvedServiceStrategies = it.resolvedServiceStrategies,
                            workingSmartDns = it.workingSmartDns,
                        )
                    }
                v2 ?: if (consentsSnap.rememberNetworkStrategies) {
                    profileRepo.loadLearnedNetworkStrategy(netKey)?.takeIf { it.tuningContext == configKey }
                } else {
                    null
                }
            } else {
                null
            }
            val learned = AutoTuneResult.from(parsed, AvailabilityDiagMode.FULL)
                .learn(profileSnap, previous, nowMs, scope)?.copy(tuningContext = configKey)
            if (_strategyControlMode.value == StrategyControlMode.AUTONOMOUS && learned != null &&
                (AutonomousStrategyPlanner.hasManagedLocalCompat(profileSnap) ||
                    AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profileSnap))
            ) {
                val consentsNow = _privacyConsents.value
                if (netKey != null) {
                    knowledgeStore.put(
                        entry = NetworkKnowledgeEntryV2(
                            networkKey = netKey,
                            tuningContext = learned.tuningContext,
                            desyncMode = learned.desyncMode,
                            categoryModes = learned.categoryModes,
                            tcpMss = learned.tcpMss,
                            telegramDcIps = learned.telegramDcIps,
                            updatedAtMs = learned.updatedAtMs,
                            elapsedMs = parsed.elapsedMs.toLong(),
                            directOkCount = learned.directOkCount,
                            bypassOkCount = learned.bypassOkCount,
                            blockedCount = learned.blockedCount,
                            serviceStatuses = learned.serviceStatuses,
                            resolvedServiceStrategies = learned.resolvedServiceStrategies,
                            workingSmartDns = emptyList(),
                            confidence = NetworkConfidence.CONTINUOUS_LINK,
                        ),
                        rememberPersistent = consentsNow.rememberNetworkStrategies,
                        nowMs = nowMs,
                    )
                    if (consentsNow.rememberNetworkStrategies) {
                        profileRepo.saveLearnedNetworkStrategy(netKey, learned)
                    }
                    _learnedNetworksCount.value = knowledgeStore.count(
                        consentsNow.rememberNetworkStrategies,
                        nowMs,
                    )
                }
                val overlay = AutoTuneRuntimeOverlay(
                    desyncMode = learned.desyncMode,
                    categoryModes = learned.categoryModes,
                    tcpMss = learned.tcpMss,
                    preferredAddresses = learned.preferredAddresses,
                    telegramDcIps = learned.telegramDcIps,
                    source = AutoTuneOverlaySource.MEASURED_NOW,
                    appliedAtMs = nowMs,
                    profileId = _profile.value.profileId,
                    userRevision = _profile.value.revision,
                    consentRevision = consentsNow.consentRevision,
                    networkGeneration = BootfiVpnService.globalState.value.networkState.generation,
                    networkKey = netKey,
                    resolvedServiceStrategies = learned.resolvedServiceStrategies,
                    workingSmartDns = emptyList(),
                )
                _localRuntimeOverlay.value = overlay
                qualityHistoryStore.record(
                    category = QualityEventCategory.PROBES,
                    outcome = "measured",
                    reasonCode = learned.desyncMode.name.lowercase(),
                    retention = consentsNow.historyRetention,
                    nowMs = nowMs,
                )
                _qualityHistory.value = qualityHistoryStore.list(consentsNow.historyRetention, nowMs)
                val resolvedProfile = EffectiveConfigurationResolver.resolve(
                    userProfile = _profile.value,
                    consents = consentsNow,
                    overlay = overlay,
                    strategyControlMode = _strategyControlMode.value,
                    currentNetworkGeneration = BootfiVpnService.globalState.value.networkState.generation,
                ).runtimeProfile
                val effBlocked = AutonomousStrategyPlanner.unavailableCount(visible)
                if (netKey != null) {
                    val cooldownKey = NetworkPartialCooldownRegistry.Key(
                        netKey,
                        _profile.value.profileId,
                        _profile.value.revision,
                        consentsNow.consentRevision,
                    )
                    if (effBlocked > 0) {
                        val nowMono = SystemClock.elapsedRealtime()
                        val prevStreak = BootfiVpnService.partialCooldownRegistry
                            .activeEntry(cooldownKey, nowMono)
                            ?.consecutivePartialCount
                            ?: 0
                        val nextStreak = prevStreak + 1
                        val suppressUntil = nowMono + AutoTuneScheduler.partialSuppressDurationMs(nextStreak)
                        BootfiVpnService.partialCooldownRegistry.recordPartial(
                            cooldownKey,
                            suppressUntil,
                            nextStreak,
                            AutonomousStrategyPlanner.blockedCategoriesFromReport(parsed),
                        )
                    } else {
                        BootfiVpnService.partialCooldownRegistry.clear(cooldownKey)
                    }
                }
                _localAutoTuneOverride.value = AutoTuneSnapshot(
                    controlMode = _strategyControlMode.value,
                    phase = if (effBlocked == 0) AutoTunePhase.APPLIED else AutoTunePhase.PARTIAL,
                    activeGlobalMode = learned.desyncMode,
                    activeCategoryModes = learned.categoryModes,
                    services = AutonomousStrategyPlanner.buildServiceBadges(visible, learned, resolvedProfile),
                    lastRunElapsedMs = parsed.elapsedMs,
                    lastUpdatedMs = nowMs,
                    lastReport = visible,
                    learnedNetworksCount = _learnedNetworksCount.value,
                    progressPct = 100,
                    currentStage = "done",
                    probingElapsedMs = parsed.elapsedMs,
                    discoveredTelegramDcIps = learned.telegramDcIps,
                )
                pushToast(
                    title = appStr(
                        R.string.avail_diag_applied_fmt,
                        learned.desyncMode.name,
                    ),
                    detail = appStr(R.string.avail_diag_done_fmt, parsed.elapsedMs),
                    tone = if (effBlocked == 0) ToastTone.OK else ToastTone.WARN,
                )
            } else {
                val effBlocked = AutonomousStrategyPlanner.unavailableCount(visible)
                _localAutoTuneOverride.value = _localAutoTuneOverride.value?.copy(
                    phase = if (effBlocked == 0) AutoTunePhase.APPLIED else AutoTunePhase.PARTIAL,
                    lastReport = visible,
                    lastRunElapsedMs = parsed.elapsedMs,
                    progressPct = 100,
                    currentStage = "done",
                    services = AutonomousStrategyPlanner.buildServiceBadges(visible, previous, profileSnap),
                )
                val s = parsed.summary
                pushToast(
                    title = appStr(R.string.avail_diag_done_fmt, parsed.elapsedMs),
                    detail = appStr(
                        R.string.avail_diag_counts_fmt,
                        s.directOkCount,
                        s.bypassOkCount,
                        s.blockedCount,
                    ),
                    tone = if (effBlocked == 0) ToastTone.OK else ToastTone.WARN,
                )
            }
        }
    }
}

internal fun MainViewModel.clearLearnedNetworkStrategiesImpl() {
    cancelAutoTuneNow()
    cancelNetworkCalibration()
    _localRuntimeOverlay.value = null
    _localAutoTuneOverride.value = null
    BootfiVpnService.partialCooldownRegistry.clearAll()
    controller.revertAutoTuneOverride()
    profileRepo.clearLearnedNetworkStrategies()
    knowledgeStore.clearAll()
    _learnedNetworksCount.value = 0
    _learnedNetworks.value = emptyList()
    controller.syncStrategyControlMode()
    pushToast(title = appStr(R.string.net_learned_cleared), tone = ToastTone.OK)
}

internal fun MainViewModel.toggleOnboardingQuad9DohImpl(enabled: Boolean) {
    val nextDns = if (enabled) {
        DnsConfig.DoH(
            url = "https://dns.quad9.net/dns-query",
            bootstrapIps = listOf("9.9.9.9", "149.112.112.112"),
        )
    } else {
        DnsConfig.SystemTunnel
    }
    setDns(nextDns)
}

internal fun MainViewModel.setMandatoryTunnelDefaultImpl(enabled: Boolean) {
    val nextKind = if (enabled) AppRuleKind.MANDATORY_TUNNEL else AppRuleKind.AUTO
    val nextRule = _profile.value.defaultRule.copy(
        kind = nextKind,
        allowDirect = !enabled,
    )
    applyProfileUpdate(_profile.value.copy(defaultRule = nextRule))
}
