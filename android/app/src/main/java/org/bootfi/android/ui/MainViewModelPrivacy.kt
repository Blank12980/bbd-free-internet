package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.HttpDateHeaderProvider
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.TelemetryManifestStatus
import org.bootfi.android.data.TelemetryManifestUrlValidator
import org.bootfi.android.ui.components.EphemeralDatePopup
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.setStartOnBootImpl(enabled: Boolean) {
    profileRepo.setStartOnBootEnabled(enabled)
    _startOnBoot.value = enabled
}

internal fun MainViewModel.setAutoCheckUpdatesImpl(enabled: Boolean) {
    val updated = profileRepo.updatePrivacyConsents { it.copy(autoCheckUpdates = enabled) }
    _privacyConsents.value = updated
    _autoCheckUpdates.value = updated.autoCheckUpdates
    if (!enabled) {
        updateCheckCancelled.set(true)
        updateCheckJob?.cancel()
        updateCheckJob = null
        _updateChecking.value = false
        if (_updateStatus.value == UpdateStatus.CHECKING) {
            _updateStatus.value = UpdateStatus.CANCELLED
        }
    }
}

internal fun MainViewModel.setBackgroundAutoTuneProbesConsentImpl(enabled: Boolean) {
    val updated = profileRepo.updatePrivacyConsents { it.copy(backgroundAutoTuneProbes = enabled) }
    _privacyConsents.value = updated
    if (!enabled) {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            controller.syncStrategyControlMode()
        } else {
            cancelAutoTuneNow()
        }
    } else if (BootfiVpnService.globalState.value.sessionId != null &&
        _strategyControlMode.value == StrategyControlMode.AUTONOMOUS
    ) {
        controller.syncStrategyControlMode()
    }
}

internal fun MainViewModel.enableCfProxyAndRetuneImpl() {
    val updated = profileRepo.updatePrivacyConsents { it.copy(allowExternalCfProxyRelay = true) }
    _privacyConsents.value = updated
    profileRepo.clearLearnedNetworkStrategies()
    knowledgeStore.clearAll()
    BootfiVpnService.partialCooldownRegistry.clearAll()
    _learnedNetworksCount.value = 0
    controller.reloadPolicy()
    if (BootfiVpnService.globalState.value.sessionId != null &&
        _strategyControlMode.value == StrategyControlMode.AUTONOMOUS
    ) {
        controller.syncStrategyControlMode()
    }
    triggerAutoTuneNow()
}

internal fun MainViewModel.setAllowExternalCfProxyRelayImpl(enabled: Boolean) {
    val updated = profileRepo.updatePrivacyConsents { it.copy(allowExternalCfProxyRelay = enabled) }
    _privacyConsents.value = updated
    profileRepo.clearLearnedNetworkStrategies()
    knowledgeStore.clearAll()
    _learnedNetworksCount.value = 0
    controller.reloadPolicy()
    if (BootfiVpnService.globalState.value.sessionId != null &&
        _strategyControlMode.value == StrategyControlMode.AUTONOMOUS
    ) {
        controller.syncStrategyControlMode()
    }
}

internal fun MainViewModel.setAllowExternalProxyScrapersImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowExternalProxyScrapers = enabled) }
    controller.reloadPolicy()
}

internal fun MainViewModel.setAllowDnsTunnelingImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowDnsTunneling = enabled) }
    controller.reloadPolicy()
}

internal fun MainViewModel.setAllowUnifiedPushBootstrapImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowUnifiedPushBootstrap = enabled) }
    val app = getApplication<Application>()
    if (enabled) {
        org.bootfi.android.service.UnifiedPushReceiver.ensureRegistrationToken(app)
    }
    app.getSharedPreferences(
        org.bootfi.android.service.UnifiedPushReceiver.PREFS_NAME,
        android.content.Context.MODE_PRIVATE,
    ).edit()
        .putBoolean(org.bootfi.android.service.UnifiedPushReceiver.KEY_ENABLED, enabled)
        .apply()
}

internal fun MainViewModel.setAllowExternalUrnetworkSdkImpl(enabled: Boolean) {
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowExternalUrnetworkSdk = enabled) }
}

internal fun MainViewModel.setAllowAnonymousTelemetryImpl(enabled: Boolean) {
    val updated = profileRepo.updatePrivacyConsents { it.copy(allowAnonymousTelemetry = enabled) }
    _privacyConsents.value = updated
    if (!enabled) {
        telemetryCollector.clear()
    } else if (updated.telemetryEndpointUrl.isBlank()) {
        refreshTelemetryManifest()
    }
    refreshTelemetryUiStats()
}

internal fun MainViewModel.setTelemetryEndpointUrlImpl(raw: String) {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(telemetryEndpointUrl = "") }
        refreshTelemetryUiStats()
        pushToast(appStr(R.string.privacy_telemetry_endpoint_cleared_toast), tone = ToastTone.OK)
        return
    }
    val normalized = org.bootfi.android.data.TelemetryEndpointValidator.normalize(trimmed)
    if (normalized == null) {
        pushToast(appStr(R.string.privacy_telemetry_endpoint_invalid_toast), tone = ToastTone.WARN)
        return
    }
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(telemetryEndpointUrl = normalized) }
    refreshTelemetryUiStats()
    pushToast(appStr(R.string.privacy_telemetry_endpoint_saved_toast), tone = ToastTone.OK)
}

internal fun MainViewModel.refreshTelemetryUiStats() {
    val consents = _privacyConsents.value
    viewModelScope.launch(Dispatchers.IO) {
        val snap = telemetryCollector.statsSnapshot(consents)
        _telemetryBufferedCount.value = snap.buffered
        _telemetrySentBatches.value = snap.sentBatches
        _telemetryTotalSent.value = snap.totalSent
        _telemetryBatchPreview.value = snap.previewJson
    }
}

internal fun MainViewModel.setTelemetryManifestUrlImpl(raw: String) {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(telemetryManifestUrl = "") }
        _telemetryManifest.value = telemetryManifestResolver.currentState("")
        refreshTelemetryUiStats()
        pushToast(
            title = appStr(R.string.v2_tel_manifest_badge),
            detail = appStr(R.string.v2_tel_manifest_unconfigured),
            tone = ToastTone.NEUTRAL,
        )
        return
    }
    val normalized = TelemetryManifestUrlValidator.normalize(trimmed)
    if (normalized == null) {
        pushToast(appStr(R.string.privacy_telemetry_endpoint_invalid_toast), tone = ToastTone.WARN)
        return
    }
    _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(telemetryManifestUrl = normalized) }
    refreshTelemetryManifest()
}

internal fun MainViewModel.refreshTelemetryManifestImpl() {
    val url = _privacyConsents.value.telemetryManifestUrl
    _telemetryManifest.value = _telemetryManifest.value.copy(status = TelemetryManifestStatus.LOADING, error = null)
    viewModelScope.launch(Dispatchers.IO) {
        val next = telemetryManifestResolver.refresh(url)
        _telemetryManifest.value = next
        refreshTelemetryUiStats()
        val tone = when (next.status) {
            TelemetryManifestStatus.LOADED -> ToastTone.OK
            TelemetryManifestStatus.CACHE_FALLBACK -> ToastTone.WARN
            TelemetryManifestStatus.UNCONFIGURED_TBD -> ToastTone.NEUTRAL
            else -> ToastTone.WARN
        }
        pushToast(
            title = "Manifest: ${next.status.name.lowercase()}",
            detail = next.resolvedWorkerUrl.ifBlank { next.error ?: appStr(R.string.v2_tel_manifest_unconfigured) },
            tone = tone,
        )
    }
}

internal fun MainViewModel.recordDpiLabTelemetrySampleImpl(censor: String, mode: String, splitPos: Int, fakeTtl: Int, entropy: Double, auc: Double, passChance: Int) {
    val consents = _privacyConsents.value
    val net = BootfiVpnService.globalState.value.networkState
    val added = telemetryCollector.recordDpiLabSample(
        consents = consents,
        strategy = "${mode}_s${splitPos}_t${fakeTtl}",
        censorProfile = censor,
        networkType = net.transport,
        metered = net.isMetered,
        entropy = entropy,
        auc = auc,
        passChancePct = passChance,
    )
    refreshTelemetryUiStats()
    if (added) {
        pushToast(
            title = "DPI_LAB → buffer",
            detail = "${telemetryCollector.bufferedCount()} ev · no PII",
            tone = ToastTone.OK,
        )
    } else {
        pushToast(
            title = appStr(R.string.v2_tel_title),
            detail = appStr(R.string.v2_tel_sub),
            tone = ToastTone.WARN,
        )
    }
}

internal fun MainViewModel.flushTelemetryNowImpl() {
    if (_telemetrySending.value) return
    _telemetrySending.value = true
    viewModelScope.launch(Dispatchers.IO) {
        val consents = _privacyConsents.value
        val metered = BootfiVpnService.globalState.value.networkState.isMetered
        val res = telemetryCollector.flushNow(consents, metered)
        refreshTelemetryUiStats()
        _telemetrySending.value = false
        if (res.accepted) {
            _privacyConsents.value = profileRepo.updatePrivacyConsents {
                it.copy(lastTelemetryUploadMs = System.currentTimeMillis())
            }
            pushToast(
                title = "CF Worker → R2",
                detail = "+${res.sentEvents} ev",
                tone = ToastTone.OK,
            )
        } else {
            pushToast(
                title = "CF Worker → R2",
                detail = res.reason ?: "skipped",
                tone = ToastTone.WARN,
            )
        }
    }
}

internal fun MainViewModel.clearTelemetryQueueImpl() {
    telemetryCollector.clear()
    refreshTelemetryUiStats()
    pushToast(title = appStr(R.string.v2_tel_title), detail = "0 ev", tone = ToastTone.NEUTRAL)
}

internal fun MainViewModel.setMotionDensityImpl(density: MotionDensity) {
    _dev.value = _dev.value.copy(motionDensity = density)
}

internal fun MainViewModel.learnedNetworkEntriesImpl() : List<NetworkKnowledgeEntryV2> =
    knowledgeStore.listAll(
        rememberPersistent = _privacyConsents.value.rememberNetworkStrategies,
        nowMs = System.currentTimeMillis(),
    ).values.sortedByDescending { it.updatedAtMs }

internal fun MainViewModel.forgetLearnedNetworkImpl(networkKey: String) {
    val remember = _privacyConsents.value.rememberNetworkStrategies
    val nowMs = System.currentTimeMillis()
    knowledgeStore.forgetNetwork(networkKey, remember, nowMs)
    profileRepo.removeLearnedNetworkStrategy(networkKey)
    BootfiVpnService.partialCooldownRegistry.clearForNetwork(networkKey)
    if (_localRuntimeOverlay.value?.networkKey == networkKey) {
        _localRuntimeOverlay.value = null
        _localAutoTuneOverride.value = null
    }
    _learnedNetworksCount.value = knowledgeStore.count(remember, nowMs)
        .coerceAtLeast(if (remember) profileRepo.listLearnedNetworkStrategies().size else 0)
    _learnedNetworks.value = learnedNetworkEntries()
    pushToast(title = appStr(R.string.v2_action_forget), detail = networkKey, tone = ToastTone.OK)
}

internal fun MainViewModel.syncNetworkCalendarDateImpl(quiet: Boolean) {
    if (_calendarSyncing.value) return
    _calendarSyncing.value = true
    viewModelScope.launch(Dispatchers.IO) {
        val netDate = HttpDateHeaderProvider.fetchNetworkDate()
        val ctx = SeasonalCalendarResolver.resolve(
            date = netDate ?: java.time.LocalDate.now(),
            source = if (netDate != null) DateTimeSource.NETWORK_HTTP_DATE else DateTimeSource.DEVICE_CLOCK,
            isRussian = isRussianUi(),
        )
        _calendar.value = ctx
        _calendarSyncing.value = false
        evaluateEphemeralDatePopup()
        if (!quiet) {
            val srcLabel = if (ctx.source == DateTimeSource.NETWORK_HTTP_DATE) {
                appStr(R.string.v2_cal_source_net)
            } else {
                appStr(R.string.v2_cal_source_clock)
            }
            pushToast(title = ctx.displayDate, detail = srcLabel, tone = ToastTone.OK)
        }
    }
}

internal fun MainViewModel.setInfoCalendarEnabledImpl(enabled: Boolean) {
    uiPrefs.setInfoCalendarEnabled(enabled)
    _infoCalendarEnabled.value = enabled
    if (!enabled) {
        if (_ephemeralDatePopup.value is EphemeralDatePopup.InfoCalendarDate) {
            _ephemeralDatePopup.value = null
        }
    } else {
        evaluateEphemeralDatePopup()
    }
}

internal fun MainViewModel.dismissEphemeralDatePopupImpl(popup: EphemeralDatePopup) {
    when (popup) {
        is EphemeralDatePopup.HolidayGreeting -> uiPrefs.setLastSeenHolidayGreetingKey(popup.key)
        is EphemeralDatePopup.InfoCalendarDate -> uiPrefs.setLastSeenInfoDateKey(popup.key)
    }
    if (_ephemeralDatePopup.value?.key == popup.key) {
        _ephemeralDatePopup.value = null
    }
}

internal fun MainViewModel.evaluateEphemeralDatePopupImpl() {
    val lr = _profileLoadResult.value
    val blockedByRecovery = !_recoveryDismissed.value && (
        lr is ProfileLoadResult.NeedsRecovery ||
            lr is ProfileLoadResult.UnsupportedVersion ||
            lr is ProfileLoadResult.StorageUnavailable
        )
    if (!_onboardingDone.value || blockedByRecovery) return
    if (_ephemeralDatePopup.value != null) return

    val cal = _calendar.value
    val isRussian = isRussianUi()
    val holidayKey = cal.holidayGreetingKey
    if (holidayKey != null && uiPrefs.getLastSeenHolidayGreetingKey() != holidayKey) {
        uiPrefs.setLastSeenHolidayGreetingKey(holidayKey)
        _ephemeralDatePopup.value = EphemeralDatePopup.HolidayGreeting(
            key = holidayKey,
            themeId = cal.themeId,
            title = cal.themeId.displayName(isRussian),
            message = cal.themeId.greeting(isRussian),
            detailFact = cal.holidayFact,
        )
        return
    }

    if (!_infoCalendarEnabled.value) return
    val infoKey = cal.infoDateKey ?: return
    if (cal.todayEvents.isEmpty() || uiPrefs.getLastSeenInfoDateKey() == infoKey) return
    uiPrefs.setLastSeenInfoDateKey(infoKey)
    _ephemeralDatePopup.value = EphemeralDatePopup.InfoCalendarDate(
        key = infoKey,
        dateLabel = cal.displayDate,
        events = cal.todayEvents,
    )
}

internal fun MainViewModel.onLogoEasterEggTappedImpl() {
    val next = _logoTapCount.value + 1
    if (next >= 5) {
        _logoTapCount.value = 0
        unlockEasterEgg("logo_5x", "BootFI Liberty: 5× logo")
    } else {
        _logoTapCount.value = next
        if (next >= 3) {
            pushToast(title = "BootFI ($next/5)", detail = "Tap ${5 - next} more times…", tone = ToastTone.NEUTRAL, durationMs = 1500L)
        }
    }
}

internal fun MainViewModel.unlockEasterEggImpl(id: String, message: String) {
    val already = id in _easterEggsFound.value
    _easterEggsFound.value = _easterEggsFound.value + id
    pushToast(
        title = if (already) "Easter Egg" else "★ Easter Egg!",
        detail = message,
        tone = ToastTone.OK,
    )
}

internal fun MainViewModel.refreshRecentReleasesImpl() {
    viewModelScope.launch(Dispatchers.IO) {
        val mirror = personalWorkerMirrorCredentials()
        val remote = GitHubUpdater.fetchRecentReleases(
            currentVersion = BuildConfig.VERSION_NAME,
            limit = 10,
            mirrorBaseUrl = mirror?.first,
            mirrorAuthToken = mirror?.second,
            isCancelled = { false },
        )
        if (!remote.isNullOrEmpty()) {
            _recentReleases.value = remote
        }
    }
}

internal fun MainViewModel.recordTelemetryAsync(report: AvailabilityDiagReportDto) {
    val consents = _privacyConsents.value
    if (!consents.allowAnonymousTelemetry || report.targets.isEmpty()) return
    val net = BootfiVpnService.globalState.value.networkState
    val networkType = net.transport
    val metered = net.isMetered
    viewModelScope.launch(Dispatchers.IO) {
        val uploaded = telemetryCollector.observeDiagnosticsReport(
            report = report,
            consents = consents,
            networkType = networkType,
            metered = metered,
        )
        if (uploaded) {
            val updated = profileRepo.updatePrivacyConsents {
                it.copy(lastTelemetryUploadMs = System.currentTimeMillis())
            }
            _privacyConsents.value = updated
        }
        refreshTelemetryUiStats()
    }
}

internal fun MainViewModel.setRememberNetworkStrategiesImpl(enabled: Boolean) {
    val updated = profileRepo.updatePrivacyConsents { it.copy(rememberNetworkStrategies = enabled) }
    _privacyConsents.value = updated
    knowledgeStore.setPersistenceEnabled(enabled)
    if (!enabled) {
        clearLearnedNetworkStrategies()
    }
}

internal fun MainViewModel.setHistoryRetentionPolicyImpl(policy: HistoryRetentionPolicy) {
    val nowMs = System.currentTimeMillis()
    val updated = profileRepo.updatePrivacyConsents { it.copy(historyRetention = policy) }
    _privacyConsents.value = updated
    qualityHistoryStore.applyRetentionPolicy(policy, nowMs)
    _qualityHistory.value = qualityHistoryStore.list(policy, nowMs)
}

internal fun MainViewModel.clearQualityHistoryImpl() {
    qualityHistoryStore.clearAll()
    _qualityHistory.value = emptyList()
    pushToast(appStr(R.string.history_cleared_toast), tone = ToastTone.OK)
}

internal fun MainViewModel.revokeAllOptionalBackgroundConsentsImpl() {
    updateCheckCancelled.set(true)
    updateCheckJob?.cancel()
    updateCheckJob = null
    _updateChecking.value = false
    if (_updateStatus.value == UpdateStatus.CHECKING) {
        _updateStatus.value = UpdateStatus.CANCELLED
    }
    cancelAutoTuneNow()
    profileRepo.clearLearnedNetworkStrategies()
    knowledgeStore.clearAll()
    telemetryCollector.clear()
    pluginRepo.clearPinnedDevHashes()
    qualityHistoryStore.applyRetentionPolicy(HistoryRetentionPolicy.SESSION_ONLY, System.currentTimeMillis())
    _learnedNetworksCount.value = 0
    getApplication<Application>()
        .getSharedPreferences(
            org.bootfi.android.service.UnifiedPushReceiver.PREFS_NAME,
            Context.MODE_PRIVATE,
        )
        .edit()
        .putBoolean(org.bootfi.android.service.UnifiedPushReceiver.KEY_ENABLED, false)
        .apply()
    val updated = profileRepo.updatePrivacyConsents {
        it.copy(
            autoCheckUpdates = false,
            backgroundAutoTuneProbes = false,
            allowExternalCfProxyRelay = false,
            allowSignedWasmTransports = false,
            allowRustPlugins = false,
            allowUnsignedLocalPlugins = false,
            allowExternalProxyScrapers = false,
            allowDnsTunneling = false,
            allowUnifiedPushBootstrap = false,
            allowExternalUrnetworkSdk = false,
            allowAnonymousTelemetry = false,
            allowDeviceActivityTracking = false,
            allowBrowserAccessibilityTracking = false,
            rememberNetworkStrategies = false,
            historyRetention = HistoryRetentionPolicy.SESSION_ONLY,
        )
    }
    org.bootfi.android.service.BootfiSiteAccessibilityService.trackingEnabled = false
    BootfiVpnService.globalState.value.sessionId?.let { sid ->
        runCatching { org.bootfi.android.nativebridge.NativeEngine.nativeSetSiteTrackingEnabled(sid, false) }
    }
    _privacyConsents.value = updated
    _autoCheckUpdates.value = false
    _learnedNetworks.value = emptyList()
    _qualityHistory.value = emptyList()
    refreshTelemetryUiStats()
    controller.syncStrategyControlMode()
    controller.reloadPolicy()
    pushToast(appStr(R.string.privacy_revoked_all_toast), tone = ToastTone.OK)
}

internal fun MainViewModel.confirmPendingProbeOnceImpl() {
    val pending = _pendingProbeConsent.value ?: return
    _pendingProbeConsent.value = null
    val updated = profileRepo.updatePrivacyConsents { it.copy(lastActiveProbeMs = System.currentTimeMillis()) }
    _privacyConsents.value = updated
    pending.second.invoke()
}

internal fun MainViewModel.dismissPendingProbeConsentImpl() {
    _pendingProbeConsent.value = null
}
