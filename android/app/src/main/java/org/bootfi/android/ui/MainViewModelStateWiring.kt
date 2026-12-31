package org.bootfi.android.ui

import android.app.Application
import android.os.SystemClock
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import org.bootfi.android.BuildConfig
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.CfProxyRefreshDraft
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.ParsedNodeImport
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.PresetUpgradeProposal
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.data.CalendarContext
import org.bootfi.android.data.ReleaseHistoryEntry
import org.bootfi.android.data.TelemetryManifestState
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.theme.BootfiThemeMode


internal data class ProfileStateGroup(
    val loadResult: ProfileLoadResult,
    val recoveryDismissed: Boolean,
    val upgradeProposal: PresetUpgradeProposal?,
    val missingSecretRefs: Set<String>,
    val savedProfiles: List<ProfileConfig>,
)

internal data class AppsExtra(
    val apps: List<InstalledAppEntry>,
    val appsLoading: Boolean,
    val includeSystem: Boolean,
    val probes: Map<String, ProbeNodeResponseDto>,
    val probing: Set<String>,
    val probeAll: ProbeAllProgress?,
)

internal data class SettingsExtra(
    val startOnBoot: Boolean,
    val autoUpdates: Boolean,
    val privacyConsents: PrivacyConsentState,
    val pendingProbeConsentMode: AvailabilityDiagMode?,
    val pendingPlaintextAuthImport: ParsedNodeImport?,
    val showLockdown: Boolean,
    val pendingRollback: PendingRollbackConfirmation?,
    val banner: String?,
    val infoBanner: String?,
    val importPreview: ProfileConfig?,
    val importVal: ValidationReportDto?,
    val importBusy: Boolean,
)

internal data class DiagUpdateExtra(
    val selectedDiagLevel: DiagnosticReportLevel,
    val diagExport: DiagnosticExportState,
    val availabilityDiagRunning: AvailabilityDiagMode?,
    val availabilityDiagReport: AvailabilityDiagReportDto?,
    val routePreview: RoutePreviewState,
    val updateChecking: Boolean,
    val updateDownloading: Boolean,
    val updateProgress: UpdateDownloadProgress?,
    val updateInfo: AppUpdateInfo?,
    val updateMsg: String?,
    val updateStatus: UpdateStatus,
    val showUpdateModal: Boolean,
    val updateCachedApkReady: Boolean,
    val updateWaitingInstallPermission: Boolean,
    val updateCachedSha256: String?,
)

internal data class V2Extra(
    val calendar: CalendarContext,
    val calendarSyncing: Boolean,
    val easterEggsFound: Set<String>,
    val logoTapCount: Int,
    val versionTapCount: Int,
    val telemetryManifest: TelemetryManifestState,
    val telemetryBufferedCount: Int,
    val telemetrySentBatches: Int,
    val telemetryTotalSent: Int,
    val telemetrySending: Boolean,
    val telemetryBatchPreviewJson: String,
    val recentReleases: List<ReleaseHistoryEntry>,
)

internal data class VisualExtra(
    val themeMode: BootfiThemeMode,
    val accentHex: String,
    val appLanguage: AppLanguage,
    val strategyControlMode: StrategyControlMode,
    val learnedNetworksCount: Int,
    val qualityHistory: List<QualityHistoryEntry>,
    val localRuntimeOverlay: AutoTuneRuntimeOverlay?,
    val cfProxyRefreshing: Boolean,
    val cfProxyDraft: CfProxyRefreshDraft?,
    val localAutoTune: AutoTuneSnapshot?,
    val livePhysicalNetwork: LivePhysicalNetwork,
    val calibration: CalibrationUiState,
    val domainPreview: RoutePreviewState,
    val toasts: List<BootfiToast>,
    val dev: DevUiSettings,
    val v2: V2Extra,
)

internal fun MainViewModel.buildUiStateFlows(): Pair<StateFlow<ThemeUiSlice>, StateFlow<MainUiState>> {
    val profileGroupFlow = combine(
        _profileLoadResult,
        _recoveryDismissed,
        _presetUpgradeProposal,
        _missingSecretRefs,
        _savedProfiles,
    ) { loadRes, dismissed, proposal, missingRefs, saved ->
        ProfileStateGroup(loadRes, dismissed, proposal, missingRefs, saved)
    }

    val appsExtraFlow = combine(
        combine(_apps, _appsLoading, _includeSystemApps) { a, al, sys -> Triple(a, al, sys) },
        combine(_probeResults, _probingNodes, _probeAllProgress) { p, pr, pa -> Triple(p, pr, pa) },
    ) { g1, g2 ->
        AppsExtra(
            apps = g1.first,
            appsLoading = g1.second,
            includeSystem = g1.third,
            probes = g2.first,
            probing = g2.second,
            probeAll = g2.third,
        )
    }

    val settingsExtraFlow = combine(
        combine(_startOnBoot, _autoCheckUpdates, _showLockdownDialog) { b, au, l -> Triple(b, au, l) },
        combine(_privacyConsents, _pendingProbeConsent, _pendingPlaintextAuthImport) { pc, ppc, ppa ->
            Triple(pc, ppc?.first, ppa)
        },
        combine(_validationBanner, _infoBanner, _pendingRollback) { vb, ib, pr -> Triple(vb, ib, pr) },
        combine(_importPreview, _importValidation, _importBusy) { ip, iv, busy -> Triple(ip, iv, busy) },
    ) { g1, pcTriple, g2, g3 ->
        SettingsExtra(
            startOnBoot = g1.first,
            autoUpdates = g1.second,
            privacyConsents = pcTriple.first,
            pendingProbeConsentMode = pcTriple.second,
            pendingPlaintextAuthImport = pcTriple.third,
            showLockdown = g1.third,
            pendingRollback = g2.third,
            banner = g2.first,
            infoBanner = g2.second,
            importPreview = g3.first,
            importVal = g3.second,
            importBusy = g3.third,
        )
    }

    val updateModalStateFlow = combine(
        _showUpdateModal,
        _updateCachedApkReady,
        _updateWaitingInstallPermission,
        _updateCachedSha256,
    ) { showModal, cachedReady, waitingPerm, cachedSha ->
        Pair(showModal to cachedReady, waitingPerm to cachedSha)
    }

    val diagUpdateExtraFlow = combine(
        combine(_selectedDiagLevel, diagCoordinator.state, _updateChecking) { lvl, exp, uc -> Triple(lvl, exp, uc) },
        combine(_updateDownloading, _updateProgress) { ud, up -> ud to up },
        combine(_updateInfo, _updateStatusMsg, _updateStatus) { ui, um, us -> Triple(ui, um, us) },
        combine(_availabilityDiagRunning, _availabilityDiagReport, _routePreview) { ar, rep, rp ->
            Triple(ar, rep, rp)
        },
        updateModalStateFlow,
    ) { g1, g2, g3, avail, modalState ->
        DiagUpdateExtra(
            selectedDiagLevel = g1.first,
            diagExport = g1.second,
            availabilityDiagRunning = avail.first,
            availabilityDiagReport = avail.second,
            routePreview = avail.third,
            updateChecking = g1.third,
            updateDownloading = g2.first,
            updateProgress = g2.second,
            updateInfo = g3.first,
            updateMsg = g3.second,
            updateStatus = g3.third,
            showUpdateModal = modalState.first.first,
            updateCachedApkReady = modalState.first.second,
            updateWaitingInstallPermission = modalState.second.first,
            updateCachedSha256 = modalState.second.second,
        )
    }

    val domainExtraFlow = combine(
        _livePhysicalNetwork,
        _calibration,
        _domainPreview,
    ) { phys, cal, dprev -> Triple(phys, cal, dprev) }

    data class V2CalendarGroup(
        val calendar: CalendarContext,
        val calendarSyncing: Boolean,
        val easterEggsFound: Set<String>,
        val logoTapCount: Int,
        val versionTapCount: Int,
    )

    data class V2TelemetryGroup(
        val telemetryManifest: TelemetryManifestState,
        val telemetryBufferedCount: Int,
        val telemetrySentBatches: Int,
        val telemetryTotalSent: Int,
        val telemetrySending: Boolean,
    )

    val v2CalendarEasterFlow = combine(
        _calendar,
        _calendarSyncing,
        _easterEggsFound,
        _logoTapCount,
        _versionTapCount,
    ) { cal, syncing, eggs, taps, vTaps ->
        V2CalendarGroup(cal, syncing, eggs, taps, vTaps)
    }

    val v2TelemetryStatsFlow = combine(
        _telemetryManifest,
        _telemetryBufferedCount,
        _telemetrySentBatches,
        _telemetryTotalSent,
        _telemetrySending,
    ) { manifest, buffered, sentBatches, sentTotal, sending ->
        V2TelemetryGroup(manifest, buffered, sentBatches, sentTotal, sending)
    }

    val v2ExtraFlow = combine(
        v2CalendarEasterFlow,
        v2TelemetryStatsFlow,
        _telemetryBatchPreview,
        _recentReleases,
    ) { calGrp, telGrp, preview, releases ->
        V2Extra(
            calendar = calGrp.calendar,
            calendarSyncing = calGrp.calendarSyncing,
            easterEggsFound = calGrp.easterEggsFound,
            logoTapCount = calGrp.logoTapCount,
            versionTapCount = calGrp.versionTapCount,
            telemetryManifest = telGrp.telemetryManifest,
            telemetryBufferedCount = telGrp.telemetryBufferedCount,
            telemetrySentBatches = telGrp.telemetrySentBatches,
            telemetryTotalSent = telGrp.telemetryTotalSent,
            telemetrySending = telGrp.telemetrySending,
            telemetryBatchPreviewJson = preview,
            recentReleases = releases,
        )
    }

    val visualExtraFlow = combine(
        combine(_themeMode, _accentHex, _appLanguage) { m, a, l -> Triple(m, a, l) },
        combine(_strategyControlMode, _learnedNetworksCount, _localAutoTuneOverride) { cm, lc, loc ->
            Triple(cm, lc, loc)
        },
        combine(_cfProxyRefreshing, _cfProxyDraft, domainExtraFlow) { ref, draft, dom ->
            Triple(ref, draft, dom)
        },
        combine(_qualityHistory, _localRuntimeOverlay, _toasts) { hist, ov, ts -> Triple(hist, ov, ts) },
        combine(_dev, v2ExtraFlow) { dev, v2 -> dev to v2 },
    ) { themeTriple, autoTriple, cfDomTriple, histTriple, devPair ->
        VisualExtra(
            themeMode = themeTriple.first,
            accentHex = themeTriple.second,
            appLanguage = themeTriple.third,
            strategyControlMode = autoTriple.first,
            learnedNetworksCount = autoTriple.second,
            qualityHistory = histTriple.first,
            localRuntimeOverlay = histTriple.second,
            cfProxyRefreshing = cfDomTriple.first,
            cfProxyDraft = cfDomTriple.second,
            localAutoTune = autoTriple.third,
            livePhysicalNetwork = cfDomTriple.third.first,
            calibration = cfDomTriple.third.second,
            domainPreview = cfDomTriple.third.third,
            toasts = histTriple.third,
            dev = devPair.first,
            v2 = devPair.second,
        )
    }

    val themeUiState: StateFlow<ThemeUiSlice> = combine(
        _themeMode,
        _accentHex,
        _colorBlindMode,
        _calendar,
        _dev,
    ) { mode, accent, cbMode, cal, dev ->
        ThemeUiSlice(
            themeMode = mode,
            accentHex = accent,
            seasonalAccentHex = cal.activeSeasonalAccentHex,
            colorBlindMode = cbMode,
            isWinterSeason = cal.isNewYearWinterWindow,
            motionDensity = dev.motionDensity,
            reducedMotion = dev.reducedMotion,
            slowMotion = dev.slowMotion,
        )
    }.distinctUntilChanged()
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5_000),
            initialValue = ThemeUiSlice(
                themeMode = _themeMode.value,
                accentHex = _accentHex.value,
                seasonalAccentHex = _calendar.value.activeSeasonalAccentHex,
                colorBlindMode = _colorBlindMode.value,
                isWinterSeason = _calendar.value.isNewYearWinterWindow,
                motionDensity = _dev.value.motionDensity,
                reducedMotion = _dev.value.reducedMotion,
                slowMotion = _dev.value.slowMotion,
            ),
        )

    val cachedPerfFlow = combine(
        _learnedNetworks,
        _hasVpnConsent,
        combine(_liveDownMbps, _liveUpMbps, _downMbpsHistory, _upMbpsHistory) { d, u, dh, uh ->
            listOf(d, u) to (dh to uh)
        },
        _nodeRttHistory,
        _requestedNodeEditorId,
    ) { learned, consent, bw, rttHist, reqEd ->
        Triple(learned to consent, bw, rttHist to reqEd)
    }

    val effectiveLocalOverlayFlow = combine(
        _profile,
        _privacyConsents,
        _localRuntimeOverlay,
        _strategyControlMode,
        BootfiVpnService.globalState.map { it.networkState.generation }.distinctUntilChanged(),
    ) { profile, consents, overlay, mode, netGen ->
        if (overlay == null) null
        else EffectiveConfigurationResolver.resolve(
            userProfile = profile,
            consents = consents,
            overlay = overlay,
            strategyControlMode = mode,
            currentNetworkGeneration = netGen,
        )
    }

    val coreTopFlow = combine(
        _onboardingDone,
        _profile,
        BootfiVpnService.globalState,
        profileGroupFlow,
    ) { onb, prof, svc, pGroup ->
        listOf(onb, prof, svc, pGroup)
    }

    val _uiStateBase: StateFlow<MainUiState> = combine(
        combine(coreTopFlow, effectiveLocalOverlayFlow, cachedPerfFlow) { top, effLoc, perf ->
            Triple(top, effLoc, perf)
        },
        appsExtraFlow,
        settingsExtraFlow,
        diagUpdateExtraFlow,
        visualExtraFlow,
    ) { topBundle, apps, settings, diagUpd, visual ->
        val top = topBundle.first
        val effectiveLocal = topBundle.second
        val perf = topBundle.third
        val onboardingDone = top[0] as Boolean
        val profile = top[1] as ProfileConfig
        val rawSvc = top[2] as ServiceSnapshot
        val pGroup = top[3] as ProfileStateGroup

        val mergedSvc = if (rawSvc.sessionId == null && visual.localAutoTune != null) {
            rawSvc.copy(autoTune = visual.localAutoTune)
        } else {
            rawSvc
        }
        val activeOverlay = if (rawSvc.sessionId != null) {
            rawSvc.activeAutoOverride
        } else {
            effectiveLocal?.activeOverlay
        }
        val effectiveDiffs = if (rawSvc.sessionId != null) {
            rawSvc.effectiveDiffs
        } else {
            effectiveLocal?.diffs.orEmpty()
        }
        @Suppress("UNCHECKED_CAST")
        val bwPair = perf.second.first as List<Float>
        MainUiState(
            onboardingDone = onboardingDone,
            profileLoadResult = pGroup.loadResult,
            recoveryDismissedToSafeMode = pGroup.recoveryDismissed,
            presetUpgradeProposal = pGroup.upgradeProposal,
            profile = profile,
            savedProfiles = pGroup.savedProfiles,
            missingSecretRefs = pGroup.missingSecretRefs,
            service = mergedSvc,
            installedApps = apps.apps,
            appsLoading = apps.appsLoading,
            includeSystemApps = apps.includeSystem,
            probeResults = apps.probes,
            probingNodes = apps.probing,
            probeAllProgress = apps.probeAll,
            startOnBoot = settings.startOnBoot,
            autoCheckUpdates = settings.autoUpdates,
            privacyConsents = settings.privacyConsents,
            pendingProbeConsentMode = settings.pendingProbeConsentMode,
            pendingPlaintextAuthImport = settings.pendingPlaintextAuthImport,
            showLockdownStopDialog = settings.showLockdown,
            pendingRollback = settings.pendingRollback,
            validationBanner = settings.banner,
            infoBanner = settings.infoBanner,
            importPreview = settings.importPreview,
            importPreviewValidation = settings.importVal,
            importBusy = settings.importBusy,
            selectedDiagLevel = diagUpd.selectedDiagLevel,
            diagnosticExport = diagUpd.diagExport,
            availabilityDiagRunning = diagUpd.availabilityDiagRunning,
            availabilityDiagReport = diagUpd.availabilityDiagReport,
            routePreview = diagUpd.routePreview,
            domainPreviewState = visual.domainPreview,
            livePhysicalNetwork = visual.livePhysicalNetwork,
            calibration = visual.calibration,
            strategyControlMode = visual.strategyControlMode,
            learnedNetworksCount = visual.learnedNetworksCount,
            qualityHistory = visual.qualityHistory,
            activeAutoOverride = activeOverlay,
            effectiveDiffs = effectiveDiffs,
            cfProxyDomainsRefreshing = visual.cfProxyRefreshing,
            cfProxyDraft = visual.cfProxyDraft,
            updateChecking = diagUpd.updateChecking,
            updateDownloading = diagUpd.updateDownloading,
            updateProgress = diagUpd.updateProgress,
            updateInfo = diagUpd.updateInfo,
            updateStatusMessage = diagUpd.updateMsg,
            updateStatus = diagUpd.updateStatus,
            showUpdateModal = diagUpd.showUpdateModal,
            updateCachedApkReady = diagUpd.updateCachedApkReady,
            updateWaitingInstallPermission = diagUpd.updateWaitingInstallPermission,
            updateCachedSha256 = diagUpd.updateCachedSha256,
            themeMode = visual.themeMode,
            accentHex = visual.accentHex,
            appLanguage = visual.appLanguage,
            toasts = visual.toasts,
            dev = visual.dev,
            calendar = visual.v2.calendar,
            calendarSyncing = visual.v2.calendarSyncing,
            easterEggsFound = visual.v2.easterEggsFound,
            logoTapCount = visual.v2.logoTapCount,
            versionTapCount = visual.v2.versionTapCount,
            telemetryManifest = visual.v2.telemetryManifest,
            telemetryBufferedCount = visual.v2.telemetryBufferedCount,
            telemetrySentBatches = visual.v2.telemetrySentBatches,
            telemetryTotalSent = visual.v2.telemetryTotalSent,
            telemetrySending = visual.v2.telemetrySending,
            telemetryBatchPreviewJson = visual.v2.telemetryBatchPreviewJson,
            recentReleases = visual.v2.recentReleases,
            learnedNetworks = perf.first.first,
            hasVpnConsent = perf.first.second,
            liveDownMbps = bwPair[0],
            liveUpMbps = bwPair[1],
            downMbpsHistory = perf.second.second.first,
            upMbpsHistory = perf.second.second.second,
            nodeRttHistory = perf.third.first,
            requestedNodeEditorId = perf.third.second,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState(
            onboardingDone = _onboardingDone.value,
            profileLoadResult = _profileLoadResult.value,
            presetUpgradeProposal = _presetUpgradeProposal.value,
            profile = _profile.value,
            savedProfiles = _savedProfiles.value,
            missingSecretRefs = _missingSecretRefs.value,
            startOnBoot = _startOnBoot.value,
            autoCheckUpdates = _autoCheckUpdates.value,
            privacyConsents = _privacyConsents.value,
            strategyControlMode = _strategyControlMode.value,
            learnedNetworksCount = _learnedNetworksCount.value,
            themeMode = _themeMode.value,
            accentHex = _accentHex.value,
            appLanguage = _appLanguage.value,
            dev = _dev.value,
            calendar = _calendar.value,
            telemetryManifest = _telemetryManifest.value,
            telemetryBufferedCount = _telemetryBufferedCount.value,
            telemetrySentBatches = _telemetrySentBatches.value,
            telemetryTotalSent = _telemetryTotalSent.value,
            telemetryBatchPreviewJson = _telemetryBatchPreview.value,
            recentReleases = _recentReleases.value,
        ),
    )

    val uiPrefsOverlayFlow = combine(
        _colorBlindMode,
        _infoCalendarEnabled,
        _ephemeralDatePopup,
        _wellbeing,
        _personalWorkerState,
    ) { cb, infoEn, popup, wb, pw -> Triple(Triple(cb, infoEn, popup), wb, pw) }

    val uiState: StateFlow<MainUiState> = combine(
        _uiStateBase,
        _installedPlugins,
        _trustedPluginSigners,
        _pluginProbeResults,
        uiPrefsOverlayFlow,
    ) { base, plugins, signers, probes, prefs ->
        base.copy(
            installedPlugins = plugins,
            trustedPluginSigners = signers,
            pluginProbeResults = probes,
            colorBlindMode = prefs.first.first,
            infoCalendarEnabled = prefs.first.second,
            ephemeralDatePopup = prefs.first.third,
            wellbeing = prefs.second,
            personalWorker = prefs.third,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = _uiStateBase.value.copy(
            installedPlugins = _installedPlugins.value,
            trustedPluginSigners = _trustedPluginSigners.value,
            pluginProbeResults = _pluginProbeResults.value,
            colorBlindMode = _colorBlindMode.value,
            infoCalendarEnabled = _infoCalendarEnabled.value,
            ephemeralDatePopup = _ephemeralDatePopup.value,
            wellbeing = _wellbeing.value,
            personalWorker = _personalWorkerState.value,
        ),
    )
    return themeUiState to uiState
}

internal fun MainViewModel.initObservers() {
        registerPhysicalNetworkCallback()
        viewModelScope.launch(Dispatchers.IO) {
            BootfiVpnService.refreshOtherActiveVpn(getApplication<Application>())
            _installedPlugins.value = pluginRepo.listInstalled()
            _trustedPluginSigners.value = pluginRepo.listTrustedSigners()
            _hasVpnConsent.value = controller.prepareVpnIntent() == null
            val ret = _privacyConsents.value.historyRetention
            val now = System.currentTimeMillis()
            _qualityHistory.value = qualityHistoryStore.list(ret, now)
            _learnedNetworks.value = learnedNetworkEntries()
            commandExecutor.recoverPendingJournal()
            if (_profileLoadResult.value is ProfileLoadResult.FirstRun ||
                (_profileLoadResult.value is ProfileLoadResult.Ready && profileRepo.loadContainerOrNull() == null)
            ) {
                val initialized = profileRepo.initialize(secretStore)
                applyLoadedState(initialized)
            } else {
                val cur = _profile.value
                val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(cur)
                if (seeded != cur) {
                    applyProfileUpdate(seeded)
                }
            }
        }
        viewModelScope.launch(Dispatchers.IO) {
            restoreCachedUpdateState(getApplication<Application>())
            if (_onboardingDone.value && _privacyConsents.value.autoCheckUpdates) {
                checkForUpdates(quiet = true)
            }
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (_onboardingDone.value) {
                evaluateEphemeralDatePopup()
                refreshWellbeingIfEnabled()
                val consents = _privacyConsents.value
                if (consents.autoCheckUpdates) {
                    syncNetworkCalendarDate(quiet = true)
                }
                val mUrl = consents.telemetryManifestUrl
                if (consents.allowAnonymousTelemetry &&
                    (mUrl.isNotBlank() || BuildConfig.TELEMETRY_MANIFEST_URL.isNotBlank())
                ) {
                    _telemetryManifest.value = telemetryManifestResolver.refresh(mUrl)
                }
            }
            refreshTelemetryUiStats()
        }
        // Compute real live Mbps deltas + per-node RTT history without blocking UI thread.
        viewModelScope.launch(Dispatchers.Default) {
            BootfiVpnService.globalState
                .map { it.sessionId to (it.diagnostics.totalDownBytes to it.diagnostics.totalUpBytes) }
                .distinctUntilChanged()
                .collect { (sid, bytes) ->
                    val now = android.os.SystemClock.elapsedRealtime()
                    val (down, up) = bytes
                    if (sid == null) {
                        prevSampleSessionId = null
                        _liveDownMbps.value = 0f
                        _liveUpMbps.value = 0f
                        _downMbpsHistory.value = emptyList()
                        _upMbpsHistory.value = emptyList()
                    } else if (prevSampleSessionId == sid && prevSampleTimeMs > 0L && now > prevSampleTimeMs) {
                        val dtSec = ((now - prevSampleTimeMs) / 1000.0).coerceAtLeast(0.5)
                        val dMbps = (((down - prevSampleDownBytes).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)).toFloat()
                        val uMbps = (((up - prevSampleUpBytes).coerceAtLeast(0L) * 8.0) / (dtSec * 1_000_000.0)).toFloat()
                        _liveDownMbps.value = dMbps
                        _liveUpMbps.value = uMbps
                        _downMbpsHistory.value = (_downMbpsHistory.value + dMbps).takeLast(44)
                        _upMbpsHistory.value = (_upMbpsHistory.value + uMbps).takeLast(44)
                    }
                    prevSampleSessionId = sid
                    prevSampleDownBytes = down
                    prevSampleUpBytes = up
                    prevSampleTimeMs = now
                }
        }
        viewModelScope.launch(Dispatchers.Default) {
            BootfiVpnService.globalState
                .map { it.diagnostics.nodes }
                .distinctUntilChanged()
                .collect { nodeMap ->
                    if (nodeMap.isEmpty()) return@collect
                    val cur = _nodeRttHistory.value.toMutableMap()
                    var changed = false
                    for ((nid, snap) in nodeMap) {
                        val rtt = snap.lastRttMs ?: continue
                        val list = cur[nid].orEmpty()
                        if (list.lastOrNull() != rtt) {
                            cur[nid] = (list + rtt).takeLast(8)
                            changed = true
                        }
                    }
                    if (changed) _nodeRttHistory.value = cur
                }
        }
        viewModelScope.launch(Dispatchers.IO) {
            BootfiVpnService.globalState
                .map { it.profileSyncSeq }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    val refreshed = profileRepo.loadState(secretStore)
                    applyLoadedState(refreshed)
                    _learnedNetworksCount.value = profileRepo.listLearnedNetworkStrategies().size
                    _learnedNetworks.value = learnedNetworkEntries()
                }
        }
        viewModelScope.launch {
            BootfiVpnService.globalState
                .map { Triple(it.sessionId, it.runState, it.diagnostics.policyVersion to it.networkState.generation) }
                .distinctUntilChanged()
                .collect {
                    if (BootfiVpnService.globalState.value.sessionId != null) {
                        _localAutoTuneOverride.value = null
                        _localRuntimeOverlay.value = null
                        if (_availabilityDiagRunning.value != null) {
                            localProbeSeq.incrementAndGet()
                            runCatching { localDiagnostics.cancel() }
                            _availabilityDiagRunning.value = null
                            beforeLocalAutoTune = null
                        }
                    }
                    diagCoordinator.invalidateForContext(currentDiagContextFingerprint())
                }
        }
        viewModelScope.launch {
            BootfiVpnService.globalState
                .map { it.autoTune.lastReport }
                .distinctUntilChanged()
                .collect { rep ->
                    if (rep != null) {
                        _availabilityDiagReport.value = rep
                    }
                }
        }
        viewModelScope.launch(Dispatchers.IO) {
            BootfiVpnService.globalState
                .map { it.historySyncSeq }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    _qualityHistory.value = qualityHistoryStore.list(
                        _privacyConsents.value.historyRetention,
                        System.currentTimeMillis(),
                    )
                    _learnedNetworks.value = learnedNetworkEntries()
                }
        }
}
