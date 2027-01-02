package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Uri
import android.os.CancellationSignal
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import org.bootfi.android.BuildConfig
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.CfProxyRefreshDraft
import org.bootfi.android.data.DiagnosticExportCoordinator
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.InstalledAppsRepository
import org.bootfi.android.data.ParsedNodeImport
import org.bootfi.android.data.ProfileCommandExecutor
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.DiagnosticSession
import org.bootfi.android.service.ServiceController
import org.bootfi.android.data.BootfiReleaseHistory
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.ReleaseHistoryEntry
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.EphemeralDatePopup
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.ColorBlindMode
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class MainViewModel(application: Application) : AndroidViewModel(application) {
    internal val profileRepo = BootfiSharedStores.profileRepository(application)
    internal val uiPrefs = BootfiSharedStores.uiPreferencesStore(application)
    internal val knowledgeStore = BootfiSharedStores.knowledgeStore(application)
    internal val qualityHistoryStore = BootfiSharedStores.qualityHistoryStore(application)
    internal val telemetryManifestResolver = BootfiSharedStores.telemetryManifestResolver(application)
    internal val telemetryCollector = BootfiSharedStores.telemetryCollector(application)
    internal val secretStore = BootfiSharedStores.secretStore(application)
    internal val personalWorkerStore = BootfiSharedStores.personalWorkerStore(application)
    internal val pluginRepo = BootfiSharedStores.pluginRepository(application)
    internal val appsRepo = InstalledAppsRepository(application)
    internal val controller = ServiceController(application)
    internal val ownPackage = application.packageName
    internal val toastSeq = AtomicLong(1L)

    internal val commandExecutor = ProfileCommandExecutor(
        profileRepo = profileRepo,
        secretStore = secretStore,
        ownPackageName = ownPackage,
        validator = ::validateProfileWithCore,
    ).apply {
        attachLiveAppliedProfileProvider { BootfiVpnService.currentAppliedProfile() }
    }

    internal val diagCoordinator = DiagnosticExportCoordinator(viewModelScope, Dispatchers.IO)

    internal val initialLoad = profileRepo.loadState(secretStore)
    internal val initialReady = initialLoad as? ProfileLoadResult.Ready

    internal val _profileLoadResult = MutableStateFlow(initialLoad)
    internal val _recoveryDismissed = MutableStateFlow(false)
    internal val _presetUpgradeProposal = MutableStateFlow(initialReady?.upgradeProposal)
    internal val _profile = MutableStateFlow(
        initialReady?.activeProfile ?: ProfileSanitizer.stripOwnPackage(
            BootfiDefaultPresets.defaultServicesProfile(),
            ownPackage,
        ),
    )
    internal val _savedProfiles = MutableStateFlow(
        initialReady?.allProfiles?.map { it.profile }.orEmpty(),
    )
    internal val _missingSecretRefs = MutableStateFlow(initialReady?.missingSecretRefs.orEmpty())
    internal val _onboardingDone = MutableStateFlow(profileRepo.isOnboardingDone())
    internal val _startOnBoot = MutableStateFlow(profileRepo.isStartOnBootEnabled())
    internal val _privacyConsents = MutableStateFlow(profileRepo.getPrivacyConsents())
    internal val _autoCheckUpdates = MutableStateFlow(_privacyConsents.value.autoCheckUpdates)
    internal val _installedPlugins = MutableStateFlow<List<org.bootfi.android.model.InstalledPluginRecord>>(emptyList())
    internal val _trustedPluginSigners = MutableStateFlow<List<String>>(emptyList())
    internal val _pluginProbeResults = MutableStateFlow<Map<String, org.bootfi.android.model.PluginProbeResultDto>>(emptyMap())
    internal val _pendingProbeConsent = MutableStateFlow<Pair<AvailabilityDiagMode, () -> Unit>?>(null)
    internal val _pendingPlaintextAuthImport = MutableStateFlow<ParsedNodeImport?>(null)
    internal val _apps = MutableStateFlow<List<InstalledAppEntry>>(emptyList())
    internal val _appsLoading = MutableStateFlow(true)
    internal val _includeSystemApps = MutableStateFlow(false)
    internal val _probeResults = MutableStateFlow<Map<String, ProbeNodeResponseDto>>(emptyMap())
    internal val _probingNodes = MutableStateFlow<Set<String>>(emptySet())
    internal val _probeAllProgress = MutableStateFlow<ProbeAllProgress?>(null)
    internal val _showLockdownDialog = MutableStateFlow(false)
    internal val _pendingRollback = MutableStateFlow<PendingRollbackConfirmation?>(null)
    internal val _validationBanner = MutableStateFlow<String?>(null)
    internal val _infoBanner = MutableStateFlow<String?>(null)
    internal val _importPreview = MutableStateFlow<ProfileConfig?>(null)
    internal val _importValidation = MutableStateFlow<ValidationReportDto?>(null)
    internal val _importBusy = MutableStateFlow(false)
    internal val _selectedDiagLevel = MutableStateFlow(DiagnosticReportLevel.MINIMAL)
    internal val _availabilityDiagRunning = MutableStateFlow<AvailabilityDiagMode?>(null)
    internal val _availabilityDiagReport = MutableStateFlow<AvailabilityDiagReportDto?>(null)
    internal val _routePreview = MutableStateFlow<RoutePreviewState>(RoutePreviewState.Idle)
    internal val _updateChecking = MutableStateFlow(false)
    internal val _updateDownloading = MutableStateFlow(false)
    internal val _updateProgress = MutableStateFlow<UpdateDownloadProgress?>(null)
    internal val _updateInfo = MutableStateFlow<AppUpdateInfo?>(null)
    internal val _updateStatusMsg = MutableStateFlow<String?>(null)
    internal val _updateStatus = MutableStateFlow(UpdateStatus.NOT_CHECKED)
    internal val _showUpdateModal = MutableStateFlow(false)
    internal val _updateCachedApkReady = MutableStateFlow(false)
    internal val _updateWaitingInstallPermission = MutableStateFlow(false)
    internal val _updateCachedSha256 = MutableStateFlow<String?>(null)

    @Volatile
    internal var cachedVerifiedApkFile: File? = null

    @Volatile
    internal var pendingInstallAfterPermission: Boolean = false
    internal val _themeMode = MutableStateFlow(BootfiThemeMode.fromId(profileRepo.getThemeMode()))
    internal val _accentHex = MutableStateFlow(BootfiContrastSolver.normalizeHex(profileRepo.getAccentHex()))
    internal val _colorBlindMode = MutableStateFlow(uiPrefs.getColorBlindMode())
    internal val _infoCalendarEnabled = MutableStateFlow(uiPrefs.isInfoCalendarEnabled())
    internal val _ephemeralDatePopup = MutableStateFlow<EphemeralDatePopup?>(null)
    internal val _wellbeing = MutableStateFlow(WellbeingUiState())
    internal val _personalWorkerState = MutableStateFlow(
        personalWorkerStore.load().let { cfg ->
            PersonalWorkerUiState(
                config = cfg,
                hasStoredToken = !secretStore.getSecret(cfg.tokenSecretRef).isNullOrBlank(),
            )
        },
    )
    internal val _appLanguage = MutableStateFlow(profileRepo.getAppLanguage())
    internal val _strategyControlMode = MutableStateFlow(profileRepo.getStrategyControlMode())
    internal val _learnedNetworksCount = MutableStateFlow(
        maxOf(
            profileRepo.listLearnedNetworkStrategies().size,
            knowledgeStore.count(_privacyConsents.value.rememberNetworkStrategies, System.currentTimeMillis()),
        ),
    )
    internal val _qualityHistory = MutableStateFlow<List<QualityHistoryEntry>>(emptyList())
    internal val _learnedNetworks = MutableStateFlow<List<NetworkKnowledgeEntryV2>>(emptyList())
    internal val _hasVpnConsent = MutableStateFlow(false)
    internal val _liveDownMbps = MutableStateFlow(0f)
    internal val _liveUpMbps = MutableStateFlow(0f)
    internal val _downMbpsHistory = MutableStateFlow<List<Float>>(emptyList())
    internal val _upMbpsHistory = MutableStateFlow<List<Float>>(emptyList())
    internal val _nodeRttHistory = MutableStateFlow<Map<String, List<Int>>>(emptyMap())
    internal val _requestedNodeEditorId = MutableStateFlow<String?>(null)
    internal var prevSampleSessionId: Long? = null
    internal var prevSampleDownBytes: Long = 0L
    internal var prevSampleUpBytes: Long = 0L
    internal var prevSampleTimeMs: Long = 0L
    internal val _localRuntimeOverlay = MutableStateFlow<AutoTuneRuntimeOverlay?>(null)
    internal val _cfProxyRefreshing = MutableStateFlow(false)
    internal val _cfProxyDraft = MutableStateFlow<CfProxyRefreshDraft?>(null)
    internal val _localAutoTuneOverride = MutableStateFlow<AutoTuneSnapshot?>(null)
    internal val _livePhysicalNetwork = MutableStateFlow(detectPhysicalNetworkNow())
    internal val _calibration = MutableStateFlow(CalibrationUiState())
    internal val _domainPreview = MutableStateFlow<RoutePreviewState>(RoutePreviewState.Idle)
    internal val _toasts = MutableStateFlow<List<BootfiToast>>(emptyList())
    internal val _dev = MutableStateFlow(
        DevUiSettings(devModeEnabled = profileRepo.isDevModeEnabled(BuildConfig.DEBUG)),
    )
    internal val _calendar = MutableStateFlow(
        SeasonalCalendarResolver.resolve(
            source = DateTimeSource.DEVICE_CLOCK,
            isRussian = isRussianUi(),
        ),
    )
    internal val _calendarSyncing = MutableStateFlow(false)
    internal val _easterEggsFound = MutableStateFlow<Set<String>>(emptySet())
    internal val _logoTapCount = MutableStateFlow(0)
    internal val _versionTapCount = MutableStateFlow(0)
    internal val _telemetryManifest = MutableStateFlow(
        telemetryManifestResolver.currentState(_privacyConsents.value.telemetryManifestUrl),
    )
    internal val _telemetryBufferedCount = MutableStateFlow(0)
    internal val _telemetrySentBatches = MutableStateFlow(0)
    internal val _telemetryTotalSent = MutableStateFlow(0)
    internal val _telemetrySending = MutableStateFlow(false)
    internal val _telemetryBatchPreview = MutableStateFlow("")
    internal val _recentReleases = MutableStateFlow<List<ReleaseHistoryEntry>>(
        BootfiReleaseHistory.BUNDLED_RELEASES,
    )

    internal var timedSkelJob: Job? = null
    internal var importJob: Job? = null
    internal val localProbeSeq = AtomicLong()
    internal val localDiagnostics = DiagnosticSession()
    internal var beforeLocalAutoTune: AutoTuneSnapshot? = null
    internal val calibrationSeq = AtomicLong()
    internal val calibrationDiagnostics = DiagnosticSession()
    internal var calibrationJob: Job? = null
    internal var networkCallback: ConnectivityManager.NetworkCallback? = null
    internal var importCancelSignal: CancellationSignal? = null
    internal var updateCheckJob: Job? = null
    internal var updateDownloadJob: Job? = null
    internal var autoDeployJob: Job? = null
    internal val autoDeployCancelled = AtomicBoolean(false)
    internal val updateCheckCancelled = AtomicBoolean(false)
    internal val updateDownloadCancelled = AtomicBoolean(false)
    internal var testProfileValidatorOverride: ((ProfileConfig) -> ValidationReportDto)? = null

    private val _stateFlows = buildUiStateFlows()
    val themeUiState: StateFlow<ThemeUiSlice> = _stateFlows.first
    val uiState: StateFlow<MainUiState> = _stateFlows.second

    init {
        initObservers()
    }

    override fun onCleared() {
        super.onCleared()
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getApplication<Application>()
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        runCatching { cm?.unregisterNetworkCallback(cb) }
    }


    fun setAppLanguage(lang: AppLanguage) = setAppLanguageImpl(lang)
    fun setThemeMode(mode: BootfiThemeMode) = setThemeModeImpl(mode)
    fun setAccentHex(hex: String) = setAccentHexImpl(hex)
    fun setColorBlindMode(mode: ColorBlindMode) = setColorBlindModeImpl(mode)
    fun setInfoCalendarEnabled(enabled: Boolean) = setInfoCalendarEnabledImpl(enabled)
    fun dismissEphemeralDatePopup(popup: EphemeralDatePopup) = dismissEphemeralDatePopupImpl(popup)
    fun evaluateEphemeralDatePopup() = evaluateEphemeralDatePopupImpl()
    fun setDeviceActivityTracking(enabled: Boolean) = setDeviceActivityTrackingImpl(enabled)
    fun setBrowserAccessibilityTracking(enabled: Boolean) = setBrowserAccessibilityTrackingImpl(enabled)
    fun openWellbeingPermissionSheet() = openWellbeingPermissionSheetImpl()
    fun dismissWellbeingPermissionSheet() = dismissWellbeingPermissionSheetImpl()
    fun refreshWellbeingIfEnabled() = refreshWellbeingIfEnabledImpl()
    fun refreshWellbeingData(collectUsage: Boolean = true) = refreshWellbeingDataImpl(collectUsage)
    fun setWellbeingPeriod(period: org.bootfi.android.model.WellbeingPeriod) = setWellbeingPeriodImpl(period)
    fun setWellbeingCustomRange(startDay: String, endDay: String) = setWellbeingCustomRangeImpl(startDay, endDay)
    fun setWellbeingTab(tab: org.bootfi.android.model.WellbeingTab) = setWellbeingTabImpl(tab)
    fun setWellbeingCategoryFilter(category: org.bootfi.android.model.AppCategory?) = setWellbeingCategoryFilterImpl(category)
    fun setWellbeingSearchQuery(query: String) = setWellbeingSearchQueryImpl(query)
    fun setWellbeingSortOrder(order: org.bootfi.android.model.WellbeingSortOrder) = setWellbeingSortOrderImpl(order)
    fun updateWellbeingSettings(transform: (org.bootfi.android.model.WellbeingSettings) -> org.bootfi.android.model.WellbeingSettings) = updateWellbeingSettingsImpl(transform)
    fun clearWellbeingData() = clearWellbeingDataImpl()
    fun shareWellbeingExport(asCsv: Boolean) = shareWellbeingExportImpl(asCsv)
    fun pushToast(title: String, detail: String? = null, tone: ToastTone = ToastTone.NEUTRAL, actionLabel: String? = null, onAction: (() -> Unit)? = null, durationMs: Long = if (actionLabel != null) 5000L else 3400L) = pushToastImpl(title, detail, tone, actionLabel, onAction, durationMs)
    fun dismissToast(id: Long) = dismissToastImpl(id)
    fun ensureAppsLoaded() = ensureAppsLoadedImpl()
    fun setIncludeSystemApps(include: Boolean) = setIncludeSystemAppsImpl(include)
    fun completeOnboarding() = completeOnboardingImpl()
    fun completeOnboardingDraft(draftProfile: ProfileConfig, draftConsents: PrivacyConsentState, startVpn: Boolean, onRequestPermission: (Intent) -> Unit,) = completeOnboardingDraftImpl(draftProfile, draftConsents, startVpn, onRequestPermission)
    fun skipOnboarding() = skipOnboardingImpl()
    fun reopenOnboarding() = reopenOnboardingImpl()
    fun onVersionTapped() : Boolean = onVersionTappedImpl()
    fun setDevModeEnabled(enabled: Boolean) = setDevModeEnabledImpl(enabled)
    fun updateDevSettings(transform: (DevUiSettings) -> DevUiSettings) = updateDevSettingsImpl(transform)
    fun triggerTimedSkeleton(durationMs: Long = 3000L) = triggerTimedSkeletonImpl(durationMs)
    fun hasVpnConsent() : Boolean = hasVpnConsentImpl()
    fun refreshVpnConsent() = refreshVpnConsentImpl()
    fun requestStartOrToggleVpn(onRequestPermission: (Intent) -> Unit) = requestStartOrToggleVpnImpl(onRequestPermission)
    fun toggleVpn(onRequestPermission: (Intent) -> Unit) = toggleVpnImpl(onRequestPermission)
    fun onVpnConsentGranted() = onVpnConsentGrantedImpl()
    fun requestLockdownStopDialog() = requestLockdownStopDialogImpl()
    fun confirmLockdownStop() = confirmLockdownStopImpl()
    fun dismissLockdownDialog() = dismissLockdownDialogImpl()
    fun clearBanner() = clearBannerImpl()
    fun clearInfoBanner() = clearInfoBannerImpl()
    fun postInfoBanner(message: String) = postInfoBannerImpl(message)
    fun refreshNetworkCheck() = refreshNetworkCheckImpl()
    fun openRecoveryScreen() = openRecoveryScreenImpl()
    fun retryProfileLoad() = retryProfileLoadImpl()
    fun restoreRecoveryCandidate(candidate: ProfileConfig) = restoreRecoveryCandidateImpl(candidate)
    fun createFreshProfileAfterRecovery() = createFreshProfileAfterRecoveryImpl()
    fun leaveVpnOffFromRecovery() = leaveVpnOffFromRecoveryImpl()
    fun acceptPresetUpgradeProposal() = acceptPresetUpgradeProposalImpl()
    fun keepMinePresetProposal() = keepMinePresetProposalImpl()
    fun setScope(scope: ScopeConfig) = setScopeImpl(scope)
    fun toggleScopePackage(packageName: String, checked: Boolean) = toggleScopePackageImpl(packageName, checked)
    fun setAppRule(packageName: String, rule: AppRule?) = setAppRuleImpl(packageName, rule)
    fun setPowerSettings(settings: org.bootfi.android.model.PowerSettings) = setPowerSettingsImpl(settings)
    fun setAppPowerPolicy(packageName: String, policy: org.bootfi.android.model.AppPowerPolicy) = setAppPowerPolicyImpl(packageName, policy)
    fun pauseVpnForBank(durationMs: Long = org.bootfi.android.service.BootfiVpnService.DEFAULT_QUICK_PAUSE_MS) {
        controller.pauseVpn(durationMs = durationMs, reason = "user_quick_pause")
    }
    fun resumeVpnFromPause() {
        controller.resumeVpn(reason = "user_resume")
    }
    fun setKillSwitch(mode: KillSwitchMode) = setKillSwitchImpl(mode)
    fun setDns(dns: DnsConfig) = setDnsImpl(dns)
    fun setLanPolicy(policy: LanPolicy) = setLanPolicyImpl(policy)
    fun setAllowIpv6(allow: Boolean) = setAllowIpv6Impl(allow)
    fun setAutoRouting(auto: Boolean) = setAutoRoutingImpl(auto)
    fun setMtu(tunMtu: Int, wgMtu: Int) = setMtuImpl(tunMtu, wgMtu)
    fun grantTemporaryCaptiveBypass(durationMinutes: Int = 5) = grantTemporaryCaptiveBypassImpl(durationMinutes)
    fun restoreCaptiveBlockPolicy() = restoreCaptiveBlockPolicyImpl()
    fun refreshOtherActiveVpn() = refreshOtherActiveVpnImpl()
    fun openNodeEditor(nodeId: String?) = openNodeEditorImpl(nodeId)
    fun clearRequestedNodeEditor() = clearRequestedNodeEditorImpl()
    suspend fun loadNodeSecretStates(refs: List<String>) : Map<String, SecretReadResult> = loadNodeSecretStatesImpl(refs)
    fun duplicateNode(nodeId: String) = duplicateNodeImpl(nodeId)
    fun buildSafeNodeSummary(nodeId: String) : String? = buildSafeNodeSummaryImpl(nodeId)
    fun addOrUpdateNode(node: NodeConfig, secretsMap: Map<String, String> = emptyMap()) = addOrUpdateNodeImpl(node, secretsMap)
    fun getSecretValue(ref: String?) : String = getSecretValueImpl(ref)
    fun getSecretReadResult(ref: String?) : SecretReadResult = getSecretReadResultImpl(ref)
    fun moveNodePriority(nodeId: String, delta: Int) = moveNodePriorityImpl(nodeId, delta)
    fun toggleNodeEnabled(nodeId: String) = toggleNodeEnabledImpl(nodeId)
    fun deleteNode(nodeId: String) = deleteNodeImpl(nodeId)
    fun importNodeFromText(rawText: String) : Boolean = importNodeFromTextImpl(rawText)
    fun confirmPendingPlaintextAuthImport() = confirmPendingPlaintextAuthImportImpl()
    fun dismissPendingPlaintextAuthImport() = dismissPendingPlaintextAuthImportImpl()
    fun importNodeFromUri(uri: Uri, onComplete: (Boolean, String?) -> Unit) = importNodeFromUriImpl(uri, onComplete)
    fun saveWssRelayNode(existingId: String?, name: String, url: String, authToken: String?, clearToken: Boolean = false, sniOverride: String? = null, desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO, allowIpv6: Boolean = false, backupUrls: List<String>? = null, priority: Int? = null,) = saveWssRelayNodeImpl(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, priority)
    fun probeNode(node: NodeConfig) = probeNodeImpl(node)
    fun probeAllNodes() = probeAllNodesImpl()
    fun clearProbeResults() = clearProbeResultsImpl()
    fun reloadPolicyNow() = reloadPolicyNowImpl()
    fun clearRoutePreview() = clearRoutePreviewImpl()
    fun previewRoute(packageName: String?, proto: String, destination: PreviewDestinationKindDto, useActiveSession: Boolean,) = previewRouteImpl(packageName, proto, destination, useActiveSession)
    fun validateActiveProfileNow() = validateActiveProfileNowImpl()
    fun setAllowSignedWasmTransports(enabled: Boolean) = setAllowSignedWasmTransportsImpl(enabled)
    fun setAllowRustPlugins(enabled: Boolean) = setAllowRustPluginsImpl(enabled)
    fun setAllowUnsignedLocalPlugins(enabled: Boolean) = setAllowUnsignedLocalPluginsImpl(enabled)
    fun importPluginBundleFromUri(uri: Uri) = importPluginBundleFromUriImpl(uri)
    fun setPluginEnabled(pluginId: String, enabled: Boolean) = setPluginEnabledImpl(pluginId, enabled)
    fun removePlugin(pluginId: String) = removePluginImpl(pluginId)
    fun addTrustedPluginSigner(pubkeyHex: String) : Boolean = addTrustedPluginSignerImpl(pubkeyHex)
    fun removeTrustedPluginSigner(pubkeyHex: String) = removeTrustedPluginSignerImpl(pubkeyHex)
    fun savePluginAttachment(attachment: org.bootfi.android.model.PluginAttachmentConfig, newSecretValues: Map<String, String>, clearSecretSlots: Set<String> = emptySet(),) = savePluginAttachmentImpl(attachment, newSecretValues, clearSecretSlots)
    fun createNodeFromPlugin(plugin: org.bootfi.android.model.InstalledPluginRecord) = createNodeFromPluginImpl(plugin)
    fun probePlugin(pluginId: String) = probePluginImpl(pluginId)
    fun setStartOnBoot(enabled: Boolean) = setStartOnBootImpl(enabled)
    fun setAutoCheckUpdates(enabled: Boolean) = setAutoCheckUpdatesImpl(enabled)
    fun setBackgroundAutoTuneProbesConsent(enabled: Boolean) = setBackgroundAutoTuneProbesConsentImpl(enabled)
    fun enableCfProxyAndRetune() = enableCfProxyAndRetuneImpl()
    fun setAllowExternalCfProxyRelay(enabled: Boolean) = setAllowExternalCfProxyRelayImpl(enabled)
    fun setAllowExternalProxyScrapers(enabled: Boolean) = setAllowExternalProxyScrapersImpl(enabled)
    fun setAllowDnsTunneling(enabled: Boolean) = setAllowDnsTunnelingImpl(enabled)
    fun setAllowUnifiedPushBootstrap(enabled: Boolean) = setAllowUnifiedPushBootstrapImpl(enabled)
    fun setAllowExternalUrnetworkSdk(enabled: Boolean) = setAllowExternalUrnetworkSdkImpl(enabled)
    fun setAllowAnonymousTelemetry(enabled: Boolean) = setAllowAnonymousTelemetryImpl(enabled)
    fun setTelemetryEndpointUrl(raw: String) = setTelemetryEndpointUrlImpl(raw)
    fun setTelemetryManifestUrl(raw: String) = setTelemetryManifestUrlImpl(raw)
    fun refreshTelemetryManifest() = refreshTelemetryManifestImpl()
    fun recordDpiLabTelemetrySample(censor: String, mode: String, splitPos: Int, fakeTtl: Int, entropy: Double, auc: Double, passChance: Int,) = recordDpiLabTelemetrySampleImpl(censor, mode, splitPos, fakeTtl, entropy, auc, passChance)
    fun flushTelemetryNow() = flushTelemetryNowImpl()
    fun clearTelemetryQueue() = clearTelemetryQueueImpl()
    fun setMotionDensity(density: MotionDensity) = setMotionDensityImpl(density)
    fun learnedNetworkEntries() : List<NetworkKnowledgeEntryV2> = learnedNetworkEntriesImpl()
    fun forgetLearnedNetwork(networkKey: String) = forgetLearnedNetworkImpl(networkKey)
    fun syncNetworkCalendarDate(quiet: Boolean = false) = syncNetworkCalendarDateImpl(quiet)
    fun onLogoEasterEggTapped() = onLogoEasterEggTappedImpl()
    fun unlockEasterEgg(id: String, message: String) = unlockEasterEggImpl(id, message)
    fun refreshRecentReleases() = refreshRecentReleasesImpl()
    fun setRememberNetworkStrategies(enabled: Boolean) = setRememberNetworkStrategiesImpl(enabled)
    fun setHistoryRetentionPolicy(policy: HistoryRetentionPolicy) = setHistoryRetentionPolicyImpl(policy)
    fun clearQualityHistory() = clearQualityHistoryImpl()
    fun revokeAllOptionalBackgroundConsents() = revokeAllOptionalBackgroundConsentsImpl()
    fun confirmPendingProbeOnce() = confirmPendingProbeOnceImpl()
    fun dismissPendingProbeConsent() = dismissPendingProbeConsentImpl()
    fun updateLocalCompatConfig(enabled: Boolean, updated: NodeKind.LocalCompat,) = updateLocalCompatConfigImpl(enabled, updated)
    fun updateTelegramWsRelayUrl(rawUrl: String) = updateTelegramWsRelayUrlImpl(rawUrl)
    fun updateTelegramCfProxyConfig(enabled: Boolean, ws80: Boolean, rawDomains: String) = updateTelegramCfProxyConfigImpl(enabled, ws80, rawDomains)
    fun refreshTelegramCfProxyDomains() = refreshTelegramCfProxyDomainsImpl()
    fun applyCfProxyDraft(preserveCustomDomains: Boolean = true) = applyCfProxyDraftImpl(preserveCustomDomains)
    fun dismissCfProxyDraft() = dismissCfProxyDraftImpl()
    fun applyBuiltinPreset(presetId: String) = applyBuiltinPresetImpl(presetId)
    fun saveCurrentAsNamedProfile(name: String) = saveCurrentAsNamedProfileImpl(name)
    fun switchNamedProfile(profileId: String) = switchNamedProfileImpl(profileId)
    fun deleteNamedProfile(profileId: String) = deleteNamedProfileImpl(profileId)
    fun previewImportJson(rawJson: String) = previewImportJsonImpl(rawJson)
    fun previewImportFromUri(uri: Uri, onTextLoaded: (String) -> Unit) = previewImportFromUriImpl(uri, onTextLoaded)
    fun cancelActiveImport() = cancelActiveImportImpl()
    fun applyImportedPreview(mode: ImportApplyMode = ImportApplyMode.CREATE_NEW) = applyImportedPreviewImpl(mode)
    fun dismissImportPreview() = dismissImportPreviewImpl()
    fun exportProfileToUri(uri: Uri) = exportProfileToUriImpl(uri)
    fun rollbackLastKnownGood(confirmRelaxation: Boolean = false) : RollbackAttemptResult = rollbackLastKnownGoodImpl(confirmRelaxation)
    fun confirmPendingRollback() : Boolean = confirmPendingRollbackImpl()
    fun dismissPendingRollback() = dismissPendingRollbackImpl()
    fun exportProfileJson() : String = exportProfileJsonImpl()
    fun selectDiagnosticLevel(level: DiagnosticReportLevel) = selectDiagnosticLevelImpl(level)
    fun refreshDiagnosticsPreview(level: DiagnosticReportLevel = _selectedDiagLevel.value) = refreshDiagnosticsPreviewImpl(level)
    fun cancelDiagnosticReport() = cancelDiagnosticReportImpl()
    fun saveDiagnosticArtifactToUri(uri: Uri, expectedArtifactId: String) = saveDiagnosticArtifactToUriImpl(uri, expectedArtifactId)
    fun runAvailabilityDiagnostics(mode: AvailabilityDiagMode, consentConfirmed: Boolean = false, role: String? = null, pack: String? = null,) = runAvailabilityDiagnosticsImpl(mode, consentConfirmed, role, pack)
    fun applyRecommendedDesync(mode: TcpDesyncMode, categoryModes: Map<String, TcpDesyncMode> = emptyMap(),) = applyRecommendedDesyncImpl(mode, categoryModes)
    fun clearSniStrategyMap() = clearSniStrategyMapImpl()
    fun resetAutoTunePenalties() = resetAutoTunePenaltiesImpl()
    fun revertAutoTuneOverride() = revertAutoTuneOverrideImpl()
    fun promoteAutoTuneOverrideToProfile() = promoteAutoTuneOverrideToProfileImpl()
    fun setStrategyControlMode(mode: StrategyControlMode) = setStrategyControlModeImpl(mode)
    fun cancelAutoTuneNow() = cancelAutoTuneNowImpl()
    fun triggerAutoTuneNow(consentConfirmed: Boolean = false, role: String? = null, pack: String? = null) = triggerAutoTuneNowImpl(consentConfirmed, role, pack)
    fun clearLearnedNetworkStrategies() = clearLearnedNetworkStrategiesImpl()
    fun toggleOnboardingQuad9Doh(enabled: Boolean) = toggleOnboardingQuad9DohImpl(enabled)
    fun setMandatoryTunnelDefault(enabled: Boolean) = setMandatoryTunnelDefaultImpl(enabled)
    fun openUpdateModal() = openUpdateModalImpl()
    fun dismissUpdateModal() = dismissUpdateModalImpl()
    fun onAppResumedForPendingUpdate() = onAppResumedForPendingUpdateImpl()
    fun cancelUpdateOperation() = cancelUpdateOperationImpl()
    fun checkForUpdates(quiet: Boolean = false) = checkForUpdatesImpl(quiet)
    fun downloadAndInstallUpdate() = downloadAndInstallUpdateImpl()
    fun savePersonalWorker(
        baseUrl: String,
        token: String?,
        clearToken: Boolean = false,
        proxyIpFallback: String? = null,
        sniOverride: String? = null,
        desyncMode: TcpDesyncMode? = null,
        allowIpv6: Boolean? = null,
        useHttp2: Boolean? = null,
        backupBaseUrls: List<String>? = null,
        roles: org.bootfi.android.model.PersonalWorkerRoles? = null,
        enabled: Boolean? = null,
    ): Boolean = savePersonalWorkerImpl(
        baseUrl, token, clearToken, proxyIpFallback, sniOverride, desyncMode,
        allowIpv6, useHttp2, backupBaseUrls, roles, enabled,
    )
    fun updatePersonalWorkerRoles(transform: (org.bootfi.android.model.PersonalWorkerRoles) -> org.bootfi.android.model.PersonalWorkerRoles) = updatePersonalWorkerRolesImpl(transform)
    fun togglePersonalWorkerEnabled(enabled: Boolean) = togglePersonalWorkerEnabledImpl(enabled)
    fun deletePersonalWorker() = deletePersonalWorkerImpl()
    fun probePersonalWorkerCapabilities(baseUrlOverride: String? = null, tokenOverride: String? = null) = probePersonalWorkerCapabilitiesImpl(baseUrlOverride, tokenOverride)
    fun runPersonalWorkerDiagBeacon() = runPersonalWorkerDiagBeaconImpl()
    fun fetchPersonalWorkerAsnPriors() = fetchPersonalWorkerAsnPriorsImpl()
    fun applyAsnPriorStrategy(prior: org.bootfi.android.model.AsnStrategyPriorDto) = applyAsnPriorStrategyImpl(prior)
    fun refreshPersonalWorkerTurn(peerAddr: String? = null) = refreshPersonalWorkerTurnImpl(peerAddr)
    fun pushEncryptedProfileToWorker(passphrase: String) = pushEncryptedProfileToWorkerImpl(passphrase)
    fun pullEncryptedProfileFromWorker(passphrase: String, onLoaded: (() -> Unit)? = null) = pullEncryptedProfileFromWorkerImpl(passphrase, onLoaded)
    fun startCloudflareAutoDeploy(
        cfApiToken: String,
        scriptName: String,
        proxyIpFallback: String? = null,
        createKvForSync: Boolean = true,
        roles: org.bootfi.android.model.PersonalWorkerRoles? = null,
        selectedAccountId: String? = null,
        desiredSubdomain: String? = null,
        isUpdateMode: Boolean = false,
    ) = startCloudflareAutoDeployImpl(
        cfApiToken, scriptName, proxyIpFallback, createKvForSync,
        roles, selectedAccountId, desiredSubdomain, isUpdateMode,
    )
    fun cancelCloudflareAutoDeploy() = cancelCloudflareAutoDeployImpl()
    fun resetCloudflareAutoDeployState(isUpdateMode: Boolean = false) = resetCloudflareAutoDeployStateImpl(isUpdateMode)
    fun setRulePrecedence(mode: RulePrecedenceMode) = setRulePrecedenceImpl(mode)
    fun toggleDomainProfile(profileId: String) = toggleDomainProfileImpl(profileId)
    fun moveDomainProfile(profileId: String, delta: Int) = moveDomainProfileImpl(profileId, delta)
    fun upsertDomainProfile(domainProfile: DomainProfileConfig) = upsertDomainProfileImpl(domainProfile)
    fun deleteDomainProfile(profileId: String) = deleteDomainProfileImpl(profileId)
    fun toggleDomainRule(profileId: String, ruleId: String) = toggleDomainRuleImpl(profileId, ruleId)
    fun moveDomainRule(profileId: String, ruleId: String, delta: Int) = moveDomainRuleImpl(profileId, ruleId, delta)
    fun upsertDomainRule(profileId: String, rule: DomainServiceRule) = upsertDomainRuleImpl(profileId, rule)
    fun deleteDomainRule(profileId: String, ruleId: String) = deleteDomainRuleImpl(profileId, ruleId)
    fun setAppDnsOverride(packageName: String, dnsOverride: DnsConfig?) = setAppDnsOverrideImpl(packageName, dnsOverride)
    fun previewDomainRoute(domain: String, packageName: String? = null) = previewDomainRouteImpl(domain, packageName)
    fun cancelNetworkCalibration() = cancelNetworkCalibrationImpl()
    fun runNetworkCalibration(mode: AvailabilityDiagMode = AvailabilityDiagMode.FULL, overrideProfile: ProfileConfig? = null, overrideConsents: PrivacyConsentState? = null, onFinished: ((Boolean) -> Unit)? = null,) = runNetworkCalibrationImpl(mode, overrideProfile, overrideConsents, onFinished)
    fun completeOnboardingWithProfiles(enabledProfileIds: Set<String>, startVpn: Boolean = false, onRequestPermission: (Intent) -> Unit = {},) = completeOnboardingWithProfilesImpl(enabledProfileIds, startVpn, onRequestPermission)
}
