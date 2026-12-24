package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.CancellationSignal
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.BoundedDocumentIo
import org.bootfi.android.data.CfProxyDomainUpdater
import org.bootfi.android.data.CfProxyRefreshDraft
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DiagnosticExportCoordinator
import org.bootfi.android.data.DiagnosticReportBuilder
import org.bootfi.android.data.DocumentReadResult
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.InstalledAppsRepository
import org.bootfi.android.data.InstallLaunchResult
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.NativeRoutePreviewBridge
import org.bootfi.android.data.ParsedNodeImport
import org.bootfi.android.data.PolicyStrictnessGuard
import org.bootfi.android.data.PresetMigrationEngine
import org.bootfi.android.data.ProfileCommandExecutor
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.QualityHistoryStore
import org.bootfi.android.data.RoutePreviewEvaluator
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.SecretSlot
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.SemVer
import org.bootfi.android.data.UpdateCheckResult
import org.bootfi.android.data.UpdateDownloadResult
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.EffectiveFieldDiff
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PresetUpgradeProposal
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileDifferenceItem
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.service.DiagnosticSession
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.NetworkMonitor
import org.bootfi.android.service.NetworkPartialCooldownRegistry
import org.bootfi.android.service.ServiceController
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.data.BootfiReleaseHistory
import org.bootfi.android.data.CalendarContext
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.HttpDateHeaderProvider
import org.bootfi.android.data.ReleaseHistoryEntry
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.TelemetryManifestState
import org.bootfi.android.data.TelemetryManifestStatus
import org.bootfi.android.data.TelemetryManifestUrlValidator
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

internal val SecretEasterEggDomains: Map<String, String> = mapOf(
    "arpanet.1969" to "ARPANET 1969: UCLA -> SRI 'LO'",
    "santa.northpole" to "Santa North Pole Express · Direct",
    "0x100" to "0x100 Programmer Day · 256 bytes OK",
    "newyear.bootfi" to "Happy New Year from BootFI!",
    "boo.halloween" to "Boo! Bats fly over TSPU",
    "pumpkin.bootfi" to "Pumpkin TLS record split OK",
    "matrix.bootfi" to "Follow the white packet…",
)

data class DevUiSettings(
    val devModeEnabled: Boolean = BuildConfig.DEBUG,
    val forceSkeleton: Boolean = false,
    val timedSkeleton: Boolean = false,
    val forceTopLoader: Boolean = false,
    val artificialDelayMs: Long = 0L,
    val slowMotion: Boolean = false,
    val reducedMotion: Boolean = false,
    val debugTouchTargets: Boolean = false,
    val pinAndroidShade: Boolean = false,
    val simulateOffline: Boolean = false,
    val motionDensity: MotionDensity = MotionDensity.MAX,
)

data class ProbeAllProgress(
    val done: Int,
    val total: Int,
    val currentNodeName: String,
)

enum class RollbackAttemptResult {
    APPLIED,
    NEEDS_CONFIRMATION,
    UNAVAILABLE,
}

data class PendingRollbackConfirmation(
    val profileId: String,
    val confirmedRevision: Long,
    val relaxations: List<ProfileDifferenceItem>,
)

enum class PhysicalNetworkKind {
    NONE,
    WIFI,
    CELLULAR,
    OTHER,
}

data class LivePhysicalNetwork(
    val kind: PhysicalNetworkKind = PhysicalNetworkKind.NONE,
    val transport: String = "none",
    val networkKey: String? = null,
    val dnsServers: List<String> = emptyList(),
)

data class CalibrationUiState(
    val inProgress: Boolean = false,
    val progressPct: Int = 0,
    val stage: String = "",
    val services: List<AutoTuneServiceBadge> = emptyList(),
    val lastReport: AvailabilityDiagReportDto? = null,
    val calibratedWifiAtMs: Long? = null,
    val calibratedCellularAtMs: Long? = null,
    val wifiSummary: String? = null,
    val cellularSummary: String? = null,
    val wifiHealthy: Boolean = false,
    val cellularHealthy: Boolean = false,
    val partialPendingLabels: List<String> = emptyList(),
    val activeNetworkKind: PhysicalNetworkKind = PhysicalNetworkKind.NONE,
    val errorMessage: String? = null,
)

object UpdateNotificationPolicy {
    fun shouldAutoShowModal(
        info: AppUpdateInfo?,
        lastPromptedTag: String?,
        onboardingDone: Boolean,
        needsRecovery: Boolean,
    ): Boolean = onboardingDone &&
        !needsRecovery &&
        info != null &&
        info.isUpdateAvailable &&
        lastPromptedTag != info.latestTag

    fun shouldShowTopBarIndicator(
        info: AppUpdateInfo?,
        onboardingDone: Boolean,
        needsRecovery: Boolean,
    ): Boolean = onboardingDone &&
        !needsRecovery &&
        info != null &&
        info.isUpdateAvailable
}

data class UpdateDownloadProgress(
    val stage: String,
    val fraction: Float,
    val downloadedBytes: Long,
    val totalBytes: Long,
)

data class ThemeUiSlice(
    val themeMode: BootfiThemeMode = BootfiThemeMode.SYSTEM,
    val accentHex: String = DEFAULT_ACCENT_HEX,
    val seasonalAccentHex: String? = null,
    val motionDensity: org.bootfi.android.ui.components.MotionDensity = org.bootfi.android.ui.components.MotionDensity.MAX,
    val reducedMotion: Boolean = false,
    val slowMotion: Boolean = false,
)

data class MainUiState(
    val onboardingDone: Boolean = false,
    val profileLoadResult: ProfileLoadResult = ProfileLoadResult.FirstRun,
    val recoveryDismissedToSafeMode: Boolean = false,
    val presetUpgradeProposal: PresetUpgradeProposal? = null,
    val profile: ProfileConfig = ProfileConfig(),
    val savedProfiles: List<ProfileConfig> = emptyList(),
    val missingSecretRefs: Set<String> = emptySet(),
    val service: ServiceSnapshot = ServiceSnapshot(),
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val appsLoading: Boolean = true,
    val includeSystemApps: Boolean = false,
    val probeResults: Map<String, ProbeNodeResponseDto> = emptyMap(),
    val probingNodes: Set<String> = emptySet(),
    val probeAllProgress: ProbeAllProgress? = null,
    val startOnBoot: Boolean = false,
    val autoCheckUpdates: Boolean = true,
    val privacyConsents: PrivacyConsentState = PrivacyConsentState(),
    val pendingProbeConsentMode: AvailabilityDiagMode? = null,
    val pendingPlaintextAuthImport: ParsedNodeImport? = null,
    val showLockdownStopDialog: Boolean = false,
    val pendingRollback: PendingRollbackConfirmation? = null,
    val validationBanner: String? = null,
    val infoBanner: String? = null,
    val importPreview: ProfileConfig? = null,
    val importPreviewValidation: ValidationReportDto? = null,
    val importBusy: Boolean = false,
    val selectedDiagLevel: DiagnosticReportLevel = DiagnosticReportLevel.MINIMAL,
    val diagnosticExport: DiagnosticExportState = DiagnosticExportState.Idle,
    val availabilityDiagRunning: AvailabilityDiagMode? = null,
    val availabilityDiagReport: AvailabilityDiagReportDto? = null,
    val routePreview: RoutePreviewState = RoutePreviewState.Idle,
    val domainPreviewState: RoutePreviewState = RoutePreviewState.Idle,
    val livePhysicalNetwork: LivePhysicalNetwork = LivePhysicalNetwork(),
    val calibration: CalibrationUiState = CalibrationUiState(),
    val strategyControlMode: StrategyControlMode = StrategyControlMode.AUTONOMOUS,
    val learnedNetworksCount: Int = 0,
    val qualityHistory: List<QualityHistoryEntry> = emptyList(),
    val activeAutoOverride: AutoTuneRuntimeOverlay? = null,
    val effectiveDiffs: List<EffectiveFieldDiff> = emptyList(),
    val cfProxyDomainsRefreshing: Boolean = false,
    val cfProxyDraft: CfProxyRefreshDraft? = null,
    val updateChecking: Boolean = false,
    val updateDownloading: Boolean = false,
    val updateProgress: UpdateDownloadProgress? = null,
    val updateInfo: AppUpdateInfo? = null,
    val updateStatusMessage: String? = null,
    val updateStatus: UpdateStatus = UpdateStatus.NOT_CHECKED,
    val showUpdateModal: Boolean = false,
    val updateCachedApkReady: Boolean = false,
    val updateWaitingInstallPermission: Boolean = false,
    val updateCachedSha256: String? = null,
    val themeMode: BootfiThemeMode = BootfiThemeMode.SYSTEM,
    val accentHex: String = DEFAULT_ACCENT_HEX,
    val appLanguage: AppLanguage = AppLanguage.SYSTEM,
    val toasts: List<BootfiToast> = emptyList(),
    val dev: DevUiSettings = DevUiSettings(),
    val calendar: CalendarContext = SeasonalCalendarResolver.resolve(isRussian = true),
    val calendarSyncing: Boolean = false,
    val easterEggsFound: Set<String> = emptySet(),
    val logoTapCount: Int = 0,
    val versionTapCount: Int = 0,
    val telemetryManifest: TelemetryManifestState = TelemetryManifestState(),
    val telemetryBufferedCount: Int = 0,
    val telemetrySentBatches: Int = 0,
    val telemetryTotalSent: Int = 0,
    val telemetrySending: Boolean = false,
    val telemetryBatchPreviewJson: String = "",
    val recentReleases: List<ReleaseHistoryEntry> = BootfiReleaseHistory.BUNDLED_RELEASES,
    val learnedNetworks: List<NetworkKnowledgeEntryV2> = emptyList(),
    val hasVpnConsent: Boolean = false,
    val liveDownMbps: Float = 0f,
    val liveUpMbps: Float = 0f,
    val downMbpsHistory: List<Float> = emptyList(),
    val upMbpsHistory: List<Float> = emptyList(),
    val nodeRttHistory: Map<String, List<Int>> = emptyMap(),
    val requestedNodeEditorId: String? = null,
) {
    val diagnosticsLoading: Boolean
        get() = diagnosticExport is DiagnosticExportState.Building

    val diagnosticsPreview: String
        get() = (diagnosticExport as? DiagnosticExportState.Ready)?.artifact?.contentJson.orEmpty()

    val needsRecoveryBlocking: Boolean
        get() = !recoveryDismissedToSafeMode && (
            profileLoadResult is ProfileLoadResult.NeedsRecovery ||
                profileLoadResult is ProfileLoadResult.UnsupportedVersion ||
                profileLoadResult is ProfileLoadResult.StorageUnavailable
            )

    val isTopProgressActive: Boolean
        get() = dev.forceTopLoader ||
            dev.timedSkeleton ||
            service.runState == VpnRunState.STARTING ||
            service.runState == VpnRunState.RECONFIGURING ||
            service.runState == VpnRunState.STOPPING ||
            service.autoTune.phase == AutoTunePhase.PROBING ||
            probingNodes.isNotEmpty() ||
            probeAllProgress != null ||
            diagnosticsLoading ||
            importBusy ||
            cfProxyDomainsRefreshing ||
            availabilityDiagRunning != null ||
            calibration.inProgress ||
            updateChecking ||
            updateDownloading

    val isSkeletonForced: Boolean
        get() = dev.forceSkeleton || dev.timedSkeleton
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val profileRepo = BootfiSharedStores.profileRepository(application)
    private val knowledgeStore = BootfiSharedStores.knowledgeStore(application)
    private val qualityHistoryStore = BootfiSharedStores.qualityHistoryStore(application)
    private val telemetryManifestResolver = BootfiSharedStores.telemetryManifestResolver(application)
    private val telemetryCollector = BootfiSharedStores.telemetryCollector(application)
    private val secretStore = BootfiSharedStores.secretStore(application)
    private val appsRepo = InstalledAppsRepository(application)
    private val controller = ServiceController(application)
    private val ownPackage = application.packageName
    private val toastSeq = AtomicLong(1L)

    private val commandExecutor = ProfileCommandExecutor(
        profileRepo = profileRepo,
        secretStore = secretStore,
        ownPackageName = ownPackage,
        validator = ::validateProfileWithCore,
    ).apply {
        attachLiveAppliedProfileProvider { BootfiVpnService.currentAppliedProfile() }
    }

    private val diagCoordinator = DiagnosticExportCoordinator(viewModelScope, Dispatchers.IO)

    private val initialLoad = profileRepo.loadState(secretStore)
    private val initialReady = initialLoad as? ProfileLoadResult.Ready

    private val _profileLoadResult = MutableStateFlow(initialLoad)
    private val _recoveryDismissed = MutableStateFlow(false)
    private val _presetUpgradeProposal = MutableStateFlow(initialReady?.upgradeProposal)
    private val _profile = MutableStateFlow(
        initialReady?.activeProfile ?: ProfileSanitizer.stripOwnPackage(
            BootfiDefaultPresets.defaultServicesProfile(),
            ownPackage,
        ),
    )
    private val _savedProfiles = MutableStateFlow(
        initialReady?.allProfiles?.map { it.profile }.orEmpty(),
    )
    private val _missingSecretRefs = MutableStateFlow(initialReady?.missingSecretRefs.orEmpty())
    private val _onboardingDone = MutableStateFlow(profileRepo.isOnboardingDone())
    private val _startOnBoot = MutableStateFlow(profileRepo.isStartOnBootEnabled())
    private val _privacyConsents = MutableStateFlow(profileRepo.getPrivacyConsents())
    private val _autoCheckUpdates = MutableStateFlow(_privacyConsents.value.autoCheckUpdates)
    private val _pendingProbeConsent = MutableStateFlow<Pair<AvailabilityDiagMode, () -> Unit>?>(null)
    private val _pendingPlaintextAuthImport = MutableStateFlow<ParsedNodeImport?>(null)
    private val _apps = MutableStateFlow<List<InstalledAppEntry>>(emptyList())
    private val _appsLoading = MutableStateFlow(true)
    private val _includeSystemApps = MutableStateFlow(false)
    private val _probeResults = MutableStateFlow<Map<String, ProbeNodeResponseDto>>(emptyMap())
    private val _probingNodes = MutableStateFlow<Set<String>>(emptySet())
    private val _probeAllProgress = MutableStateFlow<ProbeAllProgress?>(null)
    private val _showLockdownDialog = MutableStateFlow(false)
    private val _pendingRollback = MutableStateFlow<PendingRollbackConfirmation?>(null)
    private val _validationBanner = MutableStateFlow<String?>(null)
    private val _infoBanner = MutableStateFlow<String?>(null)
    private val _importPreview = MutableStateFlow<ProfileConfig?>(null)
    private val _importValidation = MutableStateFlow<ValidationReportDto?>(null)
    private val _importBusy = MutableStateFlow(false)
    private val _selectedDiagLevel = MutableStateFlow(DiagnosticReportLevel.MINIMAL)
    private val _availabilityDiagRunning = MutableStateFlow<AvailabilityDiagMode?>(null)
    private val _availabilityDiagReport = MutableStateFlow<AvailabilityDiagReportDto?>(null)
    private val _routePreview = MutableStateFlow<RoutePreviewState>(RoutePreviewState.Idle)
    private val _updateChecking = MutableStateFlow(false)
    private val _updateDownloading = MutableStateFlow(false)
    private val _updateProgress = MutableStateFlow<UpdateDownloadProgress?>(null)
    private val _updateInfo = MutableStateFlow<AppUpdateInfo?>(null)
    private val _updateStatusMsg = MutableStateFlow<String?>(null)
    private val _updateStatus = MutableStateFlow(UpdateStatus.NOT_CHECKED)
    private val _showUpdateModal = MutableStateFlow(false)
    private val _updateCachedApkReady = MutableStateFlow(false)
    private val _updateWaitingInstallPermission = MutableStateFlow(false)
    private val _updateCachedSha256 = MutableStateFlow<String?>(null)

    @Volatile
    private var cachedVerifiedApkFile: File? = null

    @Volatile
    private var pendingInstallAfterPermission: Boolean = false
    private val _themeMode = MutableStateFlow(BootfiThemeMode.fromId(profileRepo.getThemeMode()))
    private val _accentHex = MutableStateFlow(BootfiContrastSolver.normalizeHex(profileRepo.getAccentHex()))
    private val _appLanguage = MutableStateFlow(profileRepo.getAppLanguage())
    private val _strategyControlMode = MutableStateFlow(profileRepo.getStrategyControlMode())
    private val _learnedNetworksCount = MutableStateFlow(
        maxOf(
            profileRepo.listLearnedNetworkStrategies().size,
            knowledgeStore.count(_privacyConsents.value.rememberNetworkStrategies, System.currentTimeMillis()),
        ),
    )
    private val _qualityHistory = MutableStateFlow<List<QualityHistoryEntry>>(emptyList())
    private val _learnedNetworks = MutableStateFlow<List<NetworkKnowledgeEntryV2>>(emptyList())
    private val _hasVpnConsent = MutableStateFlow(false)
    private val _liveDownMbps = MutableStateFlow(0f)
    private val _liveUpMbps = MutableStateFlow(0f)
    private val _downMbpsHistory = MutableStateFlow<List<Float>>(emptyList())
    private val _upMbpsHistory = MutableStateFlow<List<Float>>(emptyList())
    private val _nodeRttHistory = MutableStateFlow<Map<String, List<Int>>>(emptyMap())
    private val _requestedNodeEditorId = MutableStateFlow<String?>(null)
    private var prevSampleSessionId: Long? = null
    private var prevSampleDownBytes: Long = 0L
    private var prevSampleUpBytes: Long = 0L
    private var prevSampleTimeMs: Long = 0L
    private val _localRuntimeOverlay = MutableStateFlow<AutoTuneRuntimeOverlay?>(null)
    private val _cfProxyRefreshing = MutableStateFlow(false)
    private val _cfProxyDraft = MutableStateFlow<CfProxyRefreshDraft?>(null)
    private val _localAutoTuneOverride = MutableStateFlow<AutoTuneSnapshot?>(null)
    private val _livePhysicalNetwork = MutableStateFlow(detectPhysicalNetworkNow())
    private val _calibration = MutableStateFlow(CalibrationUiState())
    private val _domainPreview = MutableStateFlow<RoutePreviewState>(RoutePreviewState.Idle)
    private val _toasts = MutableStateFlow<List<BootfiToast>>(emptyList())
    private val _dev = MutableStateFlow(
        DevUiSettings(devModeEnabled = profileRepo.isDevModeEnabled(BuildConfig.DEBUG)),
    )
    private val _calendar = MutableStateFlow(
        SeasonalCalendarResolver.resolve(
            source = DateTimeSource.DEVICE_CLOCK,
            isRussian = isRussianUi(),
        ),
    )
    private val _calendarSyncing = MutableStateFlow(false)
    private val _easterEggsFound = MutableStateFlow<Set<String>>(emptySet())
    private val _logoTapCount = MutableStateFlow(0)
    private val _versionTapCount = MutableStateFlow(0)
    private val _telemetryManifest = MutableStateFlow(
        telemetryManifestResolver.currentState(_privacyConsents.value.telemetryManifestUrl),
    )
    private val _telemetryBufferedCount = MutableStateFlow(0)
    private val _telemetrySentBatches = MutableStateFlow(0)
    private val _telemetryTotalSent = MutableStateFlow(0)
    private val _telemetrySending = MutableStateFlow(false)
    private val _telemetryBatchPreview = MutableStateFlow("")
    private val _recentReleases = MutableStateFlow<List<ReleaseHistoryEntry>>(
        BootfiReleaseHistory.BUNDLED_RELEASES,
    )

    private var timedSkelJob: Job? = null
    private var importJob: Job? = null
    private val localProbeSeq = AtomicLong()
    private val localDiagnostics = DiagnosticSession()
    private var beforeLocalAutoTune: AutoTuneSnapshot? = null
    private val calibrationSeq = AtomicLong()
    private val calibrationDiagnostics = DiagnosticSession()
    private var calibrationJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var importCancelSignal: CancellationSignal? = null
    private var updateCheckJob: Job? = null
    private var updateDownloadJob: Job? = null
    private val updateCheckCancelled = AtomicBoolean(false)
    private val updateDownloadCancelled = AtomicBoolean(false)

    private data class ProfileStateGroup(
        val loadResult: ProfileLoadResult,
        val recoveryDismissed: Boolean,
        val upgradeProposal: PresetUpgradeProposal?,
        val missingSecretRefs: Set<String>,
        val savedProfiles: List<ProfileConfig>,
    )

    private data class AppsExtra(
        val apps: List<InstalledAppEntry>,
        val appsLoading: Boolean,
        val includeSystem: Boolean,
        val probes: Map<String, ProbeNodeResponseDto>,
        val probing: Set<String>,
        val probeAll: ProbeAllProgress?,
    )

    private data class SettingsExtra(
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

    private data class DiagUpdateExtra(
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

    private data class V2Extra(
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

    private data class VisualExtra(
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

    private val profileGroupFlow = combine(
        _profileLoadResult,
        _recoveryDismissed,
        _presetUpgradeProposal,
        _missingSecretRefs,
        _savedProfiles,
    ) { loadRes, dismissed, proposal, missingRefs, saved ->
        ProfileStateGroup(loadRes, dismissed, proposal, missingRefs, saved)
    }

    private val appsExtraFlow = combine(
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

    private val settingsExtraFlow = combine(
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

    private val updateModalStateFlow = combine(
        _showUpdateModal,
        _updateCachedApkReady,
        _updateWaitingInstallPermission,
        _updateCachedSha256,
    ) { showModal, cachedReady, waitingPerm, cachedSha ->
        Pair(showModal to cachedReady, waitingPerm to cachedSha)
    }

    private val diagUpdateExtraFlow = combine(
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

    private val domainExtraFlow = combine(
        _livePhysicalNetwork,
        _calibration,
        _domainPreview,
    ) { phys, cal, dprev -> Triple(phys, cal, dprev) }

    private data class V2CalendarGroup(
        val calendar: CalendarContext,
        val calendarSyncing: Boolean,
        val easterEggsFound: Set<String>,
        val logoTapCount: Int,
        val versionTapCount: Int,
    )

    private data class V2TelemetryGroup(
        val telemetryManifest: TelemetryManifestState,
        val telemetryBufferedCount: Int,
        val telemetrySentBatches: Int,
        val telemetryTotalSent: Int,
        val telemetrySending: Boolean,
    )

    private val v2CalendarEasterFlow = combine(
        _calendar,
        _calendarSyncing,
        _easterEggsFound,
        _logoTapCount,
        _versionTapCount,
    ) { cal, syncing, eggs, taps, vTaps ->
        V2CalendarGroup(cal, syncing, eggs, taps, vTaps)
    }

    private val v2TelemetryStatsFlow = combine(
        _telemetryManifest,
        _telemetryBufferedCount,
        _telemetrySentBatches,
        _telemetryTotalSent,
        _telemetrySending,
    ) { manifest, buffered, sentBatches, sentTotal, sending ->
        V2TelemetryGroup(manifest, buffered, sentBatches, sentTotal, sending)
    }

    private val v2ExtraFlow = combine(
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

    private val visualExtraFlow = combine(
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
        _calendar,
        _dev,
    ) { mode, accent, cal, dev ->
        ThemeUiSlice(
            themeMode = mode,
            accentHex = accent,
            seasonalAccentHex = cal.activeSeasonalAccentHex,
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
                motionDensity = _dev.value.motionDensity,
                reducedMotion = _dev.value.reducedMotion,
                slowMotion = _dev.value.slowMotion,
            ),
        )

    private val cachedPerfFlow = combine(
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

    private val effectiveLocalOverlayFlow = combine(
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

    private val coreTopFlow = combine(
        _onboardingDone,
        _profile,
        BootfiVpnService.globalState,
        profileGroupFlow,
    ) { onb, prof, svc, pGroup ->
        listOf(onb, prof, svc, pGroup)
    }

    val uiState: StateFlow<MainUiState> = combine(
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

    init {
        registerPhysicalNetworkCallback()
        viewModelScope.launch(Dispatchers.IO) {
            BootfiVpnService.refreshOtherActiveVpn(application)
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
            restoreCachedUpdateState(application)
            if (_onboardingDone.value && _privacyConsents.value.autoCheckUpdates) {
                checkForUpdates(quiet = true)
            }
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (_onboardingDone.value) {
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

    private fun applyLoadedState(res: ProfileLoadResult) {
        _profileLoadResult.value = res
        when (res) {
            is ProfileLoadResult.Ready -> {
                _profile.value = res.activeProfile
                _savedProfiles.value = res.allProfiles.map { it.profile }
                _missingSecretRefs.value = res.missingSecretRefs
                _presetUpgradeProposal.value = res.upgradeProposal
            }
            is ProfileLoadResult.NeedsRecovery -> {
                _savedProfiles.value = res.availableSavedProfiles
            }
            else -> Unit
        }
    }

    private fun currentDiagContextFingerprint(): String {
        val svc = BootfiVpnService.globalState.value
        val prof = _profile.value
        return "${prof.profileId}:${prof.revision}:${svc.sessionId}:${svc.runState.name}:${svc.diagnostics.policyVersion}:${svc.networkState.generation}:${_selectedDiagLevel.value.name}"
    }

    private fun localizedContext(): Context =
        BootfiLocaleHelper.wrapContext(getApplication(), _appLanguage.value)

    private fun isRussianUi(): Boolean {
        val locales = localizedContext().resources.configuration.locales
        val loc = if (!locales.isEmpty) locales[0] else java.util.Locale.getDefault()
        return loc.language.equals("ru", ignoreCase = true)
    }

    private fun appStr(resId: Int, vararg args: Any): String =
        localizedContext().getString(resId, *args)

    fun setAppLanguage(lang: AppLanguage) {
        if (_appLanguage.value == lang) return
        profileRepo.setAppLanguage(lang)
        _appLanguage.value = lang
        val curCal = _calendar.value
        _calendar.value = SeasonalCalendarResolver.resolve(
            date = curCal.date,
            source = curCal.source,
            isRussian = isRussianUi(),
        )
    }

    fun setThemeMode(mode: BootfiThemeMode) {
        _themeMode.value = mode
        profileRepo.setThemeMode(mode.id)
    }

    fun setAccentHex(hex: String) {
        val norm = BootfiContrastSolver.normalizeHex(hex)
        _accentHex.value = norm
        profileRepo.setAccentHex(norm)
    }

    fun pushToast(
        title: String,
        detail: String? = null,
        tone: ToastTone = ToastTone.NEUTRAL,
        actionLabel: String? = null,
        onAction: (() -> Unit)? = null,
        durationMs: Long = if (actionLabel != null) 5000L else 3400L,
    ) {
        val next = BootfiToast(
            id = toastSeq.getAndIncrement(),
            title = title,
            detail = detail,
            tone = tone,
            actionLabel = actionLabel,
            onAction = onAction,
            durationMs = durationMs,
        )
        _toasts.value = (_toasts.value + next).takeLast(3)
    }

    fun dismissToast(id: Long) {
        _toasts.value = _toasts.value.filterNot { it.id == id }
    }

    private var appsLoadedOnce = false

    fun ensureAppsLoaded() {
        if (!appsLoadedOnce) {
            appsLoadedOnce = true
            reloadApps()
        }
    }

    private fun reloadApps() {
        val incSys = _includeSystemApps.value
        _appsLoading.value = true
        viewModelScope.launch {
            val delayMs = _dev.value.artificialDelayMs
            if (delayMs > 0L) delay(delayMs)
            _apps.value = appsRepo.loadApps(includeSystem = incSys)
            _appsLoading.value = false
        }
    }

    fun setIncludeSystemApps(include: Boolean) {
        if (_includeSystemApps.value != include) {
            _includeSystemApps.value = include
            reloadApps()
        }
    }

    fun completeOnboarding() {
        profileRepo.setOnboardingDone(true)
        _onboardingDone.value = true
    }

    fun completeOnboardingDraft(
        draftProfile: ProfileConfig,
        draftConsents: PrivacyConsentState,
        startVpn: Boolean,
        onRequestPermission: (Intent) -> Unit,
    ) {
        val currentRev = _profile.value.revision
        val toSave = draftProfile.copy(revision = currentRev)
        if (!applyProfileUpdate(toSave)) {
            return
        }
        val savedConsents = profileRepo.updatePrivacyConsents { prev ->
            draftConsents.copy(consentRevision = prev.consentRevision)
        }
        _privacyConsents.value = savedConsents
        _autoCheckUpdates.value = savedConsents.autoCheckUpdates
        knowledgeStore.setPersistenceEnabled(savedConsents.rememberNetworkStrategies)
        if (!savedConsents.rememberNetworkStrategies) {
            profileRepo.clearLearnedNetworkStrategies()
            knowledgeStore.clearAll()
            _learnedNetworksCount.value = 0
        }
        // Sync anonymous telemetry state from onboarding choice
        if (!draftConsents.allowAnonymousTelemetry) {
            telemetryCollector.clear()
        } else if (draftConsents.telemetryEndpointUrl.isBlank()) {
            refreshTelemetryManifest()
        }
        refreshTelemetryUiStats()
        profileRepo.setOnboardingDone(true)
        _onboardingDone.value = true
        if (startVpn) {
            toggleVpn(onRequestPermission)
        }
    }

    fun skipOnboarding() {
        profileRepo.setOnboardingDone(true)
        _onboardingDone.value = true
    }

    fun reopenOnboarding() {
        profileRepo.setOnboardingDone(false)
        _onboardingDone.value = false
    }

    fun onVersionTapped(): Boolean {
        val nextTap = _versionTapCount.value + 1
        if (nextTap >= 7) {
            _versionTapCount.value = 0
            val nextEnabled = !_dev.value.devModeEnabled
            setDevModeEnabled(nextEnabled)
            if (nextEnabled) {
                _easterEggsFound.value = _easterEggsFound.value + "dev_7x"
            }
            pushToast(
                title = appStr(
                    if (nextEnabled) R.string.dev_mode_unlocked else R.string.dev_mode_hidden,
                ),
                tone = if (nextEnabled) ToastTone.OK else ToastTone.NEUTRAL,
            )
            return nextEnabled
        }
        _versionTapCount.value = nextTap
        val remaining = 7 - nextTap
        if (remaining <= 4) {
            pushToast(
                title = appStr(R.string.dev_taps_left_fmt, remaining),
                tone = ToastTone.NEUTRAL,
                durationMs = 1500L,
            )
        }
        return false
    }

    fun setDevModeEnabled(enabled: Boolean) {
        profileRepo.setDevModeEnabled(enabled)
        _dev.value = _dev.value.copy(devModeEnabled = enabled)
    }

    fun updateDevSettings(transform: (DevUiSettings) -> DevUiSettings) {
        _dev.value = transform(_dev.value)
    }

    fun triggerTimedSkeleton(durationMs: Long = 3000L) {
        timedSkelJob?.cancel()
        _dev.value = _dev.value.copy(timedSkeleton = true)
        timedSkelJob = viewModelScope.launch {
            delay(durationMs)
            _dev.value = _dev.value.copy(timedSkeleton = false)
            pushToast(appStr(R.string.dev_skeleton_done), tone = ToastTone.OK)
        }
    }

    fun hasVpnConsent(): Boolean = controller.prepareVpnIntent() == null

    fun refreshVpnConsent() {
        viewModelScope.launch(Dispatchers.IO) {
            _hasVpnConsent.value = controller.prepareVpnIntent() == null
        }
    }

    fun openNodeEditor(nodeId: String?) {
        _requestedNodeEditorId.value = nodeId ?: "__new__"
    }

    fun clearRequestedNodeEditor() {
        _requestedNodeEditorId.value = null
    }

    suspend fun loadNodeSecretStates(refs: List<String>): Map<String, SecretReadResult> =
        withContext(Dispatchers.IO) {
            refs.distinct().associateWith { secretStore.readSecret(it) }
        }

    fun duplicateNode(nodeId: String) {
        val original = _profile.value.nodes.firstOrNull { it.id == nodeId } ?: return
        val copyId = "${original.id}_copy_${UUID.randomUUID().toString().take(6)}"
        val maxPrio = _profile.value.nodes.maxOfOrNull { it.priority } ?: original.priority
        val copyPrio = (maxOf(original.priority + 1, maxPrio + 1)).coerceAtMost(999)
        val slots = linkedMapOf<SecretSlot, String>()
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
        )
        if (handleCommandResult(res)) {
            pushToast(appStr(R.string.toast_node_saved), detail = cloned.name, tone = ToastTone.OK)
        }
    }

    fun buildSafeNodeSummary(nodeId: String): String? {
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

    fun resetAutoTunePenalties() {
        BootfiVpnService.partialCooldownRegistry.clearAll()
        pushToast(title = appStr(R.string.v2_autotune_center_title), detail = "Penalties reset", tone = ToastTone.OK)
    }

    fun requestStartOrToggleVpn(onRequestPermission: (Intent) -> Unit) {
        toggleVpn(onRequestPermission)
    }

    fun toggleVpn(onRequestPermission: (Intent) -> Unit) {
        val snap = BootfiVpnService.globalState.value
        val active = snap.runState == VpnRunState.RUNNING ||
            snap.runState == VpnRunState.DEGRADED_BLOCKING ||
            snap.runState == VpnRunState.STARTING ||
            snap.runState == VpnRunState.RECONFIGURING

        if (active) {
            if (snap.isLockdownEnabled) {
                _showLockdownDialog.value = true
            } else {
                controller.stopVpn()
                pushToast(
                    title = appStr(R.string.toast_vpn_stopped),
                    tone = ToastTone.NEUTRAL,
                    actionLabel = appStr(R.string.action_start),
                    onAction = {
                        if (_profileLoadResult.value is ProfileLoadResult.Ready) {
                            val validation = validateProfileWithCore(_profile.value)
                            if (validation.valid) {
                                val prep = controller.prepareVpnIntent()
                                if (prep != null) onRequestPermission(prep) else controller.startVpn()
                            } else {
                                pushToast(appStr(R.string.banner_validation_title), tone = ToastTone.ERR)
                            }
                        }
                    },
                )
            }
            return
        }

        if (_profileLoadResult.value !is ProfileLoadResult.Ready) {
            _recoveryDismissed.value = false
            pushToast(appStr(R.string.error_recovery_required), tone = ToastTone.ERR)
            return
        }

        val validation = validateProfileWithCore(_profile.value)
        if (!validation.valid) {
            val firstErr = validation.errors.firstOrNull()
            val msg = if (firstErr != null) {
                BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
            } else {
                BootfiErrorTranslator.translateError("Profile validation failed", isRussianUi())
            }
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            return
        }

        val prep = controller.prepareVpnIntent()
        if (prep != null) {
            onRequestPermission(prep)
        } else {
            controller.startVpn()
            pushToast(appStr(R.string.toast_vpn_started), tone = ToastTone.OK)
        }
    }

    fun onVpnConsentGranted() {
        if (_profileLoadResult.value !is ProfileLoadResult.Ready) {
            _recoveryDismissed.value = false
            return
        }
        controller.startVpn()
        pushToast(appStr(R.string.toast_vpn_started), tone = ToastTone.OK)
    }

    fun requestLockdownStopDialog() {
        _showLockdownDialog.value = true
    }

    fun confirmLockdownStop() {
        _showLockdownDialog.value = false
        controller.stopVpn()
        pushToast(appStr(R.string.toast_vpn_stopped), tone = ToastTone.WARN)
    }

    fun dismissLockdownDialog() {
        _showLockdownDialog.value = false
    }

    fun clearBanner() {
        _validationBanner.value = null
    }

    fun clearInfoBanner() {
        _infoBanner.value = null
    }

    fun postInfoBanner(message: String) {
        pushToast(title = message, tone = ToastTone.OK)
    }

    fun refreshNetworkCheck() {
        viewModelScope.launch {
            val delayMs = _dev.value.artificialDelayMs.coerceAtLeast(350L)
            delay(delayMs)
            _dev.value = _dev.value.copy(simulateOffline = false)
            controller.reloadPolicy()
            pushToast(appStr(R.string.toast_network_checked), tone = ToastTone.OK)
        }
    }

    fun openRecoveryScreen() {
        _recoveryDismissed.value = false
        retryProfileLoad()
    }

    fun retryProfileLoad() {
        viewModelScope.launch(Dispatchers.IO) {
            commandExecutor.recoverPendingJournal()
            val res = profileRepo.loadState(secretStore)
            applyLoadedState(res)
            if (res is ProfileLoadResult.Ready) {
                _recoveryDismissed.value = false
            }
        }
    }

    fun restoreRecoveryCandidate(candidate: ProfileConfig) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = profileRepo.restoreCandidateAfterCorruption(candidate)
            res.fold(
                onSuccess = {
                    val refreshed = profileRepo.loadState(secretStore)
                    applyLoadedState(refreshed)
                    _recoveryDismissed.value = false
                    pushToast(appStr(R.string.toast_profile_restored), candidate.name, ToastTone.OK)
                },
                onFailure = {
                    pushToast(appStr(R.string.banner_validation_title), it.message, ToastTone.ERR)
                },
            )
        }
    }

    fun createFreshProfileAfterRecovery() {
        val fresh = ProfileSanitizer.stripOwnPackage(
            BootfiDefaultPresets.defaultServicesProfile().copy(
                profileId = "prof_" + UUID.randomUUID().toString().take(8),
                revision = 1L,
            ),
            ownPackage,
        )
        restoreRecoveryCandidate(fresh)
    }

    fun leaveVpnOffFromRecovery() {
        _recoveryDismissed.value = true
    }

    fun acceptPresetUpgradeProposal() {
        val proposal = _presetUpgradeProposal.value ?: return
        applyProfileUpdate(proposal.proposedProfile)
        profileRepo.dismissUpgradeProposal()
        _presetUpgradeProposal.value = null
    }

    fun keepMinePresetProposal() {
        profileRepo.dismissUpgradeProposal()
        _presetUpgradeProposal.value = null
    }

    fun setScope(scope: ScopeConfig) {
        applyProfileUpdate(_profile.value.copy(scope = scope))
    }

    fun toggleScopePackage(packageName: String, checked: Boolean) {
        if (packageName == ownPackage) return
        val nextScope = when (val cur = _profile.value.scope) {
            is ScopeConfig.DenyList -> {
                val pkgs = if (checked) cur.packages + packageName else cur.packages - packageName
                ScopeConfig.DenyList(pkgs)
            }
            is ScopeConfig.AllowList -> {
                val pkgs = if (checked) cur.packages + packageName else cur.packages - packageName
                ScopeConfig.AllowList(pkgs)
            }
            ScopeConfig.AllApps -> return
        }
        applyProfileUpdate(_profile.value.copy(scope = nextScope))
    }

    fun setAppRule(packageName: String, rule: AppRule?) {
        val previous = _profile.value.appRules[packageName]
        val next = _profile.value.appRules.toMutableMap()
        if (rule == null) {
            next.remove(packageName)
        } else {
            next[packageName] = rule
        }
        if (applyProfileUpdate(_profile.value.copy(appRules = next)) &&
            rule?.kind == AppRuleKind.BLOCKED &&
            previous?.kind != AppRuleKind.BLOCKED
        ) {
            val label = _apps.value.firstOrNull { it.packageName == packageName }?.label ?: packageName
            pushToast(
                title = appStr(R.string.toast_app_blocked_fmt, label),
                tone = ToastTone.WARN,
                actionLabel = appStr(R.string.action_undo),
                onAction = { setAppRule(packageName, previous) },
            )
        }
    }

    fun setKillSwitch(mode: KillSwitchMode) {
        applyProfileUpdate(_profile.value.copy(killSwitch = mode))
    }

    fun setDns(dns: DnsConfig) {
        applyProfileUpdate(_profile.value.copy(dns = dns))
    }

    fun setLanPolicy(policy: LanPolicy) {
        applyProfileUpdate(_profile.value.copy(lanPolicy = policy))
    }

    fun setAllowIpv6(allow: Boolean) {
        applyProfileUpdate(_profile.value.copy(allowIpv6 = allow))
    }

    fun setAutoRouting(auto: Boolean) {
        applyProfileUpdate(_profile.value.copy(autoRouting = auto))
    }

    fun setMtu(tunMtu: Int, wgMtu: Int) {
        if (applyProfileUpdate(
                _profile.value.copy(
                    mtu = MtuConfig(
                        tunMtu = tunMtu.coerceIn(1280, 9000),
                        wireguardMtu = wgMtu.coerceIn(1280, tunMtu.coerceAtLeast(1280)),
                    ),
                ),
            )
        ) {
            pushToast(appStr(R.string.feedback_saved), detail = "MTU $tunMtu / $wgMtu", tone = ToastTone.OK)
        }
    }

    fun grantTemporaryCaptiveBypass(durationMinutes: Int = 5) {
        val expiresAt = System.currentTimeMillis() + durationMinutes * 60_000L
        applyProfileUpdate(
            _profile.value.copy(
                captivePortalPolicy = CaptivePortalPolicy.TemporaryBypass(expiresAt),
            ),
        )
    }

    fun restoreCaptiveBlockPolicy() {
        applyProfileUpdate(
            _profile.value.copy(captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction),
        )
    }

    fun addOrUpdateNode(node: NodeConfig, secretsMap: Map<String, String> = emptyMap()) {
        val slots = linkedMapOf<SecretSlot, String>()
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
        val res = commandExecutor.upsertNode(node, newSecrets = slots, expectedRevision = expectedRev)
        if (handleCommandResult(res)) {
            pushToast(appStr(R.string.toast_node_saved), detail = node.name, tone = ToastTone.OK)
        }
    }

    fun getSecretValue(ref: String?): String =
        if (ref.isNullOrBlank()) "" else secretStore.getSecret(ref).orEmpty()

    fun getSecretReadResult(ref: String?): SecretReadResult =
        if (ref.isNullOrBlank()) SecretReadResult.Missing else secretStore.readSecret(ref)

    fun moveNodePriority(nodeId: String, delta: Int) {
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

    fun refreshOtherActiveVpn() {
        BootfiVpnService.refreshOtherActiveVpn(getApplication())
    }

    fun toggleNodeEnabled(nodeId: String) {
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

    fun deleteNode(nodeId: String) {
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

    fun importNodeFromText(rawText: String): Boolean {
        val parsed = ConfigParsers.parseImportText(rawText)
        return parsed.fold(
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

    fun confirmPendingPlaintextAuthImport() {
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

    fun dismissPendingPlaintextAuthImport() {
        _pendingPlaintextAuthImport.value = null
    }

    fun importNodeFromUri(uri: Uri, onComplete: (Boolean, String?) -> Unit) {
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

    private fun isNodeConsentDenied(node: NodeConfig): Boolean {
        val consents = _privacyConsents.value
        return when (node.kind) {
            is NodeKind.WasmTransport -> !consents.allowSignedWasmTransports
            is NodeKind.ProxyPool -> !consents.allowExternalProxyScrapers
            is NodeKind.DnsTunnel -> !consents.allowDnsTunneling
            else -> false
        }
    }

    private fun runProbeBlocking(node: NodeConfig): ProbeNodeResponseDto {
        if (isNodeConsentDenied(node)) {
            return ProbeNodeResponseDto(ok = false, error = "privacy_consent_required")
        }
        val maskedProfile = ProfileSanitizer.applyConsentMask(_profile.value, _privacyConsents.value)
        val effectiveNode = BootfiVpnService.currentAppliedProfile()
            ?.nodes
            ?.firstOrNull { it.id == node.id }
            ?: maskedProfile.nodes.firstOrNull { it.id == node.id }
            ?: node
        val secretsDto = secretStore.exportForNative(ProfileSanitizer.collectSecretRefsForNode(effectiveNode))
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
        val raw = runCatching {
            NativeEngine.nativeProbeNode(
                BootfiJson.encodeToString(effectiveNode),
                BootfiJson.encodeToString(secretsDto),
                callbacks,
            )
        }.getOrElse {
            """{"ok":false,"error":"${it.message ?: "Probe failed"}"}"""
        }
        return runCatching { BootfiJson.decodeFromString<ProbeNodeResponseDto>(raw) }
            .getOrElse { ProbeNodeResponseDto(ok = false, error = "Invalid probe response") }
    }

    fun probeNode(node: NodeConfig) {
        _probingNodes.value = _probingNodes.value + node.id
        viewModelScope.launch(Dispatchers.IO) {
            val delayMs = _dev.value.artificialDelayMs
            if (delayMs > 0L) delay(delayMs)
            val parsed = runProbeBlocking(node)
            _probeResults.value = _probeResults.value + (node.id to parsed)
            _probingNodes.value = _probingNodes.value - node.id
            if (parsed.ok && parsed.error.isNullOrBlank()) {
                pushToast(
                    title = "${node.name}: ${appStr(R.string.health_healthy)}",
                    detail = "${parsed.rttMs ?: 0} ms",
                    tone = ToastTone.OK,
                )
            } else if (parsed.ok && !parsed.error.isNullOrBlank()) {
                pushToast(
                    title = node.name,
                    detail = BootfiErrorTranslator.translateError(parsed.error, isRussianUi()),
                    tone = ToastTone.WARN,
                )
            } else {
                pushToast(
                    title = node.name,
                    detail = parsed.error?.let { BootfiErrorTranslator.translateError(it, isRussianUi()) }
                        ?: appStr(R.string.probe_failed),
                    tone = ToastTone.ERR,
                )
            }
        }
    }

    fun probeAllNodes() {
        if (_probeAllProgress.value != null) return
        val allNodes = _profile.value.nodes.sortedBy { it.priority }
        if (allNodes.isEmpty()) {
            pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
            return
        }
        val missingKeys = _missingSecretRefs.value
        viewModelScope.launch(Dispatchers.IO) {
            val total = allNodes.size
            val doneCount = AtomicInteger(0)
            val delayMs = _dev.value.artificialDelayMs
            val sem = Semaphore(3)
            _probeAllProgress.value = ProbeAllProgress(0, total, allNodes.first().name)
            coroutineScope {
                allNodes.map { node ->
                    async {
                        sem.withPermit {
                            _probingNodes.value = _probingNodes.value + node.id
                            if (delayMs > 0L) delay(delayMs / 2)
                            val missingForNode = when (val k = node.kind) {
                                is NodeKind.WireGuard -> k.privateKeyRef in missingKeys || (k.presharedKeyRef != null && k.presharedKeyRef in missingKeys)
                                is NodeKind.Socks5 -> k.passwordRef != null && k.passwordRef in missingKeys
                                is NodeKind.HttpProxy -> k.passwordRef != null && k.passwordRef in missingKeys
                                is NodeKind.HttpsProxy -> k.passwordRef != null && k.passwordRef in missingKeys
                                is NodeKind.WssRelay -> k.authTokenRef != null && k.authTokenRef in missingKeys
                                is NodeKind.Vless -> k.uuidRef in missingKeys
                                is NodeKind.Hysteria2 -> k.passwordRef in missingKeys || (k.salamanderPasswordRef != null && k.salamanderPasswordRef in missingKeys)
                                is NodeKind.Warp -> k.privateKeyRef != null && k.privateKeyRef in missingKeys
                                is NodeKind.TrustTunnel -> k.passwordRef != null && k.passwordRef in missingKeys
                                is NodeKind.AnyTls -> k.passwordRef in missingKeys
                                is NodeKind.TurnRelay -> k.passwordRef in missingKeys
                                is NodeKind.WebRtcSfu -> k.authTokenRef != null && k.authTokenRef in missingKeys
                                is NodeKind.XhttpRelay -> k.authTokenRef != null && k.authTokenRef in missingKeys
                                is NodeKind.XdriveRelay -> (k.authTokenRef != null && k.authTokenRef in missingKeys) || (k.s3SecretKeyRef != null && k.s3SecretKeyRef in missingKeys)
                                is NodeKind.WasmTransport -> k.authTokenRef != null && k.authTokenRef in missingKeys
                                is NodeKind.ProxyPool -> (k.authTokenRef != null && k.authTokenRef in missingKeys) || (k.vlessUuidRef != null && k.vlessUuidRef in missingKeys)
                                is NodeKind.DnsTunnel -> false
                                else -> false
                            }
                            val parsed = when {
                                isNodeConsentDenied(node) -> ProbeNodeResponseDto(ok = false, error = "privacy_consent_required")
                                missingForNode -> ProbeNodeResponseDto(ok = false, error = "missing_secret_key")
                                else -> runProbeBlocking(node)
                            }
                            _probeResults.value = _probeResults.value + (node.id to parsed)
                            _probingNodes.value = _probingNodes.value - node.id
                            val completed = doneCount.incrementAndGet()
                            _probeAllProgress.value = ProbeAllProgress(completed, total, node.name)
                        }
                    }
                }.awaitAll()
            }
            delay(150L)
            _probeAllProgress.value = null
            pushToast(
                title = appStr(R.string.toast_probe_all_done),
                detail = appStr(R.string.toast_probe_count_fmt, total),
                tone = ToastTone.OK,
            )
        }
    }

    fun clearProbeResults() {
        _probeResults.value = emptyMap()
        pushToast(appStr(R.string.dev_probes_cleared), tone = ToastTone.OK)
    }

    fun reloadPolicyNow() {
        controller.reloadPolicy()
        pushToast(appStr(R.string.dev_policy_reloaded), tone = ToastTone.OK)
    }

    fun clearRoutePreview() {
        _routePreview.value = RoutePreviewState.Idle
    }

    fun previewRoute(
        packageName: String?,
        proto: String,
        destination: PreviewDestinationKindDto,
        useActiveSession: Boolean,
    ) {
        val svc = BootfiVpnService.globalState.value
        val source = if (useActiveSession && svc.sessionId != null) {
            PreviewSourceDto.ACTIVE_SESSION
        } else {
            PreviewSourceDto.DRAFT_PROFILE
        }
        val capturedProfile = _profile.value
        val netState = if (_dev.value.simulateOffline) {
            svc.networkState.copy(transport = "none", hasIpv4 = false, hasIpv6 = false)
        } else {
            svc.networkState
        }
        viewModelScope.launch(Dispatchers.IO) {
            val owner = if (packageName == null) {
                PreviewOwnerKindDto.UnknownUid
            } else {
                val installed = packageName in _apps.value.map { it.packageName } ||
                    runCatching {
                        @Suppress("DEPRECATION")
                        getApplication<Application>().packageManager.getPackageInfo(packageName, 0)
                    }.isSuccess
                PreviewOwnerKindDto.KnownApp(packageName = packageName, installed = installed)
            }
            val result = RoutePreviewEvaluator.preview(
                bridge = NativeRoutePreviewBridge,
                sessionId = svc.sessionId,
                ownPackageName = ownPackage,
                source = source,
                profile = capturedProfile,
                networkState = netState,
                owner = owner,
                protocol = proto,
                destination = destination,
            )
            _routePreview.value = result
        }
    }

    fun validateActiveProfileNow() {
        val report = validateProfileWithCore(_profile.value)
        if (report.valid) {
            _validationBanner.value = null
            pushToast(appStr(R.string.dev_validate_ok), tone = ToastTone.OK)
        } else {
            val firstErr = report.errors.firstOrNull()
            val msg = if (firstErr != null) {
                BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
            } else {
                BootfiErrorTranslator.translateError("Invalid profile", isRussianUi())
            }
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
        }
    }

    fun setStartOnBoot(enabled: Boolean) {
        profileRepo.setStartOnBootEnabled(enabled)
        _startOnBoot.value = enabled
    }

    fun setAutoCheckUpdates(enabled: Boolean) {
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

    fun setBackgroundAutoTuneProbesConsent(enabled: Boolean) {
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

    fun enableCfProxyAndRetune() {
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

    fun setAllowExternalCfProxyRelay(enabled: Boolean) {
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

    fun setAllowSignedWasmTransports(enabled: Boolean) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowSignedWasmTransports = enabled) }
        controller.reloadPolicy()
    }

    fun setAllowExternalProxyScrapers(enabled: Boolean) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowExternalProxyScrapers = enabled) }
        controller.reloadPolicy()
    }

    fun setAllowDnsTunneling(enabled: Boolean) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowDnsTunneling = enabled) }
        controller.reloadPolicy()
    }

    fun setAllowUnifiedPushBootstrap(enabled: Boolean) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowUnifiedPushBootstrap = enabled) }
        getApplication<Application>().getSharedPreferences(
            org.bootfi.android.service.UnifiedPushReceiver.PREFS_NAME,
            android.content.Context.MODE_PRIVATE,
        ).edit()
            .putBoolean(org.bootfi.android.service.UnifiedPushReceiver.KEY_ENABLED, enabled)
            .apply()
    }

    fun setAllowExternalUrnetworkSdk(enabled: Boolean) {
        _privacyConsents.value = profileRepo.updatePrivacyConsents { it.copy(allowExternalUrnetworkSdk = enabled) }
    }

    fun setAllowAnonymousTelemetry(enabled: Boolean) {
        val updated = profileRepo.updatePrivacyConsents { it.copy(allowAnonymousTelemetry = enabled) }
        _privacyConsents.value = updated
        if (!enabled) {
            telemetryCollector.clear()
        } else if (updated.telemetryEndpointUrl.isBlank()) {
            refreshTelemetryManifest()
        }
        refreshTelemetryUiStats()
    }

    fun setTelemetryEndpointUrl(raw: String) {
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

    private fun refreshTelemetryUiStats() {
        val consents = _privacyConsents.value
        viewModelScope.launch(Dispatchers.IO) {
            val snap = telemetryCollector.statsSnapshot(consents)
            _telemetryBufferedCount.value = snap.buffered
            _telemetrySentBatches.value = snap.sentBatches
            _telemetryTotalSent.value = snap.totalSent
            _telemetryBatchPreview.value = snap.previewJson
        }
    }

    fun setTelemetryManifestUrl(raw: String) {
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

    fun refreshTelemetryManifest() {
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

    fun recordDpiLabTelemetrySample(
        censor: String,
        mode: String,
        splitPos: Int,
        fakeTtl: Int,
        entropy: Double,
        auc: Double,
        passChance: Int,
    ) {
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

    fun flushTelemetryNow() {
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

    fun clearTelemetryQueue() {
        telemetryCollector.clear()
        refreshTelemetryUiStats()
        pushToast(title = appStr(R.string.v2_tel_title), detail = "0 ev", tone = ToastTone.NEUTRAL)
    }

    fun setMotionDensity(density: MotionDensity) {
        _dev.value = _dev.value.copy(motionDensity = density)
    }

    fun learnedNetworkEntries(): List<NetworkKnowledgeEntryV2> =
        knowledgeStore.listAll(
            rememberPersistent = _privacyConsents.value.rememberNetworkStrategies,
            nowMs = System.currentTimeMillis(),
        ).values.sortedByDescending { it.updatedAtMs }

    fun forgetLearnedNetwork(networkKey: String) {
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

    fun syncNetworkCalendarDate(quiet: Boolean = false) {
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

    fun onLogoEasterEggTapped() {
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

    fun unlockEasterEgg(id: String, message: String) {
        val already = id in _easterEggsFound.value
        _easterEggsFound.value = _easterEggsFound.value + id
        pushToast(
            title = if (already) "Easter Egg" else "★ Easter Egg!",
            detail = message,
            tone = ToastTone.OK,
        )
    }

    fun refreshRecentReleases() {
        viewModelScope.launch(Dispatchers.IO) {
            val remote = GitHubUpdater.fetchRecentReleases(
                currentVersion = BuildConfig.VERSION_NAME,
                limit = 10,
                isCancelled = { false },
            )
            if (!remote.isNullOrEmpty()) {
                _recentReleases.value = remote
            }
        }
    }

    private fun recordTelemetryAsync(report: AvailabilityDiagReportDto) {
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

    fun setRememberNetworkStrategies(enabled: Boolean) {
        val updated = profileRepo.updatePrivacyConsents { it.copy(rememberNetworkStrategies = enabled) }
        _privacyConsents.value = updated
        knowledgeStore.setPersistenceEnabled(enabled)
        if (!enabled) {
            clearLearnedNetworkStrategies()
        }
    }

    fun setHistoryRetentionPolicy(policy: HistoryRetentionPolicy) {
        val nowMs = System.currentTimeMillis()
        val updated = profileRepo.updatePrivacyConsents { it.copy(historyRetention = policy) }
        _privacyConsents.value = updated
        qualityHistoryStore.applyRetentionPolicy(policy, nowMs)
        _qualityHistory.value = qualityHistoryStore.list(policy, nowMs)
    }

    fun clearQualityHistory() {
        qualityHistoryStore.clearAll()
        _qualityHistory.value = emptyList()
        pushToast(appStr(R.string.history_cleared_toast), tone = ToastTone.OK)
    }

    fun revertAutoTuneOverride() {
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

    fun promoteAutoTuneOverrideToProfile() {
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

    fun revokeAllOptionalBackgroundConsents() {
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
                allowExternalProxyScrapers = false,
                allowDnsTunneling = false,
                allowUnifiedPushBootstrap = false,
                allowExternalUrnetworkSdk = false,
                allowAnonymousTelemetry = false,
                rememberNetworkStrategies = false,
                historyRetention = HistoryRetentionPolicy.SESSION_ONLY,
            )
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

    fun confirmPendingProbeOnce() {
        val pending = _pendingProbeConsent.value ?: return
        _pendingProbeConsent.value = null
        val updated = profileRepo.updatePrivacyConsents { it.copy(lastActiveProbeMs = System.currentTimeMillis()) }
        _privacyConsents.value = updated
        pending.second.invoke()
    }

    fun dismissPendingProbeConsent() {
        _pendingProbeConsent.value = null
    }

    fun updateLocalCompatConfig(
        enabled: Boolean,
        updated: NodeKind.LocalCompat,
    ) {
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

    fun updateTelegramWsRelayUrl(rawUrl: String) {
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

    fun updateTelegramCfProxyConfig(enabled: Boolean, ws80: Boolean, rawDomains: String) {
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
    fun refreshTelegramCfProxyDomains() {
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

    fun applyCfProxyDraft(preserveCustomDomains: Boolean = true) {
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

    fun dismissCfProxyDraft() {
        _cfProxyDraft.value = null
    }

    fun applyBuiltinPreset(presetId: String) {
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

    fun saveCurrentAsNamedProfile(name: String) {
        val res = commandExecutor.createNamedProfile(name)
        if (res is ProfileCommandResult.Success) {
            handleCommandResult(res)
            pushToast(appStr(R.string.feedback_saved), detail = res.activeProfile.name, tone = ToastTone.OK)
        } else {
            handleCommandResult(res)
        }
    }

    fun switchNamedProfile(profileId: String) {
        val res = commandExecutor.switchProfile(profileId)
        if (res is ProfileCommandResult.Success) {
            handleCommandResult(res)
            pushToast(appStr(R.string.toast_profile_applied), detail = res.activeProfile.name, tone = ToastTone.OK)
        } else {
            handleCommandResult(res)
        }
    }

    fun deleteNamedProfile(profileId: String) {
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

    fun previewImportJson(rawJson: String) {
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

    fun previewImportFromUri(uri: Uri, onTextLoaded: (String) -> Unit) {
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

    fun cancelActiveImport() {
        importCancelSignal?.cancel()
        importJob?.cancel()
        _importBusy.value = false
    }

    fun applyImportedPreview(mode: ImportApplyMode = ImportApplyMode.CREATE_NEW) {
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

    fun dismissImportPreview() {
        _importPreview.value = null
        _importValidation.value = null
    }

    fun exportProfileToUri(uri: Uri) {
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

    fun rollbackLastKnownGood(confirmRelaxation: Boolean = false): RollbackAttemptResult {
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

    fun confirmPendingRollback(): Boolean =
        rollbackLastKnownGood(confirmRelaxation = true) == RollbackAttemptResult.APPLIED

    fun dismissPendingRollback() {
        _pendingRollback.value = null
    }

    fun exportProfileJson(): String = profileRepo.exportProfileJson(_profile.value)

    fun selectDiagnosticLevel(level: DiagnosticReportLevel) {
        if (_selectedDiagLevel.value != level) {
            _selectedDiagLevel.value = level
            diagCoordinator.invalidateForContext(currentDiagContextFingerprint())
        }
    }

    fun refreshDiagnosticsPreview(level: DiagnosticReportLevel = _selectedDiagLevel.value) {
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

    fun cancelDiagnosticReport() {
        diagCoordinator.cancel()
    }

    fun saveDiagnosticArtifactToUri(uri: Uri, expectedArtifactId: String) {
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

    fun runAvailabilityDiagnostics(
        mode: AvailabilityDiagMode,
        consentConfirmed: Boolean = false,
        role: String? = null,
        pack: String? = null,
    ) {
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

    private fun resolveCurrentNetworkStrategyKey(): String? {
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

    fun applyRecommendedDesync(
        mode: TcpDesyncMode,
        categoryModes: Map<String, TcpDesyncMode> = emptyMap(),
    ) {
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

    fun clearSniStrategyMap() {
        val nextNodes = _profile.value.nodes.map { node ->
            val cur = node.kind as? NodeKind.LocalCompat ?: return@map node
            node.copy(kind = cur.copy(sniStrategyMap = emptyMap()))
        }
        if (applyProfileUpdate(_profile.value.copy(nodes = nextNodes))) {
            pushToast(title = appStr(R.string.feedback_saved), tone = ToastTone.OK)
        }
    }

    fun setStrategyControlMode(mode: StrategyControlMode) {
        profileRepo.setStrategyControlMode(mode)
        _strategyControlMode.value = mode
        controller.syncStrategyControlMode()
        if (mode == StrategyControlMode.AUTONOMOUS) {
            pushToast(title = appStr(R.string.toast_autotune_enabled), tone = ToastTone.OK)
        } else {
            pushToast(title = appStr(R.string.toast_manual_mode_enabled), tone = ToastTone.WARN)
        }
    }

    fun cancelAutoTuneNow() {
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

    fun triggerAutoTuneNow(consentConfirmed: Boolean = false, role: String? = null, pack: String? = null) {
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

    fun clearLearnedNetworkStrategies() {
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

    fun toggleOnboardingQuad9Doh(enabled: Boolean) {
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

    fun setMandatoryTunnelDefault(enabled: Boolean) {
        val nextKind = if (enabled) AppRuleKind.MANDATORY_TUNNEL else AppRuleKind.AUTO
        val nextRule = _profile.value.defaultRule.copy(
            kind = nextKind,
            allowDirect = !enabled,
        )
        applyProfileUpdate(_profile.value.copy(defaultRule = nextRule))
    }

    private fun restoreCachedUpdateState(ctx: Context) {
        val cached = profileRepo.getCachedUpdateInfo() ?: return
        val curVer = SemVer.parseForUpdateComparison(BuildConfig.VERSION_NAME)
        val cachedVer = SemVer.parseForUpdateComparison(cached.latestTag)
        if (curVer == null || cachedVer == null || cachedVer <= curVer) {
            profileRepo.saveCachedUpdateInfo(null)
            GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
            cachedVerifiedApkFile = null
            _updateCachedApkReady.value = false
            _updateCachedSha256.value = null
            return
        }
        val activeInfo = cached.copy(isUpdateAvailable = true)
        _updateInfo.value = activeInfo
        val hit = GitHubUpdater.findReadyCachedApk(ctx, activeInfo)
        if (hit != null) {
            cachedVerifiedApkFile = hit.first
            _updateCachedApkReady.value = true
            _updateCachedSha256.value = hit.second
            _updateStatus.value = UpdateStatus.READY_TO_INSTALL
        } else {
            cachedVerifiedApkFile = null
            _updateCachedApkReady.value = false
            _updateCachedSha256.value = null
            _updateStatus.value = UpdateStatus.AVAILABLE
        }
        val lastPrompted = profileRepo.getLastPromptedUpdateTag()
        if (UpdateNotificationPolicy.shouldAutoShowModal(
                info = activeInfo,
                lastPromptedTag = lastPrompted,
                onboardingDone = _onboardingDone.value,
                needsRecovery = _profileLoadResult.value !is ProfileLoadResult.Ready,
            )
        ) {
            profileRepo.setLastPromptedUpdateTag(activeInfo.latestTag)
            _showUpdateModal.value = true
        }
    }

    fun openUpdateModal() {
        val info = _updateInfo.value ?: return
        if (info.isUpdateAvailable) {
            _showUpdateModal.value = true
        }
    }

    fun dismissUpdateModal() {
        _showUpdateModal.value = false
        _updateInfo.value?.let { info ->
            if (info.isUpdateAvailable) {
                profileRepo.setLastPromptedUpdateTag(info.latestTag)
            }
        }
    }

    fun onAppResumedForPendingUpdate() {
        if (!pendingInstallAfterPermission) return
        val ctx = getApplication<Application>()
        if (!GitHubUpdater.canInstallPackages(ctx)) return
        pendingInstallAfterPermission = false
        _updateWaitingInstallPermission.value = false
        viewModelScope.launch(Dispatchers.IO) {
            val info = _updateInfo.value
            val cachedFile = cachedVerifiedApkFile?.takeIf { it.isFile && it.length() > 0L }
                ?: info?.let { GitHubUpdater.findReadyCachedApk(ctx, it)?.also { h ->
                    cachedVerifiedApkFile = h.first
                    _updateCachedApkReady.value = true
                    _updateCachedSha256.value = h.second
                }?.first }
                ?: return@launch
            val sha = _updateCachedSha256.value ?: ""
            launchCachedApkInstall(ctx, cachedFile, sha)
        }
    }

    fun cancelUpdateOperation() {
        updateCheckCancelled.set(true)
        updateDownloadCancelled.set(true)
        updateCheckJob?.cancel()
        updateDownloadJob?.cancel()
        updateCheckJob = null
        updateDownloadJob = null
        _updateChecking.value = false
        _updateDownloading.value = false
        _updateProgress.value = null
        if (cachedVerifiedApkFile?.isFile == true && _updateCachedApkReady.value) {
            _updateStatus.value = UpdateStatus.READY_TO_INSTALL
            _updateStatusMsg.value = null
        } else {
            _updateStatus.value = UpdateStatus.CANCELLED
            _updateStatusMsg.value = "CANCELLED"
        }
    }

    fun checkForUpdates(quiet: Boolean = false) {
        if (_updateChecking.value) return
        updateCheckCancelled.set(false)
        _updateChecking.value = true
        val prevInfo = _updateInfo.value
        val prevStatus = _updateStatus.value
        if (!quiet || prevInfo == null || !prevInfo.isUpdateAvailable) {
            _updateStatus.value = UpdateStatus.CHECKING
        }
        if (!quiet) _updateStatusMsg.value = null
        updateCheckJob = viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val delayMs = _dev.value.artificialDelayMs
            if (!quiet && delayMs > 0L) delay(delayMs)
            val nowMs = System.currentTimeMillis()
            val cached = profileRepo.getCachedUpdateInfo()
            when (
                val res = GitHubUpdater.fetchLatestRelease(
                    cachedEtag = cached?.etag,
                    cachedInfo = cached,
                    isCancelled = { updateCheckCancelled.get() },
                )
            ) {
                is UpdateCheckResult.Success -> {
                    refreshRecentReleases()
                    val updatedConsent = profileRepo.updatePrivacyConsents {
                        it.copy(lastAutoUpdateCheckMs = nowMs)
                    }
                    _privacyConsents.value = updatedConsent
                    _updateInfo.value = res.info
                    if (updateCheckCancelled.get()) {
                        _updateStatus.value = UpdateStatus.CANCELLED
                    } else if (!res.info.isUpdateAvailable) {
                        profileRepo.saveCachedUpdateInfo(null)
                        GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
                        cachedVerifiedApkFile = null
                        _updateCachedApkReady.value = false
                        _updateCachedSha256.value = null
                        _showUpdateModal.value = false
                        _updateStatus.value = UpdateStatus.UP_TO_DATE
                        _updateStatusMsg.value = if (!quiet) "UP_TO_DATE" else null
                    } else {
                        profileRepo.saveCachedUpdateInfo(res.info)
                        val hit = GitHubUpdater.findReadyCachedApk(ctx, res.info)
                        if (hit != null) {
                            cachedVerifiedApkFile = hit.first
                            _updateCachedApkReady.value = true
                            _updateCachedSha256.value = hit.second
                            _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                        } else {
                            cachedVerifiedApkFile = null
                            _updateCachedApkReady.value = false
                            _updateCachedSha256.value = null
                            _updateStatus.value = UpdateStatus.AVAILABLE
                        }
                        val lastPrompted = profileRepo.getLastPromptedUpdateTag()
                        val autoShow = UpdateNotificationPolicy.shouldAutoShowModal(
                            info = res.info,
                            lastPromptedTag = lastPrompted,
                            onboardingDone = _onboardingDone.value,
                            needsRecovery = _profileLoadResult.value !is ProfileLoadResult.Ready,
                        )
                        if (!quiet || autoShow) {
                            profileRepo.setLastPromptedUpdateTag(res.info.latestTag)
                            _showUpdateModal.value = true
                        }
                    }
                }
                is UpdateCheckResult.Failure -> {
                    if (updateCheckCancelled.get()) {
                        _updateStatus.value = UpdateStatus.CANCELLED
                        if (!quiet) _updateStatusMsg.value = "CANCELLED"
                    } else if (quiet && prevInfo != null && prevInfo.isUpdateAvailable) {
                        _updateStatus.value = if (_updateCachedApkReady.value) {
                            UpdateStatus.READY_TO_INSTALL
                        } else if (prevStatus != UpdateStatus.CHECKING) {
                            prevStatus
                        } else {
                            UpdateStatus.AVAILABLE
                        }
                    } else {
                        _updateStatus.value = UpdateStatus.FAILED
                        if (!quiet) {
                            val tr = BootfiErrorTranslator.translateError(res.message, isRussianUi())
                            _updateStatusMsg.value = tr
                            pushToast(appStr(R.string.adv_updates_title), tr, ToastTone.ERR)
                        }
                    }
                }
            }
            _updateChecking.value = false
        }
    }

    private suspend fun launchCachedApkInstall(ctx: Context, file: File, sha256Hex: String) {
        val launchResult = withContext(Dispatchers.Main) {
            try {
                GitHubUpdater.launchApkInstallOrPermissionWithResult(ctx, file)
            } catch (ce: kotlinx.coroutines.CancellationException) {
                throw ce
            } catch (_: Throwable) {
                InstallLaunchResult.LAUNCH_FAILED
            }
        }
        when (launchResult) {
            InstallLaunchResult.LAUNCHED_INSTALLER -> {
                pendingInstallAfterPermission = false
                _updateWaitingInstallPermission.value = false
                _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                _updateStatusMsg.value = "INSTALL_LAUNCHED"
            }
            InstallLaunchResult.OPENED_UNKNOWN_SOURCES_SETTINGS -> {
                pendingInstallAfterPermission = true
                _updateWaitingInstallPermission.value = true
                _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                _updateStatusMsg.value = "INSTALL_PERM_NEEDED"
                withContext(Dispatchers.Main) {
                    pushToast(
                        title = appStr(R.string.adv_update_verified),
                        detail = appStr(R.string.upd_perm_resume_hint),
                        tone = ToastTone.WARN,
                    )
                }
            }
            InstallLaunchResult.LAUNCH_FAILED -> {
                _updateStatus.value = UpdateStatus.FAILED
                _updateStatusMsg.value = "INSTALL_LAUNCH_FAILED"
                withContext(Dispatchers.Main) {
                    pushToast(
                        title = appStr(R.string.upd_status_failed),
                        detail = "INSTALL_LAUNCH_FAILED",
                        tone = ToastTone.ERR,
                    )
                }
            }
            InstallLaunchResult.INCOMPATIBLE_APK -> {
                file.delete()
                GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
                cachedVerifiedApkFile = null
                _updateCachedApkReady.value = false
                _updateCachedSha256.value = null
                _updateStatus.value = UpdateStatus.FAILED
                _updateStatusMsg.value = appStr(R.string.upd_status_failed)
            }
        }
        if (launchResult == InstallLaunchResult.LAUNCHED_INSTALLER && sha256Hex.isNotBlank()) {
            withContext(Dispatchers.Main) {
                pushToast(
                    title = appStr(R.string.adv_update_verified),
                    detail = "SHA-256: ${sha256Hex.take(12)}…",
                    tone = ToastTone.OK,
                )
            }
        }
    }

    fun downloadAndInstallUpdate() {
        val info = _updateInfo.value ?: return
        if (_updateDownloading.value) return
        val ctx = getApplication<Application>()
        val cachedHit = cachedVerifiedApkFile?.takeIf { it.isFile && it.length() > 0L }?.let {
            it to (_updateCachedSha256.value ?: "")
        }
        if (cachedHit != null) {
            viewModelScope.launch(Dispatchers.IO) {
                val validated = GitHubUpdater.findReadyCachedApk(ctx, info)
                if (validated != null) {
                    cachedVerifiedApkFile = validated.first
                    _updateCachedApkReady.value = true
                    _updateCachedSha256.value = validated.second
                    launchCachedApkInstall(ctx, validated.first, validated.second)
                } else {
                    cachedVerifiedApkFile = null
                    _updateCachedApkReady.value = false
                    startNetworkApkDownload(ctx, info)
                }
            }
            return
        }
        startNetworkApkDownload(ctx, info)
    }

    private fun startNetworkApkDownload(ctx: Context, info: AppUpdateInfo) {
        updateDownloadCancelled.set(false)
        _updateDownloading.value = true
        _updateStatus.value = UpdateStatus.DOWNLOADING
        _updateProgress.value = UpdateDownloadProgress("download", 0f, 0L, info.apkAsset?.size ?: 0L)
        _updateStatusMsg.value = null
        updateDownloadJob = viewModelScope.launch(Dispatchers.IO) {
            val dl = GitHubUpdater.downloadAndVerifyApk(
                context = ctx,
                info = info,
                isCancelled = { updateDownloadCancelled.get() },
            ) { bytes, total, stage ->
                if (stage == "verify") {
                    _updateStatus.value = UpdateStatus.VERIFYING
                }
                val frac = if (total > 0L) (bytes.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f
                _updateProgress.value = UpdateDownloadProgress(stage, frac, bytes, total)
            }
            when (dl) {
                is UpdateDownloadResult.VerifiedApk -> {
                    cachedVerifiedApkFile = dl.file
                    _updateCachedApkReady.value = true
                    _updateCachedSha256.value = dl.sha256Hex
                    _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                    _updateProgress.value = null
                    _updateDownloading.value = false
                    launchCachedApkInstall(ctx, dl.file, dl.sha256Hex)
                    return@launch
                }
                UpdateDownloadResult.Cancelled -> {
                    _updateStatus.value = UpdateStatus.CANCELLED
                    _updateStatusMsg.value = "CANCELLED"
                }
                is UpdateDownloadResult.Failure -> {
                    _updateStatus.value = UpdateStatus.FAILED
                    val tr = BootfiErrorTranslator.translateError(dl.message, isRussianUi())
                    _updateStatusMsg.value = tr
                    withContext(Dispatchers.Main) {
                        pushToast(appStr(R.string.adv_updates_title), tr, ToastTone.ERR)
                    }
                }
            }
            _updateProgress.value = null
            _updateDownloading.value = false
        }
    }

    private fun applyProfileUpdate(candidate: ProfileConfig): Boolean {
        val expectedRev = _profile.value.revision
        val res = commandExecutor.editActiveProfile(expectedRevision = expectedRev) { candidate }
        return handleCommandResult(res)
    }

    private fun handleCommandResult(res: ProfileCommandResult): Boolean = when (res) {
        is ProfileCommandResult.Success -> {
            _validationBanner.value = null
            _profile.value = res.activeProfile
            _savedProfiles.value = res.savedProfiles
            val refreshed = profileRepo.loadState(secretStore)
            _profileLoadResult.value = refreshed
            if (refreshed is ProfileLoadResult.Ready) {
                _missingSecretRefs.value = refreshed.missingSecretRefs
            }
            diagCoordinator.invalidateForContext(currentDiagContextFingerprint())
            _routePreview.value = RoutePreviewState.Idle
            controller.reloadPolicy()
            true
        }
        is ProfileCommandResult.ValidationFailed -> {
            val firstErr = res.errors.firstOrNull()
            val msg = if (firstErr != null) {
                BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
            } else {
                BootfiErrorTranslator.translateError("Invalid rule", isRussianUi())
            }
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            false
        }
        is ProfileCommandResult.RevisionConflict -> {
            val refreshed = profileRepo.loadState(secretStore)
            applyLoadedState(refreshed)
            pushToast(appStr(R.string.cf_draft_stale), tone = ToastTone.WARN)
            false
        }
        ProfileCommandResult.UndoExpired,
        is ProfileCommandResult.UndoConflict,
        -> {
            pushToast(appStr(R.string.banner_validation_title), tone = ToastTone.WARN)
            false
        }
        is ProfileCommandResult.StorageOrSecretError -> {
            val msg = BootfiErrorTranslator.translateError(res.message, isRussianUi())
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            false
        }
    }

    private fun validateProfileWithCore(profile: ProfileConfig): ValidationReportDto {
        val raw = runCatching {
            NativeEngine.nativeValidateConfig(BootfiJson.encodeToString(profile), ownPackage)
        }.getOrNull() ?: return ValidationReportDto(
            valid = false,
            errors = listOf(
                org.bootfi.android.model.ValidationErrorDto(
                    path = "native",
                    code = "native_unavailable",
                    message = "Native config validator unavailable",
                ),
            ),
        )
        return runCatching { BootfiJson.decodeFromString<ValidationReportDto>(raw) }
            .getOrElse { ValidationReportDto(valid = false) }
    }

    // --- Stacked Domain Profiles, Smart DNS, Manual App DNS, WSS Relay & Live Calibration ---

    private fun detectPhysicalNetworkNow(): LivePhysicalNetwork {
        val svcState = BootfiVpnService.globalState.value
        if (svcState.sessionId != null && svcState.networkState.generation > 0L) {
            val net = svcState.networkState
            val kind = when (net.transport.lowercase()) {
                "wifi" -> PhysicalNetworkKind.WIFI
                "cellular" -> PhysicalNetworkKind.CELLULAR
                "none" -> PhysicalNetworkKind.NONE
                else -> PhysicalNetworkKind.OTHER
            }
            val dns = net.dnsServers
            val key = if (kind == PhysicalNetworkKind.NONE) {
                null
            } else {
                NetworkStrategyKey.fromNetworkState(net.transport, dns)
            }
            return LivePhysicalNetwork(
                kind = kind,
                transport = net.transport,
                networkKey = key,
                dnsServers = dns,
            )
        }
        val cm = getApplication<Application>()
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
        val physical = NetworkMonitor.selectPhysicalNetwork(cm)
            ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
        val caps = cm.getNetworkCapabilities(physical)
            ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
        val kind = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalNetworkKind.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalNetworkKind.CELLULAR
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) -> PhysicalNetworkKind.OTHER
            else -> PhysicalNetworkKind.NONE
        }
        val transportStr = when (kind) {
            PhysicalNetworkKind.WIFI -> "wifi"
            PhysicalNetworkKind.CELLULAR -> "cellular"
            PhysicalNetworkKind.OTHER -> "other"
            PhysicalNetworkKind.NONE -> "none"
        }
        val dns = if (kind == PhysicalNetworkKind.NONE) {
            emptyList()
        } else {
            cm.getLinkProperties(physical)?.dnsServers
                ?.mapNotNull { it.hostAddress?.substringBefore('%') }
                .orEmpty()
        }
        val key = if (kind == PhysicalNetworkKind.NONE) {
            null
        } else {
            NetworkStrategyKey.fromNetworkState(transportStr, dns)
        }
        return LivePhysicalNetwork(
            kind = kind,
            transport = transportStr,
            networkKey = key,
            dnsServers = dns,
        )
    }

    private fun registerPhysicalNetworkCallback() {
        val cm = getApplication<Application>()
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                _livePhysicalNetwork.value = detectPhysicalNetworkNow()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                _livePhysicalNetwork.value = detectPhysicalNetworkNow()
            }

            override fun onLost(network: Network) {
                _livePhysicalNetwork.value = detectPhysicalNetworkNow()
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        }
    }

    override fun onCleared() {
        super.onCleared()
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getApplication<Application>()
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        runCatching { cm?.unregisterNetworkCallback(cb) }
    }

    fun setRulePrecedence(mode: RulePrecedenceMode) {
        val cur = _profile.value
        if (cur.rulePrecedence == mode) return
        applyProfileUpdate(cur.copy(rulePrecedence = mode))
    }

    fun toggleDomainProfile(profileId: String) {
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

    fun moveDomainProfile(profileId: String, delta: Int) {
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

    fun upsertDomainProfile(domainProfile: DomainProfileConfig) {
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

    fun deleteDomainProfile(profileId: String) {
        val cur = _profile.value
        val target = cur.domainProfiles.firstOrNull { it.id == profileId } ?: return
        if (target.builtin) return
        applyProfileUpdate(cur.copy(domainProfiles = cur.domainProfiles.filterNot { it.id == profileId }))
    }

    fun toggleDomainRule(profileId: String, ruleId: String) {
        val cur = _profile.value
        val next = cur.domainProfiles.map { dp ->
            if (dp.id != profileId) dp
            else dp.copy(rules = dp.rules.map { r -> if (r.id == ruleId) r.copy(enabled = !r.enabled) else r })
        }
        applyProfileUpdate(cur.copy(domainProfiles = next))
    }

    fun moveDomainRule(profileId: String, ruleId: String, delta: Int) {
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

    fun upsertDomainRule(profileId: String, rule: DomainServiceRule) {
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

    fun deleteDomainRule(profileId: String, ruleId: String) {
        val cur = _profile.value
        val next = cur.domainProfiles.map { dp ->
            if (dp.id != profileId) dp
            else dp.copy(rules = dp.rules.filterNot { it.id == ruleId })
        }
        applyProfileUpdate(cur.copy(domainProfiles = next))
    }

    fun setAppDnsOverride(packageName: String, dnsOverride: DnsConfig?) {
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

    fun saveWssRelayNode(
        existingId: String?,
        name: String,
        url: String,
        authToken: String?,
        clearToken: Boolean = false,
        sniOverride: String? = null,
        desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        allowIpv6: Boolean = false,
        backupUrls: List<String>? = null,
        priority: Int? = null,
    ) {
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

    private fun isPrivateIpv4Literal(raw: String): Boolean {
        val parts = raw.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val a = octets[0]
        val b = octets[1]
        return a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b in 16..31) || (a == 169 && b == 254)
    }

    private fun isPrivateIpv6Literal(raw: String): Boolean {
        val s = raw.removePrefix("[").removeSuffix("]").lowercase()
        return s == "::1" || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("fe80:")
    }

    fun previewDomainRoute(domain: String, packageName: String? = null) {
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

    fun cancelNetworkCalibration() {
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

    fun runNetworkCalibration(
        mode: AvailabilityDiagMode = AvailabilityDiagMode.FULL,
        overrideProfile: ProfileConfig? = null,
        overrideConsents: PrivacyConsentState? = null,
        onFinished: ((Boolean) -> Unit)? = null,
    ) {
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
            val raw = runCatching {
                calibrationDiagnostics.run(req, secretsJson, callbacks) { calibrationSeq.get() == seq }
            }.getOrElse { err ->
                nativeErr = err.message ?: err.javaClass.simpleName
                null
            }
            val parsed = raw?.let { rawStr ->
                runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rawStr) }
                    .getOrElse { err ->
                        nativeErr = "Decode error: ${err.message ?: err.javaClass.simpleName}"
                        null
                    }
            }
            if (seq != calibrationSeq.get()) return@launch
            val nowMs = System.currentTimeMillis()
            val currentNetwork = detectPhysicalNetworkNow()
            if (phys.kind != currentNetwork.kind || phys.networkKey != currentNetwork.networkKey ||
                (overrideProfile == null && profileSnap != DomainProfileDefaults.enforceExternalNodeGate(_profile.value))
            ) {
                _calibration.value = _calibration.value.copy(inProgress = false, errorMessage = appStr(R.string.tune_wait_link))
                withContext(Dispatchers.Main) { onFinished?.invoke(false) }
                return@launch
            }
            if (parsed != null && parsed.ok) {
                _availabilityDiagReport.value = parsed
                val learned = AutoTuneResult.from(parsed, mode).learn(profileSnap, null, nowMs)?.copy(
                    tuningContext = AutonomousStrategyPlanner.tuningContext(profileSnap, consentsSnap.consentRevision),
                )
                val netKey = phys.networkKey?.takeIf { it.isNotBlank() }
                    ?: NetworkStrategyKey.fromNetworkState(phys.transport, phys.dnsServers)
                val remember = consentsSnap.rememberNetworkStrategies
                if (!netKey.isNullOrBlank() && learned != null && mode == AvailabilityDiagMode.FULL && overrideProfile == null) {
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
                            confidence = NetworkConfidence.CONTINUOUS_LINK,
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

    fun completeOnboardingWithProfiles(
        enabledProfileIds: Set<String>,
        startVpn: Boolean = false,
        onRequestPermission: (Intent) -> Unit = {},
    ) {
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
}
