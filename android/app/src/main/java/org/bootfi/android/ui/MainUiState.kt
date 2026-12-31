package org.bootfi.android.ui

import org.bootfi.android.BuildConfig
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.CfProxyRefreshDraft
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.ParsedNodeImport
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.AsnPriorsResponseDto
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.CloudflareAutoDeployUiState
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.EffectiveFieldDiff
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerDiagResultDto
import org.bootfi.android.model.PresetUpgradeProposal
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileDifferenceItem
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.data.BootfiReleaseHistory
import org.bootfi.android.data.CalendarContext
import org.bootfi.android.data.ReleaseHistoryEntry
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.TelemetryManifestState
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.EphemeralDatePopup
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.ColorBlindMode
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX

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
    val colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    val isWinterSeason: Boolean = false,
    val motionDensity: org.bootfi.android.ui.components.MotionDensity = org.bootfi.android.ui.components.MotionDensity.MAX,
    val reducedMotion: Boolean = false,
    val slowMotion: Boolean = false,
)

data class PersonalWorkerUiState(
    val config: PersonalWorkerConfig = PersonalWorkerConfig(),
    val hasStoredToken: Boolean = false,
    val probing: Boolean = false,
    val diagRunning: Boolean = false,
    val lastDiagResult: PersonalWorkerDiagResultDto? = null,
    val priorsLoading: Boolean = false,
    val lastPriors: AsnPriorsResponseDto? = null,
    val turnRefreshing: Boolean = false,
    val syncBusy: Boolean = false,
    val lastStatusMessage: String? = null,
    val lastErrorMessage: String? = null,
    val autoDeploy: CloudflareAutoDeployUiState = CloudflareAutoDeployUiState(),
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
    val colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    val appLanguage: AppLanguage = AppLanguage.SYSTEM,
    val toasts: List<BootfiToast> = emptyList(),
    val dev: DevUiSettings = DevUiSettings(),
    val calendar: CalendarContext = SeasonalCalendarResolver.resolve(isRussian = true),
    val calendarSyncing: Boolean = false,
    val infoCalendarEnabled: Boolean = true,
    val ephemeralDatePopup: EphemeralDatePopup? = null,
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
    val installedPlugins: List<org.bootfi.android.model.InstalledPluginRecord> = emptyList(),
    val trustedPluginSigners: List<String> = emptyList(),
    val pluginProbeResults: Map<String, org.bootfi.android.model.PluginProbeResultDto> = emptyMap(),
    val wellbeing: WellbeingUiState = WellbeingUiState(),
    val personalWorker: PersonalWorkerUiState = PersonalWorkerUiState(),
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
