package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiProjectInfo
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.ReleaseNotesFormatter
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.RollbackAttemptResult
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.DiagnosticsSkeleton
import org.bootfi.android.ui.components.DpiLabSection
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.LogWaterfallCanvas
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.SkeletonBlock
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.UpdateShaMatrixCanvas
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

enum class SystemDestination { HUB, NET, DIAGNOSTICS, PROFILES, PRIVACY, UPDATES, DEV }

private enum class EventFilter { ALL, TUNNEL, BYPASS, DNS, BLOCKED }

private enum class HistoryCategoryFilter { ALL, NETWORK, POLICY, PROBES }

@Composable
fun SystemScreen(
    state: MainUiState,
    destination: SystemDestination,
    onSelectDestination: (SystemDestination) -> Unit,
    hasVpnConsent: Boolean,
    onOpenAppearance: () -> Unit,
    onSelectLanguage: (AppLanguage) -> Unit,
    onVersionTapped: () -> Boolean,
    onSetDevModeEnabled: (Boolean) -> Unit,
    onUpdateDev: ((DevUiSettings) -> DevUiSettings) -> Unit,
    onTriggerTimedSkeleton: () -> Unit,
    onReopenOnboarding: () -> Unit,
    onOpenLockdownDialog: () -> Unit,
    onToggleVpn: () -> Unit,
    onReloadPolicy: () -> Unit,
    onValidateProfile: () -> Unit,
    onClearProbes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
    onSelectDiagnosticLevel: (DiagnosticReportLevel) -> Unit,
    onRefreshDiagnostics: (DiagnosticReportLevel) -> Unit,
    onCancelDiagnosticReport: () -> Unit,
    onSaveDiagnosticArtifact: (Uri, String) -> Unit,
    onPreviewRoute: (String?, String, PreviewDestinationKindDto, Boolean) -> Unit,
    onRunAvailabilityDiagnostics: (AvailabilityDiagMode) -> Unit,
    onApplyRecommendedDesync: (TcpDesyncMode, Map<String, TcpDesyncMode>) -> Unit,
    onProbeAllNodes: () -> Unit,
    onSetAutoRouting: (Boolean) -> Unit,
    onUpdateMtu: (Int, Int) -> Unit,
    onUpdateLocalCompat: (Boolean, NodeKind.LocalCompat) -> Unit,
    onUpdateTelegramWsRelayUrl: (String) -> Unit,
    onUpdateTelegramCfProxy: (Boolean, Boolean, String) -> Unit,
    onRefreshTelegramCfProxyDomains: () -> Unit,
    onApplyCfProxyDraft: (Boolean) -> Unit,
    onDismissCfProxyDraft: () -> Unit,
    onClearSniStrategyMap: () -> Unit,
    onSetStrategyControlMode: (StrategyControlMode) -> Unit,
    onRetuneStrategiesNow: () -> Unit,
    onClearLearnedNetworks: () -> Unit,
    onExportProfile: () -> String,
    onExportProfileToUri: (Uri) -> Unit,
    onPreviewImport: (String) -> Unit,
    onPreviewImportFromUri: (Uri, (String) -> Unit) -> Unit,
    onCancelImport: () -> Unit,
    onApplyImport: (ImportApplyMode) -> Unit,
    onDismissImport: () -> Unit,
    onAcceptPresetUpgrade: () -> Unit,
    onKeepMinePreset: () -> Unit,
    onRollback: () -> RollbackAttemptResult,
    onConfirmRollback: () -> Boolean,
    onDismissRollback: () -> Unit,
    onSaveNamedProfile: (String) -> Unit,
    onSwitchNamedProfile: (String) -> Unit,
    onDeleteNamedProfile: (String) -> Unit,
    onApplyBuiltinPreset: (String) -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadInstallUpdate: () -> Unit,
    onOpenUpdateModal: () -> Unit = {},
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onCancelUpdate: () -> Unit = {},
    onSetBackgroundAutoTuneProbes: (Boolean) -> Unit = {},
    onSetAllowExternalCfProxyRelay: (Boolean) -> Unit = {},
    onSetAllowSignedWasmTransports: (Boolean) -> Unit = {},
    onSetAllowExternalProxyScrapers: (Boolean) -> Unit = {},
    onSetAllowDnsTunneling: (Boolean) -> Unit = {},
    onSetAllowUnifiedPushBootstrap: (Boolean) -> Unit = {},
    onSetAllowExternalUrnetworkSdk: (Boolean) -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
    onSetRememberNetworkStrategies: (Boolean) -> Unit = {},
    onSetHistoryRetentionPolicy: (HistoryRetentionPolicy) -> Unit = {},
    onRevokeAllOptionalConsents: () -> Unit = {},
    onClearQualityHistory: () -> Unit = {},
    onNavigateApps: () -> Unit = {},
    onNavigateConnections: () -> Unit = {},
    onNavigateProtection: () -> Unit = {},
    onOpenNotificationsCalendar: () -> Unit = {},
    onOpenAutoTuneCenter: () -> Unit = {},
    onSetMotionDensity: (MotionDensity) -> Unit = {},
    onSetTelemetryManifestUrl: (String) -> Unit = {},
    onRefreshTelemetryManifest: () -> Unit = {},
    onRecordDpiLabSample: (String, String, Int, Int, Double, Double, Int) -> Unit = { _, _, _, _, _, _, _ -> },
    onFlushTelemetryNow: () -> Unit = {},
    onClearTelemetryQueue: () -> Unit = {},
    onRefreshRecentReleases: () -> Unit = {},
    onOpenDpiLab: () -> Unit = {},
    onOpenCfWorkerWizard: () -> Unit = {},
    onOpenTelegramCfWizard: () -> Unit = {},
    onEnsureAppsLoaded: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    var showLanguageDialog by remember { mutableStateOf(false) }

    val activeDest = if (destination == SystemDestination.DEV && !state.dev.devModeEnabled) {
        SystemDestination.HUB
    } else {
        destination
    }

    if (showLanguageDialog) {
        LanguagePickerDialog(
            selected = state.appLanguage,
            onSelect = { lang ->
                showLanguageDialog = false
                onSelectLanguage(lang)
            },
            onDismiss = { showLanguageDialog = false },
        )
    }

    @Composable
    fun destinationTitle(dest: SystemDestination): String = when (dest) {
        SystemDestination.HUB -> stringResource(R.string.tab_system)
        SystemDestination.NET -> stringResource(R.string.settings_hub_net_title)
        SystemDestination.DIAGNOSTICS -> stringResource(R.string.settings_hub_diag_title)
        SystemDestination.PROFILES -> stringResource(R.string.settings_hub_profiles_title)
        SystemDestination.PRIVACY -> stringResource(R.string.settings_hub_privacy_title)
        SystemDestination.UPDATES -> stringResource(R.string.settings_hub_updates_title)
        SystemDestination.DEV -> stringResource(R.string.settings_hub_dev_title)
    }

    @Composable
    fun renderDetailContent(dest: SystemDestination) {
        when (dest) {
            SystemDestination.HUB -> {}
            SystemDestination.DIAGNOSTICS -> LogSubSection(
                state = state,
                onSelectDiagnosticLevel = onSelectDiagnosticLevel,
                onRefreshDiagnostics = onRefreshDiagnostics,
                onCancelDiagnosticReport = onCancelDiagnosticReport,
                onSaveDiagnosticArtifact = onSaveDiagnosticArtifact,
                onPreviewRoute = onPreviewRoute,
                onRunAvailabilityDiagnostics = onRunAvailabilityDiagnostics,
                onApplyRecommendedDesync = onApplyRecommendedDesync,
                onProbeAllNodes = onProbeAllNodes,
                onPushToast = onPushToast,
                onClearQualityHistory = onClearQualityHistory,
            )
            SystemDestination.NET -> NetworkSubSection(
                state = state,
                onSetAutoRouting = onSetAutoRouting,
                onUpdateMtu = onUpdateMtu,
                onUpdateLocalCompat = onUpdateLocalCompat,
                onUpdateTelegramWsRelayUrl = onUpdateTelegramWsRelayUrl,
                onUpdateTelegramCfProxy = onUpdateTelegramCfProxy,
                onRefreshTelegramCfProxyDomains = onRefreshTelegramCfProxyDomains,
                onApplyCfProxyDraft = onApplyCfProxyDraft,
                onDismissCfProxyDraft = onDismissCfProxyDraft,
                onClearSniStrategyMap = onClearSniStrategyMap,
                onSetStrategyControlMode = onSetStrategyControlMode,
                onRetuneStrategiesNow = onRetuneStrategiesNow,
                onClearLearnedNetworks = onClearLearnedNetworks,
                onOpenAutoTuneCenter = onOpenAutoTuneCenter,
                onSetAllowAnonymousTelemetry = onSetAllowAnonymousTelemetry,
                onSetTelemetryManifestUrl = onSetTelemetryManifestUrl,
                onRefreshTelemetryManifest = onRefreshTelemetryManifest,
                onSetTelemetryEndpointUrl = onSetTelemetryEndpointUrl,
                onRecordDpiLabSample = onRecordDpiLabSample,
                onFlushTelemetryNow = onFlushTelemetryNow,
                onClearTelemetryQueue = onClearTelemetryQueue,
                onOpenCfWorkerWizard = onOpenCfWorkerWizard,
                onOpenTelegramCfWizard = onOpenTelegramCfWizard,
            )
            SystemDestination.PROFILES -> ProfilesSubSection(
                state = state,
                onExportProfile = onExportProfile,
                onExportProfileToUri = onExportProfileToUri,
                onPreviewImport = onPreviewImport,
                onPreviewImportFromUri = onPreviewImportFromUri,
                onCancelImport = onCancelImport,
                onApplyImport = onApplyImport,
                onDismissImport = onDismissImport,
                onAcceptPresetUpgrade = onAcceptPresetUpgrade,
                onKeepMinePreset = onKeepMinePreset,
                onRollback = onRollback,
                onConfirmRollback = onConfirmRollback,
                onDismissRollback = onDismissRollback,
                onSaveNamedProfile = onSaveNamedProfile,
                onSwitchNamedProfile = onSwitchNamedProfile,
                onDeleteNamedProfile = onDeleteNamedProfile,
                onApplyBuiltinPreset = onApplyBuiltinPreset,
                onPushToast = onPushToast,
            )
            SystemDestination.PRIVACY -> PrivacyCenterScreen(
                state = state,
                onSetAutoCheckUpdates = onSetAutoCheckUpdates,
                onSetBackgroundAutoTuneProbes = onSetBackgroundAutoTuneProbes,
                onSetAllowExternalCfProxyRelay = onSetAllowExternalCfProxyRelay,
                onSetAllowSignedWasmTransports = onSetAllowSignedWasmTransports,
                onSetAllowExternalProxyScrapers = onSetAllowExternalProxyScrapers,
                onSetAllowDnsTunneling = onSetAllowDnsTunneling,
                onSetAllowUnifiedPushBootstrap = onSetAllowUnifiedPushBootstrap,
                onSetAllowExternalUrnetworkSdk = onSetAllowExternalUrnetworkSdk,
                onSetAllowAnonymousTelemetry = onSetAllowAnonymousTelemetry,
                onSetTelemetryEndpointUrl = onSetTelemetryEndpointUrl,
                onSetRememberNetworkStrategies = onSetRememberNetworkStrategies,
                onSetHistoryRetentionPolicy = onSetHistoryRetentionPolicy,
                onRevokeAllOptionalConsents = onRevokeAllOptionalConsents,
                onClearLearnedNetworks = onClearLearnedNetworks,
                onClearQualityHistory = onClearQualityHistory,
                onOpenUpdates = { onSelectDestination(SystemDestination.UPDATES) },
                onOpenNetworkSettings = { onSelectDestination(SystemDestination.NET) },
                onOpenDiagnostics = { onSelectDestination(SystemDestination.DIAGNOSTICS) },
                onNavigateApps = onNavigateApps,
                onNavigateConnections = onNavigateConnections,
                onNavigateProtection = onNavigateProtection,
                onOpenDpiLab = onOpenDpiLab,
            )
            SystemDestination.UPDATES -> UpdatesSubSection(
                state = state,
                onVersionTapped = {
                    val unlocked = onVersionTapped()
                    if (unlocked && dest != SystemDestination.DEV) {
                        onSelectDestination(SystemDestination.DEV)
                    }
                },
                onOpenAppearance = onOpenAppearance,
                onCheckUpdates = onCheckUpdates,
                onDownloadInstallUpdate = onDownloadInstallUpdate,
                onOpenUpdateModal = onOpenUpdateModal,
                onSetAutoCheckUpdates = onSetAutoCheckUpdates,
                onCancelUpdate = onCancelUpdate,
                onRefreshRecentReleases = onRefreshRecentReleases,
            )
            SystemDestination.DEV -> DeveloperSection(
                state = state,
                hasVpnConsent = hasVpnConsent,
                onSetDevModeEnabled = onSetDevModeEnabled,
                onUpdateDev = onUpdateDev,
                onTriggerTimedSkeleton = onTriggerTimedSkeleton,
                onReopenOnboarding = onReopenOnboarding,
                onOpenLockdownDialog = onOpenLockdownDialog,
                onToggleVpn = onToggleVpn,
                onProbeAllNodes = onProbeAllNodes,
                onReloadPolicy = onReloadPolicy,
                onValidateProfile = onValidateProfile,
                onClearProbes = onClearProbes,
                onPushToast = onPushToast,
                onBuildDiagnosticsReport = onRefreshDiagnostics,
                onPreviewRoute = onPreviewRoute,
                onSetMotionDensity = onSetMotionDensity,
                onEnsureAppsLoaded = onEnsureAppsLoaded,
            )
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isWide = maxWidth >= 680.dp

        if (isWide) {
            val detailDest = if (activeDest == SystemDestination.HUB) SystemDestination.NET else activeDest
            Row(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier
                        .width(290.dp)
                        .fillMaxHeight()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 14.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    SettingsHubMenu(
                        state = state,
                        selectedDestination = detailDest,
                        onSelectDestination = onSelectDestination,
                        onOpenAppearance = onOpenAppearance,
                        onOpenLanguage = { showLanguageDialog = true },
                        onOpenNotificationsCalendar = onOpenNotificationsCalendar,
                    )
                }
                VerticalDivider(thickness = colors.borderWidth, color = colors.border)
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 18.dp),
                    verticalArrangement = Arrangement.spacedBy(18.dp),
                ) {
                    Text(
                        text = destinationTitle(detailDest),
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.fg,
                    )
                    renderDetailContent(detailDest)
                }
            }
        } else {
            BackHandler(enabled = activeDest != SystemDestination.HUB) {
                onSelectDestination(SystemDestination.HUB)
            }

            if (activeDest == SystemDestination.HUB) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 18.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    SettingsHubMenu(
                        state = state,
                        selectedDestination = null,
                        onSelectDestination = onSelectDestination,
                        onOpenAppearance = onOpenAppearance,
                        onOpenLanguage = { showLanguageDialog = true },
                        onOpenNotificationsCalendar = onOpenNotificationsCalendar,
                    )
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 18.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(18.dp),
                ) {
                    renderDetailContent(activeDest)
                }
            }
        }
    }
}

@Composable
private fun SettingsHubMenu(
    state: MainUiState,
    selectedDestination: SystemDestination?,
    onSelectDestination: (SystemDestination) -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenLanguage: () -> Unit,
    onOpenNotificationsCalendar: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val primaryCompat = state.profile.nodes
        .sortedBy { it.priority }
        .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
        ?.kind as? NodeKind.LocalCompat

    val transportLabel = when (state.service.networkState.transport.lowercase()) {
        "wifi" -> stringResource(R.string.net_transport_wifi)
        "cellular" -> stringResource(R.string.net_transport_cellular)
        "ethernet" -> stringResource(R.string.net_transport_ethernet)
        else -> stringResource(R.string.net_transport_other)
    }
    val modeName = if (state.strategyControlMode == StrategyControlMode.MANUAL) {
        stringResource(R.string.autotune_badge_manual)
    } else {
        stringResource(R.string.autotune_badge_auto)
    }
    val netSummary = "$modeName · $transportLabel · ${(primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO).name.lowercase()}"
    val themeSummary = when (state.themeMode) {
        BootfiThemeMode.SYSTEM -> stringResource(R.string.theme_system)
        BootfiThemeMode.LIGHT -> stringResource(R.string.theme_light)
        BootfiThemeMode.LIGHT_HIGH_CONTRAST -> stringResource(R.string.theme_light_hc)
        BootfiThemeMode.DARK -> stringResource(R.string.theme_dark)
        BootfiThemeMode.DARK_HIGH_CONTRAST -> stringResource(R.string.theme_dark_hc)
    }
    val langSummary = when (state.appLanguage) {
        AppLanguage.SYSTEM -> stringResource(R.string.lang_system)
        AppLanguage.RU -> stringResource(R.string.lang_ru)
        AppLanguage.EN -> stringResource(R.string.lang_en)
    }

    val isRussian = isRussianLocale()
    val enabledBgCount = listOf(
        state.privacyConsents.autoCheckUpdates,
        state.privacyConsents.backgroundAutoTuneProbes,
        state.privacyConsents.allowExternalCfProxyRelay,
        state.privacyConsents.allowSignedWasmTransports,
        state.privacyConsents.allowExternalProxyScrapers,
        state.privacyConsents.allowDnsTunneling,
        state.privacyConsents.allowUnifiedPushBootstrap,
        state.privacyConsents.allowExternalUrnetworkSdk,
        state.privacyConsents.allowAnonymousTelemetry,
    ).count { it }

    BootfiCard(
        kicker = if (isRussian) "Настройки системы" else "System settings",
        contentPadding = 10.dp,
    ) {
        SettingsHubRow(
            icon = Icons.Outlined.Tune,
            title = stringResource(R.string.settings_hub_net_title),
            subtitle = netSummary,
            selected = selectedDestination == SystemDestination.NET,
            onClick = { onSelectDestination(SystemDestination.NET) },
        )
        SettingsHubRow(
            icon = Icons.Outlined.MonitorHeart,
            title = stringResource(R.string.settings_hub_diag_title),
            subtitle = stringResource(
                R.string.settings_hub_diag_sub_fmt,
                state.service.diagnostics.activeFlows,
                state.service.diagnostics.blockedFlows,
            ),
            selected = selectedDestination == SystemDestination.DIAGNOSTICS,
            onClick = { onSelectDestination(SystemDestination.DIAGNOSTICS) },
        )
        SettingsHubRow(
            icon = Icons.Outlined.Description,
            title = stringResource(R.string.settings_hub_profiles_title),
            subtitle = "${state.profile.name} · r${state.profile.revision}",
            selected = selectedDestination == SystemDestination.PROFILES,
            onClick = { onSelectDestination(SystemDestination.PROFILES) },
        )
        SettingsHubRow(
            icon = Icons.Outlined.Notifications,
            title = stringResource(R.string.v2_hub_notif_calendar),
            subtitle = stringResource(R.string.v2_hub_notif_calendar_sub),
            selected = false,
            onClick = onOpenNotificationsCalendar,
        )
        SettingsHubRow(
            icon = Icons.Outlined.Palette,
            title = stringResource(R.string.appearance_title),
            subtitle = "$themeSummary · ${state.accentHex}",
            selected = false,
            trailingSwatchHex = state.accentHex,
            onClick = onOpenAppearance,
        )
        SettingsHubRow(
            icon = Icons.Outlined.Language,
            title = stringResource(R.string.settings_language_title),
            subtitle = langSummary,
            selected = false,
            onClick = onOpenLanguage,
        )
        SettingsHubRow(
            icon = Icons.Outlined.Lock,
            title = stringResource(R.string.settings_hub_privacy_title),
            subtitle = stringResource(R.string.settings_hub_privacy_sub_fmt, enabledBgCount),
            selected = selectedDestination == SystemDestination.PRIVACY,
            onClick = { onSelectDestination(SystemDestination.PRIVACY) },
        )
        SettingsHubRow(
            icon = Icons.Outlined.SystemUpdate,
            title = stringResource(R.string.settings_hub_updates_title),
            subtitle = stringResource(R.string.settings_hub_updates_sub_fmt, BuildConfig.VERSION_NAME),
            selected = selectedDestination == SystemDestination.UPDATES,
            showDot = state.updateInfo?.isUpdateAvailable == true,
            showDivider = state.dev.devModeEnabled,
            onClick = { onSelectDestination(SystemDestination.UPDATES) },
        )
        if (state.dev.devModeEnabled) {
            SettingsHubRow(
                icon = Icons.Outlined.BugReport,
                title = stringResource(R.string.settings_hub_dev_title),
                subtitle = stringResource(R.string.settings_hub_dev_sub),
                selected = selectedDestination == SystemDestination.DEV,
                showDivider = false,
                onClick = { onSelectDestination(SystemDestination.DEV) },
            )
        }
    }
}

@Composable
private fun SettingsHubRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    selected: Boolean,
    trailingSwatchHex: String? = null,
    showDot: Boolean = false,
    showDivider: Boolean = true,
    onClick: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 58.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) colors.accentSoft else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = colors.accentFg,
            modifier = Modifier.size(20.dp),
        )
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                color = if (selected) colors.accentFg else colors.fg,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        }
        if (trailingSwatchHex != null) {
            Box(
                modifier = Modifier
                    .size(16.dp)
                    .clip(CircleShape)
                    .background(Color(BootfiContrastSolver.hexToArgb(trailingSwatchHex)))
                    .border(1.dp, colors.borderStrong, CircleShape),
            )
        }
        if (showDot) {
            StatusDot(tone = SemanticTone.PROTECTED)
        }
        Icon(
            imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
            contentDescription = null,
            tint = colors.fgMuted,
            modifier = Modifier.size(18.dp),
        )
    }
    if (showDivider) {
        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
    }
}

@Composable
private fun LanguagePickerDialog(
    selected: AppLanguage,
    onSelect: (AppLanguage) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val options = listOf(
        AppLanguage.SYSTEM to stringResource(R.string.lang_system),
        AppLanguage.RU to stringResource(R.string.lang_ru),
        AppLanguage.EN to stringResource(R.string.lang_en),
    )
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceElev,
        title = {
            Text(
                text = stringResource(R.string.settings_language_title),
                color = colors.fg,
            )
        },
        text = {
            Column {
                options.forEachIndexed { idx, (lang, label) ->
                    val isSel = lang == selected
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onSelect(lang) }
                            .padding(horizontal = 8.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = label,
                            color = if (isSel) colors.accentFg else colors.fg,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        if (isSel) {
                            Icon(
                                imageVector = Icons.Outlined.Check,
                                contentDescription = null,
                                tint = colors.accentFg,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                    if (idx < options.lastIndex) {
                        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LogSubSection(
    state: MainUiState,
    onSelectDiagnosticLevel: (DiagnosticReportLevel) -> Unit,
    onRefreshDiagnostics: (DiagnosticReportLevel) -> Unit,
    onCancelDiagnosticReport: () -> Unit,
    onSaveDiagnosticArtifact: (Uri, String) -> Unit,
    onPreviewRoute: (String?, String, PreviewDestinationKindDto, Boolean) -> Unit,
    onRunAvailabilityDiagnostics: (AvailabilityDiagMode) -> Unit,
    onApplyRecommendedDesync: (TcpDesyncMode, Map<String, TcpDesyncMode>) -> Unit,
    onProbeAllNodes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
    onClearQualityHistory: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    var eventFilter by remember { mutableStateOf(EventFilter.ALL) }
    var historyFilter by remember { mutableStateOf(HistoryCategoryFilter.ALL) }
    var showClearHistoryDialog by remember { mutableStateOf(false) }
    var pendingSaveArtifactId by remember { mutableStateOf<String?>(null) }
    var showExtendedConfirm by remember { mutableStateOf(false) }

    val createReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val expectedId = pendingSaveArtifactId
        pendingSaveArtifactId = null
        if (uri != null && expectedId != null) {
            onSaveDiagnosticArtifact(uri, expectedId)
        }
    }

    if (showExtendedConfirm) {
        AlertDialog(
            onDismissRequest = { showExtendedConfirm = false },
            containerColor = colors.surfaceElev,
            title = { Text(stringResource(R.string.diag_report_extended_confirm_title), color = colors.fg) },
            text = { Text(stringResource(R.string.diag_report_extended_confirm_body), color = colors.fgMuted) },
            dismissButton = {
                TextButton(
                    onClick = { showExtendedConfirm = false },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showExtendedConfirm = false
                        onSelectDiagnosticLevel(DiagnosticReportLevel.EXTENDED)
                        onRefreshDiagnostics(DiagnosticReportLevel.EXTENDED)
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_apply))
                }
            },
        )
    }

    if (state.isSkeletonForced) {
        DiagnosticsSkeleton(
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
        return
    }

    val diag = state.service.diagnostics
    BootfiCard(title = if (isRussianLocale()) "Активность журнала" else "Log Activity", contentPadding = 12.dp) {
        LogWaterfallCanvas(
            eventCount = diag.recentEvents.size + state.qualityHistory.size,
            blockedCount = diag.blockedFlows.toInt(),
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(128.dp),
        )
    }
    AvailabilityDiagnosticsCard(
        runningMode = state.availabilityDiagRunning,
        report = state.availabilityDiagReport,
        reducedMotion = state.dev.reducedMotion,
        onRunQuick = { onRunAvailabilityDiagnostics(AvailabilityDiagMode.QUICK) },
        onRunFull = { onRunAvailabilityDiagnostics(AvailabilityDiagMode.FULL) },
        onApplyRecommendedDesync = onApplyRecommendedDesync,
        onCopyReport = { json ->
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("BootFI Availability Diagnostics", json))
            onPushToast(copiedMsg, null, ToastTone.OK, null, null)
        },
    )

    QuietSectionHeader(title = stringResource(R.string.diag_summary_title), showTopDivider = true)
    Column {
        QuietRow(
            title = stringResource(R.string.diag_summary_title),
            trailing = {
                Text("gen ${diag.networkGeneration} · v${diag.policyVersion}", style = BootfiMonoStyle, color = colors.fgMuted)
            },
        )
        QuietRow(
            title = stringResource(R.string.diag_net_identity, state.service.networkState.transport, state.service.networkState.identity, state.service.networkState.privateDnsMode),
            trailing = null,
        )
        QuietRow(
            title = stringResource(R.string.home_traffic_row),
            showDivider = false,
            trailing = {
                Text("${formatBytesHuman(diag.totalUpBytes)} / ${formatBytesHuman(diag.totalDownBytes)}", style = BootfiMonoStyle, color = colors.fgMuted)
            },
        )
    }

    QuietSectionHeader(title = stringResource(R.string.diag_report_title), showTopDivider = true)
    QuietSegmentedRow(
        items = listOf(
            DiagnosticReportLevel.MINIMAL to stringResource(R.string.diag_level_minimal),
            DiagnosticReportLevel.STANDARD to stringResource(R.string.diag_level_standard),
            DiagnosticReportLevel.EXTENDED to stringResource(R.string.diag_level_extended),
        ),
        selected = state.selectedDiagLevel,
        onSelect = { lvl ->
            if (lvl == DiagnosticReportLevel.EXTENDED) {
                showExtendedConfirm = true
            } else {
                onSelectDiagnosticLevel(lvl)
            }
        },
    )

    val exportState = state.diagnosticExport
    val isBuilding = exportState is DiagnosticExportState.Building
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = {
                if (state.selectedDiagLevel == DiagnosticReportLevel.EXTENDED &&
                    exportState !is DiagnosticExportState.Ready
                ) {
                    showExtendedConfirm = true
                } else {
                    onRefreshDiagnostics(state.selectedDiagLevel)
                }
            },
            enabled = !isBuilding,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (isBuilding) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(stringResource(R.string.diag_generate_preview))
        }
        if (isBuilding) {
            OutlinedButton(
                onClick = onCancelDiagnosticReport,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.action_cancel), color = colors.errFg)
            }
        } else {
            OutlinedButton(
                onClick = onProbeAllNodes,
                enabled = state.probeAllProgress == null,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (state.probeAllProgress != null) {
                    QuietSpinner(color = colors.fg, reducedMotion = state.dev.reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.action_probe_all), color = colors.fg)
            }
        }
    }

    when (exportState) {
        DiagnosticExportState.Idle -> {
            Text(
                text = stringResource(R.string.diag_report_excludes_note),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        }
        is DiagnosticExportState.Building -> {
            Text(
                text = stringResource(R.string.diag_report_building),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
            SkeletonBlock(modifier = Modifier.fillMaxWidth().heightIn(min = 96.dp))
        }
        DiagnosticExportState.Cancelled -> {
            QuietAlertStrip(
                title = stringResource(R.string.diag_report_cancelled),
                body = stringResource(R.string.diag_report_excludes_note),
                tone = SemanticTone.NEUTRAL,
            )
        }
        is DiagnosticExportState.Failed -> {
            QuietAlertStrip(
                title = stringResource(R.string.diag_report_failed),
                body = exportState.reasonCode,
                tone = SemanticTone.BLOCKED,
                actionLabel = stringResource(R.string.action_retry),
                onAction = { onRefreshDiagnostics(state.selectedDiagLevel) },
            )
        }
        is DiagnosticExportState.Ready -> {
            val art = exportState.artifact
            val levelLabel = when (art.level) {
                DiagnosticReportLevel.MINIMAL -> stringResource(R.string.diag_level_minimal)
                DiagnosticReportLevel.STANDARD -> stringResource(R.string.diag_level_standard)
                DiagnosticReportLevel.EXTENDED -> stringResource(R.string.diag_level_extended)
            }
            val sessionLabel = stringResource(
                if (art.sessionActive) R.string.diag_report_active_session else R.string.diag_report_no_session,
            )
            QuietRow(
                title = stringResource(R.string.diag_report_meta_fmt, levelLabel, art.byteSize),
                subtitle = "$sessionLabel · ${stringResource(R.string.diag_report_excludes_note)}",
                showDivider = false,
            )
            if (art.truncatedEventsCount > 0) {
                Text(
                    text = stringResource(R.string.diag_report_truncated_fmt, art.truncatedEventsCount),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.warnFg,
                )
            }
            Text(
                text = art.contentJson,
                style = BootfiMonoStyle,
                color = colors.fg,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.surface)
                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                    .padding(12.dp),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("BootFI Diagnostics", art.contentJson))
                        onPushToast(
                            copiedMsg,
                            context.getString(R.string.diag_report_clipboard_note),
                            ToastTone.OK,
                            null,
                            null,
                        )
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_copy), color = colors.fg)
                }
                OutlinedButton(
                    onClick = {
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "BootFI Diagnostics")
                            putExtra(Intent.EXTRA_TEXT, art.contentJson)
                        }
                        safeStartActivity(context, Intent.createChooser(send, context.getString(R.string.action_share)))
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_share), color = colors.fg)
                }
                OutlinedButton(
                    onClick = {
                        pendingSaveArtifactId = art.artifactId
                        createReportLauncher.launch("bootfi-diagnostics.json")
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_export_file), color = colors.fg)
                }
            }
        }
    }

    val timeFmt = remember { DateFormat.getTimeInstance(DateFormat.SHORT) }
    val isRuLog = isRussianLocale()
    val filteredEvents = remember(state.service.recentEvents, eventFilter) {
        state.service.recentEvents.filter { ev ->
            val t = ev.eventType.lowercase()
            val r = ev.reason.orEmpty().lowercase()
            when (eventFilter) {
                EventFilter.ALL -> true
                EventFilter.TUNNEL -> t.contains("tunnel") || t.contains("proxy") || t.contains("node") || r.contains("tunnel")
                EventFilter.BYPASS -> t.contains("desync") || t.contains("bypass") || t.contains("dpi") || r.contains("desync")
                EventFilter.DNS -> t.contains("dns") || r.contains("dns")
                EventFilter.BLOCKED -> ev.isBlockAction
            }
        }
    }
    val visibleEvents = remember(filteredEvents) { filteredEvents.take(25) }
    val visibleEventJsons = remember(state.service.recentEventJsons, eventFilter) {
        if (eventFilter == EventFilter.ALL) state.service.recentEventJsons.take(20) else emptyList()
    }

    BootfiCard(title = stringResource(R.string.diag_events_title)) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            QuietChip(stringResource(R.string.diag_filter_all), eventFilter == EventFilter.ALL) { eventFilter = EventFilter.ALL }
            QuietChip(if (isRuLog) "Туннель" else "Tunnel", eventFilter == EventFilter.TUNNEL) { eventFilter = EventFilter.TUNNEL }
            QuietChip(if (isRuLog) "Обход" else "Bypass", eventFilter == EventFilter.BYPASS) { eventFilter = EventFilter.BYPASS }
            QuietChip("DNS", eventFilter == EventFilter.DNS) { eventFilter = EventFilter.DNS }
            QuietChip(stringResource(R.string.diag_filter_blocked), eventFilter == EventFilter.BLOCKED) { eventFilter = EventFilter.BLOCKED }
        }
        if (visibleEvents.isEmpty() && visibleEventJsons.isEmpty()) {
            QuietEmptyState(
                icon = Icons.Outlined.BugReport,
                title = stringResource(R.string.diag_events_empty),
                body = stringResource(R.string.diag_events_empty_filter),
                actionLabel = if (eventFilter != EventFilter.ALL) stringResource(R.string.action_reset_filters) else null,
                onAction = if (eventFilter != EventFilter.ALL) ({ eventFilter = EventFilter.ALL }) else null,
            )
        } else if (visibleEvents.isNotEmpty()) {
            visibleEvents.forEachIndexed { idx, ev ->
                QuietRow(
                    title = formatEventHuman(ev, timeFmt),
                    subtitle = ev.eventType,
                    monoSubtitle = true,
                    showDivider = idx < visibleEvents.lastIndex,
                    trailing = { StatusDot(tone = if (ev.isBlockAction) SemanticTone.BLOCKED else SemanticTone.NEUTRAL) },
                )
            }
        } else {
            visibleEventJsons.forEachIndexed { idx, ev ->
                QuietRow(
                    title = ev,
                    showDivider = idx < visibleEventJsons.lastIndex,
                )
            }
        }
    }

    if (showClearHistoryDialog) {
        AlertDialog(
            onDismissRequest = { showClearHistoryDialog = false },
            containerColor = colors.surface,
            title = { Text(stringResource(R.string.history_clear_dialog_title), color = colors.fg) },
            text = {
                Text(
                    text = stringResource(R.string.history_clear_dialog_body),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClearHistoryDialog = false
                        onClearQualityHistory()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                ) {
                    Text(stringResource(R.string.privacy_clear_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearHistoryDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    val filteredHistory = remember(state.qualityHistory, historyFilter) {
        state.qualityHistory.filter { entry ->
            when (historyFilter) {
                HistoryCategoryFilter.ALL -> true
                HistoryCategoryFilter.NETWORK -> entry.category == QualityEventCategory.NETWORK
                HistoryCategoryFilter.POLICY -> entry.category == QualityEventCategory.POLICY || entry.category == QualityEventCategory.OVERRIDE
                HistoryCategoryFilter.PROBES -> entry.category == QualityEventCategory.PROBES
            }
        }
    }
    val visibleHistory = remember(filteredHistory) { filteredHistory.take(25) }
    BootfiCard(
        title = "${stringResource(R.string.history_section_title)} · ${pluralStringResource(R.plurals.history_entries_plurals, filteredHistory.size, filteredHistory.size)}",
        trailing = {
            if (state.qualityHistory.isNotEmpty()) {
                TextButton(onClick = { showClearHistoryDialog = true }) {
                    Text(stringResource(R.string.history_clear_action), color = colors.warnFg)
                }
            }
        },
    ) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            QuietChip(stringResource(R.string.history_filter_all), historyFilter == HistoryCategoryFilter.ALL) {
                historyFilter = HistoryCategoryFilter.ALL
            }
            QuietChip(stringResource(R.string.history_filter_network), historyFilter == HistoryCategoryFilter.NETWORK) {
                historyFilter = HistoryCategoryFilter.NETWORK
            }
            QuietChip(stringResource(R.string.history_filter_policy), historyFilter == HistoryCategoryFilter.POLICY) {
                historyFilter = HistoryCategoryFilter.POLICY
            }
            QuietChip(stringResource(R.string.history_filter_probes), historyFilter == HistoryCategoryFilter.PROBES) {
                historyFilter = HistoryCategoryFilter.PROBES
            }
        }
        if (visibleHistory.isEmpty()) {
            Text(
                text = stringResource(R.string.history_empty),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        } else {
            visibleHistory.forEachIndexed { idx, entry ->
                val timeStr = timeFmt.format(Date(entry.timestampMs))
                QuietRow(
                    title = "$timeStr · ${entry.category.name.lowercase()} · ${entry.outcome}",
                    subtitle = entry.reasonCode ?: entry.detailKey,
                    monoSubtitle = true,
                    showDivider = idx < visibleHistory.lastIndex,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NetworkSubSection(
    state: MainUiState,
    onSetAutoRouting: (Boolean) -> Unit,
    onUpdateMtu: (Int, Int) -> Unit,
    onUpdateLocalCompat: (Boolean, NodeKind.LocalCompat) -> Unit,
    onUpdateTelegramWsRelayUrl: (String) -> Unit,
    onUpdateTelegramCfProxy: (Boolean, Boolean, String) -> Unit,
    onRefreshTelegramCfProxyDomains: () -> Unit,
    onApplyCfProxyDraft: (Boolean) -> Unit,
    onDismissCfProxyDraft: () -> Unit,
    onClearSniStrategyMap: () -> Unit,
    onSetStrategyControlMode: (StrategyControlMode) -> Unit,
    onRetuneStrategiesNow: () -> Unit,
    onClearLearnedNetworks: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryManifestUrl: (String) -> Unit = {},
    onRefreshTelemetryManifest: () -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
    onRecordDpiLabSample: (String, String, Int, Int, Double, Double, Int) -> Unit = { _, _, _, _, _, _, _ -> },
    onFlushTelemetryNow: () -> Unit = {},
    onClearTelemetryQueue: () -> Unit = {},
    onOpenCfWorkerWizard: () -> Unit = {},
    onOpenTelegramCfWizard: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isManualMode = state.strategyControlMode == StrategyControlMode.MANUAL
    var showManualRiskDialog by remember { mutableStateOf(false) }
    var relayScriptCopied by remember { mutableStateOf(false) }

    if (showManualRiskDialog) {
        AlertDialog(
            onDismissRequest = { showManualRiskDialog = false },
            containerColor = colors.surface,
            titleContentColor = colors.fg,
            textContentColor = colors.fgMuted,
            title = {
                Text(
                    text = stringResource(R.string.net_manual_warn_dialog_title),
                    style = MaterialTheme.typography.titleLarge,
                )
            },
            text = {
                Text(
                    text = stringResource(R.string.net_manual_warn_dialog_body),
                    style = MaterialTheme.typography.bodyMedium,
                )
            },
            dismissButton = {
                TextButton(
                    onClick = { showManualRiskDialog = false },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.net_manual_warn_keep_auto), color = colors.accentFg)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showManualRiskDialog = false
                        onSetStrategyControlMode(StrategyControlMode.MANUAL)
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.net_manual_warn_confirm))
                }
            },
        )
    }

    var tunMtuText by remember(state.profile.mtu.tunMtu) { mutableStateOf(state.profile.mtu.tunMtu.toString()) }
    var wgMtuText by remember(state.profile.mtu.wireguardMtu) { mutableStateOf(state.profile.mtu.wireguardMtu.toString()) }

    val compatNode = state.profile.nodes.firstOrNull { it.kind is NodeKind.LocalCompat }
    val compat = (compatNode?.kind as? NodeKind.LocalCompat) ?: NodeKind.LocalCompat()
    var compatEnabled by remember(compatNode?.enabled) { mutableStateOf(compatNode?.enabled ?: false) }
    var tlsSplit by remember(compat.tlsRecordSplit) { mutableStateOf(compat.tlsRecordSplit) }
    var quicV2 by remember(compat.quicUpgradeV2) { mutableStateOf(compat.quicUpgradeV2) }
    var preferIpv4 by remember(compat.preferIpv4) { mutableStateOf(compat.preferIpv4) }
    var blockQuic443 by remember(compat.blockQuic443) { mutableStateOf(compat.blockQuic443) }
    var udpVoiceCompat by remember(compat.udpVoiceCompat) { mutableStateOf(compat.udpVoiceCompat) }
    var httpHostMix by remember(compat.httpHostMix) { mutableStateOf(compat.httpHostMix) }
    var telegramWsBridge by remember(compat.telegramWsBridge) { mutableStateOf(compat.telegramWsBridge) }
    var desyncMode by remember(compat.desyncMode) { mutableStateOf(compat.desyncMode) }
    var tcpSplitText by remember(compat.tcpSplitPos) { mutableStateOf((compat.tcpSplitPos ?: 2).toString()) }
    var splitDelayText by remember(compat.splitDelayMs) { mutableStateOf(compat.splitDelayMs.toString()) }
    var udpDecoyText by remember(compat.udpDecoyCount) { mutableStateOf(compat.udpDecoyCount.toString()) }
    var udplenText by remember(compat.udplenPadding) { mutableStateOf(compat.udplenPadding.toString()) }
    var fakeTtlText by remember(compat.fakeTtl) { mutableStateOf(compat.fakeTtl.toString()) }
    var tcpMssText by remember(compat.tcpMss) { mutableStateOf(compat.tcpMss?.toString().orEmpty()) }
    var telegramDcIpsText by remember(compat.telegramDcIps) {
        mutableStateOf(LocalCompatFormatters.formatTelegramDcIps(compat.telegramDcIps))
    }
    var telegramRelayUrlText by remember(compat.telegramWsRelayUrl) {
        mutableStateOf(compat.telegramWsRelayUrl.orEmpty())
    }
    var cfProxyEnabled by remember(compat.telegramCfProxyEnabled) {
        mutableStateOf(compat.telegramCfProxyEnabled)
    }
    var cfProxyWs80 by remember(compat.telegramCfProxyWs80) {
        mutableStateOf(compat.telegramCfProxyWs80)
    }
    var cfProxyDomainsText by remember(compat.telegramCfProxyDomains) {
        mutableStateOf(LocalCompatFormatters.formatCfProxyDomains(compat.telegramCfProxyDomains))
    }

    val autoTune = state.service.autoTune
    val transportLabel = when (state.service.networkState.transport.lowercase()) {
        "wifi" -> stringResource(R.string.net_transport_wifi)
        "cellular" -> stringResource(R.string.net_transport_cellular)
        "ethernet" -> stringResource(R.string.net_transport_ethernet)
        else -> stringResource(R.string.net_transport_other)
    }

    val isRuNet = isRussianLocale()
    // Always render DPI_LAB at the top of NetworkSubSection in BOTH Autonomous and Manual modes!
    DpiLabSection(
        state = state,
        currentDesyncMode = desyncMode,
        splitPos = tcpSplitText.toIntOrNull()?.coerceIn(1, 32) ?: 2,
        splitDelayMs = splitDelayText.toIntOrNull()?.coerceIn(0, 50) ?: 0,
        fakeTtl = fakeTtlText.toIntOrNull()?.coerceIn(1, 12) ?: 6,
        udpDecoyCount = udpDecoyText.toIntOrNull()?.coerceIn(0, 8) ?: 1,
        udpPadding = udplenText.toIntOrNull()?.coerceIn(0, 128) ?: 0,
        onSelectDesyncMode = { newMode ->
            desyncMode = newMode
            onUpdateLocalCompat(compatEnabled, compat.copy(desyncMode = newMode))
        },
        onUpdateMutator = { newSplit, newTtl ->
            tcpSplitText = newSplit.toString()
            fakeTtlText = newTtl.toString()
            onUpdateLocalCompat(
                compatEnabled,
                compat.copy(tcpSplitPos = newSplit, fakeTtl = newTtl),
            )
        },
        onUpdateFullMutator = { newSplit, newDelay, newTtl, newDecoys, newPad ->
            tcpSplitText = newSplit.toString()
            splitDelayText = newDelay.toString()
            fakeTtlText = newTtl.toString()
            udpDecoyText = newDecoys.toString()
            udplenText = newPad.toString()
            onUpdateLocalCompat(
                compatEnabled,
                compat.copy(
                    tcpSplitPos = newSplit,
                    splitDelayMs = newDelay,
                    fakeTtl = newTtl,
                    udpDecoyCount = newDecoys,
                    udplenPadding = newPad,
                ),
            )
        },
        onOpenAutoTuneCenter = onOpenAutoTuneCenter,
        onToggleTelemetryConsent = onSetAllowAnonymousTelemetry,
        onSetTelemetryManifestUrl = onSetTelemetryManifestUrl,
        onRefreshTelemetryManifest = onRefreshTelemetryManifest,
        onSetTelemetryCustomUrl = onSetTelemetryEndpointUrl,
        onRecordTelemetrySample = onRecordDpiLabSample,
        onFlushTelemetryNow = onFlushTelemetryNow,
        onClearTelemetryQueue = onClearTelemetryQueue,
        onOpenCfWorkerWizard = onOpenCfWorkerWizard,
        onOpenTelegramCfWizard = onOpenTelegramCfWizard,
    )

    QuietSectionHeader(title = stringResource(R.string.net_strategy_section), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.net_strategy_auto_switch),
        subtitle = stringResource(R.string.net_strategy_auto_sub),
        checked = !isManualMode,
        onCheckedChange = { wantAuto ->
            if (wantAuto) {
                onSetStrategyControlMode(StrategyControlMode.AUTONOMOUS)
            } else {
                showManualRiskDialog = true
            }
        },
    )
    QuietRow(
        title = "$transportLabel · ${compat.desyncMode.name}",
        subtitle = stringResource(R.string.net_learned_networks_fmt, maxOf(state.learnedNetworksCount, autoTune.learnedNetworksCount)),
        monoSubtitle = true,
        showDivider = false,
        trailing = {
            InlineStatusTag(
                text = if (isManualMode) stringResource(R.string.autotune_badge_manual) else stringResource(R.string.autotune_badge_auto),
                tone = if (isManualMode) SemanticTone.WARNING else SemanticTone.PROTECTED,
            )
        },
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = onRetuneStrategiesNow,
            enabled = !isManualMode && state.availabilityDiagRunning == null,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.autotune_action_retune))
        }
        OutlinedButton(
            onClick = onClearLearnedNetworks,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.net_clear_learned_btn), color = colors.fg)
        }
    }

    QuietSectionHeader(title = stringResource(R.string.net_tg_cf_proxy_title), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.net_tg_cf_proxy_enable),
        subtitle = stringResource(R.string.net_tg_cf_proxy_enable_sub),
        checked = cfProxyEnabled,
        onCheckedChange = { checked ->
            cfProxyEnabled = checked
            onUpdateTelegramCfProxy(checked, cfProxyWs80, cfProxyDomainsText)
        },
        showDivider = true,
    )
    OutlinedButton(
        onClick = onRefreshTelegramCfProxyDomains,
        enabled = !state.cfProxyDomainsRefreshing,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(
            text = if (state.cfProxyDomainsRefreshing) {
                stringResource(R.string.net_tg_cf_proxy_refreshing)
            } else {
                stringResource(R.string.net_tg_cf_proxy_refresh)
            },
            color = colors.fg,
        )
    }
    state.cfProxyDraft?.let { draft ->
        QuietAlertStrip(
            title = stringResource(R.string.cf_draft_title),
            body = stringResource(
                R.string.cf_draft_body_fmt,
                draft.fetchedDomains.size,
                draft.addedDomains.size,
                draft.removedDomains.size,
            ),
            tone = SemanticTone.DIRECT,
            actionLabel = stringResource(R.string.cf_draft_apply),
            onAction = { onApplyCfProxyDraft(true) },
        )
        TextButton(
            onClick = onDismissCfProxyDraft,
            modifier = Modifier.heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
        }
    }
    if (cfProxyEnabled) {
        QuietSwitchRow(
            title = stringResource(R.string.net_tg_cf_proxy_ws80),
            subtitle = stringResource(R.string.net_tg_cf_proxy_ws80_sub),
            checked = cfProxyWs80,
            onCheckedChange = { checked ->
                cfProxyWs80 = checked
                onUpdateTelegramCfProxy(cfProxyEnabled, checked, cfProxyDomainsText)
            },
            showDivider = false,
        )
        OutlinedTextField(
            value = cfProxyDomainsText,
            onValueChange = { cfProxyDomainsText = it },
            label = { Text(stringResource(R.string.net_tg_cf_proxy_domains_label)) },
            placeholder = { Text(stringResource(R.string.net_tg_cf_proxy_domains_hint), style = BootfiMonoStyle) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            maxLines = 3,
        )
        OutlinedButton(
            onClick = { onUpdateTelegramCfProxy(cfProxyEnabled, cfProxyWs80, cfProxyDomainsText) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save), color = colors.fg)
        }
    }

    QuietSectionHeader(title = stringResource(R.string.net_tg_relay_title), showTopDivider = true)
    Text(
        text = stringResource(R.string.net_tg_relay_hint),
        style = MaterialTheme.typography.bodyMedium,
        color = colors.fgMuted,
    )
    Text(
        text = stringResource(R.string.net_tg_relay_steps),
        style = MaterialTheme.typography.bodySmall,
        color = colors.fgMuted,
    )
    OutlinedButton(
        onClick = onOpenTelegramCfWizard,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.accentBorder),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(
            text = if (isRuNet) "Мастер Telegram CF Worker (3 шага)" else "Telegram CF Worker Wizard (3 steps)",
            color = colors.accentFg,
        )
    }
    OutlinedTextField(
        value = telegramRelayUrlText,
        onValueChange = { telegramRelayUrlText = it },
        label = { Text(stringResource(R.string.net_tg_relay_label)) },
        placeholder = { Text("https://tg-relay.example.workers.dev", style = BootfiMonoStyle) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            onClick = { onUpdateTelegramWsRelayUrl(telegramRelayUrlText) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save), color = colors.fg)
        }
        OutlinedButton(
            onClick = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("BootFI CF Worker", TELEGRAM_CF_WORKER_SCRIPT))
                relayScriptCopied = true
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, if (relayScriptCopied) colors.accentBorder else colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Icon(
                if (relayScriptCopied) Icons.Outlined.Check else Icons.Outlined.ContentCopy,
                contentDescription = null,
                tint = if (relayScriptCopied) colors.accentFg else colors.fg,
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = if (relayScriptCopied) {
                    stringResource(R.string.net_tg_relay_script_copied)
                } else {
                    stringResource(R.string.net_tg_relay_copy_script)
                },
                color = if (relayScriptCopied) colors.accentFg else colors.fg,
            )
        }
    }

    QuietSectionHeader(title = stringResource(R.string.adv_routing_mtu_title), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.adv_auto_routing),
        checked = state.profile.autoRouting,
        onCheckedChange = onSetAutoRouting,
        showDivider = false,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = tunMtuText,
            onValueChange = { tunMtuText = it },
            label = { Text(stringResource(R.string.adv_tun_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedTextField(
            value = wgMtuText,
            onValueChange = { wgMtuText = it },
            label = { Text(stringResource(R.string.adv_wg_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
    }
    OutlinedButton(
        onClick = { onUpdateMtu(tunMtuText.toIntOrNull() ?: 1420, wgMtuText.toIntOrNull() ?: 1280) },
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(stringResource(R.string.action_save), color = colors.fg)
    }

    QuietSectionHeader(title = stringResource(R.string.adv_local_compat_title), showTopDivider = true)
    if (!isManualMode) {
        Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
        Column {
            QuietRow(
                title = stringResource(R.string.adv_desync_mode),
                trailing = { Text(compat.desyncMode.name, style = BootfiMonoStyle, color = colors.accentFg) },
            )
            if (compat.sniStrategyMap.isNotEmpty()) {
                QuietRow(
                    title = stringResource(R.string.adv_sni_rules_title),
                    subtitle = compat.sniStrategyMap.entries
                        .sortedBy { it.key }
                        .joinToString(", ") { "${it.key}=${it.value.name.lowercase()}" },
                    monoSubtitle = true,
                )
            }
            QuietRow(
                title = stringResource(R.string.adv_telegram_ws_bridge),
                trailing = { Text(if (compat.telegramWsBridge) stringResource(R.string.yes) else stringResource(R.string.no), style = BootfiMonoStyle, color = colors.fgMuted) },
            )
            QuietRow(
                title = stringResource(R.string.adv_tcp_mss),
                showDivider = false,
                trailing = { Text(compat.tcpMss?.toString() ?: "auto", style = BootfiMonoStyle, color = colors.fgMuted) },
            )
        }
        OutlinedButton(
            onClick = { showManualRiskDialog = true },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.net_manual_unlock_btn), color = colors.fg)
        }
    } else {
        QuietAlertStrip(
            title = stringResource(R.string.net_manual_active_title),
            body = stringResource(R.string.net_manual_active_body),
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.autotune_action_restore_auto),
            onAction = { onSetStrategyControlMode(StrategyControlMode.AUTONOMOUS) },
        )
        Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
        Text(stringResource(R.string.desync_wave1_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            listOf(
                TcpDesyncMode.AUTO to "Auto",
                TcpDesyncMode.RAW_SPLIT to "SNI Split",
                TcpDesyncMode.SPLIT1_OOB_SNI to "Split1+OOB",
                TcpDesyncMode.SPLIT1_DISORDER_SNI to "Split1+Dis",
                TcpDesyncMode.DISORDER1_TLSREC_SNI to "Dis1+Rec",
                TcpDesyncMode.RAW_MULTI_SPLIT to "MultiSplit",
                TcpDesyncMode.MSS_SPLIT to "MSS 88",
                TcpDesyncMode.SPLIT to "Split (tlsrec)",
                TcpDesyncMode.OOB to "OOB",
                TcpDesyncMode.DISORDER to "Disorder",
                TcpDesyncMode.DIS_OOB to "DisOOB",
            ).forEach { (mode, label) ->
                QuietChip(
                    label = label,
                    selected = desyncMode == mode,
                    onClick = { desyncMode = mode },
                )
            }
        }
        Text(stringResource(R.string.desync_wave2_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            listOf(
                TcpDesyncMode.HOST_FAKE_SPLIT to "HostFake",
                TcpDesyncMode.FAKE_TTL3_TLSREC_OOB to "Fake3+Rec+OOB",
                TcpDesyncMode.MULTI_DISORDER_SNI to "MultiDisorder",
                TcpDesyncMode.WINCLAMP_MSS_DISORDER to "WinClamp+MSS",
                TcpDesyncMode.EARLY_TWO to "TLS 2",
                TcpDesyncMode.EARLY_FOUR to "TLS 4",
                TcpDesyncMode.EARLY_NAME to "TLS 2+SNI",
                TcpDesyncMode.EARLY_TWO_PACED to "TLS 2 ×",
                TcpDesyncMode.EARLY_FOUR_PACED to "TLS 4 ×",
                TcpDesyncMode.EARLY_NAME_PACED to "TLS 2+SNI ×",
                TcpDesyncMode.EARLY_TWO_HOLD to "TLS 2+Hold",
                TcpDesyncMode.EARLY_NAME_HOLD to "TLS SNI+Hold",
                TcpDesyncMode.TLSREC_MICRO_16 to "MicroRec 16B",
                TcpDesyncMode.TLSREC_MICRO_SNI_OOB to "MicroSNI+OOB",
                TcpDesyncMode.DISORDER_SNI_HOLD to "Dis+SNI Hold",
                TcpDesyncMode.FAKE_TTL_EARLY_NAME to "Fake+EarlySNI",
                TcpDesyncMode.EARLY_TWO_OOB to "TLS 2+OOB",
                TcpDesyncMode.TLSREC_MICRO_8 to "MicroRec 8B",
                TcpDesyncMode.TLSREC_RAND_MICRO to "RandMicroRec",
                TcpDesyncMode.TLSREC_SNI_SPLIT_HOLD to "SNI Split+Hold",
                TcpDesyncMode.FAKE_TTL_MICRO_SNI to "Fake+MicroSNI",
                TcpDesyncMode.STMS_TINY_SPLIT to "STMS Tiny",
                TcpDesyncMode.DISORDER_EARLY_TWO_OOB to "Dis2+OOB",
                TcpDesyncMode.HTTP_HOST_MICRO_SPLIT to "HTTP MicroHost",
                TcpDesyncMode.FAKE_TTL_TLSREC to "Fake TTL+Rec",
                TcpDesyncMode.FAKE_TTL_OOB to "Fake TTL+OOB",
                TcpDesyncMode.OOB_POS1 to "OOB pos=1",
                TcpDesyncMode.HYBRID_MSS_OOB to "Hybrid MSS+OOB",
                TcpDesyncMode.HYBRID_TLSREC_OOB to "Hybrid tlsrec+OOB",
                TcpDesyncMode.TTL2_DISORDER_MSS to "TTL=2+MSS",
                TcpDesyncMode.OOB_MULTISPLIT to "OOB MultiSplit",
                TcpDesyncMode.SNI_MICRO_LADDER to "SNI Ladder",
                TcpDesyncMode.TLSREC_VER_FUZZ to "Ver Fuzz",
                TcpDesyncMode.TTL3_DISORDER_OOB to "TTL=3+OOB",
                TcpDesyncMode.HYBRID_DISORDER_TLSREC to "Disorder 3x",
                TcpDesyncMode.HYBRID_WINCLAMP_OOB to "WinClamp 1460",
            ).forEach { (mode, label) ->
                QuietChip(
                    label = label,
                    selected = desyncMode == mode,
                    onClick = { desyncMode = mode },
                )
            }
        }
        Column {
            QuietSwitchRow(stringResource(R.string.adv_local_compat_enable), checked = compatEnabled, onCheckedChange = { compatEnabled = it })
            QuietSwitchRow(stringResource(R.string.adv_tls_record_split), checked = tlsSplit, onCheckedChange = { tlsSplit = it })
            QuietSwitchRow(stringResource(R.string.adv_telegram_ws_bridge), checked = telegramWsBridge, onCheckedChange = { telegramWsBridge = it })
            QuietSwitchRow(stringResource(R.string.adv_block_quic_443), checked = blockQuic443, onCheckedChange = { blockQuic443 = it })
            QuietSwitchRow(stringResource(R.string.adv_udp_voice_compat), checked = udpVoiceCompat, onCheckedChange = { udpVoiceCompat = it })
            QuietSwitchRow(stringResource(R.string.adv_http_host_mix), checked = httpHostMix, onCheckedChange = { httpHostMix = it })
            QuietSwitchRow(stringResource(R.string.adv_quic_upgrade), checked = quicV2, onCheckedChange = { quicV2 = it })
            QuietSwitchRow(stringResource(R.string.adv_prefer_ipv4), checked = preferIpv4, onCheckedChange = { preferIpv4 = it }, showDivider = false)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = tcpSplitText,
                onValueChange = { tcpSplitText = it },
                label = { Text(stringResource(R.string.adv_tcp_split_pos)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = splitDelayText,
                onValueChange = { splitDelayText = it },
                label = { Text(stringResource(R.string.adv_split_delay_ms)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = udpDecoyText,
                onValueChange = { udpDecoyText = it },
                label = { Text(stringResource(R.string.adv_udp_decoy_count)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = udplenText,
                onValueChange = { udplenText = it },
                label = { Text(stringResource(R.string.adv_udplen_pad)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = fakeTtlText,
                onValueChange = { fakeTtlText = it },
                label = { Text(stringResource(R.string.adv_fake_ttl)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = tcpMssText,
                onValueChange = { tcpMssText = it },
                label = { Text(stringResource(R.string.adv_tcp_mss)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        OutlinedTextField(
            value = telegramDcIpsText,
            onValueChange = { telegramDcIpsText = it },
            label = { Text(stringResource(R.string.adv_telegram_dc_ips)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        if (compat.sniStrategyMap.isNotEmpty()) {
            QuietRow(
                title = stringResource(R.string.adv_sni_rules_title),
                subtitle = compat.sniStrategyMap.entries
                    .sortedBy { it.key }
                    .joinToString(", ") { "${it.key}=${it.value.name.lowercase()}" },
                monoSubtitle = true,
                showDivider = false,
                trailing = {
                    TextButton(
                        onClick = onClearSniStrategyMap,
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_clear_sni_map), color = colors.errFg)
                    }
                },
            )
        }
        Button(
            onClick = {
                onUpdateLocalCompat(
                    compatEnabled,
                    compat.copy(
                        tcpSplitPos = tcpSplitText.toIntOrNull()?.coerceIn(1, 64),
                        tlsRecordSplit = tlsSplit,
                        udpDecoyCount = udpDecoyText.toIntOrNull() ?: 1,
                        quicUpgradeV2 = quicV2,
                        udplenPadding = udplenText.toIntOrNull() ?: 0,
                        preferIpv4 = preferIpv4,
                        splitDelayMs = splitDelayText.toIntOrNull()?.coerceIn(0, 50) ?: 0,
                        blockQuic443 = blockQuic443,
                        udpVoiceCompat = udpVoiceCompat,
                        httpHostMix = httpHostMix,
                        desyncMode = desyncMode,
                        fakeTtl = fakeTtlText.toIntOrNull()?.coerceIn(0, 32) ?: 6,
                        telegramWsBridge = telegramWsBridge,
                        tcpMss = tcpMssText.trim().toIntOrNull()?.coerceIn(88, 1460),
                        telegramDcIps = LocalCompatFormatters.parseTelegramDcIps(telegramDcIpsText),
                        telegramWsRelayUrl = telegramRelayUrlText.trim().ifEmpty { null },
                        telegramCfProxyEnabled = cfProxyEnabled,
                        telegramCfProxyWs80 = cfProxyWs80,
                        telegramCfProxyDomains = LocalCompatFormatters.parseCfProxyDomains(cfProxyDomainsText),
                    ),
                )
            },
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save))
        }
    }
}

@Composable
private fun ProfilesSubSection(
    state: MainUiState,
    onExportProfile: () -> String,
    onExportProfileToUri: (Uri) -> Unit,
    onPreviewImport: (String) -> Unit,
    onPreviewImportFromUri: (Uri, (String) -> Unit) -> Unit,
    onCancelImport: () -> Unit,
    onApplyImport: (ImportApplyMode) -> Unit,
    onDismissImport: () -> Unit,
    onAcceptPresetUpgrade: () -> Unit,
    onKeepMinePreset: () -> Unit,
    onRollback: () -> RollbackAttemptResult,
    onConfirmRollback: () -> Boolean,
    onDismissRollback: () -> Unit,
    onSaveNamedProfile: (String) -> Unit,
    onSwitchNamedProfile: (String) -> Unit,
    onDeleteNamedProfile: (String) -> Unit,
    onApplyBuiltinPreset: (String) -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    val rollbackOkMsg = stringResource(R.string.feedback_rollback_ok)
    val rollbackNoneMsg = stringResource(R.string.feedback_rollback_none)

    var newProfileName by remember { mutableStateOf("") }
    var importJsonText by remember { mutableStateOf("") }

    val exportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null) {
            onExportProfileToUri(uri)
        }
    }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            onPreviewImportFromUri(uri) { loadedText ->
                importJsonText = loadedText
            }
        }
    }

    state.presetUpgradeProposal?.let { proposal ->
        val privacyDiffs = proposal.differences.count { it.affectsPrivacy }
        QuietAlertStrip(
            title = stringResource(R.string.preset_diff_title),
            body = "${proposal.differences.size} changes ($privacyDiffs privacy)",
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.preset_diff_accept),
            onAction = onAcceptPresetUpgrade,
        )
        TextButton(
            onClick = onKeepMinePreset,
            modifier = Modifier.heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.preset_diff_keep_mine), color = colors.fgMuted)
        }
    }

    val isRussian = isRussianLocale()
    QuietSectionHeader(title = stringResource(R.string.presets_builtin_title))
    Text(
        text = stringResource(R.string.presets_builtin_note),
        style = MaterialTheme.typography.bodyMedium,
        color = colors.fgMuted,
    )
    val builtinPresets = remember { BootfiDefaultPresets.allPresets() }
    Column {
        builtinPresets.forEachIndexed { idx, preset ->
            val isActivePreset = state.profile.profileId == preset.id
            QuietRow(
                title = if (isRussian) preset.titleRu else preset.titleEn,
                subtitle = if (isRussian) preset.summaryRu else preset.summaryEn,
                showDivider = idx < builtinPresets.lastIndex,
                trailing = {
                    if (isActivePreset) {
                        InlineStatusTag(text = stringResource(R.string.enabled), tone = SemanticTone.PROTECTED)
                    } else {
                        TextButton(
                            onClick = { onApplyBuiltinPreset(preset.id) },
                            modifier = Modifier.heightIn(min = 44.dp),
                        ) {
                            Text(stringResource(R.string.action_apply), color = colors.accentFg)
                        }
                    }
                },
            )
        }
    }

    QuietSectionHeader(title = stringResource(R.string.adv_named_profiles), showTopDivider = true)
    Column {
        state.savedProfiles.forEachIndexed { idx, prof ->
            val isSelected = prof.profileId == state.profile.profileId
            val isApplied = state.service.applyStatus.appliedProfileId == prof.profileId &&
                state.service.applyStatus.appliedRevision == prof.revision
            val badgeText = when {
                isApplied -> stringResource(R.string.profile_badge_applied)
                isSelected && state.service.sessionId != null -> stringResource(R.string.profile_badge_pending)
                isSelected -> stringResource(R.string.profile_badge_selected)
                else -> null
            }
            val profDnsLabel = when (prof.dns) {
                DnsConfig.SystemTunnel -> "SystemTunnel"
                is DnsConfig.DoH -> "DoH"
                is DnsConfig.DoT -> "DoT"
                is DnsConfig.PlainUdp -> "PlainUdp"
            }
            QuietRow(
                title = prof.name,
                subtitle = "r${prof.revision} · ${prof.killSwitch.name} · $profDnsLabel",
                monoSubtitle = true,
                showDivider = idx < state.savedProfiles.lastIndex,
                trailing = {
                    if (isSelected) {
                        InlineStatusTag(
                            text = badgeText ?: stringResource(R.string.profile_badge_selected),
                            tone = if (isApplied) SemanticTone.PROTECTED else SemanticTone.DIRECT,
                        )
                    } else {
                        Row {
                            TextButton(onClick = { onSwitchNamedProfile(prof.profileId) }, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.action_apply), color = colors.accentFg)
                            }
                            TextButton(onClick = { onDeleteNamedProfile(prof.profileId) }, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.action_delete), color = colors.errFg)
                            }
                        }
                    }
                },
            )
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = newProfileName,
            onValueChange = { newProfileName = it },
            label = { Text(stringResource(R.string.adv_new_profile_hint)) },
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedButton(
            onClick = {
                if (newProfileName.isNotBlank()) {
                    onSaveNamedProfile(newProfileName)
                    newProfileName = ""
                }
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_create_profile), color = colors.fg)
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedButton(
            onClick = {
                val json = onExportProfile()
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("BootFI Profile", json))
                onPushToast(copiedMsg, null, ToastTone.OK, null, null)
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.adv_export_profile), color = colors.fg)
        }
        OutlinedButton(
            onClick = { exportFileLauncher.launch("bootfi-profile.json") },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_export_file), color = colors.fg)
        }
    }

    state.pendingRollback?.let { pending ->
        AlertDialog(
            onDismissRequest = onDismissRollback,
            containerColor = colors.surfaceElev,
            title = {
                Text(stringResource(R.string.rollback_relax_title), color = colors.fg)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(
                            R.string.rollback_relax_body_fmt,
                            pending.confirmedRevision,
                            pending.relaxations.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                    )
                    pending.relaxations.forEach { diff ->
                        Text(
                            text = "${diff.fieldKey}: ${diff.currentValue} -> ${diff.candidateValue}",
                            style = BootfiMonoStyle,
                            color = colors.warnFg,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val applied = onConfirmRollback()
                        onPushToast(
                            if (applied) rollbackOkMsg else rollbackNoneMsg,
                            null,
                            if (applied) ToastTone.OK else ToastTone.WARN,
                            null,
                            null,
                        )
                    },
                ) {
                    Text(stringResource(R.string.rollback_relax_confirm), color = colors.errFg)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissRollback) {
                    Text(stringResource(R.string.action_cancel), color = colors.fg)
                }
            },
        )
    }

    OutlinedButton(
        onClick = {
            when (onRollback()) {
                RollbackAttemptResult.APPLIED ->
                    onPushToast(rollbackOkMsg, null, ToastTone.OK, null, null)
                RollbackAttemptResult.UNAVAILABLE ->
                    onPushToast(rollbackNoneMsg, null, ToastTone.WARN, null, null)
                RollbackAttemptResult.NEEDS_CONFIRMATION -> Unit
            }
        },
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.adv_rollback), color = colors.fg)
    }

    QuietSectionHeader(title = stringResource(R.string.adv_preview_import), showTopDivider = true)
    OutlinedTextField(
        value = importJsonText,
        onValueChange = { importJsonText = it },
        label = { Text(stringResource(R.string.adv_import_json_hint)) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        minLines = 3,
        maxLines = 6,
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = { onPreviewImport(importJsonText) },
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.adv_preview_import))
        }
        OutlinedButton(
            onClick = { importFileLauncher.launch(arrayOf("application/json", "*/*")) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_import_file), color = colors.fg)
        }
    }

    if (state.importBusy) {
        OutlinedButton(
            onClick = onCancelImport,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.action_cancel), color = colors.errFg)
        }
    }

    state.importPreview?.let { preview ->
        val valid = state.importPreviewValidation?.valid == true
        val firstErr = state.importPreviewValidation?.errors?.firstOrNull()
        val translatedPreviewErr = firstErr?.let {
            BootfiErrorTranslator.translateValidation(it.code, it.message, isRussian)
        }
        QuietAlertStrip(
            title = if (valid) {
                stringResource(R.string.adv_import_valid, preview.nodes.size)
            } else {
                translatedPreviewErr ?: stringResource(R.string.banner_validation_title)
            },
            body = stringResource(
                R.string.adv_import_diff,
                preview.killSwitch.name,
                when (preview.dns) {
                    DnsConfig.SystemTunnel -> "SystemTunnel"
                    is DnsConfig.DoH -> "DoH"
                    is DnsConfig.DoT -> "DoT"
                    is DnsConfig.PlainUdp -> "PlainUdp"
                },
                preview.appRules.size,
            ),
            tone = if (valid) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
            actionLabel = stringResource(R.string.action_cancel),
            onAction = onDismissImport,
        )
        if (valid) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = { onApplyImport(ImportApplyMode.CREATE_NEW) },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.import_conflict_new))
                }
                OutlinedButton(
                    onClick = { onApplyImport(ImportApplyMode.REPLACE_SELECTED) },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.import_conflict_replace), color = colors.fg)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UpdatesSubSection(
    state: MainUiState,
    onVersionTapped: () -> Unit,
    onOpenAppearance: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadInstallUpdate: () -> Unit,
    onOpenUpdateModal: () -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onCancelUpdate: () -> Unit,
    onRefreshRecentReleases: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    var expandedTag by remember(state.recentReleases) {
        mutableStateOf(state.recentReleases.firstOrNull()?.tag)
    }
    val statusText = when (state.updateStatus) {
        UpdateStatus.NOT_CHECKED -> stringResource(R.string.upd_status_not_checked)
        UpdateStatus.CHECKING -> stringResource(R.string.upd_status_checking)
        UpdateStatus.UP_TO_DATE -> stringResource(R.string.upd_status_up_to_date)
        UpdateStatus.AVAILABLE -> stringResource(R.string.upd_status_available)
        UpdateStatus.DOWNLOADING -> stringResource(R.string.upd_status_downloading)
        UpdateStatus.VERIFYING -> stringResource(R.string.upd_status_verifying)
        UpdateStatus.READY_TO_INSTALL -> stringResource(R.string.upd_status_ready_install)
        UpdateStatus.CANCELLED -> stringResource(R.string.upd_status_cancelled)
        UpdateStatus.FAILED -> stringResource(R.string.upd_status_failed)
    }
    val statusTone = when (state.updateStatus) {
        UpdateStatus.UP_TO_DATE,
        UpdateStatus.AVAILABLE,
        UpdateStatus.READY_TO_INSTALL,
        -> SemanticTone.PROTECTED
        UpdateStatus.FAILED -> SemanticTone.BLOCKED
        UpdateStatus.CHECKING,
        UpdateStatus.DOWNLOADING,
        UpdateStatus.VERIFYING,
        UpdateStatus.CANCELLED,
        UpdateStatus.NOT_CHECKED,
        -> SemanticTone.NEUTRAL
    }
    val lastCheckText = remember(state.privacyConsents.lastAutoUpdateCheckMs) {
        state.privacyConsents.lastAutoUpdateCheckMs?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
        }
    } ?: stringResource(R.string.privacy_last_unknown)

    BootfiElevatedCard(radius = 24.dp, contentPadding = 16.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = stringResource(R.string.adv_updates_title),
                style = MaterialTheme.typography.titleMedium,
                color = colors.fg,
            )
            InlineStatusTag(
                text = if (state.dev.devModeEnabled) "DEV ON" else "${state.versionTapCount}/7",
                tone = if (state.dev.devModeEnabled) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                mono = true,
            )
        }
        UpdateShaMatrixCanvas(
            progress = state.updateProgress?.fraction ?: if (state.updateCachedApkReady) 1f else 0f,
            verified = state.updateCachedApkReady,
            verifying = state.updateStatus == UpdateStatus.VERIFYING,
            versionLabel = state.updateInfo?.latestTag ?: "v${BuildConfig.VERSION_NAME}",
            shaHex = state.updateCachedSha256,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(188.dp),
        )
        QuietRow(
            title = stringResource(R.string.adv_current_version, BuildConfig.VERSION_NAME, BuildConfig.GITHUB_REPO),
            subtitle = stringResource(R.string.version_tap_hint),
            onClick = onVersionTapped,
            trailing = { Text("v${BuildConfig.VERSION_NAME}", style = BootfiMonoStyle, color = colors.fgMuted) },
        )
        QuietSwitchRow(
            title = stringResource(R.string.adv_auto_check_updates),
            checked = state.autoCheckUpdates,
            onCheckedChange = onSetAutoCheckUpdates,
            showDivider = false,
        )
    }

    QuietAlertStrip(
        title = "${stringResource(R.string.upd_status_prefix)}: $statusText",
        body = "${stringResource(R.string.privacy_last_observed_fmt, lastCheckText)}\n${stringResource(R.string.upd_security_note)}",
        tone = statusTone,
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = onCheckUpdates,
            enabled = !state.updateChecking && !state.updateDownloading,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (state.updateChecking) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(if (state.updateChecking) stringResource(R.string.probing) else stringResource(R.string.action_check_updates))
        }
        if (state.updateChecking || state.updateDownloading) {
            OutlinedButton(
                onClick = onCancelUpdate,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.upd_action_cancel), color = colors.fg)
            }
        } else {
            val releaseUrl = state.updateInfo?.htmlUrl ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases"
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(releaseUrl))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.action_open_release), color = colors.fg)
            }
        }
    }

    state.updateInfo?.let { info ->
        if (info.isUpdateAvailable) {
            val prog = state.updateProgress
            val notesPreview = remember(info.releaseNotes) {
                ReleaseNotesFormatter.formatForDisplay(info.releaseNotes, maxLines = 8).joinToString("\n")
            }
            val progressText = when {
                prog == null -> notesPreview.ifBlank { info.htmlUrl }
                prog.stage == "verify" -> stringResource(R.string.upd_verifying_sha)
                else -> stringResource(
                    R.string.upd_downloading_fmt,
                    formatBytesHuman(prog.downloadedBytes),
                    formatBytesHuman(prog.totalBytes),
                    (prog.fraction * 100f).toInt().coerceIn(0, 100),
                )
            }
            val actionLabel = when {
                state.updateDownloading -> null
                state.updateCachedApkReady -> stringResource(R.string.upd_action_install_cached_fmt, info.latestTag)
                else -> stringResource(R.string.action_download_install)
            }
            QuietAlertStrip(
                title = buildString {
                    append(stringResource(R.string.adv_update_available, info.latestTag))
                    if (state.updateCachedApkReady) {
                        append(" · ")
                        append(stringResource(R.string.upd_cached_verified_badge))
                    }
                },
                body = progressText,
                tone = SemanticTone.PROTECTED,
                actionLabel = actionLabel,
                onAction = if (state.updateDownloading) null else onDownloadInstallUpdate,
                progress = prog?.fraction,
                reducedMotion = state.dev.reducedMotion,
            )
            if (state.updateWaitingInstallPermission) {
                Text(
                    text = stringResource(R.string.upd_perm_resume_hint),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.warnFg,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(onClick = onOpenUpdateModal) {
                    Text(stringResource(R.string.upd_details_action))
                }
            }
        }
    }

    state.updateStatusMessage?.let { msg ->
        val text = when (msg) {
            "UP_TO_DATE" -> null
            "INSTALL_LAUNCHED" -> stringResource(R.string.adv_update_verified)
            "INSTALL_PERM_NEEDED" -> stringResource(R.string.adv_update_perm_needed)
            "CANCELLED" -> stringResource(R.string.upd_status_cancelled)
            else -> msg
        }
        if (!text.isNullOrBlank()) {
            Text(
                text = text,
                style = MaterialTheme.typography.labelMedium,
                color = if (state.updateStatus == UpdateStatus.FAILED) colors.errFg else colors.fgMuted,
            )
        }
    }

    QuietSectionHeader(
        title = stringResource(R.string.v2_updates_history_title),
        showTopDivider = true,
        trailing = {
            TextButton(onClick = onRefreshRecentReleases, modifier = Modifier.heightIn(min = 44.dp)) {
                Text(stringResource(R.string.v2_cal_sync_btn), color = colors.accentFg)
            }
        },
    )
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        state.recentReleases.forEach { rel ->
            val expanded = expandedTag == rel.tag
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (rel.isCurrent) colors.accentSoft else colors.surface,
                border = BorderStroke(
                    colors.borderWidth,
                    if (rel.isCurrent) colors.accentBorder else colors.border,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { expandedTag = if (expanded) null else rel.tag },
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = rel.tag,
                                style = BootfiMonoStyle,
                                fontWeight = FontWeight.Bold,
                                color = if (rel.isCurrent) colors.accentFg else colors.fg,
                            )
                            InlineStatusTag(
                                text = rel.badge(isRussian),
                                tone = if (rel.isCurrent) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                showDot = false,
                            )
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            val chevronAngle by animateFloatAsState(
                                targetValue = if (expanded) 180f else 0f,
                                label = "release_chevron",
                            )
                            Text(rel.date, style = BootfiMonoStyle, color = colors.fgMuted)
                            Icon(
                                imageVector = Icons.Outlined.KeyboardArrowDown,
                                contentDescription = null,
                                tint = colors.fgMuted,
                                modifier = Modifier.size(18.dp).rotate(chevronAngle),
                            )
                        }
                    }
                    if (expanded) {
                        rel.notes(isRussian).forEach { line ->
                            Text(
                                text = "• $line",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }
                }
            }
        }
    }

    BootfiCard(title = stringResource(R.string.v2_updates_author_title)) {
        // Author row (.author-card)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(colors.borderWidth, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.AUTHOR_URL))) },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(colors.accentSoft)
                        .border(colors.borderWidth, colors.accentBorder, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = BootfiProjectInfo.AUTHOR.take(1).uppercase(),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = colors.accentFg,
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = BootfiProjectInfo.AUTHOR,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.fg,
                    )
                    Text(
                        text = if (isRussian) "Автор и разработчик BootFI" else "Author & creator of BootFI",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                }
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(18.dp))
            }
        }
        // GitHub Repo row (.author-card)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(colors.borderWidth, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.REPO_URL))) },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BootfiLogo(size = 36.dp, tint = colors.accentFg)
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = BootfiProjectInfo.REPO,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.fg,
                    )
                    Text(
                        text = "GitHub · ${BootfiProjectInfo.LICENSE}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(18.dp))
            }
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            InlineStatusTag("Rust Core", SemanticTone.DIRECT, mono = true, showDot = false)
            InlineStatusTag("Kotlin", SemanticTone.PROTECTED, mono = true, showDot = false)
            InlineStatusTag("Jetpack Compose", SemanticTone.CYAN, mono = true, showDot = false)
            InlineStatusTag(BootfiProjectInfo.LICENSE, SemanticTone.NEUTRAL, mono = true, showDot = false)
        }
        Text(
            text = stringResource(R.string.adv_about_guarantees),
            style = MaterialTheme.typography.bodySmall,
            color = colors.fgMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.REPO_URL))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.accentBorder),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.v2_updates_repo_btn), color = colors.accentFg)
            }
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.RELEASES_URL))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.v2_updates_releases_btn), color = colors.fg)
            }
        }
    }

    BootfiCard(title = stringResource(R.string.appearance_title), contentPadding = 10.dp) {
        QuietRow(
            title = stringResource(R.string.adv_appearance_row),
            showDivider = false,
            onClick = onOpenAppearance,
            trailing = {
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
            },
        )
    }
}

private fun formatEventHuman(
    ev: EngineEventDto,
    timeFmt: DateFormat = DateFormat.getTimeInstance(DateFormat.SHORT),
): String {
    val time = timeFmt.format(Date(ev.timestampMs))
    val details = buildList {
        ev.appId?.let { add(it) }
        ev.reason?.let { add(it) }
    }.joinToString(" · ")
    return if (details.isNotEmpty()) "$time · $details" else "$time · ${ev.eventType}"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AvailabilityDiagnosticsCard(
    runningMode: AvailabilityDiagMode?,
    report: AvailabilityDiagReportDto?,
    reducedMotion: Boolean,
    onRunQuick: () -> Unit,
    onRunFull: () -> Unit,
    onApplyRecommendedDesync: (TcpDesyncMode, Map<String, TcpDesyncMode>) -> Unit,
    onCopyReport: (String) -> Unit,
) {
    val colors = LocalBootfiColors.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        QuietSectionHeader(title = stringResource(R.string.avail_diag_title))
        Text(
            text = stringResource(R.string.avail_diag_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.fgMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = onRunQuick,
                enabled = runningMode == null,
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (runningMode == AvailabilityDiagMode.QUICK) {
                    QuietSpinner(color = colors.onAccent, reducedMotion = reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.avail_diag_quick_btn))
            }
            OutlinedButton(
                onClick = onRunFull,
                enabled = runningMode == null,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (runningMode == AvailabilityDiagMode.FULL) {
                    QuietSpinner(color = colors.fg, reducedMotion = reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.avail_diag_full_btn), color = colors.fg)
            }
        }

        if (runningMode != null) {
            Text(
                text = if (runningMode == AvailabilityDiagMode.QUICK) {
                    stringResource(R.string.avail_diag_running_quick)
                } else {
                    stringResource(R.string.avail_diag_running_full)
                },
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
        }

        if (report != null) {
            val s = report.summary
            val verdictTitle = when (s.verdict_codeForUi()) {
                "network_offline" -> stringResource(R.string.avail_verdict_offline_fmt, report.elapsedMs)
                "desync_recommended" -> stringResource(
                    R.string.avail_verdict_desync_fmt,
                    s.recommendedStrategyLabel ?: "split",
                    report.elapsedMs,
                )
                "telegram_ip_blocked" -> stringResource(R.string.avail_verdict_tg_ip_fmt, report.elapsedMs)
                "dpi_or_ip_blocked" -> stringResource(R.string.avail_verdict_blocked_fmt, report.elapsedMs)
                else -> stringResource(R.string.avail_verdict_ok_fmt, report.elapsedMs)
            }
            val verdictTone = when {
                !s.baseInternetOk -> SemanticTone.BLOCKED
                s.blockedCount == 0 && s.bypassOkCount == 0 -> SemanticTone.PROTECTED
                s.bypassOkCount > 0 -> SemanticTone.WARNING
                else -> SemanticTone.BLOCKED
            }
            val summaryLines = buildList {
                add(stringResource(R.string.avail_diag_counts_fmt, s.directOkCount, s.bypassOkCount, s.blockedCount))
                if (s.recommendedCategoryModes.isNotEmpty()) {
                    val catList = s.recommendedCategoryModes.entries
                        .sortedBy { it.key }
                        .joinToString(", ") { "${it.key}→${it.value.name.lowercase()}" }
                    add(stringResource(R.string.avail_diag_cat_modes_fmt, catList))
                }
                if (s.workingDohServers.isNotEmpty()) {
                    add("DoH OK: ${s.workingDohServers.joinToString(", ")}")
                } else {
                    add(stringResource(R.string.avail_diag_no_doh))
                }
                if (s.quicBlocked) add(stringResource(R.string.avail_diag_quic_blocked))
                if (s.telegramIpBlocked) add(stringResource(R.string.avail_diag_tg_ip_blocked))
            }.joinToString("\n")

            QuietAlertStrip(
                title = verdictTitle,
                body = summaryLines,
                tone = verdictTone,
                actionLabel = s.recommendedDesyncMode?.let { mode ->
                    stringResource(R.string.avail_diag_apply_fmt, mode.name)
                },
                onAction = s.recommendedDesyncMode?.let { mode ->
                    { onApplyRecommendedDesync(mode, s.recommendedCategoryModes) }
                },
            )

            Column {
                report.targets.forEachIndexed { idx, target ->
                    AvailabilityTargetRow(
                        target = target,
                        showDivider = idx < report.targets.lastIndex,
                    )
                }
            }

            OutlinedButton(
                onClick = { onCopyReport(BootfiJson.encodeToString(AvailabilityDiagReportDto.serializer(), report)) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.avail_diag_copy_report), color = colors.fg)
            }
        }
    }
}

private const val TELEGRAM_CF_WORKER_SCRIPT = """const ALLOWED_DST_RE = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org${'$'}/i;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname !== '/apiws') {
      return new Response('Not found', { status: 404 });
    }
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }
    const rawDst = (url.searchParams.get('dst') || request.headers.get('X-Target-Host') || 'kws2.web.telegram.org').trim();
    if (!ALLOWED_DST_RE.test(rawDst)) {
      return new Response('Forbidden target', { status: 403 });
    }
    const targetUrl = `https://${'$'}{rawDst}/apiws`;
    const headers = new Headers(request.headers);
    headers.set('Host', rawDst);
    headers.set('Origin', 'https://web.telegram.org');
    headers.delete('X-Target-Host');
    return fetch(targetUrl, {
      method: request.method,
      headers,
    });
  },
};"""

private fun org.bootfi.android.model.AvailabilityDiagSummaryDto.verdict_codeForUi(): String =
    verdictCode.ifBlank { "unknown" }

@Composable
private fun AvailabilityTargetRow(
    target: ServiceTargetReportDto,
    showDivider: Boolean,
) {
    val isRussian = isRussianLocale()
    val (statusText, tone) = when (target.status) {
        ServiceCheckStatus.OK_DIRECT -> stringResource(R.string.avail_status_direct) to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_WITH_DESYNC -> (target.bestDesync ?: "bypass") to SemanticTone.DIRECT
        ServiceCheckStatus.OK_VIA_SMART_DNS -> (target.smartDnsId ?: "smart_dns") to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_VIA_PROXY -> "proxy" to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_VIA_RELAY -> "relay" to SemanticTone.PROTECTED
        ServiceCheckStatus.DPI_TLS_BLOCK -> stringResource(R.string.avail_status_dpi_tls) to SemanticTone.BLOCKED
        ServiceCheckStatus.DPI_THROTTLE_16K -> stringResource(R.string.avail_status_dpi_16k) to SemanticTone.WARNING
        ServiceCheckStatus.IP_TCP_BLOCKED -> stringResource(R.string.avail_status_ip_block) to SemanticTone.BLOCKED
        ServiceCheckStatus.DNS_BLOCKED -> stringResource(R.string.avail_status_dns_block) to SemanticTone.BLOCKED
        ServiceCheckStatus.CERT_MITM -> stringResource(R.string.avail_status_mitm) to SemanticTone.BLOCKED
        ServiceCheckStatus.GEO_BLOCKED -> "geo_block" to SemanticTone.WARNING
        ServiceCheckStatus.WAF_BLOCKED -> "waf_block" to SemanticTone.WARNING
        ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED -> "dpi+geo" to SemanticTone.BLOCKED
        ServiceCheckStatus.SERVICE_UNAVAILABLE -> when (target.httpStatus) {
            429 -> stringResource(R.string.tune_rate)
            407 -> stringResource(R.string.tune_proxy_auth)
            401 -> stringResource(R.string.tune_auth)
            in 400..499 -> stringResource(R.string.tune_denied)
            else -> stringResource(R.string.avail_status_outage)
        } to SemanticTone.WARNING
        ServiceCheckStatus.NETWORK_OFFLINE -> stringResource(R.string.avail_status_offline) to SemanticTone.NEUTRAL
    }

    val layers = buildList {
        target.dnsMs?.let { add("DNS ${it}ms") }
        if (target.dnsHijacked) add("DNS!")
        if (target.tcpOk) {
            add("TCP ${target.tcpRttMs ?: 0}ms")
        } else {
            add("TCP ✗")
        }
        target.tlsOk?.let { ok ->
            add(if (ok) "TLS ${target.tlsRttMs ?: 0}ms" else "TLS ✗")
        }
        target.httpStatus?.let { code ->
            add(if (target.httpDpiRedirect) "HTTP $code!" else "HTTP $code")
        }
        target.retryAfter?.takeIf { it.isNotBlank() }?.let { ra ->
            add("Retry-After: $ra")
        }
        target.bodyProbeKb?.let { kb -> add("${kb}KB") }
        for (probe in target.quicProbes) {
            val outcome = when {
                probe.httpStatus != null -> "HTTP/3 ${probe.httpStatus}"
                probe.verifiedMs != null -> "TLS ✓ ${probe.verifiedMs}ms"
                probe.versionNegotiation -> "VN"
                probe.udpReply -> "UDP · TLS ?"
                else -> "?"
            }
            add("QUIC v${probe.version} $outcome")
        }
        if (target.quicProbes.isEmpty()) target.quicOk?.let { q ->
            add(if (q) "QUIC ${target.quicRttMs ?: 0}ms" else "QUIC ✗")
        }
    }.joinToString(" · ")

    val stratLine = if (target.strategies.isNotEmpty()) {
        "\n" + target.strategies.joinToString("  ") { st ->
            if (st.ok) "${st.strategy} ✓ ${st.tlsRttMs ?: 0}ms" else "${st.strategy} ✗"
        }
    } else {
        ""
    }

    val detailSuffix = target.detail?.let { raw ->
        "\n" + BootfiErrorTranslator.translateError(raw, isRussian)
    }.orEmpty()

    QuietRow(
        title = "${target.label} (${target.host})",
        subtitle = layers + stratLine + detailSuffix,
        monoSubtitle = true,
        showDivider = showDivider,
        trailing = {
            InlineStatusTag(text = statusText, tone = tone, mono = true)
        },
    )
}
