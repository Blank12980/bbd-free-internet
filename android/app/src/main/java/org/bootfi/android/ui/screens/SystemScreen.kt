package org.bootfi.android.ui.screens

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BarChart
import androidx.compose.material.icons.outlined.BatterySaver
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.RollbackAttemptResult
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class SystemDestination { HUB, NET, POWER, WELLBEING, DIAGNOSTICS, PROFILES, PLUGINS, PRIVACY, UPDATES, DEV }

data class WellbeingScreenActions(
    val onSetTrackingEnabled: (Boolean) -> Unit = {},
    val onSetBrowserA11yEnabled: (Boolean) -> Unit = {},
    val onOpenPermissions: () -> Unit = {},
    val onDismissPermissions: () -> Unit = {},
    val onRefresh: () -> Unit = {},
    val onSelectPeriod: (org.bootfi.android.model.WellbeingPeriod) -> Unit = {},
    val onSetCustomRange: (String, String) -> Unit = { _, _ -> },
    val onSelectTab: (org.bootfi.android.model.WellbeingTab) -> Unit = {},
    val onSetCategoryFilter: (org.bootfi.android.model.AppCategory?) -> Unit = {},
    val onSetSearchQuery: (String) -> Unit = {},
    val onSetSortOrder: (org.bootfi.android.model.WellbeingSortOrder) -> Unit = {},
    val onUpdateSettings: ((org.bootfi.android.model.WellbeingSettings) -> org.bootfi.android.model.WellbeingSettings) -> Unit = {},
    val onClearData: () -> Unit = {},
    val onExport: (Boolean) -> Unit = {},
)

internal enum class EventFilter { ALL, TUNNEL, BYPASS, DNS, BLOCKED }

internal enum class HistoryCategoryFilter { ALL, NETWORK, POLICY, PROBES }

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
    onSetAllowRustPlugins: (Boolean) -> Unit = {},
    onSetAllowUnsignedLocalPlugins: (Boolean) -> Unit = {},
    onImportPluginUri: (Uri) -> Unit = {},
    onSetPluginEnabled: (String, Boolean) -> Unit = { _, _ -> },
    onRemovePlugin: (String) -> Unit = {},
    onAddTrustedSigner: (String) -> Boolean = { false },
    onRemoveTrustedSigner: (String) -> Unit = {},
    onSavePluginAttachment: (org.bootfi.android.model.PluginAttachmentConfig, Map<String, String>, Set<String>) -> Unit = { _, _, _ -> },
    onCreateNodeFromPlugin: (org.bootfi.android.model.InstalledPluginRecord) -> Unit = {},
    onProbePlugin: (String) -> Unit = {},
    onSetAllowExternalProxyScrapers: (Boolean) -> Unit = {},
    onSetAllowDnsTunneling: (Boolean) -> Unit = {},
    onSetAllowUnifiedPushBootstrap: (Boolean) -> Unit = {},
    onSetAllowExternalUrnetworkSdk: (Boolean) -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
    onSetInfoCalendarEnabled: (Boolean) -> Unit = {},
    onSetRememberNetworkStrategies: (Boolean) -> Unit = {},
    onSetHistoryRetentionPolicy: (HistoryRetentionPolicy) -> Unit = {},
    onRevokeAllOptionalConsents: () -> Unit = {},
    onClearQualityHistory: () -> Unit = {},
    onNavigateApps: () -> Unit = {},
    onNavigateConnections: () -> Unit = {},
    onNavigateProtection: () -> Unit = {},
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
    onOpenPersonalWorkerSettings: () -> Unit = {},
    onEnsureAppsLoaded: () -> Unit = {},
    onUpdatePowerSettings: (org.bootfi.android.model.PowerSettings) -> Unit = {},
    onSetAppPowerPolicy: (String, org.bootfi.android.model.AppPowerPolicy) -> Unit = { _, _ -> },
    onSetIncludeSystemApps: (Boolean) -> Unit = {},
    wellbeingActions: WellbeingScreenActions = WellbeingScreenActions(),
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
        SystemDestination.POWER -> stringResource(R.string.settings_hub_power_title)
        SystemDestination.WELLBEING -> stringResource(R.string.settings_hub_wellbeing_title)
        SystemDestination.DIAGNOSTICS -> stringResource(R.string.settings_hub_diag_title)
        SystemDestination.PROFILES -> stringResource(R.string.settings_hub_profiles_title)
        SystemDestination.PLUGINS -> stringResource(R.string.plugins_screen_title)
        SystemDestination.PRIVACY -> stringResource(R.string.settings_hub_privacy_title)
        SystemDestination.UPDATES -> stringResource(R.string.settings_hub_updates_title)
        SystemDestination.DEV -> stringResource(R.string.settings_hub_dev_title)
    }

    @Composable
    fun renderDetailContent(dest: SystemDestination) {
        when (dest) {
            SystemDestination.HUB -> {}
            SystemDestination.POWER -> PowerSubSection(
                state = state,
                onUpdatePowerSettings = onUpdatePowerSettings,
                onSetAppPowerPolicy = onSetAppPowerPolicy,
                onEnsureAppsLoaded = onEnsureAppsLoaded,
                onSetIncludeSystemApps = onSetIncludeSystemApps,
            )
            SystemDestination.WELLBEING -> WellbeingScreen(
                state = state,
                onSetTrackingEnabled = wellbeingActions.onSetTrackingEnabled,
                onSetBrowserA11yEnabled = wellbeingActions.onSetBrowserA11yEnabled,
                onOpenPermissions = wellbeingActions.onOpenPermissions,
                onDismissPermissions = wellbeingActions.onDismissPermissions,
                onRefresh = wellbeingActions.onRefresh,
                onSelectPeriod = wellbeingActions.onSelectPeriod,
                onSetCustomRange = wellbeingActions.onSetCustomRange,
                onSelectTab = wellbeingActions.onSelectTab,
                onSetCategoryFilter = wellbeingActions.onSetCategoryFilter,
                onSetSearchQuery = wellbeingActions.onSetSearchQuery,
                onSetSortOrder = wellbeingActions.onSetSortOrder,
                onUpdateSettings = wellbeingActions.onUpdateSettings,
                onClearData = wellbeingActions.onClearData,
                onExport = wellbeingActions.onExport,
            )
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
                onOpenPersonalWorkerSettings = onOpenPersonalWorkerSettings,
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
            SystemDestination.PLUGINS -> PluginsScreen(
                state = state,
                onImportPluginUri = onImportPluginUri,
                onSetPluginEnabled = onSetPluginEnabled,
                onRemovePlugin = onRemovePlugin,
                onAddTrustedSigner = onAddTrustedSigner,
                onRemoveTrustedSigner = onRemoveTrustedSigner,
                onSavePluginAttachment = onSavePluginAttachment,
                onCreateNodeFromPlugin = onCreateNodeFromPlugin,
                onProbePlugin = onProbePlugin,
                onOpenPrivacyCenter = { onSelectDestination(SystemDestination.PRIVACY) },
            )
            SystemDestination.PRIVACY -> PrivacyCenterScreen(
                state = state,
                onSetAutoCheckUpdates = onSetAutoCheckUpdates,
                onSetBackgroundAutoTuneProbes = onSetBackgroundAutoTuneProbes,
                onSetAllowExternalCfProxyRelay = onSetAllowExternalCfProxyRelay,
                onSetAllowSignedWasmTransports = onSetAllowSignedWasmTransports,
                onSetAllowRustPlugins = onSetAllowRustPlugins,
                onSetAllowUnsignedLocalPlugins = onSetAllowUnsignedLocalPlugins,
                onSetAllowExternalProxyScrapers = onSetAllowExternalProxyScrapers,
                onSetAllowDnsTunneling = onSetAllowDnsTunneling,
                onSetAllowUnifiedPushBootstrap = onSetAllowUnifiedPushBootstrap,
                onSetAllowExternalUrnetworkSdk = onSetAllowExternalUrnetworkSdk,
                onSetAllowAnonymousTelemetry = onSetAllowAnonymousTelemetry,
                onSetTelemetryEndpointUrl = onSetTelemetryEndpointUrl,
                onSetInfoCalendarEnabled = onSetInfoCalendarEnabled,
                onSetDeviceActivityTracking = wellbeingActions.onSetTrackingEnabled,
                onSetBrowserAccessibilityTracking = wellbeingActions.onSetBrowserA11yEnabled,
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
                onOpenPersonalWorkerSettings = onOpenPersonalWorkerSettings,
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
internal fun SettingsHubMenu(
    state: MainUiState,
    selectedDestination: SystemDestination?,
    onSelectDestination: (SystemDestination) -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenLanguage: () -> Unit,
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
        state.privacyConsents.allowRustPlugins,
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
        val powerModeLabel = when (state.profile.powerSettings.mode) {
            org.bootfi.android.model.PowerSaveMode.PERFORMANCE -> stringResource(R.string.power_mode_perf)
            org.bootfi.android.model.PowerSaveMode.BALANCED -> stringResource(R.string.power_mode_balanced)
            org.bootfi.android.model.PowerSaveMode.ECO -> stringResource(R.string.power_mode_eco)
        }
        val powerAppsCount = state.profile.powerSettings.appPolicies.size
        SettingsHubRow(
            icon = Icons.Outlined.BatterySaver,
            title = stringResource(R.string.settings_hub_power_title),
            subtitle = if (powerAppsCount > 0) {
                stringResource(R.string.settings_hub_power_sub_apps_fmt, powerModeLabel, powerAppsCount)
            } else {
                powerModeLabel
            },
            selected = selectedDestination == SystemDestination.POWER,
            onClick = { onSelectDestination(SystemDestination.POWER) },
        )
        SettingsHubRow(
            icon = Icons.Outlined.BarChart,
            title = stringResource(R.string.settings_hub_wellbeing_title),
            subtitle = if (state.privacyConsents.allowDeviceActivityTracking) {
                stringResource(R.string.settings_hub_wellbeing_sub_on)
            } else {
                stringResource(R.string.settings_hub_wellbeing_sub_off)
            },
            selected = selectedDestination == SystemDestination.WELLBEING,
            onClick = { onSelectDestination(SystemDestination.WELLBEING) },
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
            icon = Icons.Outlined.Extension,
            title = stringResource(R.string.plugins_screen_title),
            subtitle = "${state.installedPlugins.count { it.enabled }} / ${state.installedPlugins.size}",
            selected = selectedDestination == SystemDestination.PLUGINS,
            onClick = { onSelectDestination(SystemDestination.PLUGINS) },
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
internal fun SettingsHubRow(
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
internal fun LanguagePickerDialog(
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
