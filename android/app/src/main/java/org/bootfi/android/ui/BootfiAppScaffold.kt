package org.bootfi.android.ui

import android.app.Activity
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.EphemeralDatePopupOverlay
import org.bootfi.android.ui.components.FairyLightsBar
import org.bootfi.android.ui.components.HolidayFxCanvas
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.BootfiToastHost
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.TopProgressHairline
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.screens.AppsScreen
import org.bootfi.android.ui.screens.ConnectionsScreen
import org.bootfi.android.ui.screens.HomeScreen
import org.bootfi.android.ui.screens.ProfilesScreen
import org.bootfi.android.ui.screens.ProtectionScreen
import org.bootfi.android.ui.screens.SystemDestination
import org.bootfi.android.ui.screens.SystemScreen
import org.bootfi.android.ui.screens.WellbeingScreenActions
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BootfiAppScaffold(
    vm: MainViewModel,
    state: MainUiState,
    shell: BootfiShellNav,
    hasDevOverride: Boolean,
    startOrToggleVpn: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    BoxWithConstraints(modifier = Modifier.fillMaxSize().background(colors.bg)) {
        val useRail = maxWidth >= 720.dp

        Box(modifier = Modifier.fillMaxSize()) {
            if (state.calendar.isNewYearWinterWindow) {
                HolidayFxCanvas(
                    themeId = SeasonalThemeId.NEW_YEAR,
                    density = state.dev.motionDensity,
                    reducedMotion = state.dev.reducedMotion,
                    slowMotion = state.dev.slowMotion,
                    modifier = Modifier.fillMaxSize().zIndex(0f),
                )
            }
            Row(modifier = Modifier.fillMaxSize().zIndex(1f)) {
                if (useRail) {
                    BootfiNavRail(vm = vm, shell = shell)
                }

                Scaffold(
                    containerColor = Color.Transparent,
                    topBar = {
                        Surface(
                            color = colors.surfaceLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Box(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.fillMaxWidth().statusBarsPadding()) {
                                    val showSysSubBack = !useRail && shell.currentTab == BootfiTab.SYSTEM && shell.systemDest != SystemDestination.HUB
                                    val topBarStatusColor = when {
                                        state.service.runState == VpnRunState.ERROR -> colors.errFg
                                        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
                                            state.service.networkState.captivePortal ||
                                            state.availabilityDiagRunning != null -> colors.warnFg
                                        state.service.runState == VpnRunState.RUNNING -> colors.okFg
                                        else -> colors.fgSubtle
                                    }
                                    val topBarTitle = when {
                                        shell.showManualAppsScreen -> stringResource(R.string.tab_apps)
                                        showSysSubBack -> when (shell.systemDest) {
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
                                        shell.currentTab == BootfiTab.HOME -> stringResource(R.string.app_name)
                                        else -> stringResource(shell.currentTab.labelRes)
                                    }
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .heightIn(min = 60.dp)
                                            .padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Row(
                                            modifier = Modifier.weight(1f).padding(end = 4.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            if (shell.showManualAppsScreen || showSysSubBack) {
                                                IconButton(
                                                    onClick = {
                                                        if (shell.showManualAppsScreen) {
                                                            shell.showManualAppsScreen = false
                                                        } else {
                                                            shell.systemDest = SystemDestination.HUB
                                                        }
                                                    },
                                                    modifier = Modifier.size(44.dp),
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                                                        contentDescription = stringResource(R.string.action_back),
                                                        tint = colors.fg,
                                                    )
                                                }
                                            } else if (!useRail) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(44.dp)
                                                        .clip(RoundedCornerShape(10.dp))
                                                        .clickable {
                                                            vm.onLogoEasterEggTapped()
                                                        },
                                                    contentAlignment = Alignment.Center,
                                                ) {
                                                    BootfiLogo(size = 28.dp, tint = colors.accentFg)
                                                }
                                            }
                                            Column(
                                                modifier = Modifier.weight(1f, fill = false),
                                                verticalArrangement = Arrangement.spacedBy(1.dp),
                                            ) {
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                ) {
                                                    Text(
                                                        text = topBarTitle,
                                                        color = colors.fg,
                                                        style = MaterialTheme.typography.titleLarge.copy(
                                                            fontSize = 18.5.sp,
                                                            letterSpacing = (-0.3).sp,
                                                            fontWeight = FontWeight.SemiBold,
                                                        ),
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.weight(1f, fill = false),
                                                    )
                                                    if (BuildConfig.BUILD_CHANNEL == "research") {
                                                        InlineStatusTag(
                                                            text = stringResource(R.string.v2_research_badge),
                                                            tone = SemanticTone.WARNING,
                                                            showDot = true,
                                                        )
                                                    }
                                                }
                                                Row(
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                                ) {
                                                    Box(
                                                        modifier = Modifier
                                                            .size(8.dp)
                                                            .clip(CircleShape)
                                                            .background(topBarStatusColor),
                                                    )
                                                    Text(
                                                        text = "v${BuildConfig.VERSION_NAME} · Material 3",
                                                        style = MaterialTheme.typography.bodySmall.copy(fontSize = 11.sp),
                                                        color = colors.fgMuted,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                    )
                                                }
                                            }
                                        }
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(2.dp),
                                        ) {
                                            if (state.dev.devModeEnabled && hasDevOverride) {
                                                TextButton(
                                                    onClick = {
                                                        shell.showManualAppsScreen = false
                                                        shell.currentTab = BootfiTab.SYSTEM
                                                        shell.systemDest = SystemDestination.DEV
                                                    },
                                                    modifier = Modifier.heightIn(min = 44.dp),
                                                ) {
                                                    Icon(Icons.Outlined.Terminal, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(15.dp))
                                                    Text(" DEV", color = colors.accentFg, style = BootfiMonoStyle, fontWeight = FontWeight.SemiBold)
                                                }
                                            }
                                            if (UpdateNotificationPolicy.shouldShowTopBarIndicator(
                                                    state.updateInfo,
                                                    state.onboardingDone,
                                                    state.needsRecoveryBlocking,
                                                )
                                            ) {
                                                val tagLabel = state.updateInfo?.latestTag.orEmpty()
                                                val dotColor = if (state.updateCachedApkReady) colors.okFg else colors.warnFg
                                                Box(modifier = Modifier.size(44.dp)) {
                                                    IconButton(
                                                        onClick = vm::openUpdateModal,
                                                        modifier = Modifier
                                                            .fillMaxSize()
                                                            .devTouchTargetBorder(state.dev.debugTouchTargets),
                                                    ) {
                                                        if (state.updateDownloading) {
                                                            QuietSpinner(
                                                                color = colors.accentFg,
                                                                size = 18.dp,
                                                                reducedMotion = state.dev.reducedMotion,
                                                                slowMotion = state.dev.slowMotion,
                                                            )
                                                        } else {
                                                            Icon(
                                                                imageVector = Icons.Outlined.Download,
                                                                contentDescription = stringResource(
                                                                    R.string.upd_top_icon_desc_fmt,
                                                                    tagLabel,
                                                                ),
                                                                tint = colors.fgMuted,
                                                                modifier = Modifier.size(20.dp),
                                                            )
                                                        }
                                                    }
                                                    if (!state.updateDownloading) {
                                                        Box(
                                                            modifier = Modifier
                                                                .align(Alignment.TopEnd)
                                                                .padding(top = 8.dp, end = 8.dp)
                                                                .size(8.dp)
                                                                .clip(CircleShape)
                                                                .background(dotColor)
                                                                .border(2.dp, colors.surfaceLow, CircleShape),
                                                        )
                                                    }
                                                }
                                            }
                                            IconButton(
                                                onClick = { shell.showAppearanceSheet = true },
                                                modifier = Modifier
                                                    .size(44.dp)
                                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                                            ) {
                                                Icon(
                                                    Icons.Outlined.Palette,
                                                    contentDescription = stringResource(R.string.appearance_title),
                                                    tint = colors.fgMuted,
                                                    modifier = Modifier.size(20.dp),
                                                )
                                            }
                                            if (!useRail) {
                                                IconButton(
                                                    onClick = {
                                                        shell.showManualAppsScreen = false
                                                        if (shell.currentTab == BootfiTab.SYSTEM) {
                                                            shell.systemDest = SystemDestination.HUB
                                                        } else {
                                                            shell.currentTab = BootfiTab.SYSTEM
                                                            shell.systemDest = SystemDestination.HUB
                                                        }
                                                    },
                                                    modifier = Modifier
                                                        .size(44.dp)
                                                        .devTouchTargetBorder(state.dev.debugTouchTargets),
                                                ) {
                                                    Icon(
                                                        imageVector = if (shell.currentTab == BootfiTab.SYSTEM && !shell.showManualAppsScreen) BootfiTab.SYSTEM.selectedIcon else BootfiTab.SYSTEM.icon,
                                                        contentDescription = stringResource(R.string.tab_system),
                                                        tint = if (shell.currentTab == BootfiTab.SYSTEM && !shell.showManualAppsScreen) colors.accentFg else colors.fgMuted,
                                                        modifier = Modifier.size(20.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                                    if (state.calendar.isNewYearWinterWindow) {
                                        FairyLightsBar(reducedMotion = state.dev.reducedMotion)
                                    }
                                }
                                TopProgressHairline(
                                    active = state.isTopProgressActive,
                                    reducedMotion = state.dev.reducedMotion,
                                    modifier = Modifier.align(Alignment.BottomCenter),
                                )
                            }
                        }
                    },
                    bottomBar = {
                        if (!useRail) {
                            Surface(
                                color = colors.surfaceContainer,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .navigationBarsPadding()
                                            .padding(horizontal = 6.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        CompactTabs.forEach { tab ->
                                            val isSelected = shell.currentTab == tab && !shell.showManualAppsScreen
                                            Column(
                                                modifier = Modifier
                                                    .weight(1f)
                                                    .heightIn(min = 54.dp)
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .clickable {
                                                        shell.showManualAppsScreen = false
                                                        shell.currentTab = tab
                                                    }
                                                    .padding(vertical = 2.dp),
                                                horizontalAlignment = Alignment.CenterHorizontally,
                                                verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically),
                                            ) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(width = 64.dp, height = 32.dp)
                                                        .clip(RoundedCornerShape(16.dp))
                                                        .background(if (isSelected) colors.secondaryContainer else Color.Transparent)
                                                        .let { m ->
                                                            if (isSelected && colors.isHighContrast) {
                                                                m.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(16.dp))
                                                            } else {
                                                                m
                                                            }
                                                        },
                                                    contentAlignment = Alignment.Center,
                                                ) {
                                                    Icon(
                                                        imageVector = if (isSelected) tab.selectedIcon else tab.icon,
                                                        contentDescription = stringResource(tab.labelRes),
                                                        tint = if (isSelected) colors.onSecondaryContainer else colors.fgMuted,
                                                        modifier = Modifier.size(20.dp),
                                                    )
                                                }
                                                Text(
                                                    text = stringResource(tab.labelRes),
                                                    style = MaterialTheme.typography.labelSmall.copy(
                                                        fontSize = 11.5.sp,
                                                        letterSpacing = 0.sp,
                                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                                    ),
                                                    color = if (isSelected) colors.fg else colors.fgMuted,
                                                    maxLines = 1,
                                                    softWrap = false,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                ) { padding ->
                    Box(
                        modifier = Modifier.fillMaxSize().padding(padding),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        Column(modifier = Modifier.widthIn(max = 980.dp).fillMaxSize()) {
                        if (state.dev.pinAndroidShade) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(colors.surface)
                                    .padding(horizontal = 16.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "Shade: ${state.service.runState.name} · ${state.service.diagnostics.activeFlows}/${state.service.diagnostics.blockedFlows}",
                                    style = BootfiMonoStyle,
                                    color = colors.fg,
                                    modifier = Modifier.weight(1f),
                                )
                                Row {
                                    TextButton(onClick = startOrToggleVpn, modifier = Modifier.heightIn(min = 44.dp)) {
                                        Text(
                                            text = if (state.service.runState == VpnRunState.RUNNING) stringResource(R.string.action_stop) else stringResource(R.string.action_start),
                                            color = colors.accentFg,
                                        )
                                    }
                                    TextButton(
                                        onClick = { vm.updateDevSettings { it.copy(pinAndroidShade = false) } },
                                        modifier = Modifier.heightIn(min = 44.dp),
                                    ) {
                                        Text(stringResource(R.string.action_dismiss), color = colors.fgMuted)
                                    }
                                }
                            }
                            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                        }

                        state.validationBanner?.let { err ->
                            Box(modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 6.dp)) {
                                QuietAlertStrip(
                                    title = stringResource(R.string.banner_validation_title),
                                    body = err,
                                    tone = SemanticTone.BLOCKED,
                                    actionLabel = stringResource(R.string.action_dismiss),
                                    onAction = vm::clearBanner,
                                )
                            }
                        }

                        if (state.service.hasOtherActiveVpn && state.service.runState == VpnRunState.STOPPED) {
                            Box(modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 6.dp)) {
                                QuietAlertStrip(
                                    title = stringResource(R.string.other_vpn_title),
                                    body = stringResource(R.string.other_vpn_body),
                                    tone = SemanticTone.DEGRADED,
                                )
                            }
                        }

                        Box(modifier = Modifier.weight(1f)) {
                            BackHandler(enabled = shell.showManualAppsScreen) {
                                shell.showManualAppsScreen = false
                            }
                            if (shell.showManualAppsScreen) {
                                AppsScreen(
                                    state = state,
                                    onSelectScope = vm::setScope,
                                    onToggleScopePackage = vm::toggleScopePackage,
                                    onIncludeSystemApps = vm::setIncludeSystemApps,
                                    onSetAppRule = vm::setAppRule,
                                    onSetAppDnsOverride = vm::setAppDnsOverride,
                                    onPreviewRoute = vm::previewRoute,
                                    onClearRoutePreview = vm::clearRoutePreview,
                                    onEnsureAppsLoaded = vm::ensureAppsLoaded,
                                )
                            } else when (shell.currentTab) {
                                BootfiTab.HOME -> HomeScreen(
                                    state = state,
                                    hasVpnConsent = state.hasVpnConsent,
                                    onToggleVpn = startOrToggleVpn,
                                    onPauseVpn = { vm.pauseVpnForBank() },
                                    onResumeVpn = vm::resumeVpnFromPause,
                                    onConfirmLockdownStop = vm::confirmLockdownStop,
                                    onOpenRecovery = vm::openRecoveryScreen,
                                    onProbeAllNodes = vm::probeAllNodes,
                                    onRetryNetworkCheck = vm::refreshNetworkCheck,
                                    onRetuneStrategiesNow = vm::triggerAutoTuneNow,
                                    onCheckService = { role, pack -> vm.triggerAutoTuneNow(role = role, pack = pack) },
                                    onCancelAutoTune = vm::cancelAutoTuneNow,
                                    onRestoreAutonomousMode = { vm.setStrategyControlMode(StrategyControlMode.AUTONOMOUS) },
                                    onNavigateApps = { shell.showManualAppsScreen = true },
                                    onNavigateConnections = { shell.currentTab = BootfiTab.CONNECTIONS },
                                    onNavigateProtection = { shell.currentTab = BootfiTab.PROTECTION },
                                    onNavigateProfiles = { shell.currentTab = BootfiTab.PROFILES },
                                    onNavigateNetworkSettings = {
                                        shell.currentTab = BootfiTab.SYSTEM
                                        shell.systemDest = SystemDestination.NET
                                    },
                                    onApplyBuiltinPreset = vm::applyBuiltinPreset,
                                    onGrantCaptiveBypass = { vm.grantTemporaryCaptiveBypass(5) },
                                    onRestoreCaptiveBlock = vm::restoreCaptiveBlockPolicy,
                                    onRevertAutoTuneOverride = vm::revertAutoTuneOverride,
                                    onPromoteAutoTuneOverride = vm::promoteAutoTuneOverrideToProfile,
                                    onEnableCfProxyAndRetune = vm::enableCfProxyAndRetune,
                                    onOpenAutoTuneCenter = { shell.showAutoTuneCenter = true },
                                    onOpenConnectionWizard = { shell.wizardInitialView = WizardView.HUB },
                                    onDisableResearchTelemetry = { vm.setAllowAnonymousTelemetry(false) },
                                    onEnableResearchTelemetry = { vm.setAllowAnonymousTelemetry(true) },
                                    onOpenWellbeing = {
                                        shell.currentTab = BootfiTab.SYSTEM
                                        shell.systemDest = SystemDestination.WELLBEING
                                    },
                                )
                                BootfiTab.PROFILES -> ProfilesScreen(
                                    state = state,
                                    onSetRulePrecedence = vm::setRulePrecedence,
                                    onToggleProfile = vm::toggleDomainProfile,
                                    onMoveProfile = vm::moveDomainProfile,
                                    onUpsertProfile = vm::upsertDomainProfile,
                                    onDeleteProfile = vm::deleteDomainProfile,
                                    onToggleRule = vm::toggleDomainRule,
                                    onMoveRule = vm::moveDomainRule,
                                    onUpsertRule = vm::upsertDomainRule,
                                    onDeleteRule = vm::deleteDomainRule,
                                    onPreviewDomainRoute = { domain -> vm.previewDomainRoute(domain) },
                                    onNavigateConnections = { shell.currentTab = BootfiTab.CONNECTIONS },
                                    onOpenManualApps = { shell.showManualAppsScreen = true },
                                )
                                BootfiTab.CONNECTIONS -> ConnectionsScreen(
                                    state = state,
                                    onToggleNode = vm::toggleNodeEnabled,
                                    onMoveNodePriority = vm::moveNodePriority,
                                    onDeleteNode = vm::deleteNode,
                                    onProbeNode = vm::probeNode,
                                    onProbeAllNodes = vm::probeAllNodes,
                                    onSaveNode = vm::addOrUpdateNode,
                                    onSaveWssRelay = vm::saveWssRelayNode,
                                    onGetSecret = vm::getSecretValue,
                                    onGetSecretStatus = vm::getSecretReadResult,
                                    onImportNodeText = vm::importNodeFromText,
                                    onImportNodeUri = vm::importNodeFromUri,
                                    onCancelImport = vm::cancelActiveImport,
                                    onOpenWizard = { view -> shell.wizardInitialView = view },
                                    onDuplicateNode = vm::duplicateNode,
                                    onCopySafeNode = vm::buildSafeNodeSummary,
                                    onLoadSecretStates = vm::loadNodeSecretStates,
                                    onClearRequestedNodeEditor = vm::clearRequestedNodeEditor,
                                    onOpenPlugins = {
                                        shell.currentTab = BootfiTab.SYSTEM
                                        shell.systemDest = SystemDestination.PLUGINS
                                    },
                                    onOpenPersonalWorkerSettings = { shell.showPersonalWorkerSettings = true },
                                    onTogglePersonalWorker = vm::togglePersonalWorkerEnabled,
                                )
                                BootfiTab.PROTECTION -> ProtectionScreen(
                                    state = state,
                                    onSelectKillSwitch = vm::setKillSwitch,
                                    onSetDns = vm::setDns,
                                    onSetAllowIpv6 = vm::setAllowIpv6,
                                    onSetLanPolicy = vm::setLanPolicy,
                                    onSetStartOnBoot = vm::setStartOnBoot,
                                    onSetMandatoryTunnelDefault = vm::setMandatoryTunnelDefault,
                                    onUpdatePowerSettings = vm::setPowerSettings,
                                    onNavigateConnections = { shell.currentTab = BootfiTab.CONNECTIONS },
                                    onOpenManualApps = { shell.showManualAppsScreen = true },
                                    onOpenPrivacyCenter = {
                                        shell.currentTab = BootfiTab.SYSTEM
                                        shell.systemDest = SystemDestination.PRIVACY
                                    },
                                )
                                BootfiTab.SYSTEM -> SystemScreen(
                                    state = state,
                                    destination = shell.systemDest,
                                    onSelectDestination = { shell.systemDest = it },
                                    hasVpnConsent = state.hasVpnConsent,
                                    onOpenAppearance = { shell.showAppearanceSheet = true },
                                    onSelectLanguage = { lang ->
                                        vm.setAppLanguage(lang)
                                        (context as? Activity)?.recreate()
                                    },
                                    onVersionTapped = vm::onVersionTapped,
                                    onSetDevModeEnabled = vm::setDevModeEnabled,
                                    onUpdateDev = vm::updateDevSettings,
                                    onTriggerTimedSkeleton = {
                                        shell.currentTab = BootfiTab.HOME
                                        vm.triggerTimedSkeleton()
                                    },
                                    onReopenOnboarding = vm::reopenOnboarding,
                                    onOpenLockdownDialog = vm::requestLockdownStopDialog,
                                    onToggleVpn = startOrToggleVpn,
                                    onReloadPolicy = vm::reloadPolicyNow,
                                    onValidateProfile = vm::validateActiveProfileNow,
                                    onClearProbes = vm::clearProbeResults,
                                    onPushToast = { t, d, tone, actLabel, actFn ->
                                        vm.pushToast(t, d, tone, actLabel, actFn)
                                    },
                                    onSelectDiagnosticLevel = vm::selectDiagnosticLevel,
                                    onRefreshDiagnostics = vm::refreshDiagnosticsPreview,
                                    onCancelDiagnosticReport = vm::cancelDiagnosticReport,
                                    onSaveDiagnosticArtifact = vm::saveDiagnosticArtifactToUri,
                                    onPreviewRoute = vm::previewRoute,
                                    onRunAvailabilityDiagnostics = vm::runAvailabilityDiagnostics,
                                    onApplyRecommendedDesync = vm::applyRecommendedDesync,
                                    onProbeAllNodes = vm::probeAllNodes,
                                    onSetAutoRouting = vm::setAutoRouting,
                                    onUpdateMtu = vm::setMtu,
                                    onUpdateLocalCompat = vm::updateLocalCompatConfig,
                                    onUpdateTelegramWsRelayUrl = vm::updateTelegramWsRelayUrl,
                                    onUpdateTelegramCfProxy = vm::updateTelegramCfProxyConfig,
                                    onRefreshTelegramCfProxyDomains = vm::refreshTelegramCfProxyDomains,
                                    onApplyCfProxyDraft = vm::applyCfProxyDraft,
                                    onDismissCfProxyDraft = vm::dismissCfProxyDraft,
                                    onClearSniStrategyMap = vm::clearSniStrategyMap,
                                    onSetStrategyControlMode = vm::setStrategyControlMode,
                                    onRetuneStrategiesNow = vm::triggerAutoTuneNow,
                                    onClearLearnedNetworks = vm::clearLearnedNetworkStrategies,
                                    onExportProfile = vm::exportProfileJson,
                                    onExportProfileToUri = vm::exportProfileToUri,
                                    onPreviewImport = vm::previewImportJson,
                                    onPreviewImportFromUri = vm::previewImportFromUri,
                                    onCancelImport = vm::cancelActiveImport,
                                    onApplyImport = vm::applyImportedPreview,
                                    onDismissImport = vm::dismissImportPreview,
                                    onAcceptPresetUpgrade = vm::acceptPresetUpgradeProposal,
                                    onKeepMinePreset = vm::keepMinePresetProposal,
                                    onRollback = { vm.rollbackLastKnownGood(confirmRelaxation = false) },
                                    onConfirmRollback = vm::confirmPendingRollback,
                                    onDismissRollback = vm::dismissPendingRollback,
                                    onSaveNamedProfile = vm::saveCurrentAsNamedProfile,
                                    onSwitchNamedProfile = vm::switchNamedProfile,
                                    onDeleteNamedProfile = vm::deleteNamedProfile,
                                    onApplyBuiltinPreset = vm::applyBuiltinPreset,
                                    onCheckUpdates = { vm.checkForUpdates(quiet = false) },
                                    onDownloadInstallUpdate = vm::downloadAndInstallUpdate,
                                    onOpenUpdateModal = vm::openUpdateModal,
                                    onSetAutoCheckUpdates = vm::setAutoCheckUpdates,
                                    onCancelUpdate = vm::cancelUpdateOperation,
                                    onSetBackgroundAutoTuneProbes = vm::setBackgroundAutoTuneProbesConsent,
                                    onSetAllowExternalCfProxyRelay = vm::setAllowExternalCfProxyRelay,
                                    onSetAllowSignedWasmTransports = vm::setAllowSignedWasmTransports,
                                    onSetAllowRustPlugins = vm::setAllowRustPlugins,
                                    onSetAllowUnsignedLocalPlugins = vm::setAllowUnsignedLocalPlugins,
                                    onImportPluginUri = vm::importPluginBundleFromUri,
                                    onSetPluginEnabled = vm::setPluginEnabled,
                                    onRemovePlugin = vm::removePlugin,
                                    onAddTrustedSigner = vm::addTrustedPluginSigner,
                                    onRemoveTrustedSigner = vm::removeTrustedPluginSigner,
                                    onSavePluginAttachment = vm::savePluginAttachment,
                                    onCreateNodeFromPlugin = vm::createNodeFromPlugin,
                                    onProbePlugin = vm::probePlugin,
                                    onSetAllowExternalProxyScrapers = vm::setAllowExternalProxyScrapers,
                                    onSetAllowDnsTunneling = vm::setAllowDnsTunneling,
                                    onSetAllowUnifiedPushBootstrap = vm::setAllowUnifiedPushBootstrap,
                                    onSetAllowExternalUrnetworkSdk = vm::setAllowExternalUrnetworkSdk,
                                    onSetAllowAnonymousTelemetry = vm::setAllowAnonymousTelemetry,
                                    onSetTelemetryEndpointUrl = vm::setTelemetryEndpointUrl,
                                    onSetInfoCalendarEnabled = vm::setInfoCalendarEnabled,
                                    onSetRememberNetworkStrategies = vm::setRememberNetworkStrategies,
                                    onSetHistoryRetentionPolicy = vm::setHistoryRetentionPolicy,
                                    onRevokeAllOptionalConsents = vm::revokeAllOptionalBackgroundConsents,
                                    onClearQualityHistory = vm::clearQualityHistory,
                                    onNavigateApps = {
                                        shell.currentTab = BootfiTab.HOME
                                        shell.showManualAppsScreen = true
                                    },
                                    onNavigateConnections = { shell.currentTab = BootfiTab.CONNECTIONS },
                                    onNavigateProtection = { shell.currentTab = BootfiTab.PROTECTION },
                                    onOpenAutoTuneCenter = { shell.showAutoTuneCenter = true },
                                    onSetMotionDensity = vm::setMotionDensity,
                                    onSetTelemetryManifestUrl = vm::setTelemetryManifestUrl,
                                    onRefreshTelemetryManifest = vm::refreshTelemetryManifest,
                                    onRecordDpiLabSample = vm::recordDpiLabTelemetrySample,
                                    onFlushTelemetryNow = vm::flushTelemetryNow,
                                    onClearTelemetryQueue = vm::clearTelemetryQueue,
                                    onRefreshRecentReleases = vm::refreshRecentReleases,
                                    onOpenDpiLab = {
                                        shell.currentTab = BootfiTab.SYSTEM
                                        shell.systemDest = SystemDestination.NET
                                    },
                                    onOpenCfWorkerWizard = {
                                        shell.wizardInitialCfKind = "universal"
                                        shell.wizardInitialView = WizardView.CF_WORKER
                                    },
                                    onOpenTelegramCfWizard = {
                                        shell.wizardInitialCfKind = "tg_ws"
                                        shell.wizardInitialView = WizardView.CF_WORKER
                                    },
                                    onOpenPersonalWorkerSettings = { shell.showPersonalWorkerSettings = true },
                                    onEnsureAppsLoaded = vm::ensureAppsLoaded,
                                    onUpdatePowerSettings = vm::setPowerSettings,
                                    onSetAppPowerPolicy = vm::setAppPowerPolicy,
                                    onSetIncludeSystemApps = vm::setIncludeSystemApps,
                                    wellbeingActions = WellbeingScreenActions(
                                        onSetTrackingEnabled = vm::setDeviceActivityTracking,
                                        onSetBrowserA11yEnabled = vm::setBrowserAccessibilityTracking,
                                        onOpenPermissions = vm::openWellbeingPermissionSheet,
                                        onDismissPermissions = vm::dismissWellbeingPermissionSheet,
                                        onRefresh = { vm.refreshWellbeingData(true) },
                                        onSelectPeriod = vm::setWellbeingPeriod,
                                        onSetCustomRange = vm::setWellbeingCustomRange,
                                        onSelectTab = vm::setWellbeingTab,
                                        onSetCategoryFilter = vm::setWellbeingCategoryFilter,
                                        onSetSearchQuery = vm::setWellbeingSearchQuery,
                                        onSetSortOrder = vm::setWellbeingSortOrder,
                                        onUpdateSettings = vm::updateWellbeingSettings,
                                        onClearData = vm::clearWellbeingData,
                                        onExport = vm::shareWellbeingExport,
                                    ),
                                )
                            }
                        }
                    }
                    }
                }
            }

            BootfiToastHost(
                toasts = state.toasts,
                onDismiss = vm::dismissToast,
                slowMotion = state.dev.slowMotion,
                reducedMotion = state.dev.reducedMotion,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .statusBarsPadding()
                    .zIndex(3f),
            )
            EphemeralDatePopupOverlay(
                popup = state.ephemeralDatePopup,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                onTapInfoDate = { info ->
                    vm.dismissEphemeralDatePopup(info)
                    shell.detailInfoDate = info
                },
                onDismiss = vm::dismissEphemeralDatePopup,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .statusBarsPadding()
                    .zIndex(6f),
            )
        }
    }
}
