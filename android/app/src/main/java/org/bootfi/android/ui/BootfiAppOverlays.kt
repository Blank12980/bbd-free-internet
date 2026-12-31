package org.bootfi.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import org.bootfi.android.R
import org.bootfi.android.ui.components.AppearanceModalSheet
import org.bootfi.android.ui.components.AutoTuneCenterSheet
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.BootfiToastHost
import org.bootfi.android.ui.components.CloudflareAutoDeploySheet
import org.bootfi.android.ui.components.ConnectionWizardSheet
import org.bootfi.android.ui.components.DateEventDetailSheet
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.PersonalWorkerSettingsSheet
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.UpdateAvailableDialog
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.screens.OnboardingScreen
import org.bootfi.android.ui.screens.RecoveryScreen
import org.bootfi.android.ui.screens.SystemDestination
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BootfiAppOverlays(
    vm: MainViewModel,
    state: MainUiState,
    shell: BootfiShellNav,
    nodeImportFileLauncher: androidx.activity.compose.ManagedActivityResultLauncher<Array<String>, android.net.Uri?>,
) {
    val context = LocalContext.current
    val colors = LocalBootfiColors.current
    if (state.showLockdownStopDialog) {
        LockdownStopDialog(
            onConfirmStop = vm::confirmLockdownStop,
            onDismiss = vm::dismissLockdownDialog,
        )
    }

    state.pendingPlaintextAuthImport?.let { pendingImport ->
        AlertDialog(
            onDismissRequest = vm::dismissPendingPlaintextAuthImport,
            containerColor = colors.surfaceHigh,
            modifier = if (colors.isHighContrast) {
                Modifier.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(28.dp))
            } else {
                Modifier
            },
            title = { Text(stringResource(R.string.plaintext_auth_dialog_title), color = colors.fg) },
            text = {
                Text(
                    text = stringResource(R.string.plaintext_auth_dialog_body_fmt, pendingImport.node.name),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = vm::confirmPendingPlaintextAuthImport,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.warnFg,
                        contentColor = if (colors.isDark) Color(0xFF101218) else Color(0xFFFFFFFF),
                    ),
                ) {
                    Text(stringResource(R.string.plaintext_auth_dialog_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = vm::dismissPendingPlaintextAuthImport) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    if (state.pendingProbeConsentMode != null) {
        AlertDialog(
            onDismissRequest = vm::dismissPendingProbeConsent,
            containerColor = colors.surfaceHigh,
            modifier = if (colors.isHighContrast) {
                Modifier.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(28.dp))
            } else {
                Modifier
            },
            title = { Text(stringResource(R.string.probe_consent_title), color = colors.fg) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(R.string.probe_consent_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = stringResource(R.string.probe_consent_details),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fg,
                    )
                    TextButton(
                        onClick = {
                            vm.dismissPendingProbeConsent()
                            shell.showManualAppsScreen = false
                            shell.currentTab = BootfiTab.SYSTEM
                            shell.systemDest = SystemDestination.PRIVACY
                        },
                    ) {
                        Text(stringResource(R.string.probe_consent_bg_settings), color = colors.accentFg)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = vm::confirmPendingProbeOnce,
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    Text(stringResource(R.string.probe_consent_once))
                }
            },
            dismissButton = {
                TextButton(onClick = vm::dismissPendingProbeConsent) {
                    Text(stringResource(R.string.probe_consent_not_now), color = colors.fgMuted)
                }
            },
        )
    }

    if (shell.showAppearanceSheet) {
        AppearanceModalSheet(
            themeMode = state.themeMode,
            accentHex = state.accentHex,
            colorBlindMode = state.colorBlindMode,
            onSelectTheme = vm::setThemeMode,
            onSelectAccent = vm::setAccentHex,
            onSelectColorBlindMode = vm::setColorBlindMode,
            onDismiss = { shell.showAppearanceSheet = false },
        )
    }

    shell.detailInfoDate?.let { detail ->
        DateEventDetailSheet(
            dateLabel = detail.dateLabel,
            events = detail.events,
            onDisableInfoCalendar = { vm.setInfoCalendarEnabled(false) },
            onDismiss = { shell.detailInfoDate = null },
        )
    }

    if (shell.showAutoTuneCenter) {
        AutoTuneCenterSheet(
            state = state,
            learnedNetworks = state.learnedNetworks,
            onStartMode = { mode, target ->
                val targetPack = target?.let { t ->
                    state.profile.domainProfiles
                        .firstOrNull { dp -> dp.enabled && dp.rules.any { it.enabled && it.id == t } }
                        ?.id
                }
                if (mode == org.bootfi.android.model.AvailabilityDiagMode.FULL) {
                    vm.triggerAutoTuneNow(role = target, pack = targetPack)
                } else {
                    vm.runAvailabilityDiagnostics(mode = mode, role = target, pack = targetPack)
                }
            },
            onStop = vm::cancelAutoTuneNow,
            onPromoteOverlay = vm::promoteAutoTuneOverrideToProfile,
            onRevertOverlay = vm::revertAutoTuneOverride,
            onForgetNetwork = vm::forgetLearnedNetwork,
            onResetPenalties = vm::resetAutoTunePenalties,
            onDismiss = { shell.showAutoTuneCenter = false },
        )
    }

    shell.wizardInitialView?.let { initView ->
        ConnectionWizardSheet(
            state = state,
            initialView = initView,
            initialCfKind = shell.wizardInitialCfKind,
            onSaveWssRelay = { existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls ->
                vm.saveWssRelayNode(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, null)
            },
            onSaveTelegramRelayUrl = vm::updateTelegramWsRelayUrl,
            onSaveTelemetryEndpointUrl = vm::setTelemetryEndpointUrl,
            onSaveNode = vm::addOrUpdateNode,
            onImportNodeText = vm::importNodeFromText,
            onOpenFileImport = {
                shell.wizardInitialView = null
                shell.showManualAppsScreen = false
                runCatching {
                    nodeImportFileLauncher.launch(arrayOf("*/*"))
                }.onFailure {
                    shell.currentTab = BootfiTab.CONNECTIONS
                }
            },
            onOpenFullEditor = {
                shell.wizardInitialView = null
                shell.showManualAppsScreen = false
                shell.currentTab = BootfiTab.CONNECTIONS
                vm.openNodeEditor(null)
            },
            onRegisterWarp = {
                shell.wizardInitialView = null
                shell.showManualAppsScreen = false
                shell.currentTab = BootfiTab.CONNECTIONS
                vm.openNodeEditor(null)
                vm.pushToast(
                    title = "WARP / AmneziaWG",
                    detail = if (org.bootfi.android.ui.components.isRussianLocale(context.resources.configuration)) {
                        "Завершите настройку узла WARP в редакторе"
                    } else {
                        "Complete WARP node setup in the editor"
                    },
                    tone = ToastTone.NEUTRAL,
                )
            },
            onSavePersonalWorker = { baseUrl, token, proxyIp, sni, desync, backups, roles ->
                vm.savePersonalWorker(
                    baseUrl = baseUrl,
                    token = token,
                    proxyIpFallback = proxyIp,
                    sniOverride = sni,
                    desyncMode = desync,
                    backupBaseUrls = backups,
                    roles = roles,
                )
            },
            onProbePersonalWorker = { baseUrlOverride, tokenOverride ->
                vm.probePersonalWorkerCapabilities(baseUrlOverride, tokenOverride)
            },
            onOpenPersonalWorkerSettings = { shell.showPersonalWorkerSettings = true },
            onOpenAutoDeploy = {
                vm.resetCloudflareAutoDeployState(isUpdateMode = false)
                shell.wizardInitialView = null
                shell.cloudflareAutoDeployUpdateMode = false
                shell.showCloudflareAutoDeploy = true
            },
            onDismiss = {
                shell.wizardInitialView = null
                shell.wizardInitialCfKind = "universal"
            },
        )
    }

    if (shell.showPersonalWorkerSettings) {
        PersonalWorkerSettingsSheet(
            state = state,
            onGetStoredToken = { vm.getSecretValue(state.personalWorker.config.tokenSecretRef) },
            onToggleEnabled = vm::togglePersonalWorkerEnabled,
            onSaveConnection = { baseUrl, token, clearToken, proxyIp, sni, desync, allowIpv6, useHttp2, backups ->
                vm.savePersonalWorker(
                    baseUrl = baseUrl,
                    token = token,
                    clearToken = clearToken,
                    proxyIpFallback = proxyIp,
                    sniOverride = sni,
                    desyncMode = desync,
                    allowIpv6 = allowIpv6,
                    useHttp2 = useHttp2,
                    backupBaseUrls = backups,
                )
            },
            onUpdateRoles = vm::updatePersonalWorkerRoles,
            onProbeCapabilities = { vm.probePersonalWorkerCapabilities() },
            onRunDiagBeacon = vm::runPersonalWorkerDiagBeacon,
            onFetchAsnPriors = vm::fetchPersonalWorkerAsnPriors,
            onApplyPriorStrategy = vm::applyAsnPriorStrategy,
            onRefreshTurn = vm::refreshPersonalWorkerTurn,
            onPushSync = vm::pushEncryptedProfileToWorker,
            onPullSync = { passphrase -> vm.pullEncryptedProfileFromWorker(passphrase) },
            onDeleteWorker = vm::deletePersonalWorker,
            onOpenAutoUpdateWorker = {
                vm.resetCloudflareAutoDeployState(isUpdateMode = true)
                shell.showPersonalWorkerSettings = false
                shell.cloudflareAutoDeployUpdateMode = true
                shell.showCloudflareAutoDeploy = true
            },
            onDismiss = { shell.showPersonalWorkerSettings = false },
        )
    }

    if (shell.showCloudflareAutoDeploy) {
        CloudflareAutoDeploySheet(
            state = state,
            isUpdateMode = shell.cloudflareAutoDeployUpdateMode,
            onStartDeploy = vm::startCloudflareAutoDeploy,
            onCancelDeploy = vm::cancelCloudflareAutoDeploy,
            onOpenWorkerSettings = { shell.showPersonalWorkerSettings = true },
            onDismiss = {
                shell.showCloudflareAutoDeploy = false
                shell.cloudflareAutoDeployUpdateMode = false
            },
        )
    }

    if (state.showUpdateModal) {
        state.updateInfo?.takeIf { it.isUpdateAvailable }?.let { updInfo ->
            UpdateAvailableDialog(
                state = state,
                info = updInfo,
                onDownloadOrInstall = vm::downloadAndInstallUpdate,
                onCancelUpdate = vm::cancelUpdateOperation,
                onOpenUpdates = {
                    shell.showManualAppsScreen = false
                    shell.currentTab = BootfiTab.SYSTEM
                    shell.systemDest = SystemDestination.UPDATES
                },
                onDismiss = vm::dismissUpdateModal,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BootfiRecoveryOrOnboardingHost(
    vm: MainViewModel,
    state: MainUiState,
    shell: BootfiShellNav,
    hasDevOverride: Boolean,
    startOrToggleVpn: () -> Unit,
    onLaunchVpnPermission: (android.content.Intent) -> Unit,
) {
    val colors = LocalBootfiColors.current
    if (state.needsRecoveryBlocking) {
        Box(modifier = Modifier.fillMaxSize().background(colors.bg)) {
            RecoveryScreen(
                loadResult = state.profileLoadResult,
                isLockdownEnabled = state.service.isLockdownEnabled,
                onRetryLoad = vm::retryProfileLoad,
                onRestoreCandidate = vm::restoreRecoveryCandidate,
                onCreateFresh = vm::createFreshProfileAfterRecovery,
                onLeaveVpnOff = vm::leaveVpnOffFromRecovery,
                modifier = Modifier.zIndex(1f),
            )
        }
        return
    }

    if (!state.onboardingDone) {
        Box(modifier = Modifier.fillMaxSize().background(colors.bg)) {
            Scaffold(
                containerColor = Color.Transparent,
                topBar = {
                    Column {
                        TopAppBar(
                            title = {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    BootfiLogo(size = 26.dp, tint = colors.accentFg)
                                    Text(
                                        text = stringResource(R.string.app_name),
                                        color = colors.fg,
                                        style = MaterialTheme.typography.titleLarge,
                                    )
                                }
                            },
                            actions = {
                                IconButton(
                                    onClick = { shell.showAppearanceSheet = true },
                                    modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp),
                                ) {
                                    Icon(Icons.Outlined.Palette, contentDescription = stringResource(R.string.appearance_title), tint = colors.fgMuted)
                                }
                            },
                            colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.surfaceLow),
                        )
                        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                    }
                },
                modifier = Modifier.zIndex(1f),
            ) { padding ->
                Column(modifier = Modifier.padding(padding)) {
                    state.validationBanner?.let { err ->
                        Box(modifier = Modifier.padding(horizontal = 18.dp, vertical = 6.dp)) {
                            QuietAlertStrip(
                                title = stringResource(R.string.banner_validation_title),
                                body = err,
                                tone = SemanticTone.BLOCKED,
                                actionLabel = stringResource(R.string.action_dismiss),
                                onAction = vm::clearBanner,
                            )
                        }
                    }
                    OnboardingScreen(
                        state = state,
                        onOpenConnectionsAfterSkip = {
                            vm.skipOnboarding()
                            shell.currentTab = BootfiTab.CONNECTIONS
                        },
                        onSkip = vm::skipOnboarding,
                        onRunCalibration = { mode, draftProfile, draftConsents, onDone ->
                            vm.runNetworkCalibration(
                                mode = mode,
                                overrideProfile = draftProfile,
                                overrideConsents = draftConsents,
                                onFinished = onDone,
                            )
                        },
                        onCancelAutoTune = vm::cancelNetworkCalibration,
                        onCompleteDraft = { draftProfile, draftConsents, startVpn ->
                            vm.completeOnboardingDraft(
                                draftProfile = draftProfile,
                                draftConsents = draftConsents,
                                startVpn = startVpn,
                            ) { intent ->
                                onLaunchVpnPermission(intent)
                            }
                        },
                    )
                }
            }
            BootfiToastHost(
                toasts = state.toasts,
                onDismiss = vm::dismissToast,
                slowMotion = state.dev.slowMotion,
                reducedMotion = state.dev.reducedMotion,
                modifier = Modifier.align(Alignment.TopCenter).statusBarsPadding().zIndex(3f),
            )
        }
        return
    }
}

@Composable
internal fun BootfiNavRail(
    vm: MainViewModel,
    shell: BootfiShellNav,
) {
    val colors = LocalBootfiColors.current
    NavigationRail(
                        containerColor = colors.surfaceContainer,
                        modifier = Modifier.fillMaxHeight(),
                    ) {
                        Box(
                            modifier = Modifier
                                .padding(top = 12.dp, bottom = 10.dp)
                                .size(48.dp)
                                .clickable {
                                    shell.showManualAppsScreen = false
                                    shell.currentTab = BootfiTab.HOME
                                    vm.onLogoEasterEggTapped()
                                },
                            contentAlignment = Alignment.Center,
                        ) {
                            BootfiLogo(size = 34.dp, tint = colors.accentFg)
                        }
                        FloatingActionButton(
                            onClick = {
                                shell.wizardInitialCfKind = "cf_wss"
                                shell.wizardInitialView = WizardView.HUB
                            },
                            containerColor = colors.accentSoft,
                            contentColor = colors.accentFg,
                            elevation = FloatingActionButtonDefaults.elevation(
                                defaultElevation = colors.elev1,
                                pressedElevation = colors.elev2,
                            ),
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier
                                .padding(bottom = 8.dp)
                                .size(56.dp)
                                .let { m ->
                                    if (colors.isHighContrast) {
                                        m.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(16.dp))
                                    } else {
                                        m
                                    }
                                },
                        ) {
                            Icon(Icons.Outlined.Add, contentDescription = stringResource(R.string.v2_quick_add))
                        }
                        CompactTabs.forEach { tab ->
                            val isSelected = shell.currentTab == tab && !shell.showManualAppsScreen
                            NavigationRailItem(
                                selected = isSelected,
                                onClick = {
                                    shell.showManualAppsScreen = false
                                    shell.currentTab = tab
                                },
                                icon = {
                                    Box(
                                        modifier = if (isSelected && colors.isHighContrast) {
                                            Modifier
                                                .border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(999.dp))
                                                .padding(horizontal = 12.dp, vertical = 2.dp)
                                        } else {
                                            Modifier
                                        },
                                    ) {
                                        Icon(
                                            if (isSelected) tab.selectedIcon else tab.icon,
                                            contentDescription = stringResource(tab.labelRes),
                                        )
                                    }
                                },
                                label = {
                                    Text(
                                        stringResource(tab.labelRes),
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                    )
                                },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = colors.onSecondaryContainer,
                                    selectedTextColor = colors.fg,
                                    indicatorColor = colors.secondaryContainer,
                                    unselectedIconColor = colors.fgMuted,
                                    unselectedTextColor = colors.fgMuted,
                                ),
                            )
                        }
                        Spacer(modifier = Modifier.weight(1f))
                        val sysSelected = shell.currentTab == BootfiTab.SYSTEM && !shell.showManualAppsScreen
                        NavigationRailItem(
                            selected = sysSelected,
                            onClick = {
                                shell.showManualAppsScreen = false
                                if (shell.currentTab == BootfiTab.SYSTEM) {
                                    shell.systemDest = SystemDestination.HUB
                                } else {
                                    shell.currentTab = BootfiTab.SYSTEM
                                }
                            },
                            icon = {
                                Box(
                                    modifier = if (sysSelected && colors.isHighContrast) {
                                        Modifier
                                            .border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(999.dp))
                                            .padding(horizontal = 12.dp, vertical = 2.dp)
                                    } else {
                                        Modifier
                                    },
                                ) {
                                    Icon(
                                        if (sysSelected) BootfiTab.SYSTEM.selectedIcon else BootfiTab.SYSTEM.icon,
                                        contentDescription = stringResource(BootfiTab.SYSTEM.labelRes),
                                    )
                                }
                            },
                            label = {
                                Text(
                                    stringResource(BootfiTab.SYSTEM.labelRes),
                                    fontWeight = if (sysSelected) FontWeight.Bold else FontWeight.Medium,
                                )
                            },
                            colors = NavigationRailItemDefaults.colors(
                                selectedIconColor = colors.onSecondaryContainer,
                                selectedTextColor = colors.fg,
                                indicatorColor = colors.secondaryContainer,
                                unselectedIconColor = colors.fgMuted,
                                unselectedTextColor = colors.fgMuted,
                            ),
                        )
                    }
                    VerticalDivider(thickness = colors.borderWidth, color = colors.border)
}
