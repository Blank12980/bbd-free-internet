package org.bootfi.android.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import org.bootfi.android.data.BootfiLocaleHelper
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import org.bootfi.android.R
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.AmbientMeshCanvas
import org.bootfi.android.ui.components.AppearanceModalSheet
import org.bootfi.android.ui.components.AutoTuneCenterSheet
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.BootfiToastHost
import org.bootfi.android.ui.components.ConnectionWizardSheet
import org.bootfi.android.ui.components.HolidayFxCanvas
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.NotifSheetTab
import org.bootfi.android.ui.components.NotificationsCalendarSheet
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.TopProgressHairline
import org.bootfi.android.ui.components.UpdateAvailableDialog
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.screens.AppsScreen
import org.bootfi.android.ui.screens.ConnectionsScreen
import org.bootfi.android.ui.screens.HomeScreen
import org.bootfi.android.ui.screens.OnboardingScreen
import org.bootfi.android.ui.screens.ProfilesScreen
import org.bootfi.android.ui.screens.ProtectionScreen
import org.bootfi.android.ui.screens.RecoveryScreen
import org.bootfi.android.ui.screens.SystemDestination
import org.bootfi.android.ui.screens.SystemScreen
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class BootfiTab(val labelRes: Int, val icon: ImageVector) {
    HOME(R.string.tab_home, Icons.Outlined.Home),
    PROFILES(R.string.tab_profiles, Icons.Outlined.Layers),
    CONNECTIONS(R.string.tab_connections, Icons.Outlined.Hub),
    PROTECTION(R.string.tab_protection, Icons.Outlined.Shield),
    SYSTEM(R.string.tab_system, Icons.Outlined.Tune),
}

private val CompactTabs = listOf(
    BootfiTab.HOME,
    BootfiTab.PROFILES,
    BootfiTab.CONNECTIONS,
    BootfiTab.PROTECTION,
)

class MainActivity : ComponentActivity() {
    private var openLockdownPrompt by mutableStateOf(false)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(BootfiLocaleHelper.wrapContextFromPrefs(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        openLockdownPrompt = intent?.getBooleanExtra(EXTRA_REQUEST_LOCKDOWN_STOP, false) == true
        enableEdgeToEdge()
        setContent {
            val vm: MainViewModel = viewModel()
            val state by vm.uiState.collectAsState()
            BootfiTheme(
                themeMode = state.themeMode,
                accentHex = state.accentHex,
                seasonalAccentHex = state.calendar.activeSeasonalAccentHex,
            ) {
                BootfiAppRoot(
                    vm = vm,
                    lockdownStopRequested = openLockdownPrompt,
                    onConsumeLockdownRequest = { openLockdownPrompt = false },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra(EXTRA_REQUEST_LOCKDOWN_STOP, false)) {
            openLockdownPrompt = true
        }
    }

    companion object {
        const val EXTRA_REQUEST_LOCKDOWN_STOP = "org.bootfi.android.EXTRA_REQUEST_LOCKDOWN_STOP"
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BootfiAppRoot(
    vm: MainViewModel = viewModel(),
    lockdownStopRequested: Boolean = false,
    onConsumeLockdownRequest: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val state by vm.uiState.collectAsState()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var currentTab by remember { mutableStateOf(BootfiTab.HOME) }
    var showManualAppsScreen by remember { mutableStateOf(false) }
    var systemDest by remember { mutableStateOf(SystemDestination.HUB) }
    var showAppearanceSheet by remember { mutableStateOf(false) }
    var notifSheetTab by remember { mutableStateOf<NotifSheetTab?>(null) }
    var showAutoTuneCenter by remember { mutableStateOf(false) }
    var wizardInitialView by remember { mutableStateOf<WizardView?>(null) }
    var notifPromptedThisSession by remember { mutableStateOf(false) }
    var pendingVpnStartAfterNotif by remember { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner) {
        var registered = false
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                vm.refreshOtherActiveVpn()
                vm.onAppResumedForPendingUpdate()
            }
            if (event == Lifecycle.Event.ON_START && !registered) {
                BootfiVpnService.registerUiSubscriber()
                registered = true
            } else if (event == Lifecycle.Event.ON_STOP && registered) {
                BootfiVpnService.unregisterUiSubscriber()
                registered = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            if (registered) {
                BootfiVpnService.unregisterUiSubscriber()
            }
        }
    }

    LaunchedEffect(lockdownStopRequested) {
        if (lockdownStopRequested) {
            vm.requestLockdownStopDialog()
            onConsumeLockdownRequest()
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            vm.onVpnConsentGranted()
        }
    }

    val notifPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) {
        if (pendingVpnStartAfterNotif) {
            pendingVpnStartAfterNotif = false
            vm.toggleVpn { intent -> vpnPermissionLauncher.launch(intent) }
        }
    }

    val startOrToggleVpn: () -> Unit = {
        val starting = state.service.runState == VpnRunState.STOPPED ||
            state.service.runState == VpnRunState.ERROR ||
            state.service.runState == VpnRunState.AWAITING_PERMISSION
        if (
            starting &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !notifPromptedThisSession &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPromptedThisSession = true
            pendingVpnStartAfterNotif = true
            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            vm.toggleVpn { intent -> vpnPermissionLauncher.launch(intent) }
        }
    }

    if (state.showLockdownStopDialog) {
        LockdownStopDialog(
            onConfirmStop = vm::confirmLockdownStop,
            onDismiss = vm::dismissLockdownDialog,
        )
    }

    state.pendingPlaintextAuthImport?.let { pendingImport ->
        AlertDialog(
            onDismissRequest = vm::dismissPendingPlaintextAuthImport,
            containerColor = colors.surface,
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
                        contentColor = colors.onAccent,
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
            containerColor = colors.surface,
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
                            currentTab = BootfiTab.SYSTEM
                            systemDest = SystemDestination.PRIVACY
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

    if (showAppearanceSheet) {
        AppearanceModalSheet(
            themeMode = state.themeMode,
            accentHex = state.accentHex,
            calendar = state.calendar,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            onOpenCalendar = {
                showAppearanceSheet = false
                notifSheetTab = NotifSheetTab.CALENDAR
            },
            onSelectTheme = vm::setThemeMode,
            onSelectAccent = vm::setAccentHex,
            onDismiss = { showAppearanceSheet = false },
        )
    }

    notifSheetTab?.let { startTab ->
        NotificationsCalendarSheet(
            state = state,
            initialTab = startTab,
            onSyncNetworkDate = { vm.syncNetworkCalendarDate(quiet = false) },
            onTriggerToastDemo = { tone ->
                vm.pushToast(
                    title = "BootFI · ${tone.name}",
                    detail = state.calendar.displayDate,
                    tone = tone,
                )
            },
            onUnlockFireworks = {
                vm.unlockEasterEgg("fireworks", "Holiday confetti burst!")
            },
            onOpenAutoTuneCenter = {
                notifSheetTab = null
                showAutoTuneCenter = true
            },
            onOpenDpiLab = {
                notifSheetTab = null
                currentTab = BootfiTab.SYSTEM
                systemDest = SystemDestination.NET
            },
            onOpenUpdates = {
                notifSheetTab = null
                currentTab = BootfiTab.SYSTEM
                systemDest = SystemDestination.UPDATES
            },
            onDismiss = { notifSheetTab = null },
        )
    }

    if (showAutoTuneCenter) {
        AutoTuneCenterSheet(
            state = state,
            learnedNetworks = vm.learnedNetworkEntries(),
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
            onDismiss = { showAutoTuneCenter = false },
        )
    }

    wizardInitialView?.let { initView ->
        ConnectionWizardSheet(
            state = state,
            initialView = initView,
            onSaveWssRelay = vm::saveWssRelayNode,
            onSaveTelegramRelayUrl = vm::updateTelegramWsRelayUrl,
            onSaveTelemetryEndpointUrl = vm::setTelemetryEndpointUrl,
            onSaveNode = vm::addOrUpdateNode,
            onImportNodeText = vm::importNodeFromText,
            onOpenFileImport = {
                wizardInitialView = null
                currentTab = BootfiTab.CONNECTIONS
            },
            onOpenFullEditor = {
                wizardInitialView = null
                currentTab = BootfiTab.CONNECTIONS
            },
            onRegisterWarp = {
                wizardInitialView = null
                currentTab = BootfiTab.CONNECTIONS
                vm.pushToast("WARP / AmneziaWG", "Open node editor to finish registration", ToastTone.NEUTRAL)
            },
            onDismiss = { wizardInitialView = null },
        )
    }

    if (state.showUpdateModal) {
        state.updateInfo?.takeIf { it.isUpdateAvailable }?.let { updInfo ->
            UpdateAvailableDialog(
                state = state,
                info = updInfo,
                onDownloadOrInstall = vm::downloadAndInstallUpdate,
                onCancelUpdate = vm::cancelUpdateOperation,
                onDismiss = vm::dismissUpdateModal,
            )
        }
    }

    val hasDevOverride = state.dev.forceSkeleton ||
        state.dev.timedSkeleton ||
        state.dev.forceTopLoader ||
        state.dev.artificialDelayMs > 0L ||
        state.dev.slowMotion ||
        state.dev.reducedMotion ||
        state.dev.debugTouchTargets ||
        state.dev.pinAndroidShade ||
        state.dev.simulateOffline

    if (state.needsRecoveryBlocking) {
        RecoveryScreen(
            loadResult = state.profileLoadResult,
            isLockdownEnabled = state.service.isLockdownEnabled,
            onRetryLoad = vm::retryProfileLoad,
            onRestoreCandidate = vm::restoreRecoveryCandidate,
            onCreateFresh = vm::createFreshProfileAfterRecovery,
            onLeaveVpnOff = vm::leaveVpnOffFromRecovery,
        )
        return
    }

    if (!state.onboardingDone) {
        Box(modifier = Modifier.fillMaxSize()) {
            Scaffold(
                containerColor = colors.bg,
                topBar = {
                    Column {
                        TopAppBar(
                            title = {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    BootfiLogo(size = 24.dp, tint = colors.fg)
                                    Text(stringResource(R.string.app_name), color = colors.fg)
                                }
                            },
                            actions = {
                                IconButton(
                                    onClick = { showAppearanceSheet = true },
                                    modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp),
                                ) {
                                    Icon(Icons.Outlined.Palette, contentDescription = stringResource(R.string.appearance_title), tint = colors.fgMuted)
                                }
                            },
                            colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.bg),
                        )
                        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                    }
                },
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
                            currentTab = BootfiTab.CONNECTIONS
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
                                vpnPermissionLauncher.launch(intent)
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
                modifier = Modifier.align(Alignment.BottomCenter).navigationBarsPadding(),
            )
        }
        return
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize().background(colors.bg)) {
        val useRail = maxWidth >= 600.dp

        Box(modifier = Modifier.fillMaxSize()) {
            // Strictly background layers at zIndex 0 (empty in HC / REDUCED mode)
            AmbientMeshCanvas(
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )
            HolidayFxCanvas(
                themeId = state.calendar.themeId,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )

            Row(modifier = Modifier.fillMaxSize().zIndex(1f)) {
                if (useRail) {
                    NavigationRail(
                        containerColor = colors.bg,
                        modifier = Modifier.fillMaxHeight(),
                    ) {
                        Box(
                            modifier = Modifier.padding(top = 14.dp, bottom = 12.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            BootfiLogo(size = 30.dp, tint = colors.fg)
                        }
                        CompactTabs.forEach { tab ->
                            NavigationRailItem(
                                selected = currentTab == tab && !showManualAppsScreen,
                                onClick = {
                                    showManualAppsScreen = false
                                    currentTab = tab
                                },
                                icon = { Icon(tab.icon, contentDescription = stringResource(tab.labelRes)) },
                                label = { Text(stringResource(tab.labelRes)) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = colors.accentFg,
                                    selectedTextColor = colors.accentFg,
                                    indicatorColor = colors.accentSoft,
                                    unselectedIconColor = colors.fgMuted,
                                    unselectedTextColor = colors.fgMuted,
                                ),
                            )
                        }
                        Spacer(modifier = Modifier.weight(1f))
                        NavigationRailItem(
                            selected = currentTab == BootfiTab.SYSTEM && !showManualAppsScreen,
                            onClick = {
                                showManualAppsScreen = false
                                if (currentTab == BootfiTab.SYSTEM) {
                                    systemDest = SystemDestination.HUB
                                } else {
                                    currentTab = BootfiTab.SYSTEM
                                }
                            },
                            icon = { Icon(BootfiTab.SYSTEM.icon, contentDescription = stringResource(BootfiTab.SYSTEM.labelRes)) },
                            label = { Text(stringResource(BootfiTab.SYSTEM.labelRes)) },
                            colors = NavigationRailItemDefaults.colors(
                                selectedIconColor = colors.accentFg,
                                selectedTextColor = colors.accentFg,
                                indicatorColor = colors.accentSoft,
                                unselectedIconColor = colors.fgMuted,
                                unselectedTextColor = colors.fgMuted,
                            ),
                        )
                    }
                    VerticalDivider(thickness = colors.borderWidth, color = colors.border)
                }

                Scaffold(
                    containerColor = androidx.compose.ui.graphics.Color.Transparent,
                    topBar = {
                        Column {
                            TopAppBar(
                                title = {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        if (!useRail) {
                                            Box(
                                                modifier = Modifier
                                                    .sizeIn(minWidth = 44.dp, minHeight = 44.dp)
                                                    .clip(CircleShape)
                                                    .clickable { vm.onLogoEasterEggTapped() },
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                BootfiLogo(size = 24.dp, tint = colors.fg)
                                            }
                                        }
                                        Text(
                                            text = "BootFI · ${stringResource(currentTab.labelRes)}",
                                            color = colors.fg,
                                            style = MaterialTheme.typography.titleMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false),
                                        )
                                        if (UpdateNotificationPolicy.shouldShowTopBarIndicator(
                                                state.updateInfo,
                                                state.onboardingDone,
                                                state.needsRecoveryBlocking,
                                            )
                                        ) {
                                            val tagLabel = state.updateInfo?.latestTag.orEmpty()
                                            val dotColor = if (state.updateCachedApkReady) {
                                                colors.okFg
                                            } else {
                                                colors.accent
                                            }
                                            Box(
                                                modifier = Modifier
                                                    .sizeIn(minWidth = 40.dp, minHeight = 40.dp)
                                                    .clip(CircleShape)
                                                    .clickable { vm.openUpdateModal() }
                                                    .padding(6.dp),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                if (state.updateDownloading) {
                                                    QuietSpinner(
                                                        color = colors.accentFg,
                                                        size = 18.dp,
                                                        reducedMotion = state.dev.reducedMotion,
                                                    )
                                                } else {
                                                    Box(contentAlignment = Alignment.TopEnd) {
                                                        Icon(
                                                            imageVector = Icons.Outlined.Download,
                                                            contentDescription = stringResource(
                                                                R.string.upd_top_icon_desc_fmt,
                                                                tagLabel,
                                                            ),
                                                            tint = if (state.updateCachedApkReady) {
                                                                colors.okFg
                                                            } else {
                                                                colors.accentFg
                                                            },
                                                            modifier = Modifier.size(20.dp),
                                                        )
                                                        Box(
                                                            modifier = Modifier
                                                                .size(7.dp)
                                                                .clip(CircleShape)
                                                                .background(dotColor),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                },
                                actions = {
                                    if (state.dev.devModeEnabled && hasDevOverride) {
                                        TextButton(
                                            onClick = {
                                                currentTab = BootfiTab.SYSTEM
                                                systemDest = SystemDestination.DEV
                                            },
                                            modifier = Modifier.heightIn(min = 44.dp),
                                        ) {
                                            Icon(Icons.Outlined.Terminal, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(16.dp))
                                            Text(" DEV", color = colors.accentFg, style = BootfiMonoStyle, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                    IconButton(
                                        onClick = { notifSheetTab = NotifSheetTab.ALERTS },
                                        modifier = Modifier
                                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                            .devTouchTargetBorder(state.dev.debugTouchTargets),
                                    ) {
                                        val hasAlertDot = state.service.networkState.captivePortal ||
                                            state.service.runState == VpnRunState.ERROR ||
                                            state.calendar.themeId != SeasonalThemeId.NONE ||
                                            state.calendar.todayEvents.isNotEmpty()
                                        Box(contentAlignment = Alignment.TopEnd) {
                                            Icon(
                                                imageVector = Icons.Outlined.Notifications,
                                                contentDescription = stringResource(R.string.v2_notif_sheet_title),
                                                tint = colors.fgMuted,
                                            )
                                            if (hasAlertDot) {
                                                Box(
                                                    modifier = Modifier
                                                        .size(7.dp)
                                                        .clip(CircleShape)
                                                        .background(colors.accent),
                                                )
                                            }
                                        }
                                    }
                                    IconButton(
                                        onClick = { showAppearanceSheet = true },
                                        modifier = Modifier
                                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                            .devTouchTargetBorder(state.dev.debugTouchTargets),
                                    ) {
                                        Icon(Icons.Outlined.Palette, contentDescription = stringResource(R.string.appearance_title), tint = colors.fgMuted)
                                    }
                                    IconButton(
                                        onClick = {
                                            showManualAppsScreen = false
                                            if (currentTab == BootfiTab.SYSTEM) {
                                                systemDest = SystemDestination.HUB
                                            } else {
                                                currentTab = BootfiTab.SYSTEM
                                                systemDest = SystemDestination.HUB
                                            }
                                        },
                                        modifier = Modifier
                                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                            .devTouchTargetBorder(state.dev.debugTouchTargets),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Tune,
                                            contentDescription = stringResource(R.string.tab_system),
                                            tint = if (currentTab == BootfiTab.SYSTEM) colors.accentFg else colors.fgMuted,
                                        )
                                    }
                                },
                                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.bg),
                            )
                            if (state.calendar.themeId == SeasonalThemeId.NEW_YEAR && !colors.isHighContrast) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(colors.surface.copy(alpha = 0.7f))
                                        .padding(horizontal = 12.dp, vertical = 3.dp),
                                    horizontalArrangement = Arrangement.SpaceEvenly,
                                ) {
                                    val bulbColors = listOf(colors.errFg, colors.okFg, colors.warnFg, colors.cyanFg, colors.accentFg)
                                    repeat(12) { idx ->
                                        Box(
                                            modifier = Modifier
                                                .size(5.dp)
                                                .clip(CircleShape)
                                                .background(bulbColors[idx % bulbColors.size].copy(alpha = 0.85f)),
                                        )
                                    }
                                }
                            }
                            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                            TopProgressHairline(
                                active = state.isTopProgressActive,
                                reducedMotion = state.dev.reducedMotion,
                            )
                        }
                    },
                    bottomBar = {
                        if (!useRail) {
                            Column {
                                if (state.calendar.themeId == SeasonalThemeId.NEW_YEAR && !colors.isHighContrast) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(colors.surface.copy(alpha = 0.7f))
                                        .padding(horizontal = 12.dp, vertical = 3.dp),
                                    horizontalArrangement = Arrangement.SpaceEvenly,
                                ) {
                                    val bulbColors = listOf(colors.errFg, colors.okFg, colors.warnFg, colors.cyanFg, colors.accentFg)
                                    repeat(12) { idx ->
                                        Box(
                                            modifier = Modifier
                                                .size(5.dp)
                                                .clip(CircleShape)
                                                .background(bulbColors[idx % bulbColors.size].copy(alpha = 0.85f)),
                                        )
                                    }
                                }
                            }
                            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                                NavigationBar(containerColor = colors.bg) {
                                    CompactTabs.forEach { tab ->
                                        NavigationBarItem(
                                            selected = currentTab == tab && !showManualAppsScreen,
                                            onClick = {
                                                showManualAppsScreen = false
                                                currentTab = tab
                                            },
                                            icon = { Icon(tab.icon, contentDescription = stringResource(tab.labelRes)) },
                                            label = {
                                                Text(
                                                    text = stringResource(tab.labelRes),
                                                    style = MaterialTheme.typography.labelSmall.copy(
                                                        fontSize = 11.sp,
                                                        letterSpacing = 0.sp,
                                                    ),
                                                    maxLines = 1,
                                                    softWrap = false,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            },
                                            colors = NavigationBarItemDefaults.colors(
                                                selectedIconColor = colors.accentFg,
                                                selectedTextColor = colors.accentFg,
                                                indicatorColor = colors.accentSoft,
                                                unselectedIconColor = colors.fgMuted,
                                                unselectedTextColor = colors.fgMuted,
                                            ),
                                        )
                                    }
                                }
                            }
                        }
                    },
                ) { padding ->
                    Column(modifier = Modifier.padding(padding)) {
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
                            if (state.calendar.themeId == SeasonalThemeId.NEW_YEAR && !colors.isHighContrast) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(colors.surface.copy(alpha = 0.7f))
                                        .padding(horizontal = 12.dp, vertical = 3.dp),
                                    horizontalArrangement = Arrangement.SpaceEvenly,
                                ) {
                                    val bulbColors = listOf(colors.errFg, colors.okFg, colors.warnFg, colors.cyanFg, colors.accentFg)
                                    repeat(12) { idx ->
                                        Box(
                                            modifier = Modifier
                                                .size(5.dp)
                                                .clip(CircleShape)
                                                .background(bulbColors[idx % bulbColors.size].copy(alpha = 0.85f)),
                                        )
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
                            BackHandler(enabled = showManualAppsScreen) {
                                showManualAppsScreen = false
                            }
                            if (showManualAppsScreen) {
                                Column(modifier = Modifier.fillMaxSize()) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        TextButton(onClick = { showManualAppsScreen = false }) {
                                            Text("← " + stringResource(R.string.action_back), color = colors.accentFg)
                                        }
                                        Text(
                                            text = stringResource(R.string.tab_apps),
                                            style = MaterialTheme.typography.titleSmall,
                                            color = colors.fgMuted,
                                        )
                                    }
                                    if (state.calendar.themeId == SeasonalThemeId.NEW_YEAR && !colors.isHighContrast) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(colors.surface.copy(alpha = 0.7f))
                                        .padding(horizontal = 12.dp, vertical = 3.dp),
                                    horizontalArrangement = Arrangement.SpaceEvenly,
                                ) {
                                    val bulbColors = listOf(colors.errFg, colors.okFg, colors.warnFg, colors.cyanFg, colors.accentFg)
                                    repeat(12) { idx ->
                                        Box(
                                            modifier = Modifier
                                                .size(5.dp)
                                                .clip(CircleShape)
                                                .background(bulbColors[idx % bulbColors.size].copy(alpha = 0.85f)),
                                        )
                                    }
                                }
                            }
                            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                                    AppsScreen(
                                        state = state,
                                        onSelectScope = vm::setScope,
                                        onToggleScopePackage = vm::toggleScopePackage,
                                        onIncludeSystemApps = vm::setIncludeSystemApps,
                                        onSetAppRule = vm::setAppRule,
                                        onSetAppDnsOverride = vm::setAppDnsOverride,
                                        onPreviewRoute = vm::previewRoute,
                                        onClearRoutePreview = vm::clearRoutePreview,
                                    )
                                }
                            } else when (currentTab) {
                                BootfiTab.HOME -> HomeScreen(
                                    state = state,
                                    hasVpnConsent = vm.hasVpnConsent(),
                                    onToggleVpn = startOrToggleVpn,
                                    onOpenRecovery = vm::retryProfileLoad,
                                    onProbeAllNodes = vm::probeAllNodes,
                                    onRetryNetworkCheck = vm::refreshNetworkCheck,
                                    onRetuneStrategiesNow = vm::triggerAutoTuneNow,
                                    onCheckService = { role, pack -> vm.triggerAutoTuneNow(role = role, pack = pack) },
                                    onCancelAutoTune = vm::cancelAutoTuneNow,
                                    onRestoreAutonomousMode = { vm.setStrategyControlMode(StrategyControlMode.AUTONOMOUS) },
                                    onNavigateApps = { showManualAppsScreen = true },
                                    onNavigateConnections = { currentTab = BootfiTab.CONNECTIONS },
                                    onNavigateProtection = { currentTab = BootfiTab.PROTECTION },
                                    onNavigateProfiles = { currentTab = BootfiTab.PROFILES },
                                    onNavigateNetworkSettings = {
                                        currentTab = BootfiTab.SYSTEM
                                        systemDest = SystemDestination.NET
                                    },
                                    onApplyBuiltinPreset = vm::applyBuiltinPreset,
                                    onGrantCaptiveBypass = { vm.grantTemporaryCaptiveBypass(5) },
                                    onRestoreCaptiveBlock = vm::restoreCaptiveBlockPolicy,
                                    onRevertAutoTuneOverride = vm::revertAutoTuneOverride,
                                    onPromoteAutoTuneOverride = vm::promoteAutoTuneOverrideToProfile,
                                    onEnableCfProxyAndRetune = vm::enableCfProxyAndRetune,
                                    onOpenAutoTuneCenter = { showAutoTuneCenter = true },
                                    onOpenConnectionWizard = { wizardInitialView = WizardView.HUB },
                                    onOpenCalendar = { notifSheetTab = NotifSheetTab.CALENDAR },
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
                                    onNavigateConnections = { currentTab = BootfiTab.CONNECTIONS },
                                    onOpenManualApps = { showManualAppsScreen = true },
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
                                    onOpenWizard = { view -> wizardInitialView = view },
                                )
                                BootfiTab.PROTECTION -> ProtectionScreen(
                                    state = state,
                                    onSelectKillSwitch = vm::setKillSwitch,
                                    onSetDns = vm::setDns,
                                    onSetAllowIpv6 = vm::setAllowIpv6,
                                    onSetLanPolicy = vm::setLanPolicy,
                                    onSetStartOnBoot = vm::setStartOnBoot,
                                    onSetMandatoryTunnelDefault = vm::setMandatoryTunnelDefault,
                                    onNavigateConnections = { currentTab = BootfiTab.CONNECTIONS },
                                    onOpenManualApps = { showManualAppsScreen = true },
                                    onOpenPrivacyCenter = {
                                        currentTab = BootfiTab.SYSTEM
                                        systemDest = SystemDestination.PRIVACY
                                    },
                                )
                                BootfiTab.SYSTEM -> SystemScreen(
                                    state = state,
                                    destination = systemDest,
                                    onSelectDestination = { systemDest = it },
                                    hasVpnConsent = vm.hasVpnConsent(),
                                    onOpenAppearance = { showAppearanceSheet = true },
                                    onSelectLanguage = { lang ->
                                        vm.setAppLanguage(lang)
                                        (context as? Activity)?.recreate()
                                    },
                                    onVersionTapped = vm::onVersionTapped,
                                    onSetDevModeEnabled = vm::setDevModeEnabled,
                                    onUpdateDev = vm::updateDevSettings,
                                    onTriggerTimedSkeleton = {
                                        currentTab = BootfiTab.HOME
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
                                    onSetAllowExternalProxyScrapers = vm::setAllowExternalProxyScrapers,
                                    onSetAllowDnsTunneling = vm::setAllowDnsTunneling,
                                    onSetAllowUnifiedPushBootstrap = vm::setAllowUnifiedPushBootstrap,
                                    onSetAllowExternalUrnetworkSdk = vm::setAllowExternalUrnetworkSdk,
                                    onSetAllowAnonymousTelemetry = vm::setAllowAnonymousTelemetry,
                                    onSetTelemetryEndpointUrl = vm::setTelemetryEndpointUrl,
                                    onSetRememberNetworkStrategies = vm::setRememberNetworkStrategies,
                                    onSetHistoryRetentionPolicy = vm::setHistoryRetentionPolicy,
                                    onRevokeAllOptionalConsents = vm::revokeAllOptionalBackgroundConsents,
                                    onClearQualityHistory = vm::clearQualityHistory,
                                    onNavigateApps = {
                                        currentTab = BootfiTab.HOME
                                        showManualAppsScreen = true
                                    },
                                    onNavigateConnections = { currentTab = BootfiTab.CONNECTIONS },
                                    onNavigateProtection = { currentTab = BootfiTab.PROTECTION },
                                    onOpenNotificationsCalendar = { notifSheetTab = NotifSheetTab.ALERTS },
                                    onOpenAutoTuneCenter = { showAutoTuneCenter = true },
                                    onSetMotionDensity = vm::setMotionDensity,
                                    onSetTelemetryManifestUrl = vm::setTelemetryManifestUrl,
                                    onRefreshTelemetryManifest = vm::refreshTelemetryManifest,
                                    onRecordDpiLabSample = vm::recordDpiLabTelemetrySample,
                                    onFlushTelemetryNow = vm::flushTelemetryNow,
                                    onClearTelemetryQueue = vm::clearTelemetryQueue,
                                    onRefreshRecentReleases = vm::refreshRecentReleases,
                                    onOpenDpiLab = {
                                        currentTab = BootfiTab.SYSTEM
                                        systemDest = SystemDestination.NET
                                    },
                                )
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
                    .align(Alignment.BottomCenter)
                    .padding(bottom = if (useRail) 12.dp else 72.dp)
                    .navigationBarsPadding(),
            )
        }
    }
}
