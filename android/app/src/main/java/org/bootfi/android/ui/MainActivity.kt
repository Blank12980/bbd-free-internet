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
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.VerifiedUser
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
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import kotlin.math.PI
import kotlin.math.sin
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
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.AmbientMeshCanvas
import org.bootfi.android.ui.components.AppearanceModalSheet
import org.bootfi.android.ui.components.AutoTuneCenterSheet
import org.bootfi.android.ui.components.BootfiCanvasClockProvider
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.BootfiToastHost
import org.bootfi.android.ui.components.ConnectionWizardSheet
import org.bootfi.android.ui.components.HolidayFxCanvas
import org.bootfi.android.ui.components.LocalBootfiBurstController
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.NotifSheetTab
import org.bootfi.android.ui.components.NotificationsCalendarSheet
import org.bootfi.android.ui.components.ParticleBurstCanvas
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

enum class BootfiTab(val labelRes: Int, val icon: ImageVector, val selectedIcon: ImageVector) {
    HOME(R.string.tab_home, Icons.Outlined.Home, Icons.Filled.Home),
    PROFILES(R.string.tab_profiles, Icons.Outlined.Layers, Icons.Filled.Layers),
    CONNECTIONS(R.string.tab_connections, Icons.Outlined.Hub, Icons.Filled.Hub),
    PROTECTION(R.string.tab_protection, Icons.Outlined.VerifiedUser, Icons.Filled.VerifiedUser),
    SYSTEM(R.string.tab_system, Icons.Outlined.Tune, Icons.Filled.Tune),
}

@Composable
private fun FairyLightsBar(
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (colors.isHighContrast) return
    val bulbs = remember {
        listOf(Color(0xFFF87171), Color(0xFF38BDF8), Color(0xFFFDE047))
    }
    val phase = if (reducedMotion) {
        0f
    } else {
        val inf = rememberInfiniteTransition(label = "fairy_lights")
        val p by inf.animateFloat(
            initialValue = 0f,
            targetValue = (2f * PI).toFloat(),
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "fairy_phase",
        )
        p
    }
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(12.dp),
    ) {
        val count = 9
        val step = size.width / (count + 1)
        val cy = size.height * 0.62f
        for (i in 0 until count) {
            val c = bulbs[i % bulbs.size]
            val wave = (sin(phase + i * 0.85f) + 1f) * 0.5f
            val scale = 0.85f + wave * 0.30f
            val glow = 0.62f + wave * 0.38f
            val cx = step * (i + 1)
            drawCircle(c.copy(alpha = glow * 0.36f), radius = 4.6.dp.toPx() * scale, center = Offset(cx, cy))
            drawCircle(c.copy(alpha = glow), radius = 3.2.dp.toPx() * scale, center = Offset(cx, cy))
        }
    }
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
            val theme by vm.themeUiState.collectAsState()
            BootfiTheme(
                themeMode = theme.themeMode,
                accentHex = theme.accentHex,
                seasonalAccentHex = theme.seasonalAccentHex,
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
    var wizardInitialCfKind by remember { mutableStateOf("cf_wss") }
    var notifPromptedThisSession by remember { mutableStateOf(false) }
    var pendingVpnStartAfterNotif by remember { mutableStateOf(false) }

    val anyOverlayOpen = showAppearanceSheet ||
        notifSheetTab != null ||
        showAutoTuneCenter ||
        wizardInitialView != null ||
        state.showUpdateModal ||
        state.showLockdownStopDialog ||
        state.pendingPlaintextAuthImport != null ||
        state.pendingProbeConsentMode != null

    val nodeImportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            vm.importNodeFromUri(uri) { _, _ -> }
        }
    }

    DisposableEffect(lifecycleOwner) {
        var registered = false
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                vm.refreshOtherActiveVpn()
                vm.refreshVpnConsent()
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

    BootfiCanvasClockProvider(
        density = state.dev.motionDensity,
        reducedMotion = state.dev.reducedMotion,
        slowMotion = state.dev.slowMotion,
        overlayPaused = anyOverlayOpen,
    ) {
        val burstController = LocalBootfiBurstController.current

        val startOrToggleVpn: () -> Unit = {
            val starting = state.service.runState == VpnRunState.STOPPED ||
                state.service.runState == VpnRunState.ERROR ||
                state.service.runState == VpnRunState.AWAITING_PERMISSION
            if (starting) {
                burstController?.emit(colors.okFg, xFrac = 0.5f, yFrac = 0.30f, count = 24)
            }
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
                            showManualAppsScreen = false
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
        val seasonalHex = state.calendar.activeSeasonalAccentHex
        val effectiveSheetAccent = if (
            !seasonalHex.isNullOrBlank() &&
            state.accentHex.equals(org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX, ignoreCase = true)
        ) {
            seasonalHex
        } else {
            state.accentHex
        }
        AppearanceModalSheet(
            themeMode = state.themeMode,
            accentHex = effectiveSheetAccent,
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
                val isUndo = tone == ToastTone.OK
                vm.pushToast(
                    title = "BootFI · ${tone.name}",
                    detail = state.calendar.displayDate,
                    tone = tone,
                    actionLabel = if (isUndo) context.getString(R.string.action_undo) else null,
                    onAction = if (isUndo) {
                        { vm.pushToast(title = context.getString(R.string.action_undo), tone = ToastTone.NEUTRAL) }
                    } else null,
                )
            },
            onUnlockFireworks = {
                burstController?.emit(colors.accentFg, xFrac = 0.32f, yFrac = 0.35f, count = 26)
                burstController?.emit(colors.okFg, xFrac = 0.68f, yFrac = 0.30f, count = 26)
                vm.unlockEasterEgg("fireworks", "Holiday confetti burst!")
            },
            onOpenAutoTuneCenter = {
                notifSheetTab = null
                showAutoTuneCenter = true
            },
            onOpenDpiLab = {
                notifSheetTab = null
                showManualAppsScreen = false
                currentTab = BootfiTab.SYSTEM
                systemDest = SystemDestination.NET
            },
            onOpenUpdates = {
                notifSheetTab = null
                showManualAppsScreen = false
                currentTab = BootfiTab.SYSTEM
                systemDest = SystemDestination.UPDATES
            },
            onDismiss = { notifSheetTab = null },
        )
    }

    if (showAutoTuneCenter) {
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
            onDismiss = { showAutoTuneCenter = false },
        )
    }

    wizardInitialView?.let { initView ->
        ConnectionWizardSheet(
            state = state,
            initialView = initView,
            initialCfKind = wizardInitialCfKind,
            onSaveWssRelay = { existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls ->
                vm.saveWssRelayNode(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, null)
            },
            onSaveTelegramRelayUrl = vm::updateTelegramWsRelayUrl,
            onSaveTelemetryEndpointUrl = vm::setTelemetryEndpointUrl,
            onSaveNode = vm::addOrUpdateNode,
            onImportNodeText = vm::importNodeFromText,
            onOpenFileImport = {
                wizardInitialView = null
                showManualAppsScreen = false
                runCatching {
                    nodeImportFileLauncher.launch(arrayOf("*/*"))
                }.onFailure {
                    currentTab = BootfiTab.CONNECTIONS
                }
            },
            onOpenFullEditor = {
                wizardInitialView = null
                showManualAppsScreen = false
                currentTab = BootfiTab.CONNECTIONS
                vm.openNodeEditor(null)
            },
            onRegisterWarp = {
                wizardInitialView = null
                showManualAppsScreen = false
                currentTab = BootfiTab.CONNECTIONS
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
            onDismiss = {
                wizardInitialView = null
                wizardInitialCfKind = "cf_wss"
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
                    showManualAppsScreen = false
                    currentTab = BootfiTab.SYSTEM
                    systemDest = SystemDestination.UPDATES
                },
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
        state.dev.motionDensity != MotionDensity.MAX ||
        state.dev.debugTouchTargets ||
        state.dev.pinAndroidShade ||
        state.dev.simulateOffline

    val isVpnActive = state.service.runState == VpnRunState.RUNNING ||
        state.service.runState == VpnRunState.DEGRADED_BLOCKING

    if (state.needsRecoveryBlocking) {
        Box(modifier = Modifier.fillMaxSize().background(colors.bg)) {
            AmbientMeshCanvas(
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                isVpnActive = false,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )
            HolidayFxCanvas(
                themeId = state.calendar.themeId,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )
            RecoveryScreen(
                loadResult = state.profileLoadResult,
                isLockdownEnabled = state.service.isLockdownEnabled,
                onRetryLoad = vm::retryProfileLoad,
                onRestoreCandidate = vm::restoreRecoveryCandidate,
                onCreateFresh = vm::createFreshProfileAfterRecovery,
                onLeaveVpnOff = vm::leaveVpnOffFromRecovery,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                modifier = Modifier.zIndex(1f),
            )
        }
        return@BootfiCanvasClockProvider
    }

    if (!state.onboardingDone) {
        Box(modifier = Modifier.fillMaxSize().background(colors.bg)) {
            AmbientMeshCanvas(
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                isVpnActive = false,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )
            HolidayFxCanvas(
                themeId = state.calendar.themeId,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                modifier = Modifier.fillMaxSize().zIndex(0f),
            )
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
                                    onClick = { showAppearanceSheet = true },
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
                modifier = Modifier.align(Alignment.TopCenter).statusBarsPadding().zIndex(3f),
            )
        }
        return@BootfiCanvasClockProvider
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize().background(colors.bg)) {
        val useRail = maxWidth >= 720.dp

        Box(modifier = Modifier.fillMaxSize()) {
            // Strictly background layers at zIndex 0 (empty in HC / REDUCED mode)
            AmbientMeshCanvas(
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                density = state.dev.motionDensity,
                isVpnActive = isVpnActive,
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
                        containerColor = colors.surfaceContainer,
                        modifier = Modifier.fillMaxHeight(),
                    ) {
                        Box(
                            modifier = Modifier
                                .padding(top = 12.dp, bottom = 10.dp)
                                .size(48.dp)
                                .clickable {
                                    showManualAppsScreen = false
                                    currentTab = BootfiTab.HOME
                                    vm.onLogoEasterEggTapped()
                                },
                            contentAlignment = Alignment.Center,
                        ) {
                            BootfiLogo(size = 34.dp, tint = colors.accentFg)
                        }
                        FloatingActionButton(
                            onClick = {
                                wizardInitialCfKind = "cf_wss"
                                wizardInitialView = WizardView.HUB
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
                            val isSelected = currentTab == tab && !showManualAppsScreen
                            NavigationRailItem(
                                selected = isSelected,
                                onClick = {
                                    showManualAppsScreen = false
                                    currentTab = tab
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
                        val sysSelected = currentTab == BootfiTab.SYSTEM && !showManualAppsScreen
                        NavigationRailItem(
                            selected = sysSelected,
                            onClick = {
                                showManualAppsScreen = false
                                if (currentTab == BootfiTab.SYSTEM) {
                                    systemDest = SystemDestination.HUB
                                } else {
                                    currentTab = BootfiTab.SYSTEM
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

                Scaffold(
                    containerColor = Color.Transparent,
                    topBar = {
                        Surface(
                            color = colors.surfaceLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Box(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.fillMaxWidth().statusBarsPadding()) {
                                    val showSysSubBack = !useRail && currentTab == BootfiTab.SYSTEM && systemDest != SystemDestination.HUB
                                    val topBarStatusColor = when {
                                        state.service.runState == VpnRunState.ERROR -> colors.errFg
                                        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
                                            state.service.networkState.captivePortal ||
                                            state.availabilityDiagRunning != null -> colors.warnFg
                                        state.service.runState == VpnRunState.RUNNING -> colors.okFg
                                        else -> colors.fgSubtle
                                    }
                                    val topBarTitle = when {
                                        showManualAppsScreen -> stringResource(R.string.tab_apps)
                                        showSysSubBack -> when (systemDest) {
                                            SystemDestination.HUB -> stringResource(R.string.tab_system)
                                            SystemDestination.NET -> stringResource(R.string.settings_hub_net_title)
                                            SystemDestination.DIAGNOSTICS -> stringResource(R.string.settings_hub_diag_title)
                                            SystemDestination.PROFILES -> stringResource(R.string.settings_hub_profiles_title)
                                            SystemDestination.PRIVACY -> stringResource(R.string.settings_hub_privacy_title)
                                            SystemDestination.UPDATES -> stringResource(R.string.settings_hub_updates_title)
                                            SystemDestination.DEV -> stringResource(R.string.settings_hub_dev_title)
                                        }
                                        currentTab == BootfiTab.HOME -> stringResource(R.string.app_name)
                                        else -> stringResource(currentTab.labelRes)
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
                                            if (showManualAppsScreen || showSysSubBack) {
                                                IconButton(
                                                    onClick = {
                                                        if (showManualAppsScreen) {
                                                            showManualAppsScreen = false
                                                        } else {
                                                            systemDest = SystemDestination.HUB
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
                                                            burstController?.emit(colors.accentFg, xFrac = 0.14f, yFrac = 0.08f, count = 14)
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
                                                        text = buildString {
                                                            append("v")
                                                            append(BuildConfig.VERSION_NAME)
                                                            append(" · ")
                                                            if (state.calendar.themeId != SeasonalThemeId.NONE) {
                                                                append(state.calendar.themeId.emoji)
                                                            } else {
                                                                append("Material 3")
                                                            }
                                                        },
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
                                                        showManualAppsScreen = false
                                                        currentTab = BootfiTab.SYSTEM
                                                        systemDest = SystemDestination.DEV
                                                    },
                                                    modifier = Modifier.heightIn(min = 44.dp),
                                                ) {
                                                    Icon(Icons.Outlined.Terminal, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(15.dp))
                                                    Text(" DEV", color = colors.accentFg, style = BootfiMonoStyle, fontWeight = FontWeight.SemiBold)
                                                }
                                            }
                                            val hasAlertDot = state.service.networkState.captivePortal ||
                                                state.service.runState == VpnRunState.ERROR ||
                                                state.calendar.themeId != SeasonalThemeId.NONE ||
                                                state.calendar.todayEvents.isNotEmpty()
                                            Box(modifier = Modifier.size(44.dp)) {
                                                IconButton(
                                                    onClick = { notifSheetTab = NotifSheetTab.ALERTS },
                                                    modifier = Modifier
                                                        .fillMaxSize()
                                                        .devTouchTargetBorder(state.dev.debugTouchTargets),
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Outlined.Notifications,
                                                        contentDescription = stringResource(R.string.v2_notif_sheet_title),
                                                        tint = colors.fgMuted,
                                                        modifier = Modifier.size(20.dp),
                                                    )
                                                }
                                                if (hasAlertDot) {
                                                    Box(
                                                        modifier = Modifier
                                                            .align(Alignment.TopEnd)
                                                            .padding(top = 8.dp, end = 8.dp)
                                                            .size(8.dp)
                                                            .clip(CircleShape)
                                                            .background(colors.okFg)
                                                            .border(2.dp, colors.surfaceLow, CircleShape),
                                                    )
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
                                                onClick = { showAppearanceSheet = true },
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
                                                        showManualAppsScreen = false
                                                        if (currentTab == BootfiTab.SYSTEM) {
                                                            systemDest = SystemDestination.HUB
                                                        } else {
                                                            currentTab = BootfiTab.SYSTEM
                                                            systemDest = SystemDestination.HUB
                                                        }
                                                    },
                                                    modifier = Modifier
                                                        .size(44.dp)
                                                        .devTouchTargetBorder(state.dev.debugTouchTargets),
                                                ) {
                                                    Icon(
                                                        imageVector = if (currentTab == BootfiTab.SYSTEM && !showManualAppsScreen) BootfiTab.SYSTEM.selectedIcon else BootfiTab.SYSTEM.icon,
                                                        contentDescription = stringResource(R.string.tab_system),
                                                        tint = if (currentTab == BootfiTab.SYSTEM && !showManualAppsScreen) colors.accentFg else colors.fgMuted,
                                                        modifier = Modifier.size(20.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                                }
                                if (state.calendar.themeId == SeasonalThemeId.NEW_YEAR) {
                                    FairyLightsBar(
                                        reducedMotion = state.dev.reducedMotion,
                                        modifier = Modifier.align(Alignment.BottomCenter),
                                    )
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
                                            val isSelected = currentTab == tab && !showManualAppsScreen
                                            Column(
                                                modifier = Modifier
                                                    .weight(1f)
                                                    .heightIn(min = 54.dp)
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .clickable {
                                                        showManualAppsScreen = false
                                                        currentTab = tab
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
                            BackHandler(enabled = showManualAppsScreen) {
                                showManualAppsScreen = false
                            }
                            if (showManualAppsScreen) {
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
                            } else when (currentTab) {
                                BootfiTab.HOME -> HomeScreen(
                                    state = state,
                                    hasVpnConsent = state.hasVpnConsent,
                                    onToggleVpn = startOrToggleVpn,
                                    onConfirmLockdownStop = vm::confirmLockdownStop,
                                    onOpenRecovery = vm::openRecoveryScreen,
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
                                    onDisableResearchTelemetry = { vm.setAllowAnonymousTelemetry(false) },
                                    onEnableResearchTelemetry = { vm.setAllowAnonymousTelemetry(true) },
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
                                    onDuplicateNode = vm::duplicateNode,
                                    onCopySafeNode = vm::buildSafeNodeSummary,
                                    onLoadSecretStates = vm::loadNodeSecretStates,
                                    onClearRequestedNodeEditor = vm::clearRequestedNodeEditor,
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
                                    hasVpnConsent = state.hasVpnConsent,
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
                                    onOpenCfWorkerWizard = {
                                        wizardInitialCfKind = "cf_telemetry"
                                        wizardInitialView = WizardView.CF_WORKER
                                    },
                                    onOpenTelegramCfWizard = {
                                        wizardInitialCfKind = "tg_ws"
                                        wizardInitialView = WizardView.CF_WORKER
                                    },
                                    onEnsureAppsLoaded = vm::ensureAppsLoaded,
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

            burstController?.let { ctrl ->
                ParticleBurstCanvas(
                    controller = ctrl,
                    reducedMotion = state.dev.reducedMotion,
                    modifier = Modifier.fillMaxSize().zIndex(4f),
                )
            }
        }
    }
    }
}
