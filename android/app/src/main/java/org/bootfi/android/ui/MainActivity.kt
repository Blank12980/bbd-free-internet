package org.bootfi.android.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import org.bootfi.android.data.BootfiLocaleHelper
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import org.bootfi.android.R
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.BootfiCanvasClockProvider
import org.bootfi.android.ui.components.EphemeralDatePopup
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.screens.SystemDestination
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class BootfiTab(val labelRes: Int, val icon: ImageVector, val selectedIcon: ImageVector) {
    HOME(R.string.tab_home, Icons.Outlined.Home, Icons.Filled.Home),
    PROFILES(R.string.tab_profiles, Icons.Outlined.Layers, Icons.Filled.Layers),
    CONNECTIONS(R.string.tab_connections, Icons.Outlined.Hub, Icons.Filled.Hub),
    PROTECTION(R.string.tab_protection, Icons.Outlined.VerifiedUser, Icons.Filled.VerifiedUser),
    SYSTEM(R.string.tab_system, Icons.Outlined.Tune, Icons.Filled.Tune),
}

internal val CompactTabs = listOf(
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
                colorBlindMode = theme.colorBlindMode,
                forceWinterSeason = theme.isWinterSeason,
            ) {
                BootfiAppRoot(
                    vm = vm,
                    lockdownStopRequested = openLockdownPrompt,
                    onConsumeLockdownRequest = {
                        intent?.removeExtra(EXTRA_REQUEST_LOCKDOWN_STOP)
                        openLockdownPrompt = false
                    },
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

internal class BootfiShellNav {
    var currentTab by mutableStateOf(BootfiTab.HOME)
    var showManualAppsScreen by mutableStateOf(false)
    var systemDest by mutableStateOf(SystemDestination.HUB)
    var showAppearanceSheet by mutableStateOf(false)
    var showAutoTuneCenter by mutableStateOf(false)
    var showPersonalWorkerSettings by mutableStateOf(false)
    var showCloudflareAutoDeploy by mutableStateOf(false)
    var cloudflareAutoDeployUpdateMode by mutableStateOf(false)
    var wizardInitialView by mutableStateOf<WizardView?>(null)
    var wizardInitialCfKind by mutableStateOf("universal")
    var detailInfoDate by mutableStateOf<EphemeralDatePopup.InfoCalendarDate?>(null)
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
    val shell = remember { BootfiShellNav() }
    var notifPromptedThisSession by remember { mutableStateOf(false) }
    var pendingVpnStartAfterNotif by remember { mutableStateOf(false) }

    val anyOverlayOpen = shell.showAppearanceSheet ||
        shell.detailInfoDate != null ||
        shell.showAutoTuneCenter ||
        shell.showPersonalWorkerSettings ||
        shell.showCloudflareAutoDeploy ||
        shell.wizardInitialView != null ||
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
                vm.refreshWellbeingIfEnabled()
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
        BootfiAppOverlays(
            vm = vm,
            state = state,
            shell = shell,
            nodeImportFileLauncher = nodeImportFileLauncher,
        )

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

        if (state.needsRecoveryBlocking || !state.onboardingDone) {
            BootfiRecoveryOrOnboardingHost(
                vm = vm,
                state = state,
                shell = shell,
                hasDevOverride = hasDevOverride,
                startOrToggleVpn = startOrToggleVpn,
                onLaunchVpnPermission = { intent -> vpnPermissionLauncher.launch(intent) },
            )
            return@BootfiCanvasClockProvider
        }

        BootfiAppScaffold(
            vm = vm,
            state = state,
            shell = shell,
            hasDevOverride = hasDevOverride,
            startOrToggleVpn = startOrToggleVpn,
        )
    }
}
