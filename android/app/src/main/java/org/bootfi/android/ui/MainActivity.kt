package org.bootfi.android.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import org.bootfi.android.R
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.WarningBanner
import org.bootfi.android.ui.screens.AdvancedScreen
import org.bootfi.android.ui.screens.AppsScreen
import org.bootfi.android.ui.screens.ConnectionsScreen
import org.bootfi.android.ui.screens.DiagnosticsScreen
import org.bootfi.android.ui.screens.HomeScreen
import org.bootfi.android.ui.screens.OnboardingScreen
import org.bootfi.android.ui.screens.ProtectionScreen
import org.bootfi.android.ui.theme.BootfiTheme

enum class BootfiTab(val labelRes: Int, val icon: ImageVector) {
    HOME(R.string.tab_home, Icons.Outlined.Home),
    APPS(R.string.tab_apps, Icons.Outlined.Apps),
    CONNECTIONS(R.string.tab_connections, Icons.Outlined.Hub),
    PROTECTION(R.string.tab_protection, Icons.Outlined.Shield),
    DIAGNOSTICS(R.string.tab_diagnostics, Icons.Outlined.BugReport),
    ADVANCED(R.string.tab_advanced, Icons.Outlined.Tune),
}

class MainActivity : ComponentActivity() {
    private var openLockdownPrompt by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        openLockdownPrompt = intent?.getBooleanExtra(EXTRA_REQUEST_LOCKDOWN_STOP, false) == true
        enableEdgeToEdge()
        setContent {
            BootfiTheme {
                BootfiAppRoot(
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
    val state by vm.uiState.collectAsState()
    val context = LocalContext.current
    var currentTab by remember { mutableStateOf(BootfiTab.HOME) }
    var notifPromptedThisSession by remember { mutableStateOf(false) }
    var pendingVpnStartAfterNotif by remember { mutableStateOf(false) }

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
            state.service.runState == VpnRunState.ERROR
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

    if (!state.onboardingDone) {
        Scaffold(
            topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) },
        ) { padding ->
            Column(modifier = Modifier.padding(padding)) {
                state.validationBanner?.let { err ->
                    Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                        WarningBanner(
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
                    onSelectScope = vm::setScope,
                    onSelectKillSwitch = vm::setKillSwitch,
                    onOpenConnections = {
                        vm.completeOnboarding()
                        currentTab = BootfiTab.CONNECTIONS
                    },
                    onFinishAndStart = {
                        vm.completeOnboarding()
                        startOrToggleVpn()
                    },
                )
            }
        }
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(currentTab.labelRes)) },
            )
        },
        bottomBar = {
            NavigationBar {
                BootfiTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = {
                            Icon(
                                imageVector = tab.icon,
                                contentDescription = stringResource(tab.labelRes),
                            )
                        },
                        label = { Text(stringResource(tab.labelRes)) },
                    )
                }
            }
        },
    ) { padding ->
        Column(modifier = Modifier.padding(padding)) {
            state.validationBanner?.let { err ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    WarningBanner(
                        title = stringResource(R.string.banner_validation_title),
                        body = err,
                        tone = SemanticTone.BLOCKED,
                        actionLabel = stringResource(R.string.action_dismiss),
                        onAction = vm::clearBanner,
                    )
                }
            }
            state.infoBanner?.let { info ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    WarningBanner(
                        title = stringResource(R.string.app_name),
                        body = info,
                        tone = SemanticTone.PROTECTED,
                        actionLabel = stringResource(R.string.action_dismiss),
                        onAction = vm::clearInfoBanner,
                    )
                }
            }
            if (state.service.hasOtherActiveVpn &&
                state.service.runState == VpnRunState.STOPPED
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    WarningBanner(
                        title = stringResource(R.string.other_vpn_title),
                        body = stringResource(R.string.other_vpn_body),
                        tone = SemanticTone.DEGRADED,
                    )
                }
            }

            Box(modifier = Modifier.weight(1f)) {
                when (currentTab) {
                    BootfiTab.HOME -> HomeScreen(
                        state = state,
                        onToggleVpn = startOrToggleVpn,
                        onConfirmLockdownStop = vm::confirmLockdownStop,
                        onDismissLockdownStop = vm::dismissLockdownDialog,
                        onNavigateConnections = { currentTab = BootfiTab.CONNECTIONS },
                        onNavigateDiagnostics = { currentTab = BootfiTab.DIAGNOSTICS },
                        onGrantCaptiveBypass = { vm.grantTemporaryCaptiveBypass(5) },
                        onRestoreCaptiveBlock = vm::restoreCaptiveBlockPolicy,
                    )
                    BootfiTab.APPS -> AppsScreen(
                        state = state,
                        onSelectScope = vm::setScope,
                        onToggleScopePackage = vm::toggleScopePackage,
                        onIncludeSystemApps = vm::setIncludeSystemApps,
                        onSetAppRule = vm::setAppRule,
                    )
                    BootfiTab.CONNECTIONS -> ConnectionsScreen(
                        state = state,
                        onToggleNode = vm::toggleNodeEnabled,
                        onMoveNodePriority = vm::moveNodePriority,
                        onDeleteNode = vm::deleteNode,
                        onProbeNode = vm::probeNode,
                        onSaveNode = vm::addOrUpdateNode,
                        onGetSecret = vm::getSecretValue,
                        onImportNodeText = vm::importNodeFromText,
                    )
                    BootfiTab.PROTECTION -> ProtectionScreen(
                        state = state,
                        onSelectKillSwitch = vm::setKillSwitch,
                        onSetDns = vm::setDns,
                        onSetAllowIpv6 = vm::setAllowIpv6,
                        onSetLanPolicy = vm::setLanPolicy,
                        onSetStartOnBoot = vm::setStartOnBoot,
                        onSetMandatoryTunnelDefault = vm::setMandatoryTunnelDefault,
                    )
                    BootfiTab.DIAGNOSTICS -> DiagnosticsScreen(
                        state = state,
                        onRefreshDiagnostics = vm::refreshDiagnosticsPreview,
                        onProbeAllNodes = vm::probeAllNodes,
                        onCopiedFeedback = vm::postInfoBanner,
                    )
                    BootfiTab.ADVANCED -> AdvancedScreen(
                        state = state,
                        onSetAutoRouting = vm::setAutoRouting,
                        onUpdateMtu = vm::setMtu,
                        onUpdateLocalCompat = vm::updateLocalCompatConfig,
                        onExportProfile = vm::exportProfileJson,
                        onPreviewImport = vm::previewImportJson,
                        onApplyImport = vm::applyImportedPreview,
                        onDismissImport = vm::dismissImportPreview,
                        onRollback = {
                            val ok = vm.rollbackLastKnownGood()
                            ok
                        },
                        onSaveNamedProfile = vm::saveCurrentAsNamedProfile,
                        onSwitchNamedProfile = vm::switchNamedProfile,
                        onDeleteNamedProfile = vm::deleteNamedProfile,
                        onCheckUpdates = { vm.checkForUpdates(quiet = false) },
                        onDownloadInstallUpdate = vm::downloadAndInstallUpdate,
                        onSetAutoCheckUpdates = vm::setAutoCheckUpdates,
                        onPostBanner = vm::postInfoBanner,
                    )
                }
            }
        }
    }
}
