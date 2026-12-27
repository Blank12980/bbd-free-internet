package org.bootfi.android

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.View
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.GitHubAssetDto
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.ServiceAvailabilitySummary
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceLockLayers
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AdaptiveHeadRow
import org.bootfi.android.ui.components.AmbientMeshCanvas
import org.bootfi.android.ui.components.AppearanceModalSheet
import org.bootfi.android.ui.components.AppsSkeleton
import org.bootfi.android.ui.components.AutoTuneCenterSheet
import org.bootfi.android.ui.components.AutoTuneRadarCanvas
import org.bootfi.android.ui.components.AutoTuneWaveRow
import org.bootfi.android.ui.components.BandwidthScopeCanvas
import org.bootfi.android.ui.components.BootfiCanvasClockProvider
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiExpressiveLoader
import org.bootfi.android.ui.components.BootfiExtendedFab
import org.bootfi.android.ui.components.BootfiGhostButton
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.BootfiSheetHeader
import org.bootfi.android.ui.components.BootfiSoftButton
import org.bootfi.android.ui.components.BootfiStatTile
import org.bootfi.android.ui.components.BootfiSwitch
import org.bootfi.android.ui.components.BootfiTextField
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.BootfiToastHost
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.ConnectionWizardSheet
import org.bootfi.android.ui.components.DiagnosticsSkeleton
import org.bootfi.android.ui.components.DnsShieldCanvas
import org.bootfi.android.ui.components.DpiLabSection
import org.bootfi.android.ui.components.DpiPacketCanvas
import org.bootfi.android.ui.components.DpiStealthCanvas
import org.bootfi.android.ui.components.FairyLightsBar
import org.bootfi.android.ui.components.HeroOrbCanvas
import org.bootfi.android.ui.components.HoldToStopButton
import org.bootfi.android.ui.components.HolidayFxCanvas
import org.bootfi.android.ui.components.HomeSkeleton
import org.bootfi.android.ui.components.ImportScannerCanvas
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.LoaderVisualMode
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.LogWaterfallCanvas
import org.bootfi.android.ui.components.MinimalHeroLogo
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.NodeRttSparkCanvas
import org.bootfi.android.ui.components.NodeTopologyCanvas
import org.bootfi.android.ui.components.NodesSkeleton
import org.bootfi.android.ui.components.NotifSheetTab
import org.bootfi.android.ui.components.NotificationsCalendarSheet
import org.bootfi.android.ui.components.OnboardingSceneCanvas
import org.bootfi.android.ui.components.ParticleBurstCanvas
import org.bootfi.android.ui.components.ParticleBurstController
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.RoutePipelineCanvas
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ServiceAvailabilityCanvas
import org.bootfi.android.ui.components.ServiceBrandIcon
import org.bootfi.android.ui.components.ServiceBreakdownCanvas
import org.bootfi.android.ui.components.ServiceDetailSheet
import org.bootfi.android.ui.components.ServiceStatusSegmentsBar
import org.bootfi.android.ui.components.ShieldBarrierCanvas
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.TelemetryPipeCanvas
import org.bootfi.android.ui.components.ThemePreviewCanvas
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.TopProgressHairline
import org.bootfi.android.ui.components.TrafficDistributionBar
import org.bootfi.android.ui.components.TrafficRiverCanvas
import org.bootfi.android.ui.components.UpdateAvailableDialog
import org.bootfi.android.ui.components.UpdateShaMatrixCanvas
import org.bootfi.android.ui.components.WarningBanner
import org.bootfi.android.ui.components.WarpScanCanvas
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.components.WorkerFlowCanvas
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h3600dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UiComponentsRobolectricTests {
    @get:Rule
    val composeRule = createComposeRule()

    private fun richState(): MainUiState = MainUiState(
        onboardingDone = true,
        profile = BootfiDefaultPresets.defaultServicesProfile(),
        service = ServiceSnapshot(
            runState = VpnRunState.RUNNING,
            sessionId = 7L,
            autoTune = AutoTuneSnapshot(
                phase = AutoTunePhase.APPLIED,
                services = listOf(
                    AutoTuneServiceBadge("youtube", "YouTube", "ok", "split:2", 42),
                    AutoTuneServiceBadge("telegram", "Telegram", "degraded", "ws_relay", 120),
                    AutoTuneServiceBadge("discord", "Discord", "blocked", null, null),
                ),
            ),
        ),
        telemetryBufferedCount = 3,
        telemetrySentBatches = 2,
        telemetryTotalSent = 10,
        learnedNetworks = listOf(
            NetworkKnowledgeEntryV2(
                networkKey = "wifi_abc",
                desyncMode = TcpDesyncMode.AUTO,
                updatedAtMs = 1_700_000_000_000L,
            ),
        ),
        toasts = listOf(
            BootfiToast(1L, "OK toast", "detail", ToastTone.OK),
            BootfiToast(2L, "Warn toast", "detail", ToastTone.WARN),
            BootfiToast(3L, "Err toast", "detail", ToastTone.ERR),
        ),
    )

    private fun renderAndDraw(
        dark: Boolean = true,
        content: @Composable () -> Unit,
    ) {
        composeRule.mainClock.autoAdvance = false
        var rootView: View? = null
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = if (dark) BootfiThemeMode.DARK else BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.MAX, reducedMotion = false, slowMotion = false) {
                    content()
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        composeRule.runOnIdle {
            val v = rootView?.rootView ?: return@runOnIdle
            val w = v.width.coerceIn(1, 822)
            val h = v.height.coerceIn(1, 3600)
            val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun commonComponentsAndQuietFeedbackRenderAcrossStates() {
        renderAndDraw(dark = true) {
            Column(Modifier.fillMaxSize().devTouchTargetBorder(true)) {
                BootfiLogo(size = 24.dp)
                MinimalHeroLogo(Color.Green, holdProgress = 0.4f, accessibilityLabel = "logo", onClick = {})
                listOf("youtube", "telegram", "discord", "whatsapp", "other").forEach { ServiceBrandIcon(it) }
                SemanticTone.entries.forEach {
                    StatusDot(it)
                    InlineStatusTag(it.name, it, mono = true, showDot = true)
                }
                AdaptiveHeadRow(titleContent = { Text("Title") }, trailingContent = { Text("Trail") })
                BootfiCard(kicker = "k", title = "t", trailing = { Text("x") }) {
                    BootfiTonalButton("Tonal", {}, icon = Icons.Outlined.Hub, compact = true)
                    BootfiSoftButton("Soft", {})
                    BootfiGhostButton("Ghost", {})
                    BootfiDangerOutlineButton("Danger", {})
                    BootfiExtendedFab(Icons.Outlined.Hub, "Add", {})
                    HoldToStopButton("Hold", {})
                    BootfiStatTile("RTT", "42ms", onClick = {})
                    BootfiTextField("abc", {}, label = "Label", placeholder = "Hint")
                    BootfiSwitch(true, {})
                    BootfiSheetHeader("Header", {}, onBack = {}, trailing = { Text("End") })
                    QuietSectionHeader("Section", showTopDivider = true)
                    QuietRow("Row", "Sub", monoSubtitle = true, onClick = {})
                    QuietSwitchRow("Switch", "Sub", true, {})
                    QuietAlertStrip("Alert", "Body", SemanticTone.WARNING, "Act", {}, progress = 0.5f)
                    WarningBanner("Warn", "Body", "Fix", {})
                    QuietChip("Chip", true, leadingIcon = Icons.Outlined.Hub, onClick = {})
                    QuietEmptyState(Icons.Outlined.Hub, "Empty", "Body", "Action", {})
                    ServiceStatusSegmentsBar(75, Color.Green, isProbing = true, hostStatuses = listOf(ServiceCheckStatus.OK_DIRECT))
                    TrafficDistributionBar(listOf(60 to Color.Green, 40 to Color.Blue), selectedIndex = 0, onSegmentClick = {})
                    AutoTuneWaveRow(isRunning = true, activeWave = 2, isRussian = true)
                }
                BootfiElevatedCard { Text("Elevated") }
                BootfiCompactCard(selected = true, onClick = {}) { Text("Compact") }
                TopProgressHairline(active = true, reducedMotion = false)
                QuietSpinner(Color.Cyan)
                QuietProgressBar(0.6f, SemanticTone.PROTECTED)
                BootfiToastHost(richState().toasts, {}, slowMotion = false, reducedMotion = false)
                HomeSkeleton(reducedMotion = false, slowMotion = false)
                AppsSkeleton(reducedMotion = false, slowMotion = false)
                NodesSkeleton(reducedMotion = true, slowMotion = false)
                DiagnosticsSkeleton(reducedMotion = false, slowMotion = false)
            }
        }
    }

    @Test
    fun homeAndPrimitiveCanvasesDrawAllFrames() {
        val badges = richState().service.autoTune.services
        val summary = ServiceAvailabilitySummary(
            percent = 66,
            passedChecks = 2,
            totalChecks = 3,
            layers = ServiceLockLayers(whitelist = "clear", tspu = "bypassed", target = "clear"),
            hostChecks = emptyList(),
            avgRttMs = 42,
        )
        renderAndDraw(dark = true) {
            val measurer = rememberTextMeasurer()
            val burst = ParticleBurstController()
            burst.emit(color = Color.Yellow, xFrac = 0.5f, yFrac = 0.5f, count = 12)
            burst.advance(0.15f)
            Column(Modifier.fillMaxWidth()) {
                AmbientMeshCanvas(MotionDensity.MAX, false, false, isVpnActive = true, Modifier.size(300.dp, 120.dp))
                HolidayFxCanvas(SeasonalThemeId.NEW_YEAR, MotionDensity.MAX, false, false, Modifier.size(300.dp, 120.dp))
                HolidayFxCanvas(SeasonalThemeId.HALLOWEEN, MotionDensity.MAX, false, false, Modifier.size(300.dp, 100.dp))
                FairyLightsBar(false, Modifier.fillMaxWidth().height(28.dp))
                ParticleBurstCanvas(burst, false, Modifier.size(300.dp, 120.dp))
                BootfiExpressiveLoader(LoaderVisualMode.PROBING, 50, "Load", "Sub", false, false, Modifier.size(300.dp, 120.dp))
                BootfiExpressiveLoader(LoaderVisualMode.VERIFYING, 80, "Verify", null, true, false, Modifier.size(300.dp, 100.dp))
                HeroOrbCanvas(Color.Green, true, true, SeasonalThemeId.NEW_YEAR, false, false, MotionDensity.MAX, {}, Modifier.size(220.dp))
                HeroOrbCanvas(Color.Gray, false, false, SeasonalThemeId.NONE, false, false, MotionDensity.BALANCED, {}, Modifier.size(160.dp))
                ServiceAvailabilityCanvas(75, Color.Green, true, false, false, Modifier.size(240.dp, 100.dp), listOf(ServiceCheckStatus.OK_DIRECT, ServiceCheckStatus.OK_WITH_DESYNC))
                ServiceBreakdownCanvas(summary, Color.Green, false, false, measurer, Modifier.size(340.dp, 140.dp), isProbing = true)
                TrafficRiverCanvas(50, 20, 20, 10, 0, "12.3 Mbps", false, false, {}, Modifier.size(340.dp, 160.dp))
                BandwidthScopeCanvas(10f, 3f, true, false, false, Modifier.size(340.dp, 140.dp), listOf(1f, 4f, 8f, 10f), listOf(0.5f, 1.5f, 3f, 2f))
                AutoTuneRadarCanvas(badges, true, "Wave 1", false, false, Modifier.size(300.dp, 220.dp), activeWave = 2, isOverlayCanvas = true)
            }
        }
    }

    @Test
    fun screenCanvasesDrawAllFrames() {
        val profile = BootfiDefaultPresets.defaultServicesProfile()
        renderAndDraw(dark = false) {
            Column(Modifier.fillMaxWidth()) {
                DpiPacketCanvas("split:2", 2, 6, false, false, 1f, false, false, Modifier.size(340.dp, 140.dp), censorProfileId = "ThreeLockGauntlet")
                DpiPacketCanvas("direct", 1, 1, true, true, 1f, false, false, Modifier.size(340.dp, 120.dp))
                RoutePipelineCanvas(true, 2, "public_v4", false, false, Modifier.size(340.dp, 140.dp), "youtube.com", 1)
                RoutePipelineCanvas(false, 4, "private_lan", false, false, Modifier.size(340.dp, 120.dp), "192.168.1.1", 0)
                NodeTopologyCanvas(profile.nodes, profile.nodes.first().id, false, false, {}, Modifier.size(340.dp, 160.dp), nodeProbeWave = 1)
                NodeRttSparkCanvas(listOf(20, 35, 18, 50, 24), Color.Cyan, Modifier.size(200.dp, 50.dp))
                ShieldBarrierCanvas(true, true, false, false, Modifier.size(340.dp, 140.dp), "Strict", KillSwitchMode.AUTO_DIRECT_ALLOWED)
                ShieldBarrierCanvas(false, false, false, false, Modifier.size(340.dp, 120.dp), "Selective", KillSwitchMode.SELECTIVE)
                DnsShieldCanvas("DoH", "Quad9", false, false, Modifier.size(340.dp, 120.dp))
                DnsShieldCanvas("UDP plain", "System", false, false, Modifier.size(340.dp, 100.dp))
                OnboardingSceneCanvas(0, false, false, Modifier.size(340.dp, 140.dp), mapOf("youtube" to 100))
                OnboardingSceneCanvas(2, false, false, Modifier.size(340.dp, 140.dp), mapOf("telegram" to 80))
                ThemePreviewCanvas(7.2, false, false, Modifier.size(340.dp, 120.dp))
                UpdateShaMatrixCanvas(0.75f, true, false, false, Modifier.size(340.dp, 120.dp), true, "v1.6.2", "abcd1234")
                LogWaterfallCanvas(8, 2, false, false, Modifier.size(340.dp, 100.dp))
                WorkerFlowCanvas("cf_wss", 1, false, false, false, Modifier.size(340.dp, 140.dp), backupCount = 1, rttMs = 45)
                WorkerFlowCanvas("proxy", 2, true, false, false, Modifier.size(340.dp, 120.dp), isProxy = true)
                ImportScannerCanvas(3, true, false, false, Modifier.size(340.dp, 120.dp), qrMode = false, decodedBase64 = true, itemLabels = listOf("S5" to true))
                WarpScanCanvas(listOf("162.159.192.1:2408" to 42, "162.159.193.5:2408" to 80), true, false, false, Modifier.size(340.dp, 120.dp))
                DpiStealthCanvas(7.5, 0.52, listOf(0.2f, 0.5f, 0.8f, 0.4f), false, false, Modifier.size(340.dp, 140.dp), 88, 3.9)
                TelemetryPipeCanvas(true, true, "verified", 3, 2, true, false, false, Modifier.size(340.dp, 140.dp))
            }
        }
    }

    @Test
    fun appearanceSheetRenders() {
        renderAndDraw(dark = false) {
            AppearanceModalSheet(
                themeMode = BootfiThemeMode.LIGHT,
                accentHex = "#6366F1",
                calendar = SeasonalCalendarResolver.resolve(isRussian = true),
                onSelectTheme = {},
                onSelectAccent = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun autoTuneCenterSheetRenders() {
        val state = richState()
        renderAndDraw(dark = true) {
            AutoTuneCenterSheet(
                state = state,
                learnedNetworks = state.learnedNetworks,
                onStartMode = { _, _ -> },
                onStop = {},
                onPromoteOverlay = {},
                onRevertOverlay = {},
                onForgetNetwork = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun serviceDetailSheetRenders() {
        val badge = AutoTuneServiceBadge("youtube", "YouTube", "ok", "split:2", 42)
        renderAndDraw(dark = true) {
            ServiceDetailSheet(
                badge = badge,
                configuredMode = TcpDesyncMode.AUTO,
                lastReport = null,
                lastUpdatedMs = 1_700_000_000_000L,
                onRunCheckOnce = {},
                onOpenNetworkSettings = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun notificationsCalendarUpdateAndDpiLabRender() {
        val state = richState()
        val updateInfo = AppUpdateInfo(
            latestTag = "v1.7.0",
            isUpdateAvailable = true,
            releaseNotes = "## Added\n- Fast path",
            htmlUrl = "https://github.com/Blank12980/bbd-free-internet/releases",
            apkAsset = GitHubAssetDto("bootfi.apk", "https://example.invalid/bootfi.apk", 12_000_000L),
            checksumsAsset = GitHubAssetDto("SHA256SUMS", "https://example.invalid/SHA256SUMS", 128L),
        )
        renderAndDraw(dark = true) {
            Column {
                DpiLabSection(
                    state = state,
                    currentDesyncMode = TcpDesyncMode.RAW_SPLIT,
                    splitPos = 2,
                    fakeTtl = 6,
                    onSelectDesyncMode = {},
                    onUpdateMutator = { _, _ -> },
                    onOpenAutoTuneCenter = {},
                    onToggleTelemetryConsent = {},
                    onSetTelemetryManifestUrl = {},
                    onRefreshTelemetryManifest = {},
                    onSetTelemetryCustomUrl = {},
                    onRecordTelemetrySample = { _, _, _, _, _, _, _ -> },
                    onFlushTelemetryNow = {},
                    onClearTelemetryQueue = {},
                )
                UpdateAvailableDialog(
                    state = state,
                    info = updateInfo,
                    onDownloadOrInstall = {},
                    onCancelUpdate = {},
                    onDismiss = {},
                )
                LockdownStopDialog(onConfirmStop = {}, onDismiss = {})
                NotificationsCalendarSheet(
                    state = state,
                    initialTab = NotifSheetTab.CALENDAR,
                    onSyncNetworkDate = {},
                    onTriggerToastDemo = {},
                    onUnlockFireworks = {},
                    onOpenAutoTuneCenter = {},
                    onOpenDpiLab = {},
                    onOpenUpdates = {},
                    onDismiss = {},
                )
            }
        }
    }

    @Test
    fun connectionWizardHubAndCfWorkerRender() {
        val state = richState()
        renderAndDraw(dark = true) {
            ConnectionWizardSheet(
                state = state,
                initialView = WizardView.CF_WORKER,
                onSaveWssRelay = { _, _, _, _, _, _, _, _, _ -> },
                onSaveTelegramRelayUrl = {},
                onSaveTelemetryEndpointUrl = {},
                onSaveNode = { _, _ -> },
                onImportNodeText = { true },
                onOpenFileImport = {},
                onOpenFullEditor = {},
                onRegisterWarp = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun connectionWizardProxyAndWarpRender() {
        val state = richState()
        renderAndDraw(dark = false) {
            ConnectionWizardSheet(
                state = state,
                initialView = WizardView.PROXY,
                onSaveWssRelay = { _, _, _, _, _, _, _, _, _ -> },
                onSaveTelegramRelayUrl = {},
                onSaveTelemetryEndpointUrl = {},
                onSaveNode = { _, _ -> },
                onImportNodeText = { true },
                onOpenFileImport = {},
                onOpenFullEditor = {},
                onRegisterWarp = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun connectionWizardImportVpnAndSubscriptionsRender() {
        val state = richState()
        renderAndDraw(dark = true) {
            ConnectionWizardSheet(
                state = state,
                initialView = WizardView.SMART_IMPORT,
                onSaveWssRelay = { _, _, _, _, _, _, _, _, _ -> },
                onSaveTelegramRelayUrl = {},
                onSaveTelemetryEndpointUrl = {},
                onSaveNode = { _, _ -> },
                onImportNodeText = { true },
                onOpenFileImport = {},
                onOpenFullEditor = {},
                onRegisterWarp = {},
                onDismiss = {},
            )
        }
    }

    @Test
    fun connectionWizardWarpAndVpnRender() {
        val state = richState()
        renderAndDraw(dark = true) {
            ConnectionWizardSheet(
                state = state,
                initialView = WizardView.WARP,
                onSaveWssRelay = { _, _, _, _, _, _, _, _, _ -> },
                onSaveTelegramRelayUrl = {},
                onSaveTelemetryEndpointUrl = {},
                onSaveNode = { _, _ -> },
                onImportNodeText = { true },
                onOpenFileImport = {},
                onOpenFullEditor = {},
                onRegisterWarp = {},
                onDismiss = {},
            )
        }
    }
}
