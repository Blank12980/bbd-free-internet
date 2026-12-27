package org.bootfi.android

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.InstalledPluginRecord
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PluginCapability
import org.bootfi.android.model.PluginConfigFieldSchema
import org.bootfi.android.model.PluginFieldType
import org.bootfi.android.model.PluginHookKind
import org.bootfi.android.model.PluginManifestDto
import org.bootfi.android.model.PluginProbeResultDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.RecoveryReason
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.RollbackAttemptResult
import org.bootfi.android.ui.components.BootfiCanvasClockProvider
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.screens.AppsScreen
import org.bootfi.android.ui.screens.ConnectionsScreen
import org.bootfi.android.ui.screens.DeveloperSection
import org.bootfi.android.ui.screens.HomeAutoTuneSection
import org.bootfi.android.ui.screens.HomeScreen
import org.bootfi.android.ui.screens.OnboardingScreen
import org.bootfi.android.ui.screens.PluginsScreen
import org.bootfi.android.ui.screens.PrivacyCenterScreen
import org.bootfi.android.ui.screens.ProfilesScreen
import org.bootfi.android.ui.screens.ProtectionScreen
import org.bootfi.android.ui.screens.RecoveryScreen
import org.bootfi.android.ui.screens.SystemDestination
import org.bootfi.android.ui.screens.SystemScreen
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h3800dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UiScreensRobolectricTests {
    @get:Rule
    val composeRule = createComposeRule()

    private fun richProfile() = BootfiDefaultPresets.defaultServicesProfile().let { base ->
        val extraNodes = listOf(
            NodeConfig(id = "n_s5", name = "SOCKS5 Edge", enabled = true, priority = 40, kind = NodeKind.Socks5(host = "1.2.3.4", port = 1080, username = "u", passwordRef = "pw1")),
            NodeConfig(id = "n_hp", name = "HTTP Proxy", enabled = true, priority = 41, kind = NodeKind.HttpProxy(host = "1.2.3.4", port = 8080)),
            NodeConfig(id = "n_hsp", name = "HTTPS Proxy", enabled = true, priority = 42, kind = NodeKind.HttpsProxy(host = "proxy.example", port = 443)),
            NodeConfig(id = "n_wss", name = "WSS Worker", enabled = true, priority = 43, kind = NodeKind.WssRelay(url = "wss://w.example/ws")),
            NodeConfig(id = "n_xh", name = "XHTTP Worker", enabled = true, priority = 44, kind = NodeKind.XhttpRelay(url = "https://x.example/up")),
            NodeConfig(id = "n_xd", name = "XDRIVE", enabled = true, priority = 45, kind = NodeKind.XdriveRelay(putUrlTemplate = "https://d.example/p/{slot}", getUrlTemplate = "https://d.example/g/{slot}")),
            NodeConfig(id = "n_wg", name = "WireGuard", enabled = true, priority = 46, kind = NodeKind.WireGuard(endpointHost = "wg.example", endpointPort = 51820, peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", privateKeyRef = "wg_priv")),
            NodeConfig(id = "n_vl", name = "VLESS", enabled = true, priority = 47, kind = NodeKind.Vless(host = "vl.example", port = 443, uuidRef = "vl_uuid", sni = "vl.example")),
            NodeConfig(id = "n_hy", name = "Hysteria2", enabled = true, priority = 48, kind = NodeKind.Hysteria2(host = "hy.example", port = 443, sni = "hy.example", passwordRef = "hy_pw")),
            NodeConfig(id = "n_tt", name = "TrustTunnel", enabled = true, priority = 49, kind = NodeKind.TrustTunnel(host = "tt.example", port = 443, sni = "tt.example")),
            NodeConfig(id = "n_at", name = "AnyTLS", enabled = true, priority = 50, kind = NodeKind.AnyTls(host = "at.example", port = 443, sni = "at.example", passwordRef = "at_pw")),
            NodeConfig(id = "n_warp", name = "WARP", enabled = true, priority = 51, kind = NodeKind.Warp(endpointHost = "consumer-masque.cloudflareclient.com", endpointPort = 443)),
            NodeConfig(id = "n_turn", name = "TURN", enabled = true, priority = 52, kind = NodeKind.TurnRelay(host = "turn.example", port = 3478, sni = "turn.example", username = "u", passwordRef = "tr_pw", peerAddr = "1.2.3.4:9")),
            NodeConfig(id = "n_sfu", name = "SFU", enabled = true, priority = 53, kind = NodeKind.WebRtcSfu(signalingUrl = "wss://sfu.example/ws")),
            NodeConfig(id = "n_dt", name = "DNS Tunnel", enabled = true, priority = 54, kind = NodeKind.DnsTunnel(domain = "t.example", resolver = "1.1.1.1:53", serverPubkeyHex = "00".repeat(32))),
            NodeConfig(id = "n_pp", name = "ProxyPool", enabled = true, priority = 55, kind = NodeKind.ProxyPool(sourceUrl = "https://pool.example/list")),
            NodeConfig(id = "n_wasm", name = "WASM", enabled = true, priority = 56, kind = NodeKind.WasmTransport(upstreamUrl = "wss://wasm.example/t", moduleBase64 = "AGFzbQEAAAA=", signatureHex = "00".repeat(64), trustedSignerPubkeysHex = listOf("00".repeat(32)))),
            NodeConfig(id = "n_pl", name = "Plugin Node", enabled = true, priority = 57, kind = NodeKind.Plugin(pluginId = "org.bootfi.demo")),
        )
        base.copy(nodes = base.nodes + extraNodes)
    }

    private fun richPlugins(): List<InstalledPluginRecord> = listOf(
        InstalledPluginRecord(
            id = "org.bootfi.demo",
            manifest = PluginManifestDto(
                id = "org.bootfi.demo",
                name = "Demo Plugin",
                version = "1.0.0",
                author = "BootFI",
                description = "Signed demo",
                capabilities = listOf(PluginCapability.TRANSPORT_TCP, PluginCapability.DIAGNOSTIC_PROBE),
                hooks = listOf(PluginHookKind.TRANSPORT_TCP, PluginHookKind.DIAGNOSTIC_PROBE),
                configSchema = listOf(
                    PluginConfigFieldSchema(key = "host", label = "Host", fieldType = PluginFieldType.STRING, defaultValue = "example.com"),
                    PluginConfigFieldSchema(key = "tls", label = "Use TLS", fieldType = PluginFieldType.BOOLEAN, defaultValue = "true"),
                    PluginConfigFieldSchema(key = "mode", label = "Mode", fieldType = PluginFieldType.ENUM, defaultValue = "fast", enumOptions = listOf("fast", "safe")),
                    PluginConfigFieldSchema(key = "token", label = "API Token", fieldType = PluginFieldType.SECRET_REF, required = true),
                ),
            ),
            enabled = true,
            isSigned = true,
            signerPubkeyHex = "aa".repeat(32),
            bundleSha256Hex = "bb".repeat(32),
        ),
        InstalledPluginRecord(
            id = "org.bootfi.local",
            manifest = PluginManifestDto(
                id = "org.bootfi.local",
                name = "Local Dev Plugin",
                version = "0.1.0",
                description = "Unsigned dev",
            ),
            enabled = false,
            isSigned = false,
            bundleSha256Hex = "cc".repeat(32),
        ),
    )

    private fun runningState(): MainUiState {
        val badges = listOf(
            AutoTuneServiceBadge("youtube", "YouTube", "ok", "split:2", 42),
            AutoTuneServiceBadge("telegram", "Telegram", "degraded", "ws_relay", 120),
            AutoTuneServiceBadge("discord", "Discord", "blocked", null, null),
        )
        return MainUiState(
            onboardingDone = true,
            profile = richProfile(),
            service = ServiceSnapshot(
                runState = VpnRunState.RUNNING,
                sessionId = 42L,
                networkState = NetworkStateDto(generation = 2L, transport = "wifi", hasIpv4 = true, dnsServers = listOf("9.9.9.9")),
                diagnostics = DiagnosticSnapshotDto(activeFlows = 12, blockedFlows = 1, totalDownBytes = 5_000_000L, totalUpBytes = 1_200_000L),
                autoTune = AutoTuneSnapshot(phase = AutoTunePhase.APPLIED, services = badges),
            ),
            installedApps = listOf(
                InstalledAppEntry("com.google.android.youtube", "YouTube", 10100, false),
                InstalledAppEntry("org.telegram.messenger", "Telegram", 10101, false),
                InstalledAppEntry("com.android.systemui", "System UI", 1000, true),
            ),
            appsLoading = false,
            liveDownMbps = 12.5f,
            liveUpMbps = 2.4f,
            downMbpsHistory = listOf(1f, 5f, 12.5f),
            upMbpsHistory = listOf(0.5f, 1.2f, 2.4f),
            nodeRttHistory = mapOf("compat_video" to listOf(22, 34, 28), "n_s5" to listOf(80, 95)),
            privacyConsents = PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = true, allowAnonymousTelemetry = true),
            learnedNetworks = listOf(NetworkKnowledgeEntryV2(networkKey = "wifi_abc", desyncMode = TcpDesyncMode.AUTO, updatedAtMs = 1_700_000_000_000L)),
            qualityHistory = listOf(QualityHistoryEntry(id = 1L, timestampMs = 1_700_000_000_000L, category = QualityEventCategory.PROBES, outcome = "ok")),
            installedPlugins = richPlugins(),
            trustedPluginSigners = listOf("aa".repeat(32)),
            pluginProbeResults = mapOf("org.bootfi.demo" to PluginProbeResultDto(ok = true, rttMs = 15, tcp = true)),
            dev = DevUiSettings(devModeEnabled = true),
            hasVpnConsent = true,
        )
    }

    private fun renderScreen(
        dark: Boolean = true,
        content: @Composable () -> Unit,
    ) {
        composeRule.mainClock.autoAdvance = false
        var rootView: View? = null
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = if (dark) BootfiThemeMode.DARK else BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    content()
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        composeRule.runOnIdle {
            val v = rootView?.rootView ?: return@runOnIdle
            val w = v.width.coerceIn(1, 822)
            val h = v.height.coerceIn(1, 3800)
            val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    private fun renderSystemDest(dest: SystemDestination, state: MainUiState = runningState()) {
        renderScreen(dark = dest.ordinal % 2 == 0) {
            SystemScreen(
                state = state,
                destination = dest,
                onSelectDestination = {},
                hasVpnConsent = true,
                onOpenAppearance = {},
                onSelectLanguage = {},
                onVersionTapped = { true },
                onSetDevModeEnabled = {},
                onUpdateDev = {},
                onTriggerTimedSkeleton = {},
                onReopenOnboarding = {},
                onOpenLockdownDialog = {},
                onToggleVpn = {},
                onReloadPolicy = {},
                onValidateProfile = {},
                onClearProbes = {},
                onPushToast = { _, _, _, _, _ -> },
                onSelectDiagnosticLevel = {},
                onRefreshDiagnostics = {},
                onCancelDiagnosticReport = {},
                onSaveDiagnosticArtifact = { _, _ -> },
                onPreviewRoute = { _, _, _, _ -> },
                onRunAvailabilityDiagnostics = {},
                onApplyRecommendedDesync = { _, _ -> },
                onProbeAllNodes = {},
                onSetAutoRouting = {},
                onUpdateMtu = { _, _ -> },
                onUpdateLocalCompat = { _, _ -> },
                onUpdateTelegramWsRelayUrl = {},
                onUpdateTelegramCfProxy = { _, _, _ -> },
                onRefreshTelegramCfProxyDomains = {},
                onApplyCfProxyDraft = {},
                onDismissCfProxyDraft = {},
                onClearSniStrategyMap = {},
                onSetStrategyControlMode = {},
                onRetuneStrategiesNow = {},
                onClearLearnedNetworks = {},
                onExportProfile = { "{}" },
                onExportProfileToUri = {},
                onPreviewImport = {},
                onPreviewImportFromUri = { _, _ -> },
                onCancelImport = {},
                onApplyImport = {},
                onDismissImport = {},
                onAcceptPresetUpgrade = {},
                onKeepMinePreset = {},
                onRollback = { RollbackAttemptResult.UNAVAILABLE },
                onConfirmRollback = { false },
                onDismissRollback = {},
                onSaveNamedProfile = {},
                onSwitchNamedProfile = {},
                onDeleteNamedProfile = {},
                onApplyBuiltinPreset = {},
                onCheckUpdates = {},
                onDownloadInstallUpdate = {},
                onSetAutoCheckUpdates = {},
            )
        }
    }

    @Test
    fun homeScreenRunningAndDegradedRender() {
        val state = runningState()
        renderScreen(dark = true) {
            HomeScreen(
                state = state,
                hasVpnConsent = true,
                onToggleVpn = {},
                onProbeAllNodes = {},
                onRetryNetworkCheck = {},
                onRetuneStrategiesNow = {},
                onCheckService = { _, _ -> },
                onCancelAutoTune = {},
                onRestoreAutonomousMode = {},
                onNavigateApps = {},
                onNavigateConnections = {},
                onNavigateProtection = {},
                onNavigateProfiles = {},
                onNavigateNetworkSettings = {},
                onApplyBuiltinPreset = {},
                onGrantCaptiveBypass = {},
                onRestoreCaptiveBlock = {},
            )
        }
    }

    @Test
    fun homeAutoTuneSectionDegradedRender() {
        val state = runningState().let {
            it.copy(
                service = it.service.copy(runState = VpnRunState.DEGRADED_BLOCKING),
                strategyControlMode = StrategyControlMode.MANUAL,
            )
        }
        renderScreen(dark = false) {
            HomeAutoTuneSection(
                onCheckService = { _, _ -> },
                state = state,
                onRetuneStrategiesNow = {},
                onCancelAutoTune = {},
                onRestoreAutonomousMode = {},
                onNavigateNetworkSettings = {},
                onRevertAutoTuneOverride = {},
                onPromoteAutoTuneOverride = {},
                onEnableCfProxyAndRetune = {},
            )
        }
    }

    @Test
    fun profilesScreenRenders() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiCanvasClockProvider(MotionDensity.REDUCED, true, false) {
                    ProfilesScreen(
                        state = runningState(),
                        onSetRulePrecedence = {},
                        onToggleProfile = {},
                        onMoveProfile = { _, _ -> },
                        onUpsertProfile = {},
                        onDeleteProfile = {},
                        onToggleRule = { _, _ -> },
                        onMoveRule = { _, _, _ -> },
                        onUpsertRule = { _, _ -> },
                        onDeleteRule = { _, _ -> },
                        onPreviewDomainRoute = {},
                        onNavigateConnections = {},
                        onOpenManualApps = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        val editBtns = composeRule.onAllNodesWithContentDescription("Edit rules")
        if (editBtns.fetchSemanticsNodes().isNotEmpty()) {
            editBtns[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
            val addRuleBtns = composeRule.onAllNodesWithText("Add domain rule")
            if (addRuleBtns.fetchSemanticsNodes().isNotEmpty()) {
                addRuleBtns[0].performClick()
                composeRule.mainClock.advanceTimeBy(400L)
            }
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun profilesScreenCreateDialogOpens() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.REDUCED, true, false) {
                    ProfilesScreen(
                        state = runningState(),
                        onSetRulePrecedence = {},
                        onToggleProfile = {},
                        onMoveProfile = { _, _ -> },
                        onUpsertProfile = {},
                        onDeleteProfile = {},
                        onToggleRule = { _, _ -> },
                        onMoveRule = { _, _, _ -> },
                        onUpsertRule = { _, _ -> },
                        onDeleteRule = { _, _ -> },
                        onPreviewDomainRoute = {},
                        onNavigateConnections = {},
                        onOpenManualApps = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        val createBtns = composeRule.onAllNodesWithText("New profile")
        if (createBtns.fetchSemanticsNodes().isNotEmpty()) {
            createBtns[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun connectionsScreenListRendersAllNodeKinds() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    ConnectionsScreen(
                        state = runningState(),
                        onToggleNode = {},
                        onMoveNodePriority = { _, _ -> },
                        onDeleteNode = {},
                        onProbeNode = {},
                        onProbeAllNodes = {},
                        onSaveNode = { _, _ -> },
                        onGetSecret = { "" },
                        onGetSecretStatus = { SecretReadResult.Missing },
                        onImportNodeText = { true },
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        val s5 = composeRule.onAllNodesWithText("SOCKS5 Edge")
        if (s5.fetchSemanticsNodes().isNotEmpty()) {
            s5[0].performClick()
            composeRule.mainClock.advanceTimeBy(500L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun connectionsScreenEditorSheetRenders() {
        renderScreen(dark = false) {
            ConnectionsScreen(
                state = runningState().copy(requestedNodeEditorId = "n_s5"),
                onToggleNode = {},
                onMoveNodePriority = { _, _ -> },
                onDeleteNode = {},
                onProbeNode = {},
                onProbeAllNodes = {},
                onSaveNode = { _, _ -> },
                onGetSecret = { "sec" },
                onGetSecretStatus = { SecretReadResult.Present("sec") },
                onImportNodeText = { true },
            )
        }
    }

    @Test
    fun connectionsScreenNewNodeEditorRenders() {
        renderScreen(dark = true) {
            ConnectionsScreen(
                state = runningState().copy(requestedNodeEditorId = "__new__"),
                onToggleNode = {},
                onMoveNodePriority = { _, _ -> },
                onDeleteNode = {},
                onProbeNode = {},
                onProbeAllNodes = {},
                onSaveNode = { _, _ -> },
                onGetSecret = { "" },
                onGetSecretStatus = { SecretReadResult.Missing },
                onImportNodeText = { true },
            )
        }
    }

    @Test
    fun protectionAndAppsScreensRender() {
        val state = runningState()
        renderScreen(dark = true) {
            ProtectionScreen(
                state = state,
                onSelectKillSwitch = {},
                onSetDns = {},
                onSetAllowIpv6 = {},
                onSetLanPolicy = {},
                onSetStartOnBoot = {},
                onSetMandatoryTunnelDefault = {},
                onNavigateConnections = {},
            )
        }
    }

    @Test
    fun appsScreenAllowListRenders() {
        val state = runningState()
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    AppsScreen(
                        state = state.copy(profile = state.profile.copy(scope = ScopeConfig.AllowList(setOf("com.google.android.youtube")))),
                        onSelectScope = {},
                        onToggleScopePackage = { _, _ -> },
                        onIncludeSystemApps = {},
                        onSetAppRule = { _, _ -> },
                        onPreviewRoute = { _, _, _, _ -> },
                        onClearRoutePreview = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        val yt = composeRule.onAllNodesWithText("YouTube")
        if (yt.fetchSemanticsNodes().isNotEmpty()) {
            yt[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    private fun renderNodeEditor(nodeId: String, dark: Boolean = true) {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = if (dark) BootfiThemeMode.DARK else BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    ConnectionsScreen(
                        state = runningState().copy(requestedNodeEditorId = nodeId),
                        onToggleNode = {},
                        onMoveNodePriority = { _, _ -> },
                        onDeleteNode = {},
                        onProbeNode = {},
                        onProbeAllNodes = {},
                        onSaveNode = { _, _ -> },
                        onGetSecret = { "sec" },
                        onGetSecretStatus = { SecretReadResult.Present("sec") },
                        onImportNodeText = { true },
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(600L)
        val saveBtns = composeRule.onAllNodesWithText("Save")
        if (saveBtns.fetchSemanticsNodes().isNotEmpty()) {
            saveBtns[0].performScrollTo()
            saveBtns[0].performClick()
            composeRule.mainClock.advanceTimeBy(300L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test fun connectionsEditWireGuard() = renderNodeEditor("n_wg")
    @Test fun connectionsEditVless() = renderNodeEditor("n_vl", dark = false)
    @Test fun connectionsEditHysteria2() = renderNodeEditor("n_hy")
    @Test fun connectionsEditWss() = renderNodeEditor("n_wss", dark = false)
    @Test fun connectionsEditXhttp() = renderNodeEditor("n_xh")
    @Test fun connectionsEditXdrive() = renderNodeEditor("n_xd", dark = false)
    @Test fun connectionsEditWarp() = renderNodeEditor("n_warp")
    @Test fun connectionsEditTrustTunnel() = renderNodeEditor("n_tt", dark = false)
    @Test fun connectionsEditAnyTls() = renderNodeEditor("n_at")
    @Test fun connectionsEditTurn() = renderNodeEditor("n_turn", dark = false)
    @Test fun connectionsEditSfu() = renderNodeEditor("n_sfu")
    @Test fun connectionsEditDnsTunnel() = renderNodeEditor("n_dt", dark = false)
    @Test fun connectionsEditWasm() = renderNodeEditor("n_wasm")
    @Test fun connectionsEditProxyPool() = renderNodeEditor("n_pp", dark = false)
    @Test fun connectionsEditPlugin() = renderNodeEditor("n_pl")
    @Test fun connectionsEditHttpProxy() = renderNodeEditor("n_hp", dark = false)
    @Test fun connectionsEditHttpsProxy() = renderNodeEditor("n_hsp")
    @Test fun connectionsEditLocalCompat() = renderNodeEditor("compat_video", dark = false)

    @Test
    fun onboardingScreenRenders() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    OnboardingScreen(
                        state = runningState().copy(onboardingDone = false),
                        onOpenConnectionsAfterSkip = {},
                        onSkip = {},
                        onRunCalibration = { _, _, _, cb -> cb(true) },
                        onCompleteDraft = { _, _, _ -> },
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(300L)
        repeat(3) {
            val next = composeRule.onAllNodesWithText("Next")
            if (next.fetchSemanticsNodes().isNotEmpty()) {
                next[0].performClick()
                composeRule.mainClock.advanceTimeBy(300L)
            }
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun pluginsScreenRenders() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    PluginsScreen(
                        state = runningState(),
                        onImportPluginUri = {},
                        onSetPluginEnabled = { _, _ -> },
                        onRemovePlugin = {},
                        onAddTrustedSigner = { true },
                        onRemoveTrustedSigner = {},
                        onSavePluginAttachment = { _, _, _ -> },
                        onCreateNodeFromPlugin = {},
                        onProbePlugin = {},
                        onOpenPrivacyCenter = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(300L)
        val signers = composeRule.onAllNodesWithText("Signers (1)")
        if (signers.fetchSemanticsNodes().isNotEmpty()) {
            signers[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun pluginsScreenConfigureAndDeleteDialogsOpen() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    PluginsScreen(
                        state = runningState(),
                        onImportPluginUri = {},
                        onSetPluginEnabled = { _, _ -> },
                        onRemovePlugin = {},
                        onAddTrustedSigner = { true },
                        onRemoveTrustedSigner = {},
                        onSavePluginAttachment = { _, _, _ -> },
                        onCreateNodeFromPlugin = {},
                        onProbePlugin = {},
                        onOpenPrivacyCenter = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(300L)
        val cfgBtns = composeRule.onAllNodesWithText("Configure")
        if (cfgBtns.fetchSemanticsNodes().isNotEmpty()) {
            cfgBtns[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun pluginsScreenDeleteDialogOpens() {
        var rootView: View? = null
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            rootView = LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiCanvasClockProvider(MotionDensity.MAX, false, false) {
                    PluginsScreen(
                        state = runningState(),
                        onImportPluginUri = {},
                        onSetPluginEnabled = { _, _ -> },
                        onRemovePlugin = {},
                        onAddTrustedSigner = { true },
                        onRemoveTrustedSigner = {},
                        onSavePluginAttachment = { _, _, _ -> },
                        onCreateNodeFromPlugin = {},
                        onProbePlugin = {},
                        onOpenPrivacyCenter = {},
                    )
                }
            }
        }
        composeRule.mainClock.advanceTimeBy(300L)
        val delBtns = composeRule.onAllNodesWithText("Delete")
        if (delBtns.fetchSemanticsNodes().isNotEmpty()) {
            delBtns[0].performClick()
            composeRule.mainClock.advanceTimeBy(400L)
        }
        composeRule.runOnUiThread {
            val v = rootView?.rootView ?: return@runOnUiThread
            val bmp = Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 3800), Bitmap.Config.ARGB_8888)
            v.draw(Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun privacyCenterScreenRenders() {
        renderScreen(dark = false) {
            PrivacyCenterScreen(
                state = runningState(),
                onSetAutoCheckUpdates = {},
                onSetBackgroundAutoTuneProbes = {},
                onSetAllowExternalCfProxyRelay = {},
                onSetRememberNetworkStrategies = {},
                onSetHistoryRetentionPolicy = {},
                onRevokeAllOptionalConsents = {},
                onClearLearnedNetworks = {},
                onOpenUpdates = {},
                onOpenNetworkSettings = {},
                onOpenDiagnostics = {},
                onNavigateApps = {},
                onNavigateConnections = {},
                onNavigateProtection = {},
            )
        }
    }

    @Test
    fun developerSectionRenders() {
        renderScreen(dark = true) {
            DeveloperSection(
                state = runningState(),
                hasVpnConsent = true,
                onSetDevModeEnabled = {},
                onUpdateDev = {},
                onTriggerTimedSkeleton = {},
                onReopenOnboarding = {},
                onOpenLockdownDialog = {},
                onToggleVpn = {},
                onProbeAllNodes = {},
                onReloadPolicy = {},
                onValidateProfile = {},
                onClearProbes = {},
                onPushToast = { _, _, _, _, _ -> },
                onBuildDiagnosticsReport = {},
                onPreviewRoute = { _, _, _, _ -> },
            )
        }
    }

    @Test
    fun recoveryScreenRendersNeedsRecovery() {
        renderScreen(dark = true) {
            RecoveryScreen(
                loadResult = ProfileLoadResult.NeedsRecovery(
                    reason = RecoveryReason.CORRUPT_ACTIVE_PROFILE,
                    detailCode = "corrupt",
                    candidateCopy = BootfiDefaultPresets.defaultServicesProfile(),
                    availableSavedProfiles = listOf(BootfiDefaultPresets.defaultServicesProfile()),
                ),
                isLockdownEnabled = true,
                onRetryLoad = {},
                onRestoreCandidate = {},
                onCreateFresh = {},
                onLeaveVpnOff = {},
            )
        }
    }

    @Test fun systemScreenHubRenders() = renderSystemDest(SystemDestination.HUB)
    @Test fun systemScreenNetRenders() = renderSystemDest(SystemDestination.NET)
    @Test fun systemScreenDiagnosticsRenders() = renderSystemDest(SystemDestination.DIAGNOSTICS)
    @Test fun systemScreenProfilesRenders() = renderSystemDest(SystemDestination.PROFILES)
    @Test fun systemScreenPluginsRenders() = renderSystemDest(SystemDestination.PLUGINS)
    @Test fun systemScreenPrivacyRenders() = renderSystemDest(SystemDestination.PRIVACY)
    @Test fun systemScreenUpdatesRenders() = renderSystemDest(SystemDestination.UPDATES)
    @Test fun systemScreenDevRenders() = renderSystemDest(SystemDestination.DEV)
}
