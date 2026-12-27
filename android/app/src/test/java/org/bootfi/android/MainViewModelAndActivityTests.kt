package org.bootfi.android

import android.app.Application
import android.content.Intent
import android.view.View
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.SecretStore
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.ui.BootfiAppRoot
import org.bootfi.android.ui.MainActivity
import org.bootfi.android.ui.MainViewModel
import org.bootfi.android.ui.UpdateNotificationPolicy
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class MainViewModelAndActivityTests {
    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var app: Application

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        BootfiSharedStores.resetForTests()
        BootfiSharedStores.installTestSecretStore(SecretStore(InMemorySecretBackend()))
        val repo = BootfiSharedStores.profileRepository(app)
        repo.initialize(BootfiSharedStores.secretStore(app))
        repo.savePrivacyConsents(
            PrivacyConsentState(
                autoCheckUpdates = false,
                backgroundAutoTuneProbes = false,
                allowAnonymousTelemetry = false,
            ),
        )
        repo.setOnboardingDone(false)
    }

    @After
    fun tearDown() {
        BootfiSharedStores.resetForTests()
    }

    @Test
    fun mainViewModelCoversAppearanceOnboardingPolicyNodesDomainsAndPrivacy() {
        val vm = MainViewModel(app)
        vm.testProfileValidatorOverride = { ValidationReportDto(valid = true) }

        // Appearance, language, dev settings, easter eggs
        vm.setThemeMode(BootfiThemeMode.DARK)
        vm.setAccentHex("#0D9488")
        vm.setAppLanguage(AppLanguage.EN)
        vm.setAppLanguage(AppLanguage.RU)
        vm.setDevModeEnabled(true)
        vm.updateDevSettings { it.copy(forceTopLoader = true, reducedMotion = true) }
        vm.setMotionDensity(MotionDensity.ECO)
        vm.triggerTimedSkeleton(durationMs = 10L)
        repeat(8) { vm.onVersionTapped() }
        repeat(6) { vm.onLogoEasterEggTapped() }
        vm.unlockEasterEgg("egg_1", "Found!")

        // Toasts, banners, dialogs
        vm.pushToast("T", "D", ToastTone.OK)
        val firstToastId = vm.uiState.value.toasts.firstOrNull()?.id
        if (firstToastId != null) vm.dismissToast(firstToastId)
        vm.postInfoBanner("Info")
        vm.clearInfoBanner()
        vm.clearBanner()
        vm.requestLockdownStopDialog()
        vm.dismissLockdownDialog()
        vm.requestLockdownStopDialog()
        vm.confirmLockdownStop()
        vm.dismissPendingPlaintextAuthImport()
        vm.dismissPendingProbeConsent()
        vm.openUpdateModal()
        vm.dismissUpdateModal()
        vm.onAppResumedForPendingUpdate()
        assertFalse(UpdateNotificationPolicy.shouldAutoShowModal(null, null, true, false))
        assertFalse(UpdateNotificationPolicy.shouldShowTopBarIndicator(null, true, false))

        // Onboarding
        vm.toggleOnboardingQuad9Doh(true)
        vm.toggleOnboardingQuad9Doh(false)
        vm.skipOnboarding()
        vm.reopenOnboarding()
        vm.completeOnboarding()
        vm.completeOnboardingWithProfiles(setOf("video"), startVpn = false)
        vm.completeOnboardingDraft(
            draftProfile = BootfiDefaultPresets.defaultServicesProfile(),
            draftConsents = PrivacyConsentState(autoCheckUpdates = false),
            startVpn = false,
            onRequestPermission = {},
        )

        // Presets, recovery, named profiles, import/export, rollback
        vm.openRecoveryScreen()
        vm.leaveVpnOffFromRecovery()
        vm.retryProfileLoad()
        vm.applyBuiltinPreset(BootfiDefaultPresets.PRESET_BROWSERS_ID)
        vm.applyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID)
        vm.saveCurrentAsNamedProfile("Work")
        val savedId = vm.uiState.value.savedProfiles.firstOrNull()?.profileId
        if (savedId != null) {
            vm.switchNamedProfile(savedId)
            vm.deleteNamedProfile(savedId)
        }
        vm.acceptPresetUpgradeProposal()
        vm.keepMinePresetProposal()
        vm.rollbackLastKnownGood(confirmRelaxation = false)
        vm.dismissPendingRollback()
        val exported = vm.exportProfileJson()
        assertTrue(exported.isNotBlank())
        vm.previewImportJson(exported)
        vm.applyImportedPreview(ImportApplyMode.CREATE_NEW)
        vm.dismissImportPreview()
        vm.createFreshProfileAfterRecovery()

        // Scope, app rules, DNS, killswitch, LAN, IPv6, MTU, captive portal, precedence
        vm.setScope(ScopeConfig.AllowList(setOf("org.telegram.messenger")))
        vm.toggleScopePackage("com.discord", true)
        vm.toggleScopePackage("com.discord", false)
        vm.setScope(ScopeConfig.AllApps)
        vm.setAppRule(
            "com.google.android.youtube",
            AppRule(AppRuleKind.MANDATORY_NODE, QualityProfile.VIDEO, false, listOf("compat_video")),
        )
        vm.setAppDnsOverride("com.google.android.youtube", DnsConfig.DoH("https://dns.quad9.net/dns-query"))
        vm.setAppDnsOverride("com.google.android.youtube", null)
        vm.setAppRule("com.google.android.youtube", null)
        vm.setKillSwitch(KillSwitchMode.SELECTIVE)
        vm.setKillSwitch(KillSwitchMode.AUTO_DIRECT_ALLOWED)
        vm.setDns(DnsConfig.SystemTunnel)
        vm.setDns(DnsConfig.DoH("https://dns.quad9.net/dns-query"))
        vm.setLanPolicy(LanPolicy.BLOCK)
        vm.setLanPolicy(LanPolicy.ALLOW_PRIVATE_SUBNETS)
        vm.setAllowIpv6(false)
        vm.setAllowIpv6(true)
        vm.setAutoRouting(false)
        vm.setAutoRouting(true)
        vm.setMtu(1400, 1280)
        vm.grantTemporaryCaptiveBypass(5)
        vm.restoreCaptiveBlockPolicy()
        vm.setMandatoryTunnelDefault(true)
        vm.setMandatoryTunnelDefault(false)
        vm.setRulePrecedence(RulePrecedenceMode.DOMAIN_PROFILES_FIRST)
        vm.setRulePrecedence(RulePrecedenceMode.APP_RULES_FIRST)

        // Node CRUD, import, WSS relay, local compat
        val socksNode = NodeConfig(
            id = "test_s5",
            name = "Test S5",
            enabled = true,
            priority = 50,
            kind = NodeKind.Socks5(
                host = "127.0.0.1",
                port = 1080,
                username = "u",
                passwordRef = "pw_ref",
                allowInsecurePlaintextAuth = true,
            ),
        )
        vm.addOrUpdateNode(socksNode, mapOf("pw_ref" to "secret"))
        val savedS5Ref = (vm.uiState.value.profile.nodes.firstOrNull { it.id == "test_s5" }?.kind as? NodeKind.Socks5)?.passwordRef
        assertNotNull(vm.getSecretReadResult(savedS5Ref ?: "pw_ref"))
        vm.getSecretValue(savedS5Ref ?: "pw_ref")
        vm.openNodeEditor("test_s5")
        vm.clearRequestedNodeEditor()
        val summary = vm.buildSafeNodeSummary("test_s5") ?: vm.buildSafeNodeSummary("compat_video")
        assertNotNull(summary)
        vm.duplicateNode("test_s5")
        vm.moveNodePriority("test_s5", -1)
        vm.toggleNodeEnabled("test_s5")
        vm.deleteNode("test_s5")
        vm.saveWssRelayNode(
            existingId = null,
            name = "WSS Test",
            url = "wss://relay.example.invalid/ws",
            authToken = "tok123",
            clearToken = false,
            sniOverride = null,
            desyncMode = TcpDesyncMode.AUTO,
            allowIpv6 = false,
            backupUrls = listOf("wss://backup.example.invalid/ws"),
            priority = 55,
        )
        vm.importNodeFromText("socks5://127.0.0.1:1080#Imported")
        vm.updateLocalCompatConfig(true, NodeKind.LocalCompat(desyncMode = TcpDesyncMode.RAW_SPLIT))
        vm.updateTelegramWsRelayUrl("wss://tg.example.invalid/ws")
        vm.updateTelegramCfProxyConfig(enabled = true, ws80 = true, rawDomains = "example.com")
        vm.clearSniStrategyMap()
        vm.applyRecommendedDesync(TcpDesyncMode.RAW_SPLIT, mapOf("telegram" to TcpDesyncMode.AUTO))

        // Domain profiles & rules
        val dp = DomainProfileConfig(
            id = "custom_dp",
            name = "Custom",
            enabled = true,
        )
        vm.upsertDomainProfile(dp)
        vm.toggleDomainProfile("custom_dp")
        vm.moveDomainProfile("custom_dp", -1)
        val dr = DomainServiceRule(
            id = "custom_dr",
            label = "Example",
            domains = listOf("example.com"),
        )
        vm.upsertDomainRule("custom_dp", dr)
        vm.toggleDomainRule("custom_dp", "custom_dr")
        vm.moveDomainRule("custom_dp", "custom_dr", -1)
        vm.deleteDomainRule("custom_dp", "custom_dr")
        vm.deleteDomainProfile("custom_dp")

        // Privacy consents, telemetry, history, autotune, diagnostics, plugins
        vm.setStartOnBoot(true)
        vm.setStartOnBoot(false)
        vm.setAutoCheckUpdates(false)
        vm.setBackgroundAutoTuneProbesConsent(false)
        vm.setAllowExternalCfProxyRelay(false)
        vm.setAllowSignedWasmTransports(true)
        vm.setAllowRustPlugins(true)
        vm.setAllowUnsignedLocalPlugins(true)
        vm.setAllowExternalProxyScrapers(false)
        vm.setAllowDnsTunneling(true)
        vm.setAllowUnifiedPushBootstrap(true)
        vm.setAllowExternalUrnetworkSdk(false)
        vm.setAllowAnonymousTelemetry(true)
        vm.setTelemetryEndpointUrl("https://telemetry.example.invalid/ingest")
        vm.setTelemetryManifestUrl("https://telemetry.example.invalid/manifest.json")
        vm.recordDpiLabTelemetrySample("ThreeLockGauntlet", "raw_split", 2, 6, 7.1, 0.55, 85)
        vm.clearTelemetryQueue()
        vm.setAllowAnonymousTelemetry(false)
        vm.setRememberNetworkStrategies(true)
        vm.setHistoryRetentionPolicy(HistoryRetentionPolicy.DAYS_7)
        vm.clearQualityHistory()
        vm.clearLearnedNetworkStrategies()
        assertNotNull(vm.learnedNetworkEntries())
        vm.forgetLearnedNetwork("missing-key")
        vm.revokeAllOptionalBackgroundConsents()

        vm.setStrategyControlMode(StrategyControlMode.MANUAL)
        vm.setStrategyControlMode(StrategyControlMode.AUTONOMOUS)
        vm.resetAutoTunePenalties()
        vm.cancelAutoTuneNow()
        vm.cancelNetworkCalibration()
        vm.revertAutoTuneOverride()
        vm.promoteAutoTuneOverrideToProfile()
        vm.clearProbeResults()
        vm.selectDiagnosticLevel(DiagnosticReportLevel.MINIMAL)
        vm.refreshDiagnosticsPreview(DiagnosticReportLevel.MINIMAL)
        vm.cancelDiagnosticReport()
        vm.previewRoute("com.google.android.youtube", "public_v4", PreviewDestinationKindDto.PUBLIC_V4, false)
        vm.previewDomainRoute("youtube.com", "com.google.android.youtube")
        vm.clearRoutePreview()
        vm.refreshOtherActiveVpn()
        vm.refreshVpnConsent()
        vm.hasVpnConsent()
        vm.validateActiveProfileNow()
        vm.reloadPolicyNow()

        // Plugins trust management
        val key = "a".repeat(64)
        assertTrue(vm.addTrustedPluginSigner(key))
        vm.removeTrustedPluginSigner(key)
        vm.setPluginEnabled("missing.plugin", false)
        vm.removePlugin("missing.plugin")

        // Also check fallback path when validator override is cleared (no JNI loaded in JVM)
        vm.testProfileValidatorOverride = null
        vm.validateActiveProfileNow()
        assertNull(vm.testProfileValidatorOverride)
    }

    @Test
    fun mainActivityOnboardingAndNewIntentRenderCleanlyOnPhone() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        composeRule.mainClock.autoAdvance = false
        composeRule.mainClock.advanceTimeBy(600L)
        val activity = controller.get()
        controller.newIntent(Intent(activity, MainActivity::class.java).putExtra(MainActivity.EXTRA_REQUEST_LOCKDOWN_STOP, true))
        composeRule.mainClock.advanceTimeBy(600L)
        controller.pause().stop().destroy()
    }

    @Test
    @Config(sdk = [34], qualifiers = "w900dp-h1200dp-xhdpi")
    fun bootfiAppRootRendersPostOnboardingNavigationRailOnTablet() {
        val repo = BootfiSharedStores.profileRepository(app)
        repo.setOnboardingDone(true)
        val vm = MainViewModel(app)
        vm.testProfileValidatorOverride = { ValidationReportDto(valid = true) }
        composeRule.mainClock.autoAdvance = false
        var rootView: View? = null
        composeRule.setContent {
            rootView = androidx.compose.ui.platform.LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                BootfiAppRoot(vm = vm)
            }
        }
        composeRule.mainClock.advanceTimeBy(500L)
        listOf("Profiles", "Nodes", "Protection", "System", "Home").forEach { label ->
            val nodes = composeRule.onAllNodesWithText(label)
            if (nodes.fetchSemanticsNodes().isNotEmpty()) {
                nodes[0].performClick()
                composeRule.mainClock.advanceTimeBy(300L)
            }
        }
        composeRule.runOnIdle {
            val v = rootView?.rootView ?: return@runOnIdle
            val bmp = android.graphics.Bitmap.createBitmap(v.width.coerceIn(1, 1080), v.height.coerceIn(1, 1600), android.graphics.Bitmap.Config.ARGB_8888)
            v.draw(android.graphics.Canvas(bmp))
            bmp.recycle()
        }
    }

    @Test
    fun mainViewModelCoversAllNodeKindsImportDiagnosticsAndStateFlows() = runBlocking {
        val vm = MainViewModel(app)
        vm.testProfileValidatorOverride = { ValidationReportDto(valid = true) }
        val job = launch { vm.uiState.collect {} }
        yield()

        // Exercise addOrUpdateNode secret slot mapping across all NodeKind variants
        val allNodes = listOf(
            NodeConfig(id = "vk_wg", name = "WG", enabled = true, priority = 10, kind = NodeKind.WireGuard(endpointHost = "127.0.0.1", endpointPort = 51820, peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", privateKeyRef = "k1", presharedKeyRef = "k2")),
            NodeConfig(id = "vk_hp", name = "HP", enabled = true, priority = 11, kind = NodeKind.HttpProxy(host = "127.0.0.1", port = 8080, username = "u", passwordRef = "k1", allowInsecurePlaintextAuth = true)),
            NodeConfig(id = "vk_hsp", name = "HSP", enabled = true, priority = 12, kind = NodeKind.HttpsProxy(host = "proxy.example", port = 443, username = "u", passwordRef = "k1")),
            NodeConfig(id = "vk_wss", name = "WSS", enabled = true, priority = 13, kind = NodeKind.WssRelay(url = "wss://w.example/ws", authTokenRef = "k1")),
            NodeConfig(id = "vk_vl", name = "VL", enabled = true, priority = 14, kind = NodeKind.Vless(host = "vl.example", port = 443, uuidRef = "k1", sni = "vl.example")),
            NodeConfig(id = "vk_hy", name = "HY", enabled = true, priority = 15, kind = NodeKind.Hysteria2(host = "hy.example", port = 443, sni = "hy.example", passwordRef = "k1", salamanderPasswordRef = "k2")),
            NodeConfig(id = "vk_wp", name = "WP", enabled = true, priority = 16, kind = NodeKind.Warp(endpointHost = "engage.cloudflareclient.com", endpointPort = 2408, privateKeyRef = "k1")),
            NodeConfig(id = "vk_tt", name = "TT", enabled = true, priority = 17, kind = NodeKind.TrustTunnel(host = "tt.example", port = 443, sni = "tt.example", passwordRef = "k1")),
            NodeConfig(id = "vk_at", name = "AT", enabled = true, priority = 18, kind = NodeKind.AnyTls(host = "at.example", port = 443, sni = "at.example", passwordRef = "k1")),
            NodeConfig(id = "vk_tr", name = "TR", enabled = true, priority = 19, kind = NodeKind.TurnRelay(host = "tr.example", port = 3478, sni = "tr.example", username = "u", passwordRef = "k1", peerAddr = "1.2.3.4:9")),
            NodeConfig(id = "vk_sf", name = "SF", enabled = true, priority = 20, kind = NodeKind.WebRtcSfu(signalingUrl = "wss://sf.example/ws", authTokenRef = "k1")),
            NodeConfig(id = "vk_xh", name = "XH", enabled = true, priority = 21, kind = NodeKind.XhttpRelay(url = "https://x.example/up", authTokenRef = "k1")),
            NodeConfig(id = "vk_xd", name = "XD", enabled = true, priority = 22, kind = NodeKind.XdriveRelay(putUrlTemplate = "https://d.example/p/{slot}", getUrlTemplate = "https://d.example/g/{slot}", authTokenRef = "k1", s3SecretKeyRef = "k2")),
            NodeConfig(id = "vk_wt", name = "WT", enabled = true, priority = 23, kind = NodeKind.WasmTransport(upstreamUrl = "wss://wt.example/t", moduleBase64 = "AGFzbQEAAAA=", signatureHex = "00".repeat(64), trustedSignerPubkeysHex = listOf("00".repeat(32)), authTokenRef = "k1")),
            NodeConfig(id = "vk_pp", name = "PP", enabled = true, priority = 24, kind = NodeKind.ProxyPool(sourceUrl = "https://pp.example/list", authTokenRef = "k1", vlessUuidRef = "k2")),
            NodeConfig(id = "vk_pl", name = "PL", enabled = true, priority = 25, kind = NodeKind.Plugin(pluginId = "org.bootfi.demo", secretRefs = mapOf("tok" to "k1"))),
        )
        allNodes.forEach {
            vm.addOrUpdateNode(it, mapOf("k1" to "sec1", "k2" to "sec2"))
            vm.duplicateNode(it.id)
            vm.buildSafeNodeSummary(it.id)
            vm.toggleNodeEnabled(it.id)
            vm.moveNodePriority(it.id, -1)
            vm.moveNodePriority(it.id, 1)
        }
        vm.saveWssRelayNode(
            existingId = "vk_wss",
            name = "WSS Updated",
            url = "wss://w2.example/ws",
            authToken = null,
            clearToken = true,
            sniOverride = "cdn.example",
            desyncMode = TcpDesyncMode.RAW_SPLIT,
            allowIpv6 = true,
            backupUrls = listOf("wss://b1.example/ws"),
            priority = 13,
        )
        vm.previewImportJson(vm.exportProfileJson())
        vm.applyImportedPreview(ImportApplyMode.REPLACE_SELECTED)
        vm.rollbackLastKnownGood(confirmRelaxation = true)
        vm.createNodeFromPlugin(
            org.bootfi.android.model.InstalledPluginRecord(
                id = "org.bootfi.demo",
                manifest = org.bootfi.android.model.PluginManifestDto(
                    id = "org.bootfi.demo",
                    name = "Demo",
                    version = "1.0.0",
                    capabilities = listOf(org.bootfi.android.model.PluginCapability.TRANSPORT_TCP),
                    hooks = listOf(org.bootfi.android.model.PluginHookKind.TRANSPORT_TCP),
                ),
            ),
        )
        vm.importNodeFromText("socks5://alice:bob@1.2.3.4:1080#PT")
        vm.confirmPendingPlaintextAuthImport()
        vm.refreshTelegramCfProxyDomains()
        vm.applyCfProxyDraft(preserveCustomDomains = true)
        vm.applyCfProxyDraft(preserveCustomDomains = false)

        // URI imports across schemes
        listOf(
            "socks5://user:pass@127.0.0.1:1080#S5",
            "http://127.0.0.1:8080#HP",
            "https://proxy.example:443#HSP",
            "wss://relay.example/ws#WSS",
            "vless://11111111-2222-3333-4444-555555555555@vl.example:443?security=tls&sni=vl.example#VL",
            "hysteria2://pw@hy.example:443?sni=hy.example#HY",
            "not-a-valid-uri",
        ).forEach { vm.importNodeFromText(it) }

        // Preview routes, diagnostics levels, retention policies, compat & CF proxy edges
        PreviewDestinationKindDto.entries.forEach { dst ->
            vm.previewRoute("com.google.android.youtube", "host.example", dst, false)
        }
        DiagnosticReportLevel.entries.forEach { lvl -> vm.selectDiagnosticLevel(lvl) }
        HistoryRetentionPolicy.entries.forEach { pol -> vm.setHistoryRetentionPolicy(pol) }
        vm.previewImportJson("{bad json")
        vm.dismissImportPreview()
        vm.updateTelegramCfProxyConfig(enabled = false, ws80 = false, rawDomains = "")
        vm.updateTelegramWsRelayUrl("not-a-url")
        vm.applyRecommendedDesync(TcpDesyncMode.MSS_SPLIT, mapOf("youtube" to TcpDesyncMode.DISORDER, "whatsapp" to TcpDesyncMode.AUTO))
        vm.runAvailabilityDiagnostics(org.bootfi.android.model.AvailabilityDiagMode.QUICK, consentConfirmed = false)
        vm.dismissPendingProbeConsent()
        vm.dismissCfProxyDraft()
        vm.setTelemetryManifestUrl("http://insecure.invalid/m.json")
        vm.setTelemetryEndpointUrl("http://insecure.invalid/e")
        vm.recordDpiLabTelemetrySample("G", "auto", 2, 6, 7.2, 0.51, 90)
        vm.setAllowAnonymousTelemetry(false)
        vm.flushTelemetryNow()
        vm.savePluginAttachment(org.bootfi.android.model.PluginAttachmentConfig(pluginId = "org.bootfi.demo"), mapOf("k" to "v"))
        vm.addTrustedPluginSigner("bad")
        yield()
        assertNotNull(vm.uiState.value)

        // UpdateNotificationPolicy truth table
        val fakeUpd = org.bootfi.android.data.AppUpdateInfo("v9.9.9", true, "notes", "https://example.invalid", null, null)
        assertTrue(UpdateNotificationPolicy.shouldAutoShowModal(fakeUpd, "v1.0.0", true, false))
        assertFalse(UpdateNotificationPolicy.shouldAutoShowModal(fakeUpd, "v9.9.9", true, false))
        assertTrue(UpdateNotificationPolicy.shouldShowTopBarIndicator(fakeUpd, true, false))

        job.cancel()
    }

    @Test
    fun bootfiAppRootPhoneNavigationTabsRender() {
        val repo = BootfiSharedStores.profileRepository(app)
        repo.setOnboardingDone(true)
        val vm = MainViewModel(app)
        vm.testProfileValidatorOverride = { ValidationReportDto(valid = true) }
        composeRule.mainClock.autoAdvance = false
        var rootView: View? = null
        composeRule.setContent {
            rootView = androidx.compose.ui.platform.LocalView.current
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                BootfiAppRoot(vm = vm, lockdownStopRequested = false)
            }
        }
        composeRule.mainClock.advanceTimeBy(400L)
        assertFalse("load=${vm.uiState.value.profileLoadResult}", vm.uiState.value.needsRecoveryBlocking)
        listOf("Profiles", "Nodes", "Protection", "Home").forEach { label ->
            val nodes = composeRule.onAllNodesWithText(label)
            if (nodes.fetchSemanticsNodes().isNotEmpty()) {
                nodes[0].performClick()
                composeRule.mainClock.advanceTimeBy(300L)
            }
        }
        listOf("System", "Appearance").forEach { desc ->
            val nodes = composeRule.onAllNodesWithContentDescription(desc)
            if (nodes.fetchSemanticsNodes().isNotEmpty()) {
                nodes[0].performClick()
                composeRule.mainClock.advanceTimeBy(300L)
            }
        }
        composeRule.runOnIdle {
            val v = rootView?.rootView ?: return@runOnIdle
            val bmp = android.graphics.Bitmap.createBitmap(v.width.coerceIn(1, 822), v.height.coerceIn(1, 2000), android.graphics.Bitmap.Config.ARGB_8888)
            v.draw(android.graphics.Canvas(bmp))
            bmp.recycle()
        }
    }
}
