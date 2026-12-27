package org.bootfi.android

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.InstalledAppsRepository
import org.bootfi.android.data.SecretStore
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.BootfiBootReceiver
import org.bootfi.android.service.BootfiQuickTileService
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.CandidateNetworkInfo
import org.bootfi.android.service.DiagnosticSession
import org.bootfi.android.service.Ipv4LinkDetector
import org.bootfi.android.service.Ipv6LinkDetector
import org.bootfi.android.service.NetworkIdentityClassifier
import org.bootfi.android.service.NetworkMonitor
import org.bootfi.android.service.OtherVpnDetector
import org.bootfi.android.service.OwnedTunFd
import org.bootfi.android.service.PhysicalLinkObservation
import org.bootfi.android.service.PhysicalNetworkSelector
import org.bootfi.android.service.PrivateDnsDetector
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.service.ServiceController
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.UnifiedPushReceiver
import org.bootfi.android.service.VpnNetworkPolicy
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.service.VpnStopReason
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetAddress

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ServiceRobolectricCoverageTests {
    private lateinit var app: Application

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        BootfiSharedStores.resetForTests()
        BootfiSharedStores.installTestSecretStore(SecretStore(InMemorySecretBackend()))
    }

    @After
    fun tearDown() {
        BootfiSharedStores.resetForTests()
    }

    @Test
    fun sharedStoresLocaleHelperAndInstalledAppsWorkUnderRobolectric() = runBlocking {
        val repo = BootfiSharedStores.profileRepository(app)
        assertNotNull(repo)
        assertNotNull(BootfiSharedStores.secretStore(app))
        assertNotNull(BootfiSharedStores.knowledgeStore(app))
        assertNotNull(BootfiSharedStores.qualityHistoryStore(app))
        assertNotNull(BootfiSharedStores.telemetryManifestResolver(app))
        assertNotNull(BootfiSharedStores.telemetryCollector(app))
        assertNotNull(BootfiSharedStores.pluginRepository(app))

        assertEquals(AppLanguage.SYSTEM, AppLanguage.fromCode("unknown"))
        assertEquals(AppLanguage.RU, AppLanguage.fromCode("ru"))
        assertEquals(AppLanguage.EN, AppLanguage.fromCode("en"))
        assertEquals(AppLanguage.SYSTEM, BootfiLocaleHelper.readPersistedLanguage(app))
        assertEquals(app, BootfiLocaleHelper.wrapContext(app, AppLanguage.SYSTEM))
        assertNotNull(BootfiLocaleHelper.wrapContext(app, AppLanguage.RU))
        assertNotNull(BootfiLocaleHelper.wrapContext(app, AppLanguage.EN))
        app.getSharedPreferences("bootfi_profiles", Context.MODE_PRIVATE)
            .edit()
            .putString("ui_language_v1", "en")
            .commit()
        assertEquals(AppLanguage.EN, BootfiLocaleHelper.readPersistedLanguage(app))
        assertNotNull(BootfiLocaleHelper.wrapContextFromPrefs(app))

        val appsRepo = InstalledAppsRepository(app)
        val userApps = appsRepo.loadApps(includeSystem = false)
        val allApps = appsRepo.loadApps(includeSystem = true)
        assertNotNull(userApps)
        assertNotNull(allApps)
    }

    @Test
    fun bootReceiverAndPolicyCoverAllActions() {
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = false, hasVpnConsent = true, elapsedRealtimeMs = 1_000L))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = false, elapsedRealtimeMs = 1_000L))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 10 * 60_000L))
        assertTrue(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 10_000L))
        assertTrue(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_MY_PACKAGE_REPLACED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 999_999L))
        assertFalse(BootAutostartPolicy.shouldAutoStart("other", optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 1_000L))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 1_000L, profileReady = false))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 1_000L, alreadyActive = true))

        val receiver = BootfiBootReceiver()
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))
        receiver.onReceive(app, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
        receiver.onReceive(app, null)
    }

    @Test
    fun unifiedPushReceiverHandlesOptOutEndpointsRegistrationAndBadMessages() {
        val receiver = UnifiedPushReceiver()
        val prefs = app.getSharedPreferences(UnifiedPushReceiver.PREFS_NAME, Context.MODE_PRIVATE)

        // Ignored when disabled or unsupported action
        receiver.onReceive(app, Intent("unknown.action"))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_NEW_ENDPOINT).putExtra(UnifiedPushReceiver.EXTRA_ENDPOINT, "https://push.example/ep"))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))

        prefs.edit().putBoolean(UnifiedPushReceiver.KEY_ENABLED, true).commit()
        val token = UnifiedPushReceiver.ensureRegistrationToken(app)
        assertEquals(64, token.length)
        assertEquals(token, UnifiedPushReceiver.ensureRegistrationToken(app))

        // Spoofed broadcasts without token or with wrong token are rejected across all 4 actions
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_NEW_ENDPOINT).putExtra(UnifiedPushReceiver.EXTRA_ENDPOINT, "https://evil.example/ep"))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_NEW_ENDPOINT).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, "wrong").putExtra(UnifiedPushReceiver.EXTRA_ENDPOINT, "https://evil.example/ep"))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_REGISTRATION_FAILED).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "spoofed"))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_REGISTRATION_STATUS, null))

        // Invalid HTTP endpoint rejected, valid HTTPS endpoint persisted when token matches
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_NEW_ENDPOINT).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_ENDPOINT, "http://insecure.example"))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_NEW_ENDPOINT).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_ENDPOINT, "https://push.example/ep1"))
        assertEquals("https://push.example/ep1", prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))
        assertEquals("registered", prefs.getString(UnifiedPushReceiver.KEY_REGISTRATION_STATUS, null))

        // Unregistered without token must NOT clear existing endpoint
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_UNREGISTERED))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_UNREGISTERED).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, "bad-token"))
        assertEquals("https://push.example/ep1", prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))

        // Registration failed with custom and empty reasons
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_REGISTRATION_FAILED).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "rate_limited"))
        assertEquals("failed:rate_limited", prefs.getString(UnifiedPushReceiver.KEY_REGISTRATION_STATUS, null))
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_REGISTRATION_FAILED).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "   "))
        assertEquals("failed:registration_failed", prefs.getString(UnifiedPushReceiver.KEY_REGISTRATION_STATUS, null))

        // Unregistered with valid token clears endpoint
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_UNREGISTERED).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_ENDPOINT, null))
        assertEquals("unregistered", prefs.getString(UnifiedPushReceiver.KEY_REGISTRATION_STATUS, null))

        // Invalid UTF-8 decoder check
        assertEquals("hello", UnifiedPushReceiver.decodeUtf8Strict("hello".toByteArray(Charsets.UTF_8)))
        assertNull(UnifiedPushReceiver.decodeUtf8Strict(byteArrayOf(0xFF.toByte(), 0xFE.toByte())))

        // MESSAGE with no pinned keys or empty bytes completes cleanly via goAsync (inject PendingResult for direct onReceive)
        val pendingMethod = android.content.BroadcastReceiver::class.java.getDeclaredMethod(
            "setPendingResult",
            android.content.BroadcastReceiver.PendingResult::class.java,
        )
        val prCtor = android.content.BroadcastReceiver.PendingResult::class.java
            .getDeclaredConstructor(
                Int::class.javaPrimitiveType,
                String::class.java,
                android.os.Bundle::class.java,
                Int::class.javaPrimitiveType,
                Boolean::class.javaPrimitiveType,
                Boolean::class.javaPrimitiveType,
                android.os.IBinder::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            ).apply { isAccessible = true }
        fun sendMsg(intent: Intent) {
            val pr = prCtor.newInstance(0, null, null, 0, true, false, null, 0, 0)
            pendingMethod.invoke(receiver, pr)
            receiver.onReceive(app, intent)
            Thread.sleep(50L)
        }
        // Spoofed MESSAGE without token is ignored before goAsync()
        receiver.onReceive(app, Intent(UnifiedPushReceiver.ACTION_MESSAGE).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "{}"))
        sendMsg(Intent(UnifiedPushReceiver.ACTION_MESSAGE).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "{}"))
        sendMsg(Intent(UnifiedPushReceiver.ACTION_MESSAGE).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_BYTES_MESSAGE, ByteArray(0)))
        prefs.edit().putString(UnifiedPushReceiver.KEY_PINNED_PUBKEYS_CSV, "a".repeat(64)).commit()
        sendMsg(Intent(UnifiedPushReceiver.ACTION_MESSAGE).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_MESSAGE, "{not-json"))
        sendMsg(Intent(UnifiedPushReceiver.ACTION_MESSAGE).putExtra(UnifiedPushReceiver.EXTRA_TOKEN, token).putExtra(UnifiedPushReceiver.EXTRA_BYTES_MESSAGE, byteArrayOf(0xFF.toByte(), 0xFE.toByte())))
        assertNull(prefs.getString(UnifiedPushReceiver.KEY_LAST_VERIFIED_PAYLOAD, null))
    }

    @Test
    fun quickTileServiceAndPolicyCoverAllStates() {
        assertEquals(QuickTilePolicy.TileDecision.BUSY_IGNORE, QuickTilePolicy.decide(false, true, false, VpnRunState.STARTING))
        assertEquals(QuickTilePolicy.TileDecision.BUSY_IGNORE, QuickTilePolicy.decide(false, true, false, VpnRunState.RECONFIGURING))
        assertEquals(QuickTilePolicy.TileDecision.BUSY_IGNORE, QuickTilePolicy.decide(false, true, false, VpnRunState.STOPPING))
        assertEquals(QuickTilePolicy.TileDecision.OPEN_APP_LOCKDOWN_WARNING, QuickTilePolicy.decide(true, true, true))
        assertEquals(QuickTilePolicy.TileDecision.STOP_VPN, QuickTilePolicy.decide(true, true, false))
        assertEquals(QuickTilePolicy.TileDecision.OPEN_APP_FOR_RECOVERY, QuickTilePolicy.decide(false, true, false, needsRecovery = true))
        assertEquals(QuickTilePolicy.TileDecision.OPEN_APP_FOR_CONSENT, QuickTilePolicy.decide(false, false, false))
        assertEquals(QuickTilePolicy.TileDecision.START_VPN, QuickTilePolicy.decide(false, true, false))

        val tileController = Robolectric.buildService(BootfiQuickTileService::class.java).create()
        val tileService = tileController.get()
        tileService.onStartListening()
        // Unbound TileService in Robolectric lacks IQSService binder when openApp calls startActivityAndCollapse.
        val clickResult = runCatching { tileService.onClick() }
        clickResult.exceptionOrNull()?.let { err ->
            assertTrue("Expected unbound TileService NPE, got $err", err is NullPointerException && err.message?.contains("IQSService") == true)
        }
        // Robolectric 4.14.1 TileService.onDestroy() casts ShadowTileService to ShadowService; omit destroy() here.
    }

    @Test
    fun serviceControllerDiagnosticSessionAndOwnedTunFdCoverBranches() {
        val controller = ServiceController(app)
        // prepareVpnIntent works under Robolectric without throwing
        controller.prepareVpnIntent()
        controller.startVpn()
        controller.stopVpn()
        // When sessionId is null these are safe no-ops
        controller.reloadPolicy()
        controller.triggerAutoTuneNow(role = "youtube", pack = "video")
        controller.cancelAutoTuneNow()
        controller.syncStrategyControlMode()
        controller.revertAutoTuneOverride()

        val shadowApp = shadowOf(app)
        assertNotNull(shadowApp.nextStartedService)

        // DiagnosticSession cancelled path before native call
        val session = DiagnosticSession()
        val cb = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean = false
            override fun getConnectionOwnerUid(protocol: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Int = -1
            override fun getPackageForUid(uid: Int): String = ""
            override fun onEngineEvent(eventJson: String) = Unit
        }
        val cancelledOut = session.run(
            request = AvailabilityDiagRequestDto(mode = AvailabilityDiagMode.QUICK),
            secrets = "{}",
            callbacks = cb,
            pluginsJson = null,
            current = { false },
        )
        assertTrue(cancelledOut.contains("cancelled"))
        session.cancel()

        // OwnedTunFd lifecycle: single-close + dup replacement + transfer
        val closedOriginals = mutableListOf<String>()
        val closedRawFds = mutableListOf<Int>()
        val owned = OwnedTunFd("pfd", { closedOriginals += it }, { closedRawFds += it })
        assertTrue(owned.hasOpenOriginal())
        owned.attachDupBeforeNative(10)
        owned.attachDupBeforeNative(11)
        assertEquals(listOf(10), closedRawFds)
        owned.closeUnhandedDupOnFailure()
        assertEquals(listOf(10, 11), closedRawFds)
        owned.attachDupBeforeNative(12)
        owned.markDupTransferredToRust()
        assertTrue(owned.wasDupTransferred())
        owned.closeAllOwned()
        assertEquals(listOf("pfd"), closedOriginals)
        assertEquals(listOf(10, 11), closedRawFds)
        assertFalse(owned.hasOpenOriginal())
    }

    @Test
    fun surfaceProjectionNetworkMonitorAndVpnNetworkPolicyCoverAllBranches() {
        val baseSnap = ServiceSnapshot(
            runState = VpnRunState.STOPPED,
            stopReason = VpnStopReason.NONE,
            networkState = NetworkStateDto(transport = "wifi"),
        )
        assertEquals(SurfacePrimaryAction.OPEN_RECOVERY, BootfiSurfaceProjection.project(baseSnap, ProfileLoadResult.StorageUnavailable("io"), true).primaryAction)
        assertEquals(SurfacePrimaryAction.UNLOCK_KEYSTORE_RETRY, BootfiSurfaceProjection.project(baseSnap.copy(stopReason = VpnStopReason.KEYSTORE_LOCKED), ProfileLoadResult.FirstRun, true).primaryAction)
        assertEquals(SurfacePrimaryAction.NONE_BUSY, BootfiSurfaceProjection.project(baseSnap.copy(runState = VpnRunState.RECONFIGURING), ProfileLoadResult.FirstRun, true).primaryAction)
        assertEquals(SurfacePrimaryAction.REQUEST_VPN_CONSENT, BootfiSurfaceProjection.project(baseSnap, ProfileLoadResult.FirstRun, false).primaryAction)
        assertEquals(SurfacePrimaryAction.START_VPN, BootfiSurfaceProjection.project(baseSnap, ProfileLoadResult.FirstRun, true).primaryAction)
        assertEquals("captive_portal", BootfiSurfaceProjection.project(baseSnap.copy(runState = VpnRunState.RUNNING, networkState = NetworkStateDto(transport = "wifi", captivePortal = true)), ProfileLoadResult.FirstRun, true).lockScreenPublicSummaryKey)
        assertEquals("waiting_network", BootfiSurfaceProjection.project(baseSnap.copy(runState = VpnRunState.DEGRADED_BLOCKING, networkState = NetworkStateDto(transport = "none")), ProfileLoadResult.FirstRun, true).lockScreenPublicSummaryKey)
        assertEquals("error", BootfiSurfaceProjection.project(baseSnap.copy(runState = VpnRunState.ERROR), ProfileLoadResult.FirstRun, true).lockScreenPublicSummaryKey)
        assertEquals("permission_needed", BootfiSurfaceProjection.project(baseSnap.copy(runState = VpnRunState.AWAITING_PERMISSION), ProfileLoadResult.FirstRun, true).lockScreenPublicSummaryKey)

        // VpnNetworkPolicy
        val profAllowAll = ProfileConfig(killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED, scope = ScopeConfig.AllApps)
        assertTrue(VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(profAllowAll))
        assertFalse(VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(ProfileConfig(killSwitch = KillSwitchMode.SELECTIVE, scope = ScopeConfig.AllApps)))
        assertTrue(VpnNetworkPolicy.shouldNotifyNativeNetworkChange(1L, 2L))
        assertFalse(VpnNetworkPolicy.shouldNotifyNativeNetworkChange(2L, 2L))
        assertFalse(VpnNetworkPolicy.shouldNotifyNativeNetworkChange(0L, 0L))

        // NetworkMonitor pure detectors + live Robolectric ConnectivityManager path
        assertTrue(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("192.0.2.5")), true))
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("169.254.1.2")), true))
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("127.0.0.1")), true))
        assertTrue(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("2001:db8::1")), true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("fe80::1")), true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("fd00::1")), true))
        assertEquals("off", PrivateDnsDetector.detectMode(false, "dns.quad9.net"))
        assertEquals("strict", PrivateDnsDetector.detectMode(true, "dns.quad9.net"))
        assertEquals("opportunistic", PrivateDnsDetector.detectMode(true, null))
        assertTrue(OtherVpnDetector.isCompetingVpnActive(false, true, true, true))
        assertFalse(OtherVpnDetector.isCompetingVpnActive(true, true, true, true))

        val t1 = NetworkIdentityClassifier.classify(
            PhysicalLinkObservation(10L, "wifi", true, false, false, false, false, "off", null, listOf("8.8.8.8", "1.1.1.1", "8.8.8.8")),
            null,
            null,
            null,
            1L,
        )
        assertTrue(t1.changed)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), t1.normalizedDns)
        assertEquals(NetworkConfidence.SIMILAR_HYPOTHESIS, t1.confidence)
        val t2 = NetworkIdentityClassifier.classify(
            PhysicalLinkObservation(10L, "wifi", true, false, false, false, false, "off", null, listOf("1.1.1.1", "8.8.8.8")),
            t1.signature,
            10L,
            "wifi",
            t1.generation,
        )
        assertFalse(t2.changed)
        assertEquals(NetworkConfidence.CONTINUOUS_LINK, t2.confidence)

        val best = PhysicalNetworkSelector.selectBest(
            listOf(
                CandidateNetworkInfo(1L, "vpn", true, true, true, true, true, true),
                CandidateNetworkInfo(2L, "cellular", false, true, true, true, true, false),
                CandidateNetworkInfo(3L, "wifi", false, true, true, true, true, true),
                CandidateNetworkInfo(4L, "ethernet", false, true, true, true, true, true),
            ),
        )
        assertEquals(4L, best)

        val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        NetworkMonitor.selectPhysicalNetwork(cm)
        assertFalse(NetworkMonitor.detectOtherActiveVpn(app, ownVpnActive = true))
        NetworkMonitor.detectOtherActiveVpn(app, ownVpnActive = false)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val monitor = NetworkMonitor(app, scope, isOwnVpnActive = { false }) { _, _ -> }
        monitor.start()
        monitor.refreshNow()
        monitor.currentUnderlyingNetworks()
        monitor.stop()
        scope.cancel()
    }

    @Test
    fun bootfiVpnServiceLifecycleAndActionsExecuteCleanlyUnderRobolectric() {
        val svcController = Robolectric.buildService(BootfiVpnService::class.java).create()
        val svc = svcController.get()
        BootfiVpnService.registerUiSubscriber()
        BootfiVpnService.refreshOtherActiveVpn(app)
        assertNull(BootfiVpnService.currentAppliedProfile())
        assertNull(BootfiVpnService.exportDiagnosticsReportRaw())
        BootfiVpnService.protectSocketIfRunning(42)

        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_STOP), 0, 1)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_RELOAD_POLICY), 0, 2)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_CANCEL_AUTOTUNE), 0, 3)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_SYNC_STRATEGY_MODE), 0, 4)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_REVERT_AUTOTUNE_OVERRIDE), 0, 5)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(BootfiVpnService.ACTION_AUTOTUNE_NOW), 0, 6)
        svc.onStartCommand(Intent(app, BootfiVpnService::class.java).setAction(VpnService.SERVICE_INTERFACE), 0, 7)
        svc.onRevoke()

        BootfiVpnService.unregisterUiSubscriber()
        svcController.destroy()
        assertTrue(BootfiVpnService.protectSocketIfRunning(42))
    }
}
