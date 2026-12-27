package org.bootfi.android

import android.content.Intent
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AdaptiveMtuPolicy
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.CandidateNetworkInfo
import org.bootfi.android.service.Ipv4LinkDetector
import org.bootfi.android.service.Ipv6LinkDetector
import org.bootfi.android.service.NetworkIdentityClassifier
import org.bootfi.android.service.OtherVpnDetector
import org.bootfi.android.service.PhysicalLinkObservation
import org.bootfi.android.service.PhysicalNetworkSelector
import org.bootfi.android.service.PrivateDnsDetector
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.service.UnifiedPushReceiver
import org.bootfi.android.service.VpnRunState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class ServiceLayerCoverageTests {

    @Test
    fun bootAutostartPolicy_enforcesConsentDelayAndStateGuards() {
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = false, hasVpnConsent = true, elapsedRealtimeMs = 1_000))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = false, elapsedRealtimeMs = 1_000))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 1_000, profileReady = false))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 1_000, alreadyActive = true))
        assertTrue(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = BootAutostartPolicy.MAX_BOOT_DELAY_MS))
        assertFalse(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_BOOT_COMPLETED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = BootAutostartPolicy.MAX_BOOT_DELAY_MS + 1L))
        assertTrue(BootAutostartPolicy.shouldAutoStart(Intent.ACTION_MY_PACKAGE_REPLACED, optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 999_999L))
        assertFalse(BootAutostartPolicy.shouldAutoStart("other.action", optInEnabled = true, hasVpnConsent = true, elapsedRealtimeMs = 0L))
    }

    @Test
    fun quickTilePolicy_coversAllStatesAndDecisions() {
        for (busy in listOf(VpnRunState.STARTING, VpnRunState.RECONFIGURING, VpnRunState.STOPPING)) {
            assertEquals(
                QuickTilePolicy.TileDecision.BUSY_IGNORE,
                QuickTilePolicy.decide(isRunning = false, hasVpnConsent = true, isLockdownEnabled = false, runState = busy),
            )
        }
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_LOCKDOWN_WARNING,
            QuickTilePolicy.decide(isRunning = true, hasVpnConsent = true, isLockdownEnabled = true),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.STOP_VPN,
            QuickTilePolicy.decide(isRunning = true, hasVpnConsent = true, isLockdownEnabled = false),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_RECOVERY,
            QuickTilePolicy.decide(isRunning = false, hasVpnConsent = true, isLockdownEnabled = false, needsRecovery = true),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_CONSENT,
            QuickTilePolicy.decide(isRunning = false, hasVpnConsent = false, isLockdownEnabled = false),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.START_VPN,
            QuickTilePolicy.decide(isRunning = false, hasVpnConsent = true, isLockdownEnabled = false),
        )
    }

    @Test
    fun networkMonitorDetectors_classifyLinksPrivateDnsAndCompetingVpn() {
        val apipa = InetAddress.getByName("169.254.1.2")
        val loopback = InetAddress.getByName("127.0.0.1")
        val privV4 = InetAddress.getByName("192.168.1.10")
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(apipa, loopback), hasDefaultIpv4Route = true))
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(privV4), hasDefaultIpv4Route = false))
        assertTrue(Ipv4LinkDetector.hasRoutableIpv4(listOf(privV4), hasDefaultIpv4Route = true))

        val fe80 = InetAddress.getByName("fe80::1")
        val ula = InetAddress.getByName("fd00::1")
        val globalV6 = InetAddress.getByName("2001:db8::1")
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(fe80, ula), hasDefaultIpv6Route = true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(globalV6), hasDefaultIpv6Route = false))
        assertTrue(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(globalV6), hasDefaultIpv6Route = true))

        assertEquals("off", PrivateDnsDetector.detectMode(false, "dns.example"))
        assertEquals("strict", PrivateDnsDetector.detectMode(true, "dns.example"))
        assertEquals("opportunistic", PrivateDnsDetector.detectMode(true, "  "))
        assertEquals(16, PrivateDnsDetector.hashIdentity("wifi", 1L, "1.1.1.1").length)

        assertFalse(OtherVpnDetector.isCompetingVpnActive(ownVpnActive = true, activeNetworkHasVpnTransport = true, activeNetworkHasInternetCapability = true, vpnPrepareIntentRequired = true))
        assertFalse(OtherVpnDetector.isCompetingVpnActive(ownVpnActive = false, activeNetworkHasVpnTransport = true, activeNetworkHasInternetCapability = false, vpnPrepareIntentRequired = true))
        assertFalse(OtherVpnDetector.isCompetingVpnActive(ownVpnActive = false, activeNetworkHasVpnTransport = true, activeNetworkHasInternetCapability = true, vpnPrepareIntentRequired = false))
        assertTrue(OtherVpnDetector.isCompetingVpnActive(ownVpnActive = false, activeNetworkHasVpnTransport = true, activeNetworkHasInternetCapability = true, vpnPrepareIntentRequired = true))

        val obs = PhysicalLinkObservation(
            primaryHandle = 10L,
            transport = "wifi",
            hasIpv4 = true,
            hasIpv6 = false,
            hasNat64 = false,
            isMetered = false,
            captivePortal = false,
            privateDnsMode = "off",
            privateDnsServer = null,
            dnsServers = listOf(" 8.8.8.8 ", "1.1.1.1", "8.8.8.8"),
        )
        val first = NetworkIdentityClassifier.classify(obs, null, null, null, 1L)
        assertTrue(first.changed)
        assertEquals(2L, first.generation)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), first.normalizedDns)

        val same = NetworkIdentityClassifier.classify(obs, first.signature, 10L, "wifi", first.generation)
        assertFalse(same.changed)
        assertEquals(2L, same.generation)

        val offline = NetworkIdentityClassifier.classify(
            obs.copy(transport = "none", hasIpv4 = false, hasIpv6 = false),
            first.signature,
            10L,
            "wifi",
            first.generation,
        )
        assertEquals("UNVERIFIED", offline.confidence.name)

        val best = PhysicalNetworkSelector.selectBest(
            listOf(
                CandidateNetworkInfo(handle = 1L, transport = "cellular", hasValidated = true, isNotSuspended = true, isNotRestricted = true, isNotMetered = false, isVpn = false, hasInternet = true),
                CandidateNetworkInfo(handle = 2L, transport = "wifi", hasValidated = true, isNotSuspended = true, isNotRestricted = true, isNotMetered = true, isVpn = false, hasInternet = true),
                CandidateNetworkInfo(handle = 3L, transport = "ethernet", hasValidated = true, isNotSuspended = true, isNotRestricted = true, isNotMetered = true, isVpn = true, hasInternet = true),
            ),
        )
        assertEquals(2L, best)
    }

    @Test
    fun unifiedPushReceiver_strictUtf8Decoding() {
        assertEquals("hello", UnifiedPushReceiver.decodeUtf8Strict("hello".toByteArray(Charsets.UTF_8)))
        assertNull(UnifiedPushReceiver.decodeUtf8Strict(byteArrayOf(0xFF.toByte(), 0xFE.toByte())))
    }

    @Test
    fun adaptiveMtu_and_autonomousStrategyPlanner_helpers() {
        assertEquals(1280, AdaptiveMtuPolicy.effectiveTunMtu(1500, "cellular", hasIpv6 = true, hasNat64 = false))
        assertEquals(1360, AdaptiveMtuPolicy.effectiveTunMtu(1500, "cellular", hasIpv6 = false, hasNat64 = false))
        assertEquals(1420, AdaptiveMtuPolicy.effectiveTunMtu(1420, "wifi", hasIpv6 = true, hasNat64 = false))
        assertEquals(1200, AdaptiveMtuPolicy.effectiveTunMtu(900, "wifi", hasIpv6 = false, hasNat64 = false))

        assertEquals(88, AutonomousStrategyPlanner.requiredTcpMssForMode(TcpDesyncMode.MSS_SPLIT))
        assertEquals(104, AutonomousStrategyPlanner.requiredTcpMssForMode(TcpDesyncMode.TTL2_DISORDER_MSS))
        assertNull(AutonomousStrategyPlanner.requiredTcpMssForMode(TcpDesyncMode.AUTO))

        assertEquals("youtube", AutonomousStrategyPlanner.dedicatedCategoryForNode("local_video"))
        assertEquals("discord", AutonomousStrategyPlanner.dedicatedCategoryForNode("local_discord"))
        assertNull(AutonomousStrategyPlanner.dedicatedCategoryForNode("wg1"))

        val prev = mapOf(
            "youtube" to ServiceRuntimeHealthDto(successCount = 10, failureCount = 1, stallCount = 0, consecutiveFailures = 0),
        )
        val curDegraded = mapOf(
            "youtube" to ServiceRuntimeHealthDto(
                successCount = 10,
                failureCount = 4,
                stallCount = 1,
                consecutiveFailures = 3,
                lastFailedStrategy = "early_two",
            ),
        )
        val evalDeg = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prev, curDegraded)
        assertTrue("youtube" in evalDeg.degradedCategories)
        assertEquals(listOf("early_two"), evalDeg.newlyPenalized["youtube"])

        val curRec = mapOf(
            "youtube" to ServiceRuntimeHealthDto(successCount = 13, failureCount = 1, stallCount = 0, consecutiveFailures = 0),
        )
        val evalRec = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prev, curRec)
        assertTrue("youtube" in evalRec.recoveredCategories)
        assertEquals(3, evalRec.schedulerSuccesses)

        // Reset counter when policy change wiped previous stats
        val curReset = mapOf(
            "youtube" to ServiceRuntimeHealthDto(successCount = 2, failureCount = 0, stallCount = 0, consecutiveFailures = 0),
        )
        val evalReset = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prev, curReset)
        assertTrue("youtube" in evalReset.recoveredCategories)

        // Passing/blocked status tokens
        assertTrue(AutonomousStrategyPlanner.isPassingStatusToken("ok", null))
        assertTrue(AutonomousStrategyPlanner.isPassingStatusToken(null, ResolvedDomainStrategy(method = DomainStrategyMethod.DPI_DESYNC)))
        assertFalse(AutonomousStrategyPlanner.isPassingStatusToken("blocked", null))
        assertTrue(AutonomousStrategyPlanner.isBlockedStatus(ServiceCheckStatus.DPI_TLS_BLOCK))
        assertFalse(AutonomousStrategyPlanner.isBlockedStatus(ServiceCheckStatus.OK_DIRECT))

        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            summary = AvailabilityDiagSummaryDto(verdictCode = "ok", baseInternetOk = true),
        )
        val defaultProf = BootfiDefaultPresets.defaultServicesProfile()
        assertNotNull(AutonomousStrategyPlanner.buildServiceBadges(report, null, defaultProf))
        assertEquals(0, AutonomousStrategyPlanner.unavailableCount(report))
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(report))
        assertFalse(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(report))
        assertTrue(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(report.copy(summary = report.summary.copy(baseInternetOk = false))))

        val prof = defaultProf.copy(
            nodes = listOf(
                NodeConfig(
                    id = "local_default",
                    name = "Local",
                    enabled = true,
                    priority = 1,
                    kind = NodeKind.LocalCompat(),
                ),
            ),
        )
        assertTrue(AutonomousStrategyPlanner.hasManagedLocalCompat(prof))
        assertTrue(AutonomousStrategyPlanner.resetLocalCompatToAuto(prof).isNotEmpty())
        assertTrue(AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(prof) || prof.domainProfiles.none { dp -> dp.enabled })
    }
}
