package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.PolicyStrictnessGuard
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.QualityHistoryStore
import org.bootfi.android.data.RoutePreviewBridge
import org.bootfi.android.data.RoutePreviewEvaluator
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.RecoveryReason
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.StoredProfileRecord
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.service.VpnStopReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MetricsHistoryAndUiProjectionTests {
    @Test
    fun t14_trafficShareCalculatorSeparatesDirectTunnelBlockedCancelledAndDrops() {
        val diag = DiagnosticSnapshotDto(
            directUpBytes = 100L,
            directDownBytes = 200L,
            tunnelUpBytes = 300L,
            tunnelDownBytes = 400L,
            directEstablishedFlows = 2L,
            tunnelEstablishedFlows = 1L,
            blockedFlows = 1L,
            cancelledFlows = 1L,
            queueDropFull = 2L,
            queueDropClosed = 1L,
            dnsFailedFlows = 3L,
        )
        val summary = TrafficShareCalculator.compute(diag)
        assertTrue(summary.hasByteData)
        assertEquals(300L, summary.directBytes)
        assertEquals(700L, summary.tunnelBytes)
        assertEquals(30, summary.directBytePct)
        assertEquals(70, summary.tunnelBytePct)
        assertTrue(summary.hasFlowData)
        assertEquals(2L, summary.directFlows)
        assertEquals(1L, summary.tunnelFlows)
        assertEquals(1L, summary.blockedFlows)
        assertEquals(1L, summary.cancelledFlows)
        assertEquals(2L, summary.queueDropsFull)
        assertEquals(1L, summary.queueDropsClosed)
        assertEquals(3L, summary.dnsFailedFlows)

        val empty = TrafficShareCalculator.compute(DiagnosticSnapshotDto())
        assertFalse(empty.hasByteData)
        assertFalse(empty.hasFlowData)
        assertEquals(0, empty.directBytePct)
        assertEquals(0, empty.tunnelBytePct)
    }

    @Test
    fun t14_qualityHistoryStoreRespectsRetentionCapsAndIndependenceFromNetworkMemoryAndProfiles() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, "org.bootfi.android")
        repo.initialize()
        val knowledgeStore = NetworkKnowledgeStore(storage)
        val historyStore = QualityHistoryStore(storage)
        val now = 10_000_000_000L

        // SESSION_ONLY keeps events in RAM only and leaves disk empty.
        historyStore.record(QualityEventCategory.NETWORK, "changed", "wifi", retention = HistoryRetentionPolicy.SESSION_ONLY, nowMs = now)
        assertNull(storage.getString(QualityHistoryStore.KEY_QUALITY_HISTORY_V1))
        assertEquals(1, historyStore.list(HistoryRetentionPolicy.SESSION_ONLY, now).size)

        // DAYS_30 persists, DAYS_7 prunes entries older than 7 days immediately on shorten.
        val oldTs = now - 10L * 24L * 60L * 60L * 1000L
        historyStore.record(QualityEventCategory.PROBES, "passed", retention = HistoryRetentionPolicy.DAYS_30, nowMs = oldTs)
        historyStore.record(QualityEventCategory.POLICY, "applied", retention = HistoryRetentionPolicy.DAYS_30, nowMs = now)
        assertEquals(2, historyStore.list(HistoryRetentionPolicy.DAYS_30, now).size)

        historyStore.applyRetentionPolicy(HistoryRetentionPolicy.DAYS_7, now)
        val afterShorten = historyStore.list(HistoryRetentionPolicy.DAYS_7, now)
        assertEquals(1, afterShorten.size)
        assertEquals("applied", afterShorten.single().outcome)

        // Enforce 200-entry hard limit.
        for (i in 1..220) {
            historyStore.record(QualityEventCategory.NETWORK, "ev_$i", retention = HistoryRetentionPolicy.DAYS_7, nowMs = now + i)
        }
        assertEquals(QualityHistoryStore.MAX_ENTRIES, historyStore.list(HistoryRetentionPolicy.DAYS_7, now + 300L).size)

        // Independent clear leaves learned network knowledge and active profile untouched.
        knowledgeStore.put(
            NetworkKnowledgeEntryV2(
                networkKey = "wifi:k1",
                desyncMode = TcpDesyncMode.AUTO,
                updatedAtMs = now,
                confidence = NetworkConfidence.CONTINUOUS_LINK,
            ),
            rememberPersistent = true,
            nowMs = now,
        )
        historyStore.clearAll()
        assertEquals(0, historyStore.list(HistoryRetentionPolicy.DAYS_7, now + 300L).size)
        assertEquals(1, knowledgeStore.count(rememberPersistent = true, nowMs = now))
        assertTrue(repo.loadState() is ProfileLoadResult.Ready)
    }

    @Test
    fun t16_surfaceProjectionTileRecoveryStrictnessAndRouteUnavailableInvariants() {
        val offlineSnap = ServiceSnapshot(
            runState = VpnRunState.RUNNING,
            sessionId = 1L,
            networkState = NetworkStateDto(transport = "none"),
        )
        val defaultProfile = BootfiDefaultPresets.defaultServicesProfile()
        val projOffline = BootfiSurfaceProjection.project(
            service = offlineSnap,
            profileLoadResult = ProfileLoadResult.Ready(
                activeProfile = defaultProfile,
                activeRecord = StoredProfileRecord(profile = defaultProfile, userRevision = 1L),
                allProfiles = listOf(StoredProfileRecord(profile = defaultProfile, userRevision = 1L)),
                lastKnownGood = null,
            ),
            hasVpnConsent = true,
        )
        assertEquals(SurfacePrimaryAction.STOP_VPN, projOffline.primaryAction)
        assertEquals("waiting_network", projOffline.lockScreenPublicSummaryKey)

        val needsRec = ProfileLoadResult.NeedsRecovery(
            reason = RecoveryReason.CORRUPT_CONTAINER,
            detailCode = "bad_sha",
        )
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_RECOVERY,
            QuickTilePolicy.decide(
                isRunning = false,
                hasVpnConsent = true,
                isLockdownEnabled = false,
                needsRecovery = true,
            ),
        )
        assertEquals(
            SurfacePrimaryAction.OPEN_RECOVERY,
            BootfiSurfaceProjection.project(ServiceSnapshot(), needsRec, hasVpnConsent = true).primaryAction,
        )

        val lockedStop = QuickTilePolicy.decide(
            isRunning = true,
            hasVpnConsent = true,
            isLockdownEnabled = true,
            runState = VpnRunState.RUNNING,
        )
        assertEquals(QuickTilePolicy.TileDecision.OPEN_APP_LOCKDOWN_WARNING, lockedStop)

        val strict = ProfileConfig(killSwitch = KillSwitchMode.STRICT, lanPolicy = LanPolicy.BLOCK)
        val relaxed = ProfileConfig(killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED, lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS)
        assertTrue(PolicyStrictnessGuard.findRelaxations(relaxed, strict).isNotEmpty())

        // Unavailable JNI / preview schema yields Unavailable, never fake ALLOW.
        val unavail = RoutePreviewEvaluator.preview(
            bridge = RoutePreviewBridge { _, _ -> null },
            sessionId = null,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = strict,
            networkState = NetworkStateDto(),
            owner = PreviewOwnerKindDto.KnownApp("com.app", true),
            protocol = "tcp",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertTrue(unavail is RoutePreviewState.Unavailable)

        // Revoked system VPN consent stops cleanly to AWAITING_PERMISSION.
        val revokedProj = BootfiSurfaceProjection.project(
            service = ServiceSnapshot(runState = VpnRunState.AWAITING_PERMISSION, stopReason = VpnStopReason.REVOKED_BY_SYSTEM),
            profileLoadResult = ProfileLoadResult.Ready(
                activeProfile = strict,
                activeRecord = StoredProfileRecord(profile = strict, userRevision = 1L),
                allProfiles = listOf(StoredProfileRecord(profile = strict, userRevision = 1L)),
                lastKnownGood = null,
            ),
            hasVpnConsent = false,
        )
        assertEquals(SurfacePrimaryAction.REQUEST_VPN_CONSENT, revokedProj.primaryAction)
    }
}
