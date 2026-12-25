package org.bootfi.android

import org.bootfi.android.data.PolicyStrictnessGuard
import org.bootfi.android.data.TunReconfigAction
import org.bootfi.android.data.TunRebuildClassifier
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.RecoveryReason
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.ApplyPhase
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.ObservationDecision
import org.bootfi.android.service.ObservationInput
import org.bootfi.android.service.OwnedTunFd
import org.bootfi.android.service.ProfileApplyTracker
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.VpnLifecycleState
import org.bootfi.android.service.VpnLifecycleStateMachine
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.service.VpnStopReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApplyLifecycleAndSurfaceTests {
    @Test
    fun profileApplyTracker_requires60sAndEvidenceAndRejectsStaleAttempt() {
        var nowMono = 1_000L
        val tracker = ProfileApplyTracker(monoClockMs = { nowMono })

        val p1 = ProfileConfig(profileId = "work", name = "Work", revision = 1L)
        tracker.onDesiredProfileChanged(p1, serviceRunning = false)
        assertEquals(ApplyPhase.SAVED_STOPPED, tracker.snapshot().phase)
        assertNull(tracker.snapshot().appliedRevision)

        val attempt1 = tracker.beginApply(sessionId = 10L, profile = p1, networkGeneration = 1L)
        assertEquals(ApplyPhase.APPLYING, tracker.snapshot().phase)
        assertTrue(tracker.onApplySucceeded(attempt1, policyVersion = 1L))
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)

        // Zero traffic / no healthy node stays APPLIED_UNVERIFIED even after 65s
        nowMono += 65_000L
        val noTraffic = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 0L,
                healthyOrWorkingNodes = 0,
                criticalFailureCount = 0,
                policyBlockCount = 5L,
            ),
        )
        assertEquals(ObservationDecision.NoChange, noTraffic)
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)

        // Reset baseline with fresh attempt at 59_999ms vs 60_000ms
        nowMono = 100_000L
        val attempt2 = tracker.beginApply(sessionId = 11L, profile = p1, networkGeneration = 2L)
        assertTrue(tracker.onApplySucceeded(attempt2, policyVersion = 2L, initialUsefulBytes = 100L))

        nowMono = 159_999L
        val beforeBoundary = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 2L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 500L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 0,
                policyBlockCount = 2L, // Explicit policy blocks must not fail observation
            ),
        )
        assertEquals(ObservationDecision.NoChange, beforeBoundary)
        assertEquals(ApplyPhase.OBSERVING, tracker.snapshot().phase)

        nowMono = 160_000L
        val atBoundary = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 2L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 500L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 0,
                policyBlockCount = 2L,
            ),
        )
        assertTrue(atBoundary is ObservationDecision.PromoteToConfirmed)
        assertEquals(ApplyPhase.CONFIRMED, tracker.snapshot().phase)
        assertEquals(1L, tracker.snapshot().confirmedRevision)

        // Stale completion: begin A (rev 2), save B (rev 3) before A finishes -> A cannot confirm B!
        val p2 = p1.copy(revision = 2L)
        val p3 = p1.copy(revision = 3L)
        val attemptA = tracker.beginApply(sessionId = 12L, profile = p2, networkGeneration = 2L)
        tracker.onDesiredProfileChanged(p3, serviceRunning = true)
        assertFalse(tracker.onApplySucceeded(attemptA, policyVersion = 3L))
        assertEquals(2L, tracker.snapshot().appliedRevision)
        assertEquals(3L, tracker.snapshot().desiredRevision)
        assertEquals(1L, tracker.snapshot().confirmedRevision)
    }

    @Test
    fun policyStrictnessGuard_detectsSecurityRelaxations() {
        val strictProfile = ProfileConfig(
            killSwitch = KillSwitchMode.STRICT,
            lanPolicy = LanPolicy.BLOCK,
            allowIpv6 = false,
            dns = DnsConfig.DoH("https://dns.quad9.net/dns-query"),
            appRules = mapOf("com.blocked" to AppRule(kind = AppRuleKind.BLOCKED)),
        )
        val relaxed = strictProfile.copy(
            killSwitch = KillSwitchMode.SELECTIVE,
            lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
            dns = DnsConfig.PlainUdp(listOf("1.1.1.1")),
            appRules = emptyMap(),
        )
        val relaxations = PolicyStrictnessGuard.findRelaxations(candidate = relaxed, baseline = strictProfile)
        assertTrue(relaxations.any { it.fieldKey == "kill_switch" })
        assertTrue(relaxations.any { it.fieldKey == "lan_policy" })
        assertTrue(relaxations.any { it.fieldKey == "dns" })
        assertTrue(relaxations.any { it.fieldKey == "app_rules.com.blocked" })

        // Scope widening checks: adding a bypassed package to DenyList or moving AllowList -> DenyList bypassing an allowed app
        val denyBaseline = strictProfile.copy(scope = ScopeConfig.DenyList(setOf("com.safe")))
        val denyWider = strictProfile.copy(scope = ScopeConfig.DenyList(setOf("com.safe", "com.extra.bypass")))
        val denyNarrower = strictProfile.copy(scope = ScopeConfig.DenyList(emptySet()))
        assertTrue(PolicyStrictnessGuard.findRelaxations(denyWider, denyBaseline).any { it.fieldKey == "scope" })
        assertFalse(PolicyStrictnessGuard.findRelaxations(denyNarrower, denyBaseline).any { it.fieldKey == "scope" })

        val allowBaseline = strictProfile.copy(scope = ScopeConfig.AllowList(setOf("com.work.mail")))
        val denyBypassingAllow = strictProfile.copy(scope = ScopeConfig.DenyList(setOf("com.work.mail")))
        assertTrue(PolicyStrictnessGuard.findRelaxations(denyBypassingAllow, allowBaseline).any { it.fieldKey == "scope" })
    }

    @Test
    fun tunSignatureHash_distinguishesEqualSizeDifferentPackageSets() {
        val pA = ProfileConfig(scope = ScopeConfig.AllowList(setOf("com.alpha")))
        val pB = ProfileConfig(scope = ScopeConfig.AllowList(setOf("com.beta")))
        assertNotEquals(TunSignatureHash.compute(pA), TunSignatureHash.compute(pB))

        val sigA = TunSignatureHash.buildCanonicalSignature(pA)
        assertEquals(TunReconfigAction.REBUILD_TUN, TunRebuildClassifier.classify(sigA, pA, pB, pB.mtu.tunMtu, pB.allowIpv6))
        val pAWithRule = pA.copy(appRules = mapOf("com.alpha" to AppRule(kind = AppRuleKind.BLOCKED)))
        assertEquals(
            TunReconfigAction.ENGINE_POLICY_ONLY,
            TunRebuildClassifier.classify(sigA, pA, pAWithRule, pAWithRule.mtu.tunMtu, pAWithRule.allowIpv6),
        )
        assertEquals(
            TunReconfigAction.NO_OP,
            TunRebuildClassifier.classify(sigA, pA, pA, pA.mtu.tunMtu, pA.allowIpv6),
        )
    }

    @Test
    fun ownedTunFd_closesEachDescriptorOnceAcrossFailureAndTransferPaths() {
        var origClosed = 0
        var dupClosed = 0
        val fd1 = OwnedTunFd("pfd", { origClosed += 1 }, { dupClosed += 1 })
        fd1.attachDupBeforeNative(42)
        fd1.closeAllOwned()
        fd1.closeAllOwned() // idempotent
        assertEquals(1, origClosed)
        assertEquals(1, dupClosed)

        var origClosed2 = 0
        var dupClosed2 = 0
        val fd2 = OwnedTunFd("pfd2", { origClosed2 += 1 }, { dupClosed2 += 1 })
        fd2.attachDupBeforeNative(43)
        fd2.markDupTransferredToRust()
        fd2.closeAllOwned()
        assertEquals(1, origClosed2)
        assertEquals(0, dupClosed2) // Rust owns dup once transferred
    }

    @Test
    fun vpnLifecycleStateMachine_preventsRunningAfterStopDuringStartAndSeparatesRevoke() {
        var st = VpnLifecycleState()
        st = VpnLifecycleStateMachine.onStartRequested(st, commandId = 1L, hasConsent = true)
        assertEquals(VpnRunState.STARTING, st.runState)

        st = VpnLifecycleStateMachine.onStopRequested(st, commandId = 2L, revokedBySystem = false)
        assertEquals(VpnRunState.STOPPING, st.runState)
        assertTrue(st.stopRequestedDuringStart)

        val afterLateSuccess = VpnLifecycleStateMachine.onStartSucceeded(st, commandId = 1L, sessionId = 99L)
        assertEquals(VpnRunState.STOPPED, afterLateSuccess.runState)
        assertNull(afterLateSuccess.sessionId)

        val revoked = VpnLifecycleStateMachine.onStopCompleted(
            VpnLifecycleStateMachine.onStopRequested(VpnLifecycleState(runState = VpnRunState.RUNNING), 3L, revokedBySystem = true),
            revokedBySystem = true,
        )
        assertEquals(VpnRunState.AWAITING_PERMISSION, revoked.runState)
        assertEquals(VpnStopReason.REVOKED_BY_SYSTEM, revoked.stopReason)
    }

    @Test
    fun surfaceProjection_consistentAcrossHomeTileAndPrivateNotification() {
        val recoverySnap = BootfiSurfaceProjection.project(
            service = ServiceSnapshot(runState = VpnRunState.ERROR, stopReason = VpnStopReason.RECOVERY_REQUIRED),
            profileLoadResult = ProfileLoadResult.NeedsRecovery(
                reason = RecoveryReason.CORRUPT_ACTIVE_PROFILE,
                detailCode = "corrupt",
            ),
            hasVpnConsent = true,
        )
        assertEquals(SurfacePrimaryAction.OPEN_RECOVERY, recoverySnap.primaryAction)
        assertEquals("recovery_needed", recoverySnap.lockScreenPublicSummaryKey)
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_RECOVERY,
            QuickTilePolicy.decide(false, true, false, VpnRunState.STOPPED, needsRecovery = true),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.BUSY_IGNORE,
            QuickTilePolicy.decide(false, true, false, VpnRunState.RECONFIGURING),
        )
    }

    @Test
    fun bug019_ownedTunFdHandlesConcurrentCloseAndDupAtomicReset() {
        val origCloses = java.util.concurrent.atomic.AtomicInteger(0)
        val dupCloses = java.util.concurrent.atomic.AtomicInteger(0)
        val fd = OwnedTunFd("pfd_concurrent", { origCloses.incrementAndGet() }, { dupCloses.incrementAndGet() })
        fd.attachDupBeforeNative(77)

        val threads = (0 until 8).map {
            Thread {
                fd.closeAllOwned()
            }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join() }

        assertEquals(1, origCloses.get())
        assertEquals(1, dupCloses.get())
        assertFalse(fd.hasOpenOriginal())
    }

    @Test
    fun iter3_profileApplyTrackerDoesNotPromoteWhileUnhealthyNodesPresent() {
        var clock = 0L
        val tracker = ProfileApplyTracker(monoClockMs = { clock }, confirmWindowMs = 60_000L)
        val profile = ProfileConfig(profileId = "p1", name = "Test", revision = 2)
        val attempt = tracker.beginApply(sessionId = 1L, profile = profile, networkGeneration = 1L)
        assertTrue(tracker.onApplySucceeded(attempt, policyVersion = 1L, initialUsefulBytes = 0L, initialCriticalFailures = 5))

        clock = 59_000L
        assertEquals(
            ObservationDecision.NoChange,
            tracker.onObservationTick(
                ObservationInput(
                    networkGeneration = 1L,
                    baseNetworkAvailable = true,
                    activeOrCompletedUsefulBytes = 1024L,
                    healthyOrWorkingNodes = 1,
                    criticalFailureCount = 5,
                    policyBlockCount = 0L,
                    unhealthyNodes = 0,
                ),
            ),
        )

        // An unhealthy node resets the confirmation window so it must NOT promote at 61s.
        clock = 61_000L
        assertEquals(
            ObservationDecision.NoChange,
            tracker.onObservationTick(
                ObservationInput(
                    networkGeneration = 1L,
                    baseNetworkAvailable = true,
                    activeOrCompletedUsefulBytes = 2048L,
                    healthyOrWorkingNodes = 1,
                    criticalFailureCount = 5,
                    policyBlockCount = 0L,
                    unhealthyNodes = 1,
                ),
            ),
        )
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)

        // Only after a full clean 60s window with unhealthyNodes == 0 does it promote.
        clock = 122_000L
        val promoted = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 4096L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 5,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertTrue(promoted is ObservationDecision.PromoteToConfirmed)
        assertEquals(ApplyPhase.CONFIRMED, tracker.snapshot().phase)
    }

    @Test
    fun iter3_profileApplyTrackerResetsByteBaselineAfterOfflineAndDetectsFailuresAfterCounterReset() {
        var clock = 0L
        val tracker = ProfileApplyTracker(monoClockMs = { clock }, confirmWindowMs = 60_000L)
        val profile = ProfileConfig(profileId = "p2", name = "Test", revision = 3)
        val attempt = tracker.beginApply(sessionId = 1L, profile = profile, networkGeneration = 1L)
        assertTrue(tracker.onApplySucceeded(attempt, policyVersion = 1L, initialUsefulBytes = 0L, initialCriticalFailures = 0))

        clock = 10_000L
        tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 5_000L,
                healthyOrWorkingNodes = 0,
                criticalFailureCount = 0,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertEquals(ApplyPhase.OBSERVING, tracker.snapshot().phase)

        // Brief offline gap on same networkGeneration clears observationStartedAtMonoMs.
        clock = 20_000L
        tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = false,
                activeOrCompletedUsefulBytes = 5_000L,
                healthyOrWorkingNodes = 0,
                criticalFailureCount = 0,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        // Return online with NO new bytes and 0 healthy nodes -> baseline must re-anchor so pre-outage bytes do not count.
        clock = 25_000L
        tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 5_000L,
                healthyOrWorkingNodes = 0,
                criticalFailureCount = 0,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)
        assertFalse(tracker.snapshot().hasRequiredEvidence)

        clock = 90_000L
        val afterNoNewBytes = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 1L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 5_000L,
                healthyOrWorkingNodes = 0,
                criticalFailureCount = 0,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertEquals(ObservationDecision.NoChange, afterNoNewBytes)
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)

        // Counter reset after engine restart: initialCriticalFailures=5 -> 0 -> 1 must reset window!
        clock = 100_000L
        val attempt2 = tracker.beginApply(sessionId = 2L, profile = profile, networkGeneration = 2L)
        assertTrue(tracker.onApplySucceeded(attempt2, policyVersion = 2L, initialUsefulBytes = 0L, initialCriticalFailures = 5))
        clock = 110_000L
        tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 2L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 1_024L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 0,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        clock = 159_000L
        tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 2L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 2_048L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 1,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertEquals(ApplyPhase.APPLIED_UNVERIFIED, tracker.snapshot().phase)
        clock = 161_000L
        val notPromoted = tracker.onObservationTick(
            ObservationInput(
                networkGeneration = 2L,
                baseNetworkAvailable = true,
                activeOrCompletedUsefulBytes = 3_072L,
                healthyOrWorkingNodes = 1,
                criticalFailureCount = 1,
                policyBlockCount = 0L,
                unhealthyNodes = 0,
            ),
        )
        assertEquals(ObservationDecision.NoChange, notPromoted)
        assertEquals(ApplyPhase.OBSERVING, tracker.snapshot().phase)
    }
}
