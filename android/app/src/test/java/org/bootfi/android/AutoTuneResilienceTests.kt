package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.service.RouteTrials
import org.bootfi.android.service.ServiceRecovery
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneHealth
import org.bootfi.android.service.AutoTuneProbe
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.NetworkPartialCooldownRegistry
import org.bootfi.android.service.ProbeOutcome
import org.bootfi.android.service.SchedulerBudget
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoTuneResilienceTests {
    private val context = AutoTuneContextFingerprint(1, 2, "p", 3, 0, 4)
    private val start = SchedulerEvent.SignalEvaluate(
        "start", context, hasNetwork = true, hasCaptivePortal = false,
        backgroundPermitted = true, hasFreshCache = false, isManualMode = false,
    )
    private val degraded = SchedulerEvent.DegradedObserved(
        6, 0, isPolicyOrCancelOrOffline = false, context, backgroundPermitted = true, isManualMode = false,
    )
    private val timer = SchedulerEvent.TimerFired(
        context, hasNetwork = true, hasCaptivePortal = false, backgroundPermitted = true, isManualMode = false,
    )
    private val probing = AutoTuneScheduler.reduce(SchedulerState(), start, 0).first

    private fun failed(state: SchedulerState, now: Long, budget: SchedulerBudget = SchedulerBudget()) =
        AutoTuneScheduler.reduce(
            state, SchedulerEvent.ProbeCompleted(requireNotNull(state.activeOperationId), context, false, 0, false),
            now, budget,
        ).first

    @Test
    fun aStalledFlowCountsOnceAndRepeatedSnapshotsDoNotCountAtAll() {
        val health = mapOf(
            "video" to ServiceRuntimeHealthDto(
                failureCount = 3, stallCount = 3, consecutiveFailures = 3, lastFailedStrategy = "split",
            ),
        )
        val first = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(emptyMap(), health)
        assertEquals(3, first.schedulerFailures)
        val more = mapOf("video" to ServiceRuntimeHealthDto(failureCount = 6, consecutiveFailures = 6))
        val repeated = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(more, more)
        assertEquals(0, repeated.schedulerFailures)
        assertTrue(repeated.newlyPenalized.isEmpty())
    }

    @Test
    fun freshCacheOnAnotherNetworkCancelsOldProbeAndRejectsItsResult() {
        val change = start.copy(context = context.copy(networkGeneration = 7), hasFreshCache = true)
        val (next, effects) = AutoTuneScheduler.reduce(probing, change, 1_000)
        assertEquals(listOf(SchedulerEffect.CancelActiveProbe), effects)
        assertNull(next.activeOperationId)
        assertEquals(AutoTunePhase.RESTORED_CACHE, next.phase)
        val old = SchedulerEvent.ProbeCompleted(requireNotNull(probing.activeOperationId), context, true, 0, false)
        val (after, dropped) = AutoTuneScheduler.reduce(next, old, 2_000)
        assertEquals(next, after)
        assertTrue(dropped.single() is SchedulerEffect.DropStaleResult)
    }

    @Test
    fun newContextDoesNotInheritSuppressionOrRetryBudget() {
        val offline = failed(probing, 5_000)
        val change = start.copy(context = context.copy(userRevision = 5))
        val (next, effects) = AutoTuneScheduler.reduce(offline, change, 6_000)
        assertEquals(SchedulerEffect.CancelRetryTimer, effects.first())
        assertTrue(effects.last() is SchedulerEffect.LaunchProbe)
        assertEquals(0, next.retriesInWindow)
        assertEquals(0L, next.nextRetryAllowedMonoMs)
    }

    @Test
    fun disabledBackgroundCancelsOutstandingWorkButNotAnExplicitManualRun() {
        val disabled = start.copy(backgroundPermitted = false)
        val (next, effects) = AutoTuneScheduler.reduce(probing, disabled, 10)
        assertEquals(listOf(SchedulerEffect.CancelActiveProbe), effects)
        assertNull(next.activeOperationId)
        val (paused, cancelled) = AutoTuneScheduler.reduce(failed(probing, 1), disabled, 10)
        assertEquals(listOf(SchedulerEffect.CancelRetryTimer), cancelled)
        assertFalse(paused.retryScheduled)
        val manual = AutoTuneScheduler.reduce(next, disabled.copy(isOneShotManual = true), 11).first
        assertEquals(AutoTunePhase.PROBING, AutoTuneScheduler.reduce(manual, disabled, 12).first.phase)
        assertFalse(failed(manual, 13).retryScheduled)
    }

    @Test
    fun degradationCannotBypassBatteryRestrictions() {
        val idle = SchedulerState(activeContext = context)
        val (_, effects) = AutoTuneScheduler.reduce(idle, degraded, 10, SchedulerBudget(batterySaverActive = true))
        assertTrue(effects.isEmpty())
    }

    @Test
    fun retryBackoffSurvivesSignalsAndWindowLimitUntilTheNextWindow() {
        val budget = SchedulerBudget(maxRetriesPerWindow = 2, windowMs = 600_000)
        val first = failed(probing, 5_000, budget)
        val second = failed(AutoTuneScheduler.reduce(first, timer, 90_000, budget).first, 95_000, budget)
        assertEquals(215_000L, second.nextRetryAllowedMonoMs)
        val exhausted = failed(AutoTuneScheduler.reduce(second, timer, 215_000, budget).first, 220_000, budget)
        assertFalse(exhausted.retryScheduled)
        assertTrue(AutoTuneScheduler.reduce(exhausted, start, 500_000, budget).second.isEmpty())
        assertTrue(AutoTuneScheduler.reduce(exhausted, degraded, 500_000, budget).second.isEmpty())
        assertTrue(AutoTuneScheduler.reduce(exhausted, start, 605_000, budget).second.single() is SchedulerEffect.LaunchProbe)
    }

    @Test
    fun recoveryCancelsOnlyThePendingDegradationTimer() {
        val cooling = SchedulerState(activeContext = context, nextRetryAllowedMonoMs = 30_000)
        val pending = AutoTuneScheduler.reduce(cooling, degraded, 100).first
        val recovered = degraded.copy(independentFailures = 0, successes = 1)
        val (healthy, effects) = AutoTuneScheduler.reduce(pending, recovered, 200)
        assertEquals(listOf(SchedulerEffect.CancelRetryTimer), effects)
        assertFalse(healthy.retryScheduled)
        assertTrue(AutoTuneScheduler.reduce(healthy, timer, 30_000).second.isEmpty())
        val offline = failed(probing, 100)
        assertTrue(AutoTuneScheduler.reduce(offline, recovered, 200).first.retryScheduled)
        val staleTimer = timer.copy(context = context.copy(sessionId = 99))
        assertEquals(offline, AutoTuneScheduler.reduce(offline, staleTimer, 300).first)
    }

    @Test
    fun futureTimestampsCannotSuppressVerification() {
        val future = LearnedNetworkStrategy(TcpDesyncMode.AUTO, updatedAtMs = 10_000_000)
        assertTrue(AutonomousStrategyPlanner.shouldRefreshCachedStrategy(future, 100))
    }

    private val profile = BootfiDefaultPresets.defaultServicesProfile().copy(profileId = "p", revision = 3)
    private val consent = PrivacyConsentState(allowExternalCfProxyRelay = false, consentRevision = 4)
    private val launch = SchedulerEffect.LaunchProbe(requireNotNull(probing.activeOperationId), context, false, false)
    private val learned = LearnedNetworkStrategy(
        TcpDesyncMode.AUTO,
        categoryModes = mapOf("video.example" to TcpDesyncMode.SPLIT, "youtube" to TcpDesyncMode.MSS_SPLIT),
        tcpMss = 88,
        updatedAtMs = 500,
        blockedCount = 1,
        resolvedServiceStrategies = mapOf(
            "pack_base:youtube" to ResolvedDomainStrategy(DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.MSS_SPLIT),
        ),
    )
    private val target = ServiceTargetReportDto(
        "video", "youtube", "Video", "video.example", 443, ServiceCheckStatus.OK_DIRECT,
        profileId = "pack_base", serviceId = "youtube",
    )
    private val verified = AvailabilityDiagReportDto(
        true, AvailabilityDiagMode.VERIFY_ONLY, 120,
        AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 1), listOf(target),
    )
    private val blocked = verified.copy(targets = listOf(target.copy(status = ServiceCheckStatus.DPI_TLS_BLOCK)))

    @Test
    fun verifyUsesTheEffectiveOverlayAndRenewsStatisticsInOnePass() {
        val probe = AutoTuneProbe(profile, consent, learned, emptyMap(), launch, "wifi")
        val modes = mutableListOf<AvailabilityDiagMode>()
        val result = requireNotNull(probe.run({ true }) { request ->
            modes += request.mode
            assertEquals(learned.categoryModes, request.compatProfile.sniStrategyMap)
            assertFalse(request.compatProfile.telegramCfProxyEnabled)
            val rule = request.domainProfiles.first { it.id == "pack_base" }.rules.first { it.id == "youtube" }
            assertEquals(learned.resolvedServiceStrategies["pack_base:youtube"], rule.resolvedBinding)
            verified
        })
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY), modes)
        assertEquals(ProbeOutcome.VERIFIED, result.outcome)
        val renewed = requireNotNull(result.learn(profile, learned, 800))
        assertEquals(800L, renewed.updatedAtMs)
        assertEquals(120, renewed.elapsedMs)
        assertEquals(0, renewed.blockedCount)
        assertEquals(mapOf("youtube" to "ok"), renewed.serviceStatuses)
        assertEquals(learned.categoryModes, renewed.categoryModes)
        assertEquals(1, learned.blockedCount)
        assertEquals(300_000L, result.completion(launch).minSuccessCooldownMs)
    }

    @Test
    fun onlyPathFailureEscalatesAndOnlyWhileTheContextMatches() {
        val probe = AutoTuneProbe(profile, consent, learned, emptyMap(), launch, "wifi")
        val modes = mutableListOf<AvailabilityDiagMode>()
        val result = probe.run({ true }) { request ->
            modes += request.mode
            if (request.mode == AvailabilityDiagMode.FULL) verified.copy(mode = request.mode) else blocked
        }
        assertEquals(ProbeOutcome.PASSED, result?.outcome)
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY, AvailabilityDiagMode.FULL), modes)
        modes.clear()
        val stale = probe.run({ modes.isEmpty() }) { request ->
            modes += request.mode
            blocked
        }
        assertNull(stale)
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY), modes)
    }

    @Test
    fun failedOrMissingDiagnosticsPreserveCacheAndRetryWithoutEscalation() {
        val probe = AutoTuneProbe(profile, consent, learned, emptyMap(), launch, "wifi")
        val cases = listOf(
            verified.copy(ok = false, error = "diagnostics_timeout") to ProbeOutcome.ERROR,
            verified.copy(targets = emptyList()) to ProbeOutcome.ERROR,
            verified.copy(targets = listOf(target.copy(category = "reference"))) to ProbeOutcome.ERROR,
            verified.copy(mode = AvailabilityDiagMode.QUICK) to ProbeOutcome.ERROR,
            verified.copy(summary = AvailabilityDiagSummaryDto(baseInternetOk = false)) to ProbeOutcome.OFFLINE,
            verified.copy(ok = false, error = "cancelled") to ProbeOutcome.CANCELLED,
        )
        for ((report, expected) in cases) {
            val modes = mutableListOf<AvailabilityDiagMode>()
            val result = requireNotNull(probe.run({ true }) { request ->
                modes += request.mode
                report
            })
            assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY), modes)
            assertEquals(expected, result.outcome)
            assertNull(result.learn(profile, learned, 700))
            val (state, effects) = AutoTuneScheduler.reduce(probing, result.completion(launch), 100)
            assertEquals(expected != ProbeOutcome.CANCELLED, state.retryScheduled)
            assertFalse(effects.any { it is SchedulerEffect.PublishOutcome })
            if (expected == ProbeOutcome.ERROR) {
                assertEquals(AutoTunePhase.DEGRADED_RETRY, state.phase)
                val retry = AutoTuneScheduler.reduce(state, timer, 90_000).second.single() as SchedulerEffect.LaunchProbe
                assertFalse(retry.requireFullSearch)
                assertTrue(retry.operationId > launch.operationId)
            }
        }
    }

    @Test
    fun outageCannotOverwriteKnownGoodOrTriggerFullSearch() {
        val outage = target.copy(status = ServiceCheckStatus.SERVICE_UNAVAILABLE, httpStatus = 503)
        val probe = AutoTuneProbe(profile, consent, learned, emptyMap(), launch, "wifi")
        val result = requireNotNull(probe.run({ true }) { request ->
            assertEquals(AvailabilityDiagMode.VERIFY_ONLY, request.mode)
            verified.copy(targets = listOf(outage))
        })
        assertNull(result.learn(profile, learned, 600))
        val mixed = verified.copy(
            mode = AvailabilityDiagMode.FULL,
            targets = listOf(outage, target.copy(id = "chat", category = "chat", serviceId = "chat", host = "chat.example")),
        )
        val updated = requireNotNull(AutoTuneResult.from(mixed, mixed.mode).learn(profile, learned, 600))
        assertEquals(learned.resolvedServiceStrategies, updated.resolvedServiceStrategies)
        assertEquals(learned.categoryModes, updated.categoryModes)
        assertEquals("outage", updated.serviceStatuses["youtube"])
        val failed = blocked.copy(mode = AvailabilityDiagMode.FULL)
        assertNull(AutoTuneResult.from(failed, failed.mode).learn(profile, learned, 600))
    }

    @Test
    fun failingMediaKeepsItsReserveAndDoesNotPreventChatLearning() {
        val old = learned.copy(resolvedServiceStrategies = mapOf(
            "pack_base:whatsapp@mmg.whatsapp.net" to ResolvedDomainStrategy(
                DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.SPLIT,
            ),
        ))
        val chat = target.copy(
            category = "whatsapp", serviceId = "whatsapp", host = "web.whatsapp.com",
            tlsOk = true, resolvedIp = "8.8.8.8",
        )
        val media = chat.copy(host = "mmg.whatsapp.net", status = ServiceCheckStatus.DPI_THROTTLE_16K)
        val report = verified.copy(mode = AvailabilityDiagMode.FULL, targets = listOf(chat, media),
            summary = verified.summary.copy(resolvedServiceStrategies = mapOf(
                "pack_base:whatsapp@web.whatsapp.com" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
            )),
        )
        val next = requireNotNull(AutoTuneResult.from(report, report.mode).learn(profile, old, 600))
        assertEquals(2, next.resolvedServiceStrategies.size)
        assertEquals(mapOf("web.whatsapp.com" to listOf("8.8.8.8")), next.preferredAddresses)
        val stored = org.bootfi.android.data.BootfiJson.encodeToString(LearnedNetworkStrategy.serializer(), next)
        assertFalse(stored.contains("8.8.8.8"))
        val probe = AutoTuneProbe(profile, consent, next, emptyMap(), launch, "wifi")
        probe.run({ true }) { request ->
            val rule = request.domainProfiles.first { it.id == "pack_base" }.rules.first { it.id == "whatsapp" }
            assertEquals(TcpDesyncMode.SPLIT, rule.resolvedByHost["mmg.whatsapp.net"]?.desyncMode)
            assertEquals(DomainStrategyMethod.DIRECT, rule.resolvedByHost["web.whatsapp.com"]?.method)
            assertTrue(request.compatProfile.preferredAddresses.isEmpty())
            verified
        }
    }

    @Test
    fun voiceFailuresNeverPenalizeGatewayOrTriggerTlsProbes() {
        val health = AutoTuneHealth()
        val voice = ServiceRuntimeHealthDto(failureCount = 9, lastFailedStrategy = "connect_udp")
        val first = health.observe(context, mapOf("discord.voice" to voice), 1)
        assertEquals(setOf("discord"), first.degradedCategories)
        assertEquals(0, first.schedulerFailures)
        assertTrue(health.snapshot(context, 1).isEmpty())
        val next = health.observe(context, mapOf(
            "discord.voice" to voice, "discord.gateway" to ServiceRuntimeHealthDto(successCount = 1),
        ), 2)
        assertTrue(next.recoveredCategories.isEmpty())
    }

    @Test
    fun serviceStreaksDoNotMixAndPenaltiesRecoverExpireAndStayLocal() {
        val health = AutoTuneHealth()
        fun counters(video: Long, chat: Long, successes: Long = 0) = mapOf(
            "video" to ServiceRuntimeHealthDto(failureCount = video, lastFailedStrategy = "split"),
            "chat" to ServiceRuntimeHealthDto(failureCount = chat, successCount = successes, lastFailedStrategy = "oob"),
        )
        assertEquals(3, health.observe(context, counters(3, 0), 1).schedulerFailures)
        assertEquals(3, health.observe(context, counters(3, 3), 2).schedulerFailures)
        assertEquals(6, health.observe(context, counters(6, 3, 5), 3).schedulerFailures)
        assertEquals(mapOf("video" to listOf("split")), health.snapshot(context, 4))
        assertTrue(health.snapshot(context.copy(networkGeneration = 8), 4).isEmpty())
        health.onApplied(context)
        assertEquals(0, health.observe(context, counters(6, 3, 5), 6).schedulerFailures)
        assertEquals(1, health.observe(context, counters(1, 0), 7).schedulerFailures)
        assertTrue(health.snapshot(context, 7 + 30 * 60_000L).isEmpty())
    }

    @Test
    fun degradedServiceSkipsVerificationAndPassesOnlyItsOwnPenalties() {
        val pending = AutoTuneScheduler.reduce(
            SchedulerState(activeContext = context, nextRetryAllowedMonoMs = 1000), degraded, 100,
        ).first
        val effect = AutoTuneScheduler.reduce(pending, timer, 1000).second.single() as SchedulerEffect.LaunchProbe
        val bad = mapOf("youtube" to listOf("mss_split"))
        val probe = AutoTuneProbe(profile, consent, learned, bad, effect, "wifi")
        val modes = mutableListOf<AvailabilityDiagMode>()
        probe.run({ true }) { request ->
            modes += request.mode
            assertEquals(bad, request.penalizedStrategies)
            verified.copy(mode = request.mode)
        }
        assertEquals(listOf(AvailabilityDiagMode.FULL), modes)
    }

    @Test
    fun hostOverridesDoNotOutvoteTwoDirectServices() {
        val report = verified.copy(
            mode = AvailabilityDiagMode.FULL,
            summary = verified.summary.copy(
                recommendedDesyncMode = TcpDesyncMode.SPLIT,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.SPLIT, "video.example" to TcpDesyncMode.MSS_SPLIT),
            ),
            targets = listOf(
                target.copy(status = ServiceCheckStatus.OK_WITH_DESYNC, bestDesync = "split"),
                target.copy(id = "one", category = "one", serviceId = "one", host = "one.example"),
                target.copy(id = "two", category = "two", serviceId = "two", host = "two.example"),
            ),
        )
        val updated = requireNotNull(AutoTuneResult.from(report, report.mode).learn(profile, learned, 900))
        assertEquals(TcpDesyncMode.AUTO, updated.desyncMode)
        assertEquals(TcpDesyncMode.MSS_SPLIT, updated.categoryModes["video.example"])
    }

    @Test
    fun newlyEnabledServicesInvalidateEvenAFreshCache() {
        val pack = profile.domainProfiles.first { it.id == "pack_base" }
        val subset = profile.copy(domainProfiles = listOf(pack.copy(rules = pack.rules.filter { it.id == "youtube" })))
        assertTrue(AutonomousStrategyPlanner.coversActiveServices(learned, subset))
        assertFalse(AutonomousStrategyPlanner.coversActiveServices(learned, profile))
        assertFalse(AutonomousStrategyPlanner.shouldRefreshCachedStrategy(learned, 501))
    }

    @Test
    fun failedManualCheckPreservesTheAlreadyScheduledBackgroundRetry() {
        val pending = failed(probing, 2_000)
        val manual = AutoTuneScheduler.reduce(pending, start.copy(isOneShotManual = true), 30_000).first
        val result = AutoTuneScheduler.reduce(
            manual, SchedulerEvent.ProbeCompleted(
                requireNotNull(manual.activeOperationId), context, false, 0, false, diagnosticError = true,
            ), 32_000,
        )
        assertTrue(result.first.retryScheduled)
        assertEquals(1, result.first.retriesInWindow)
        assertEquals(listOf(SchedulerEffect.ScheduleRetryTimer(58_000, 90_000)), result.second)
    }

    @Test
    fun noWorkingServiceCannotPublishApplied() {
        val report = verified.copy(targets = listOf(target.copy(status = ServiceCheckStatus.SERVICE_UNAVAILABLE, httpStatus = 503)))
        val result = AutoTuneResult.from(report, report.mode)
        val after = AutoTuneScheduler.reduce(probing, result.completion(launch), 200).first
        assertEquals(AutoTunePhase.PARTIAL, after.phase)
        assertFalse(after.retryScheduled)
    }

    @Test
    fun independentFailuresExpireBetweenObservations() {
        val health = AutoTuneHealth()
        for (i in 1L..6L) {
            val sample = ServiceRuntimeHealthDto(failureCount = i, consecutiveFailures = i.toInt())
            assertEquals(1, health.observe(context, mapOf("youtube.video" to sample), i * 600_000).schedulerFailures)
        }
    }

    @Test
    fun serverLimitSurvivesContextChangeAndManualCheckAndOtherServicesStayAvailable() {
        val limits = ProbeLimits()
        val queue = ServiceRecovery(limits) { 0 }
        val rule = requireNotNull(ProbeScope.forRole(profile, "youtube.api"))
        val limited = target.copy(host = requireNotNull(rule.host), httpStatus = 429,
            status = ServiceCheckStatus.SERVICE_UNAVAILABLE, retryAfter = "120")
        val report = verified.copy(targets = listOf(limited))
        limits.observe(report, now = 1_000, wall = 0)
        queue.align(context)
        queue.complete(report, 1_000, true)
        assertEquals(121_000L, queue.next(2_000, false)?.deadline)
        queue.align(context.copy(networkGeneration = 12))
        queue.demand(rule, 5_000, manual = true)
        val next = requireNotNull(queue.next(5_000, false))
        assertFalse(queue.start(next, 5_000))
        assertEquals(121_000L, next.deadline)
        val request = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile, consent, AutonomousStrategyPlanner.resolveEffectiveProbeCompat(profile, consent), AvailabilityDiagMode.FULL,
        )
        assertNull(limits.select(request, rule, 120_999))
        val other = requireNotNull(limits.select(request, null, 5_000))
        assertTrue(other.domainProfiles.flatMap { it.rules }.any { it.id == "telegram" })
        assertFalse(other.domainProfiles.flatMap { it.rules }.flatMap { it.probes }.any { it.host == rule.host })
        val selected = requireNotNull(limits.select(request, rule, 121_000))
        assertTrue(selected.focused)
        assertEquals(rule.host, selected.domainProfiles.single().rules.single().probes.single().host)
        assertNull(limits.select(request, rule.copy(profile = "removed"), 121_000))
        assertEquals(60_000L, ProbeLimits.retryDelay("Thu, 1 Jan 1970 00:01:00 GMT", 0L))
        assertNull(ProbeLimits.retryDelay("-12", 0L))
        assertNull(ProbeLimits.retryDelay("tomorrow", 0L))
    }

    @Test
    fun shortRetriesRespectDemandNeverDuplicateAndStopAfterThreeAttempts() {
        val queue = ServiceRecovery(ProbeLimits()) { 0 }
        val scope = ProbeScope("pack_base", "youtube")
        queue.align(context)
        repeat(10) { queue.demand(scope, 0) }
        val first = requireNotNull(queue.next(0, false))
        assertTrue(queue.start(first, 0))
        assertFalse(queue.start(first, 0))
        assertNull(queue.next(0, false))
        queue.complete(blocked, 2_000, true)
        assertEquals(7_000L, queue.next(2_000, false)?.deadline)
        assertTrue(queue.start(requireNotNull(queue.next(7_000, false)), 7_000))
        queue.complete(blocked, 8_000, true)
        assertEquals(28_000L, queue.next(8_000, false)?.deadline)
        assertTrue(queue.start(requireNotNull(queue.next(28_000, false)), 28_000))
        queue.complete(blocked, 29_000, true)
        assertEquals(89_000L, queue.next(29_000, false)?.deadline)
        assertFalse(queue.start(requireNotNull(queue.next(89_000, false)), 89_000))
        assertTrue(queue.hasDeferred)
        queue.demand(scope, 90_000)
        assertTrue(queue.start(requireNotNull(queue.next(90_000, false)), 90_000))
        queue.complete(blocked, 91_000, true)
        queue.demand(scope, 92_000)
        assertNull(queue.next(92_000, false))
        assertTrue(queue.hasExhausted(92_000))
    }

    @Test
    fun meteredBudgetAndServiceRetryNeverOverrideConsentOrServerBackoff() {
        val limits = ProbeLimits()
        repeat(3) { limits.started(1_000L + it) }
        assertEquals(61_000L, limits.nextSlot(9_000, true))
        assertEquals(9_000L, limits.nextSlot(9_000, false))
        val queue = ServiceRecovery(limits) { 0L }
        val unavailable = verified.copy(targets = listOf(
            target.copy(status = ServiceCheckStatus.SERVICE_UNAVAILABLE, httpStatus = 503),
        ))
        queue.align(context)
        queue.complete(unavailable, 5_000, false)
        assertNull(queue.next(5_000, false))
        queue.complete(unavailable, 5_000, true)
        val task = requireNotNull(queue.next(5_000, false))
        assertEquals(65_000L, task.deadline)
        assertTrue(queue.start(task, 65_000))
        queue.complete(unavailable, 66_000, true)
        assertEquals(246_000L, queue.next(66_000, false)?.deadline)
        queue.pause(task.scope)
        queue.demand(task.scope, 70_000)
        assertNull(queue.next(70_000, false))
        queue.demand(task.scope, 72_000, manual = true)
        queue.recovered("youtube")
        assertNull(queue.next(72_000, false))
    }

    @Test
    fun partialCooldownCannotHoldAnotherRoleOrDiscardItsPreviousBindings() {
        val partial = AutoTuneScheduler.reduce(probing,
            SchedulerEvent.ProbeCompleted(launch.operationId, context, true, 1, false), 2_000).first
        val scope = requireNotNull(ProbeScope.forRole(profile, "discord.gateway"))
        val (next, effects) = AutoTuneScheduler.reduce(partial, start.copy(scope = scope), 5_000)
        assertEquals(scope, (effects.single() as SchedulerEffect.LaunchProbe).scope)
        val result = AutoTuneScheduler.reduce(next, SchedulerEvent.ProbeCompleted(
            requireNotNull(next.activeOperationId), context, true, 0, false,
        ), 6_000).first
        assertEquals(partial.partialSuppressUntilMonoMs, result.partialSuppressUntilMonoMs)
        assertEquals(AutoTunePhase.PARTIAL, result.phase)
        val sample = target.copy(host = requireNotNull(scope.host), serviceId = "discord", category = "discord")
        val gateway = verified.copy(targets = listOf(sample), summary = verified.summary.copy(
            resolvedServiceStrategies = mapOf("pack_base:discord" to ResolvedDomainStrategy()),
        ))
        val merged = requireNotNull(AutoTuneResult.from(gateway, gateway.mode).learn(profile, learned, 800L, scope))
        assertEquals(learned.updatedAtMs, merged.updatedAtMs)
        assertEquals(learned.categoryModes, merged.categoryModes)
        assertTrue("pack_base:youtube" in merged.resolvedServiceStrategies)
        assertTrue("pack_base:discord@gateway.discord.gg" in merged.resolvedServiceStrategies)
        assertFalse("pack_base:discord" in merged.resolvedServiceStrategies)
        assertTrue(AutoTuneScheduler.reduce(partial, start.copy(scope = scope, backgroundPermitted = false), 5_000)
            .second.none { it is SchedulerEffect.LaunchProbe })
    }

    @Test
    fun reserveIsSuccessfulAndOnlyIndependentRecentFailuresTriggerRepair() {
        val health = AutoTuneHealth()
        val reserve = ServiceRuntimeHealthDto(fallbackCount = 6, fallbackSuccessCount = 6)
        val initial = health.observe(context, mapOf("youtube.video" to reserve), 1)
        assertEquals(0, initial.schedulerFailures)
        assertEquals(setOf("youtube.video"), initial.reserveRoles)
        health.setKnownBlocked(context, setOf("youtube.thumbnail"), 2_000)
        val one = reserve.copy(failureCount = 1, consecutiveFailures = 1)
        assertTrue(health.observe(context, mapOf("youtube.video" to one), 2).affectedRoles.isEmpty())
        val two = one.copy(failureCount = 2, consecutiveFailures = 2)
        assertEquals(setOf("youtube.video"), health.observe(context,
            mapOf("youtube.video" to two, "youtube.thumbnail" to two), 3).affectedRoles)
        assertEquals(setOf("youtube.thumbnail"), health.observe(context,
            mapOf("youtube.thumbnail" to two.copy(failureCount = 4)), 2_001).affectedRoles)
    }

    @Test
    fun twoPassProgressIsMonotonicAndUnfinishedTargetsAreNotFailures() {
        val first = AutonomousStrategyPlanner.applyProgressEvent(AutoTuneSnapshot(),
            DiagProgressEventDto(stage = "done", progressPct = 100, elapsedMs = 7_000))
        val next = AutonomousStrategyPlanner.applyProgressEvent(first,
            DiagProgressEventDto(stage = "doh", progressPct = 6, elapsedMs = 50))
        val ok = AutonomousStrategyPlanner.applyProgressEvent(next,
            DiagProgressEventDto(stage = "direct", progressPct = 25, elapsedMs = 1_100, category = "youtube", status = "ok_direct"))
        assertTrue(first.progressPct < 100)
        assertTrue(next.progressPct >= first.progressPct)
        assertEquals(8_100, ok.probingElapsedMs)
        assertEquals("ok", ok.services.first { it.category == "youtube" }.status)
    }

    @Test
    fun manualDiagnosticErrorRestoresOnlyTheInterruptedServiceDeadline() {
        val queue = ServiceRecovery(ProbeLimits()) { 0 }
        val scope = ProbeScope("pack_base", "youtube")
        queue.align(context)
        queue.demand(scope, 0)
        assertTrue(queue.start(requireNotNull(queue.next(0, false)), 0))
        queue.complete(blocked, 2_000, true)
        queue.demand(scope, 3_000, manual = true)
        assertTrue(queue.start(requireNotNull(queue.next(3_000, false)), 3_000))
        val error = AvailabilityDiagReportDto(error = "native_call_failed")
        queue.complete(error, 4_000, true)
        assertEquals(7_000L, queue.next(4_000, false)?.deadline)
        assertEquals(1, queue.next(4_000, false)?.attempt)
        assertTrue(queue.start(requireNotNull(queue.next(7_000, false)), 7_000))
        queue.complete(error, 8_000, true)
        assertEquals(188_000L, queue.next(8_000, false)?.deadline)
        queue.pause(scope)
        queue.demand(ProbeScope("pack_base", "telegram"), 9_000)
        assertEquals("telegram", queue.next(9_000, false)?.scope?.role)
        assertEquals(scope, queue.pausedScope)
        queue.demand(scope, 10_000, manual = true)
        assertNull(queue.pausedScope)
    }

    @Test
    fun pausingScopedWorkRetainsTheGlobalRetryAndRejectsLateResults() {
        val pending = failed(probing, 2_000)
        val scoped = AutoTuneScheduler.reduce(pending, start.copy(scope = ProbeScope("pack_base", "youtube")), 30_000).first
        val (paused, effects) = AutoTuneScheduler.reduce(scoped, SchedulerEvent.PauseScope, 32_000)
        assertNull(paused.activeOperationId)
        assertTrue(paused.retryScheduled)
        assertEquals(listOf(SchedulerEffect.CancelActiveProbe, SchedulerEffect.ScheduleRetryTimer(58_000, 90_000)), effects)
        val late = AutoTuneScheduler.reduce(paused, SchedulerEvent.ProbeCompleted(
            requireNotNull(scoped.activeOperationId), context, true, 0, false,
        ), 33_000)
        assertEquals(paused, late.first)
        assertTrue(late.second.single() is SchedulerEffect.DropStaleResult)
    }

    @Test
    fun verificationReservesProgressForTheSecondPassAndForApplication() {
        val verified = AutonomousStrategyPlanner.applyProgressEvent(AutoTuneSnapshot(),
            DiagProgressEventDto(stage = "done", progressPct = 100, elapsedMs = 3_000), AvailabilityDiagMode.VERIFY_ONLY)
        val next = AutonomousStrategyPlanner.applyProgressEvent(verified,
            DiagProgressEventDto(stage = "direct", progressPct = 50, elapsedMs = 1_000), AvailabilityDiagMode.FULL)
        assertEquals(35, verified.progressPct)
        assertEquals(65, next.progressPct)
        assertEquals(4_000, next.probingElapsedMs)
    }

    @Test
    fun cacheDependsOnProbeHostsAndSettingsAndWebSuccessCannotReconfigureVideo() {
        val pack = profile.domainProfiles.first { it.rules.any { rule -> rule.probes.isNotEmpty() } }
        val changed = profile.copy(domainProfiles = profile.domainProfiles.map {
            if (it != pack) it else it.copy(rules = it.rules.map { rule ->
                rule.copy(probes = rule.probes.map { probe -> probe.copy(host = "different.example") })
            })
        })
        val key = AutonomousStrategyPlanner.tuningContext(profile, 1)
        assertFalse(key == AutonomousStrategyPlanner.tuningContext(changed, 1))
        assertFalse(key == AutonomousStrategyPlanner.tuningContext(profile, 2))
        val video = ProbeScope("pack_base", "youtube", "youtube.video")
        assertNull(AutoTuneResult.from(verified, verified.mode).learn(profile, learned, 800L, video))
    }

    @Test
    fun unavailabilityOfTheHomepageDoesNotSuppressAnIndependentApi() {
        val health = AutoTuneHealth()
        health.setKnownBlocked(context, setOf("youtube"))
        val delta = health.observe(context, mapOf("youtube.api" to ServiceRuntimeHealthDto(failureCount = 2)), 1_000)
        assertTrue("youtube.api" in delta.affectedRoles)
    }

    @Test
    fun regressionRestoresOnlyTheChangedBindingBeforeRealTrafficConfirmsIt() {
        val trial = RouteTrials()
        val scope = ProbeScope("pack_base", "youtube", "youtube.api", "youtubei.googleapis.com")
        val host = requireNotNull(scope.host)
        val altered = learned.copy(
            categoryModes = learned.categoryModes + (host to TcpDesyncMode.MSS_SPLIT),
            resolvedServiceStrategies = learned.resolvedServiceStrategies + ("pack_base:youtube@$host" to ResolvedDomainStrategy()),
        )
        val sibling = altered.copy(categoryModes = altered.categoryModes + ("discord" to TcpDesyncMode.MSS_SPLIT))
        fun replace() = trial.applied(context, learned, altered, setOf(scope), 1_000)
        replace()
        val restored = requireNotNull(trial.regression(context, scope, sibling, 5_000))
        assertEquals(learned.resolvedServiceStrategies, restored.resolvedServiceStrategies)
        assertEquals(learned.categoryModes + ("discord" to TcpDesyncMode.MSS_SPLIT), restored.categoryModes)
        assertNull(trial.regression(context, scope, sibling, 6_000))
        replace()
        trial.confirmed("youtube.api")
        assertNull(trial.regression(context, scope, altered, 2_000))
        replace()
        assertNull(trial.regression(context.copy(networkGeneration = 5), scope, altered, 2_000))
        replace()
        assertNull(trial.regression(context, scope, altered, 61_000))
    }

    @Test
    fun restrictedConnectivityAndMixedServerErrorsAreNeverAllClear() {
        val restricted = verified.copy(summary = verified.summary.copy(whitelistActive = true))
        val completed = AutoTuneResult.from(restricted, restricted.mode).completion(launch)
        assertTrue(completed.effectiveBlockedCount > 0)
        assertTrue(completed.baseInternetOk)
        val failure = target.copy(host = "api.example", status = ServiceCheckStatus.SERVICE_UNAVAILABLE, httpStatus = 503)
        for (targets in listOf(listOf(target, failure), listOf(failure, target))) {
            val mixed = verified.copy(targets = targets)
            assertEquals(1, AutonomousStrategyPlanner.unavailableCount(mixed))
            assertFalse(AutonomousStrategyPlanner.buildServiceBadges(mixed, null, profile)
                .first { it.category == "youtube" }.confirmed)
        }
    }

    @Test
    fun verifiedReplacementMustNotRenewFailedProxy() {
        val binding = ResolvedDomainStrategy(DomainStrategyMethod.USER_PROXY, proxyNodeId = "B")
        val report = verified.copy(summary = verified.summary.copy(
            resolvedServiceStrategies = mapOf("pack_base:youtube" to binding),
        ), targets = listOf(target.copy(status = ServiceCheckStatus.OK_VIA_PROXY, proxyNodeId = "B")))
        val old = learned.copy(resolvedServiceStrategies = mapOf("pack_base:youtube" to binding.copy(proxyNodeId = "A")))
        val result = AutoTuneResult.from(report, report.mode).learn(profile, old, 600)
        assertEquals("B", result?.resolvedServiceStrategies?.get("pack_base:youtube")?.proxyNodeId)
    }

    @Test
    fun coldStartCoalescesSignalsAndManualFailureDoesNotConsumeBackgroundBudget() {
        val coalesced = AutoTuneScheduler.reduce(probing, start, 100)
        assertEquals(probing, coalesced.first)
        assertTrue(coalesced.second.isEmpty())
        val modes = mutableListOf<AvailabilityDiagMode>()
        AutoTuneProbe(profile, consent, null, emptyMap(), launch, "wifi").run({ true }) { request ->
            modes += request.mode
            verified.copy(mode = request.mode)
        }
        assertEquals(listOf(AvailabilityDiagMode.FULL), modes)
        val manual = AutoTuneScheduler.reduce(SchedulerState(), start.copy(isOneShotManual = true), 0).first
        val after = failed(manual, 1_000)
        assertEquals(0, after.retriesInWindow)
        assertFalse(after.retryScheduled)
        assertEquals(0L, after.nextRetryAllowedMonoMs)
    }

    @Test
    fun cleanPartialResultWaitsForNewEvidenceAndNeverSchedulesItsOwnRetry() {
        val event = SchedulerEvent.ProbeCompleted(launch.operationId, context, true, 1, false)
        val (partial, effects) = AutoTuneScheduler.reduce(probing, event, 4_000)
        assertEquals(AutoTunePhase.PARTIAL, partial.phase)
        assertFalse(partial.retryScheduled)
        assertTrue(effects.single() is SchedulerEffect.PublishOutcome)
        val pending = AutoTuneScheduler.reduce(partial, degraded, 5_000)
        assertEquals(604_000L, (pending.second.single() as SchedulerEffect.ScheduleRetryTimer).deadlineMonoMs)
        assertTrue(AutoTuneScheduler.reduce(pending.first, degraded, 6_000).second.isEmpty())
    }

    @Test
    fun aPassingWebPageCannotReplaceTheOnlyWorkingBindingIfTheApiFailed() {
        val api = target.copy(id = "app_api", host = "api.example", status = ServiceCheckStatus.DPI_TLS_BLOCK)
        val full = verified.copy(mode = AvailabilityDiagMode.FULL, targets = listOf(target, api))
        val result = AutoTuneResult.from(full, full.mode)
        assertEquals(ProbeOutcome.PARTIAL, result.outcome)
        assertNull(result.learn(profile, learned, 800))
    }

    @Test
    fun knownBlockedCategoriesAreExcludedFromDegradationStreaksWhileHealthyDegradationTriggers() {
        val health = AutoTuneHealth()
        health.setKnownBlocked(context, setOf("telegram", "discord.gateway"))
        val blockedFailures = mapOf(
            "telegram" to ServiceRuntimeHealthDto(failureCount = 10, lastFailedStrategy = "raw_oob"),
            "discord.gateway" to ServiceRuntimeHealthDto(failureCount = 8, lastFailedStrategy = "split"),
        )
        val firstObs = health.observe(context, blockedFailures, 1_000L)
        assertEquals(0, firstObs.schedulerFailures)
        assertTrue(firstObs.degradedCategories.isEmpty())

        // A previously healthy service failing MUST still accumulate failures toward retune.
        val healthyServiceFailure = blockedFailures + (
            "youtube" to ServiceRuntimeHealthDto(failureCount = 6, lastFailedStrategy = "split")
            )
        val secondObs = health.observe(context, healthyServiceFailure, 2_000L)
        assertEquals(AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD, secondObs.schedulerFailures)
        assertTrue("youtube" in secondObs.degradedCategories)
    }

    @Test
    fun partialCooldownBacksOffProgressivelyAndAppliesToManualPartialRuns() {
        val firstCompleted = AutoTuneScheduler.reduce(
            probing,
            SchedulerEvent.ProbeCompleted(requireNotNull(probing.activeOperationId), context, true, 1, false),
            1_000L,
        ).first
        assertEquals(AutoTunePhase.PARTIAL, firstCompleted.phase)
        assertEquals(1, firstCompleted.consecutivePartialCount)
        assertEquals(1_000L + 10L * 60_000L, firstCompleted.partialSuppressUntilMonoMs)

        // Evaluating again inside cooldown must stay PARTIAL with zero LaunchProbe.
        val (suppressed, suppressedEffects) = AutoTuneScheduler.reduce(
            firstCompleted,
            start.copy(reason = "periodic"),
            50_000L,
        )
        assertEquals(AutoTunePhase.PARTIAL, suppressed.phase)
        assertTrue(suppressedEffects.isEmpty())

        // Manual re-run inside cooldown is allowed, and if it is still partial, cooldown doubles to 20 min.
        val manualLaunch = AutoTuneScheduler.reduce(
            suppressed,
            start.copy(isOneShotManual = true),
            60_000L,
        ).first
        val secondCompleted = AutoTuneScheduler.reduce(
            manualLaunch,
            SchedulerEvent.ProbeCompleted(requireNotNull(manualLaunch.activeOperationId), context, true, 2, false),
            70_000L,
        ).first
        assertEquals(AutoTunePhase.PARTIAL, secondCompleted.phase)
        assertEquals(2, secondCompleted.consecutivePartialCount)
        assertEquals(70_000L + 20L * 60_000L, secondCompleted.partialSuppressUntilMonoMs)

        // Background signal right after manual partial must also be suppressed.
        val (afterManualBg, afterManualEffects) = AutoTuneScheduler.reduce(
            secondCompleted,
            start.copy(reason = "post_manual"),
            80_000L,
        )
        assertEquals(AutoTunePhase.PARTIAL, afterManualBg.phase)
        assertTrue(afterManualEffects.isEmpty())

        // Third partial caps backoff at 30 minutes.
        val thirdLaunch = AutoTuneScheduler.reduce(
            afterManualBg,
            start.copy(isOneShotManual = true),
            90_000L,
        ).first
        val thirdCompleted = AutoTuneScheduler.reduce(
            thirdLaunch,
            SchedulerEvent.ProbeCompleted(requireNotNull(thirdLaunch.activeOperationId), context, true, 1, false),
            100_000L,
        ).first
        assertEquals(3, thirdCompleted.consecutivePartialCount)
        assertEquals(100_000L + 30L * 60_000L, thirdCompleted.partialSuppressUntilMonoMs)
    }

    @Test
    fun partialCooldownRegistrySurvivesSessionRestartAndResetsOnPolicyRevisionChange() {
        val registry = NetworkPartialCooldownRegistry()
        val key = NetworkPartialCooldownRegistry.Key("cellular|dns", "p", userRevision = 3L, consentRevision = 4L)
        registry.recordPartial(key, suppressUntilMonoMs = 700_000L, consecutivePartialCount = 2, blockedCategories = setOf("telegram"))

        val active = registry.activeEntry(key, nowMonoMs = 100_000L)
        assertEquals(2, active?.consecutivePartialCount)

        // Restarted VPN / new networkGeneration seeds external cooldown when context changes.
        val restartedCtx = context.copy(sessionId = 99L, networkGeneration = 15L)
        val (seeded, seededEffects) = AutoTuneScheduler.reduce(
            SchedulerState(),
            start.copy(
                context = restartedCtx,
                hasFreshCache = true,
                externalCooldownUntilMonoMs = active!!.suppressUntilMonoMs,
                initialPartialStreak = active.consecutivePartialCount,
            ),
            100_000L,
        )
        assertEquals(AutoTunePhase.PARTIAL, seeded.phase)
        assertTrue(seededEffects.isEmpty())

        // Policy or consent revision change misses the registry key so user opt-ins retune immediately.
        assertNull(
            registry.activeEntry(
                key.copy(consentRevision = 5L),
                nowMonoMs = 100_000L,
            ),
        )
        assertNull(
            registry.activeEntry(
                key.copy(userRevision = 4L),
                nowMonoMs = 100_000L,
            ),
        )
    }

    @Test
    fun carrierForeignIpRestrictedTranslatesHonestlyInEnAndRu() {
        val en = BootfiErrorTranslator.translateError("carrier_foreign_ip_restricted", isRussian = false)
        val ru = BootfiErrorTranslator.translateError("carrier_foreign_ip_restricted", isRussian = true)
        assertTrue(en.contains("allowlist", ignoreCase = true))
        assertTrue(ru.contains("белых списков", ignoreCase = true))
    }

    @Test
    fun expiredManualDeadlineRecalculatesBackoffAndPartialManualSetsCooldown() {
        val pending = failed(probing, 2_000)
        val manual = AutoTuneScheduler.reduce(pending, start.copy(isOneShotManual = true), 95_000).first
        val afterErr = AutoTuneScheduler.reduce(
            manual,
            SchedulerEvent.ProbeCompleted(
                requireNotNull(manual.activeOperationId), context, true, 0, false, diagnosticError = true,
            ),
            97_000,
        )
        assertTrue(afterErr.first.retryScheduled)
        assertEquals(185_000L, afterErr.first.nextRetryAllowedMonoMs)
        assertEquals(
            listOf(SchedulerEffect.ScheduleRetryTimer(88_000L, 185_000L)),
            afterErr.second,
        )

        val manualPartial = AutoTuneScheduler.reduce(pending, start.copy(isOneShotManual = true), 30_000).first
        val partialResult = AutoTuneScheduler.reduce(
            manualPartial,
            SchedulerEvent.ProbeCompleted(
                requireNotNull(manualPartial.activeOperationId), context, true, 1, false,
            ),
            32_000,
        )
        assertEquals(AutoTunePhase.PARTIAL, partialResult.first.phase)
        assertFalse(partialResult.first.retryScheduled)
        assertEquals(32_000L + AutoTuneScheduler.PARTIAL_SUPPRESS_MS, partialResult.first.partialSuppressUntilMonoMs)
    }

    @Test
    fun serviceRecoveryRecalculatesExpiredManualDeadlineAndTreatsRetryAfterAsLowerBound() {
        val limits = ProbeLimits()
        val queue = ServiceRecovery(limits) { 0L }
        val scope = ProbeScope("pack_base", "youtube")
        queue.align(context)
        queue.demand(scope, 0L)
        assertTrue(queue.start(requireNotNull(queue.next(0L, false)), 0L))
        queue.complete(blocked, 2_000L, true)
        queue.demand(scope, 10_000L, manual = true)
        assertTrue(queue.start(requireNotNull(queue.next(10_000L, false)), 10_000L))
        queue.complete(AvailabilityDiagReportDto(error = "native_call_failed"), 12_000L, true)
        val recalc = requireNotNull(queue.next(12_000L, false))
        assertEquals(12_000L + 180_000L, recalc.deadline)
        assertEquals(2, recalc.attempt)

        val shortRetryAfter = verified.copy(
            targets = listOf(
                target.copy(
                    host = "short.example",
                    httpStatus = 503,
                    status = ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    retryAfter = "5",
                ),
            ),
        )
        val q2 = ServiceRecovery(limits) { 0L }
        q2.align(context)
        limits.observe(shortRetryAfter, now = 1_000L, wall = 0L)
        assertTrue(limits.hasActiveDeadline(listOf("short.example"), 2_000L))
        assertFalse(limits.hasActiveDeadline(listOf("short.example"), 6_001L))
        q2.complete(shortRetryAfter, 1_000L, true)
        assertEquals(61_000L, q2.next(1_000L, false)?.deadline)
    }

    @Test
    fun routeTrialsStabilizesReplacementAgainstSmallRttFluctuations() {
        val trial = RouteTrials()
        val scope = ProbeScope("pack_base", "youtube", "youtube.api", "youtubei.googleapis.com")
        val host = requireNotNull(scope.host)
        val oldBinding = ResolvedDomainStrategy(DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.SPLIT, rttMs = 120)
        val newBinding = ResolvedDomainStrategy(DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.MSS_SPLIT, rttMs = 100)
        val prev = learned.copy(
            categoryModes = mapOf(host to TcpDesyncMode.SPLIT),
            resolvedServiceStrategies = mapOf("pack_base:youtube@$host" to oldBinding),
        )
        val cand = learned.copy(
            categoryModes = mapOf(host to TcpDesyncMode.MSS_SPLIT),
            resolvedServiceStrategies = mapOf("pack_base:youtube@$host" to newBinding),
        )
        trial.applied(context, prev, cand, setOf(scope), 1_000L)
        val similarReport = verified.copy(
            targets = listOf(
                target.copy(
                    host = host,
                    tlsRttMs = 100,
                    strategies = listOf(
                        org.bootfi.android.model.StrategyProbeResultDto(strategy = "split", ok = true, tlsRttMs = 130),
                        org.bootfi.android.model.StrategyProbeResultDto(strategy = "mss_split", ok = true, tlsRttMs = 100),
                    ),
                ),
            ),
        )
        val held = trial.stabilize(context, prev, cand, similarReport, 60_000L)
        assertEquals(TcpDesyncMode.SPLIT, held.categoryModes[host])
        assertEquals(oldBinding, held.resolvedServiceStrategies["pack_base:youtube@$host"])

        val afterHold = trial.stabilize(context, prev, cand, similarReport, 122_000L)
        assertEquals(TcpDesyncMode.MSS_SPLIT, afterHold.categoryModes[host])
    }

    @Test
    fun reserveDemotesPrimaryStrategyAndDegradedRecoveryRequiresTwoTransfers() {
        val health = AutoTuneHealth()
        val reserve = ServiceRuntimeHealthDto(
            fallbackCount = 1,
            fallbackSuccessCount = 1,
            lastFailedStrategy = "raw_oob",
        )
        val reserveObs = health.observe(context, mapOf("youtube.video" to reserve), 1_000L)
        assertEquals(0, reserveObs.schedulerFailures)
        assertTrue("youtube.video" in reserveObs.reserveRoles)
        assertTrue("raw_oob" in health.snapshot(context, 1_500L)["youtube.video"].orEmpty())

        val failing = ServiceRuntimeHealthDto(failureCount = 2, consecutiveFailures = 2, lastFailedStrategy = "split")
        val degObs = health.observe(context, mapOf("youtube.api" to failing), 2_000L)
        assertTrue("youtube.api" in degObs.affectedRoles)

        val oneOk = failing.copy(successCount = 1, consecutiveFailures = 0)
        val firstRecovery = health.observe(context, mapOf("youtube.api" to oneOk), 3_000L)
        assertFalse("youtube.api" in firstRecovery.confirmedRecoveredRoles)

        val twoOk = oneOk.copy(successCount = 2, consecutiveFailures = 0)
        val secondRecovery = health.observe(context, mapOf("youtube.api" to twoOk), 4_000L)
        assertTrue("youtube.api" in secondRecovery.confirmedRecoveredRoles)
    }

    @Test
    fun cachedBadgesMultiPackIsolationAndProgressConfirmationWork() {
        val packA = profile.domainProfiles.first().copy(
            id = "pack_a",
            rules = listOf(profile.domainProfiles.first().rules.first { it.id == "youtube" }),
        )
        val packB = packA.copy(id = "pack_b")
        val multiProfile = profile.copy(
            nodes = profile.nodes + org.bootfi.android.model.NodeConfig(
                id = "ext_proxy",
                name = "Proxy",
                enabled = true,
                kind = org.bootfi.android.model.NodeKind.HttpsProxy(host = "proxy.example", port = 443),
            ),
            domainProfiles = listOf(packA, packB),
        )
        val cached = learned.copy(
            updatedAtMs = 1_234L,
            serviceStatuses = mapOf("pack_a:youtube" to "ok", "pack_b:youtube" to "dpi_tls"),
        )
        val badges = AutonomousStrategyPlanner.buildServiceBadges(null, cached, multiProfile)
        val badgeA = badges.first { it.profileId == "pack_a" && it.category == "youtube" }
        val badgeB = badges.first { it.profileId == "pack_b" && it.category == "youtube" }
        assertTrue(badgeA.confirmed)
        assertEquals(1_234L, badgeA.checkedAtMs)
        assertFalse(badgeB.confirmed)

        val afterOk = AutonomousStrategyPlanner.applyProgressEvent(
            AutoTuneSnapshot(),
            DiagProgressEventDto(stage = "direct", progressPct = 30, category = "youtube", status = "ok_direct"),
        )
        assertTrue(afterOk.services.first { it.category == "youtube" }.confirmed)

        val afterLimit = AutonomousStrategyPlanner.applyProgressEvent(
            AutoTuneSnapshot(),
            DiagProgressEventDto(
                stage = "direct",
                progressPct = 30,
                category = "youtube",
                status = "service_unavailable",
                rootCause = "service_rate_limited",
                detail = "HTTP 429",
            ),
        )
        val limitBadge = afterLimit.services.first { it.category == "youtube" }
        assertEquals("rate_limit", limitBadge.status)
        assertFalse(limitBadge.confirmed)

        val afterProxyAuth = AutonomousStrategyPlanner.applyProgressEvent(
            AutoTuneSnapshot(),
            DiagProgressEventDto(
                stage = "external_nodes",
                progressPct = 88,
                category = "discord",
                status = "service_unavailable",
                rootCause = "service_access_denied",
                detail = "HTTP proxy auth error: 407",
            ),
        )
        assertEquals("proxy_auth", afterProxyAuth.services.first { it.category == "discord" }.status)
    }

    @Test
    fun errorTranslatorSeparatesDiagnosticHttpFromGitHubErrors() {
        val ru503 = BootfiErrorTranslator.translateError("HTTP 503", isRussian = true)
        assertFalse(ru503.contains("GitHub"))
        assertTrue(ru503.contains("503"))
        val ru429 = BootfiErrorTranslator.translateError("HTTP 429", isRussian = true)
        assertFalse(ru429.contains("GitHub"))
        assertTrue(ru429.contains("429"))
        val ru407 = BootfiErrorTranslator.translateError("HTTP proxy auth error: 407", isRussian = true)
        assertTrue(ru407.contains("407"))
        val en407 = BootfiErrorTranslator.translateError("HTTP proxy auth error: 407", isRussian = false)
        assertTrue(en407.contains("407"))
        val ruGh = BootfiErrorTranslator.translateError("HTTP 403 from GitHub", isRussian = true)
        assertTrue(ruGh.contains("GitHub"))
    }

    @Test
    fun regression_modelsAliasesAndStrategyHelpersMatchRustNames() {
        assertEquals("raw_multisplit", TcpDesyncMode.RAW_MULTI_SPLIT.wireName())
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, TcpDesyncMode.fromRustStrategy("raw_multi_split"))
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, TcpDesyncMode.fromRustStrategy("raw_multisplit"))
        assertEquals(TcpDesyncMode.DIS_OOB, TcpDesyncMode.fromRustStrategy("disoob"))
        assertEquals(TcpDesyncMode.OOB, TcpDesyncMode.fromRustStrategy("raw_oob"))
        assertTrue(TcpDesyncMode.RAW_MULTI_SPLIT.matchesRustStrategy("raw_multi_split"))
        assertTrue(TcpDesyncMode.DIS_OOB.matchesRustStrategy("disoob"))

        val json = org.bootfi.android.data.BootfiJson
        assertEquals(
            TcpDesyncMode.RAW_MULTI_SPLIT,
            json.decodeFromString(TcpDesyncMode.serializer(), "\"raw_multi_split\""),
        )
        assertEquals(
            org.bootfi.android.model.BlockRootCause.PATH_DPI_16K_THROTTLE,
            json.decodeFromString(org.bootfi.android.model.BlockRootCause.serializer(), "\"path_dpi16k_throttle\""),
        )
        assertEquals(
            ServiceCheckStatus.DPI_THROTTLE_16K,
            json.decodeFromString(ServiceCheckStatus.serializer(), "\"dpi_throttle16k\""),
        )
    }

    @Test
    fun regression_plannerMssPassingTokensHealthStallAndScopedBlockedSibling() {
        assertEquals(88, AutonomousStrategyPlanner.requiredTcpMssForMode(TcpDesyncMode.STMS_TINY_SPLIT))
        assertTrue(AutonomousStrategyPlanner.isPassingStatusToken("raw_multisplit", null))
        assertTrue(AutonomousStrategyPlanner.isPassingStatusToken("ws_relay_cf", null))
        assertTrue(AutonomousStrategyPlanner.isPassingStatusToken("mtproto_port_443", null))

        // Stall triggers degradation even when earlier successes exist.
        val prevHealth = mapOf(
            "youtube.video" to ServiceRuntimeHealthDto(successCount = 10, stallCount = 0),
        )
        val curHealth = mapOf(
            "youtube.video" to ServiceRuntimeHealthDto(successCount = 20, stallCount = 1),
        )
        val eval = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prevHealth, curHealth)
        assertTrue("youtube.video" in eval.degradedCategories)

        // Reserve-only successes do not confirm recovery on AutoTuneHealth.
        val health = AutoTuneHealth()
        health.observe(context, mapOf("youtube.video" to ServiceRuntimeHealthDto(failureCount = 2, stallCount = 1)), 1_000)
        val reserveOnly = health.observe(
            context,
            mapOf("youtube.video" to ServiceRuntimeHealthDto(failureCount = 2, stallCount = 1, fallbackSuccessCount = 3)),
            2_000,
        )
        assertTrue(reserveOnly.confirmedRecoveredRoles.isEmpty())

        // Recovery stage in progress event upgrades a previous Stage-2 blocked status.
        val blockedSnap = AutoTuneSnapshot(
            phase = AutoTunePhase.PROBING,
            services = listOf(
                org.bootfi.android.model.AutoTuneServiceBadge(
                    category = "youtube",
                    label = "YouTube",
                    status = "blocked",
                    isProbing = true,
                ),
            ),
        )
        val upgraded = AutonomousStrategyPlanner.applyProgressEvent(
            blockedSnap,
            DiagProgressEventDto(stage = "alt_ip", progressPct = 60, elapsedMs = 2_000, category = "youtube", status = "ok_with_desync"),
        )
        assertEquals("bypass", upgraded.services.first { it.category == "youtube" }.status)

        // Scoped blocked sibling (profileId != null) is caught even when another host passes via desync.
        val report = verified.copy(
            targets = listOf(
                target.copy(host = "www.youtube.com", status = ServiceCheckStatus.OK_WITH_DESYNC, bestDesync = "raw_split"),
                target.copy(id = "yt_gw", host = "i.ytimg.com", status = ServiceCheckStatus.DPI_TLS_BLOCK),
            ),
        )
        assertEquals(1, AutonomousStrategyPlanner.effectiveBlockedCount(report))
    }

    @Test
    fun regression_probeVerifyWithoutPreviousAndFullPreservesSkippedHosts() {
        val probe = AutoTuneProbe(profile, consent, null, emptyMap(), launch, "wifi")
        val res = requireNotNull(probe.run({ true }) { req ->
            verified.copy(mode = req.mode)
        })
        assertNotNull(res.learn(profile, null, 1_000))

        val limits = ProbeLimits()
        val now = 10_000L
        limits.observe(
            verified.copy(
                targets = listOf(
                    target.copy(
                        host = "i.ytimg.com",
                        httpStatus = 429,
                        status = ServiceCheckStatus.SERVICE_UNAVAILABLE,
                        retryAfter = "120",
                    ),
                ),
            ),
            now = now,
            wall = 0L,
        )
        val prevLearned = learned.copy(
            resolvedServiceStrategies = mapOf(
                "pack_base:youtube@i.ytimg.com" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
            ),
            serviceStatuses = mapOf("youtube" to "ok"),
        )
        val fullReport = verified.copy(
            mode = AvailabilityDiagMode.FULL,
            targets = listOf(
                target.copy(
                    id = "discord_web",
                    category = "discord",
                    serviceId = "discord",
                    host = "discord.com",
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
            ),
            summary = verified.summary.copy(
                resolvedServiceStrategies = mapOf(
                    "pack_base:discord" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
                ),
            ),
        )
        val merged = requireNotNull(AutoTuneResult.from(fullReport, AvailabilityDiagMode.FULL).learn(profile, prevLearned, 1_000))
        assertTrue("pack_base:youtube@i.ytimg.com" in merged.resolvedServiceStrategies)
        assertTrue("pack_base:discord" in merged.resolvedServiceStrategies)
    }

    @Test
    fun regression_serviceRecoveryManualPersistenceAndRouteTrialsStabilize() {
        val dc2 = ProbeScope.forRole(profile, "telegram.dc2.chat")
        val dc4 = ProbeScope.forRole(profile, "telegram.dc4.chat")
        assertTrue(dc2?.host in setOf("149.154.167.50", "kws2.web.telegram.org"))
        assertEquals("kws4.web.telegram.org", dc4?.host)
        assertEquals(60 * 60_000L, ProbeLimits.retryDelay("999999", 0L))

        val limits = ProbeLimits()
        val queue = ServiceRecovery(limits) { 0L }
        queue.align(context)
        val parent = ProbeScope("pack_base", "youtube")
        val child = ProbeScope("pack_base", "youtube", "youtube.api", "youtubei.googleapis.com")
        queue.pause(parent)
        queue.demand(child, 0L, manual = true)
        assertNull(queue.pausedScope)
        val next = requireNotNull(queue.next(0L, false, manualOnly = true))
        assertTrue(next.manual)
        // Survives > 30s recentDemand window because manual == true.
        assertTrue(queue.start(next, 45_000L))

        val trials = RouteTrials()
        val prev = learned.copy(
            desyncMode = TcpDesyncMode.MSS_SPLIT,
            tcpMss = 88,
            categoryModes = emptyMap(),
            resolvedServiceStrategies = mapOf(
                "pack_base:youtube" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
            ),
        )
        val cand = prev.copy(
            desyncMode = TcpDesyncMode.OOB,
            tcpMss = 88,
            categoryModes = mapOf("youtube" to TcpDesyncMode.OOB),
            resolvedServiceStrategies = mapOf(
                "pack_base:youtube" to ResolvedDomainStrategy(DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.OOB),
            ),
        )
        trials.applied(context, prev, cand, setOf(parent), 1_000L)
        val stabilized = trials.stabilize(
            context,
            prev,
            cand,
            verified.copy(targets = listOf(target.copy(status = ServiceCheckStatus.OK_DIRECT))),
            2_000L,
        )
        assertFalse("youtube" in stabilized.categoryModes)
        assertNull(stabilized.tcpMss)
    }

    @Test
    fun regression_schedulerBatterySaverManualSupersedePauseAndCooldownClear() {
        // Battery saver cancels active background probe.
        val (_, saverEffects) = AutoTuneScheduler.reduce(
            probing,
            start,
            1_000L,
            SchedulerBudget(batterySaverActive = true),
        )
        assertEquals(listOf(SchedulerEffect.CancelActiveProbe), saverEffects)

        // Manual global probe supersedes running background scoped probe.
        val scopedStart = start.copy(scope = ProbeScope("pack_base", "youtube"))
        val scopedProbing = AutoTuneScheduler.reduce(SchedulerState(), scopedStart, 1_000L).first
        val (_, supersedeEffects) = AutoTuneScheduler.reduce(
            scopedProbing,
            start.copy(isOneShotManual = true, scope = null),
            2_000L,
        )
        assertTrue(supersedeEffects.any { it is SchedulerEffect.CancelActiveProbe })
        assertTrue(supersedeEffects.any { it is SchedulerEffect.LaunchProbe && it.isOneShotManual && it.scope == null })

        // PauseScope without interruptedRetry does not impose a spurious 60s cooldown.
        val (paused, pauseEffects) = AutoTuneScheduler.reduce(scopedProbing, SchedulerEvent.PauseScope, 2_000L)
        assertEquals(listOf(SchedulerEffect.CancelActiveProbe), pauseEffects)
        assertEquals(0L, paused.nextRetryAllowedMonoMs)

        // NetworkPartialCooldownRegistry.clearForNetwork removes only matching networkKey.
        val reg = NetworkPartialCooldownRegistry()
        val k1 = NetworkPartialCooldownRegistry.Key("wifi:a", "p", 1, 1)
        val k2 = NetworkPartialCooldownRegistry.Key("wifi:b", "p", 1, 1)
        reg.recordPartial(k1, 50_000L, 1, setOf("youtube"))
        reg.recordPartial(k2, 50_000L, 1, setOf("discord"))
        reg.clearForNetwork("wifi:a")
        assertNull(reg.activeEntry(k1, 1_000L))
        assertNotNull(reg.activeEntry(k2, 1_000L))
    }

    @Test
    fun regression_knowledgeStoreReportBuilderAvailabilityAndDefaultsMigrations() {
        // NetworkKnowledgeStore: single-entry compaction, updatedAtMs <= 0 pruning, get/listAll consistency.
        val memStorage = object : org.bootfi.android.data.ProfileStorage {
            private val data = mutableMapOf<String, String>()
            private val bools = mutableMapOf<String, Boolean>()
            override fun getString(key: String): String? = data[key]
            override fun putString(key: String, value: String) {
                data[key] = value
            }
            override fun getBoolean(key: String, default: Boolean): Boolean = bools[key] ?: default
            override fun putBoolean(key: String, value: Boolean) {
                bools[key] = value
            }
            override fun remove(key: String) {
                data.remove(key)
                bools.remove(key)
            }
        }
        val store = org.bootfi.android.data.NetworkKnowledgeStore(memStorage)
        val now = 100_000L
        val zeroEntry = org.bootfi.android.model.NetworkKnowledgeEntryV2(
            networkKey = "zero",
            desyncMode = TcpDesyncMode.AUTO,
            updatedAtMs = 0L,
        )
        store.put(zeroEntry, rememberPersistent = true, nowMs = now)
        assertNull(store.get("zero", rememberPersistent = true, nowMs = now))
        assertTrue(store.listAll(rememberPersistent = true, nowMs = now).isEmpty())

        val bigDetails = (1..40).associate { i ->
            "pack_base:svc_$i" to ResolvedDomainStrategy(detail = "x".repeat(2_000))
        }
        store.put(
            org.bootfi.android.model.NetworkKnowledgeEntryV2(
                networkKey = "big",
                desyncMode = TcpDesyncMode.AUTO,
                updatedAtMs = now,
                resolvedServiceStrategies = bigDetails,
            ),
            rememberPersistent = true,
            nowMs = now,
        )
        val loaded = store.get("big", rememberPersistent = true, nowMs = now)
        assertNotNull(loaded)
        assertNull(loaded?.resolvedServiceStrategies?.values?.firstOrNull()?.detail)

        // DiagnosticReportBuilder: newest-first ordering and nested action.node_id alias extraction.
        val evOld = org.bootfi.android.model.EngineEventDto(
            timestampMs = 1_000L,
            kind = kotlinx.serialization.json.buildJsonObject {
                put("event", kotlinx.serialization.json.JsonPrimitive("route"))
                put(
                    "action",
                    kotlinx.serialization.json.buildJsonObject {
                        put("action", kotlinx.serialization.json.JsonPrimitive("allow"))
                        put("node_id", kotlinx.serialization.json.JsonPrimitive("wg1"))
                    },
                )
            },
        )
        val evNew = org.bootfi.android.model.EngineEventDto(
            timestampMs = 5_000L,
            kind = kotlinx.serialization.json.buildJsonObject {
                put("event", kotlinx.serialization.json.JsonPrimitive("route"))
                put("node_id", kotlinx.serialization.json.JsonPrimitive("wg2"))
            },
        )
        val diagSnap = org.bootfi.android.model.DiagnosticSnapshotDto(
            active = true,
            recentEvents = listOf(evOld, evNew),
        )
        val svcSnap = org.bootfi.android.service.ServiceSnapshot(
            sessionId = 1L,
            diagnostics = diagSnap,
            recentEvents = listOf(evOld, evNew),
        )
        val artifact = org.bootfi.android.data.DiagnosticReportBuilder.build(
            requestId = 1L,
            level = org.bootfi.android.model.DiagnosticReportLevel.STANDARD,
            appVersion = "1.0",
            serviceSnapshot = svcSnap,
            rawNativeJson = org.bootfi.android.data.BootfiJson.encodeToString(
                org.bootfi.android.model.DiagnosticSnapshotDto.serializer(),
                diagSnap,
            ),
            profile = profile,
            strategyControlMode = org.bootfi.android.model.StrategyControlMode.AUTONOMOUS,
            applyPhase = "applied",
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = 1L,
            contextFingerprint = "fp",
            generatedAtMs = 6_000L,
        ).getOrThrow()
        val parsedReport = org.bootfi.android.data.BootfiJson.decodeFromString(
            org.bootfi.android.model.SanitizedDiagnosticReportDto.serializer(),
            artifact.contentJson,
        )
        val transitions = requireNotNull(parsedReport.recentTransitions)
        assertEquals(2, transitions.size)
        assertEquals(1L, transitions[0].offsetSec) // newest first (6s - 5s)
        assertEquals("node_1", transitions[0].nodeAlias)
        assertEquals("node_2", transitions[1].nodeAlias)

        // ServiceAvailabilityCalculator: lockDiagnosis, non-whitelist IP_TCP_BLOCKED, runtimeDegraded, TG raw IP.
        val badge = org.bootfi.android.model.AutoTuneServiceBadge(
            category = "telegram",
            label = "Telegram",
            status = "working",
            profileId = "pack_base",
            runtimeDegraded = true,
        )
        val tgReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, whitelistActive = false),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "tg_ip",
                    category = "telegram",
                    serviceId = "telegram",
                    profileId = "pack_base",
                    label = "DC2 IP",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                ),
                ServiceTargetReportDto(
                    id = "tg_ws",
                    category = "telegram",
                    serviceId = "telegram",
                    profileId = "pack_base",
                    label = "DC2 WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    lockDiagnosis = org.bootfi.android.model.LockLayerStateDto(
                        whitelistBlocked = false,
                        tspuBlocked = true,
                        targetSiteBlocked = false,
                        unlocked = true,
                    ),
                ),
            ),
        )
        val avail = org.bootfi.android.model.ServiceAvailabilityCalculator.compute(badge, tgReport)
        assertEquals(1, avail.totalChecks)
        assertEquals(60, avail.percent) // runtimeDegraded caps % at 60
        assertEquals("clear", avail.layers.whitelist)
        assertEquals("blocked", avail.layers.tspu)

        // DomainProfileDefaults.seedDefaultsIfEmpty: strips SMART_DNS from resolvedByHost & migrates g.whatsapp.net isTls=false.
        val basePack = org.bootfi.android.data.DomainProfileDefaults.basePackProfile()
        val legacyWa = basePack.copy(
            rules = basePack.rules.map { r ->
                if (r.id != "whatsapp") r else r.copy(
                    probes = r.probes.map { p -> if (p.host == "g.whatsapp.net") p.copy(isTls = true) else p },
                    resolvedByHost = mapOf(
                        "web.whatsapp.com" to ResolvedDomainStrategy(DomainStrategyMethod.SMART_DNS),
                        "mmg.whatsapp.net" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
                    ),
                )
            },
        )
        val migrated = org.bootfi.android.data.DomainProfileDefaults.seedDefaultsIfEmpty(
            profile.copy(domainProfiles = listOf(legacyWa)),
        )
        val waRule = migrated.domainProfiles.single().rules.first { it.id == "whatsapp" }
        assertFalse("web.whatsapp.com" in waRule.resolvedByHost)
        assertTrue("mmg.whatsapp.net" in waRule.resolvedByHost)
        assertFalse(waRule.probes.first { it.host == "g.whatsapp.net" }.isTls)
    }

    @Test
    fun iter2_autoTuneProbe_preservesPriorNonDirectBindingWhenSiblingProbeSkipped() {
        val rule = org.bootfi.android.model.DomainServiceRule(
            id = "youtube",
            label = "YouTube",
            enabled = true,
            domains = listOf("hosta.example", "hostb.example"),
            probes = listOf(
                org.bootfi.android.model.DomainProbeSpec(host = "hosta.example", port = 443, isTls = true),
                org.bootfi.android.model.DomainProbeSpec(host = "hostb.example", port = 443, isTls = true),
            ),
        )
        val profile = org.bootfi.android.model.ProfileConfig(
            domainProfiles = listOf(
                org.bootfi.android.model.DomainProfileConfig(
                    id = "pack_base",
                    name = "Base",
                    enabled = true,
                    rules = listOf(rule),
                ),
            ),
        )
        val priorServiceBinding = ResolvedDomainStrategy(
            method = DomainStrategyMethod.DPI_DESYNC,
            desyncMode = TcpDesyncMode.SPLIT,
        )
        val priorHostBBinding = ResolvedDomainStrategy(
            method = DomainStrategyMethod.DPI_DESYNC,
            desyncMode = TcpDesyncMode.DISORDER,
        )
        val previous = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.SPLIT,
            updatedAtMs = 1_000L,
            categoryModes = mapOf("youtube" to TcpDesyncMode.SPLIT, "hostb.example" to TcpDesyncMode.DISORDER),
            resolvedServiceStrategies = mapOf(
                "pack_base:youtube" to priorServiceBinding,
                "pack_base:youtube@hostb.example" to priorHostBBinding,
            ),
        )
        val partialReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 400,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 1),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_a",
                    category = "youtube",
                    serviceId = "youtube",
                    profileId = "pack_base",
                    label = "YT A",
                    host = "hosta.example",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tcpOk = true,
                    tlsOk = true,
                ),
            ),
        )
        val learned = AutoTuneResult.from(partialReport, AvailabilityDiagMode.FULL)
            .learn(profile, previous, nowMs = 5_000L)
        assertNotNull(learned)
        assertEquals(priorServiceBinding, learned!!.resolvedServiceStrategies["pack_base:youtube"])
        assertEquals(priorHostBBinding, learned.resolvedServiceStrategies["pack_base:youtube@hostb.example"])
        assertEquals(TcpDesyncMode.DISORDER, learned.categoryModes["hostb.example"])
    }

    @Test
    fun iter3_autoTuneProbe_verifiedBranchPreservesPriorBindingWhenSiblingSkipped() {
        val rule = org.bootfi.android.model.DomainServiceRule(
            id = "youtube",
            label = "YouTube",
            enabled = true,
            domains = listOf("hosta.example", "hostb.example"),
            probes = listOf(
                org.bootfi.android.model.DomainProbeSpec(host = "hosta.example", port = 443, isTls = true),
                org.bootfi.android.model.DomainProbeSpec(host = "hostb.example", port = 443, isTls = true),
            ),
        )
        val profile = org.bootfi.android.model.ProfileConfig(
            domainProfiles = listOf(
                org.bootfi.android.model.DomainProfileConfig(
                    id = "pack_base",
                    name = "Base",
                    enabled = true,
                    rules = listOf(rule),
                ),
            ),
        )
        val priorServiceBinding = ResolvedDomainStrategy(
            method = DomainStrategyMethod.DPI_DESYNC,
            desyncMode = TcpDesyncMode.SPLIT,
        )
        val previous = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.SPLIT,
            updatedAtMs = 1_000L,
            categoryModes = mapOf("youtube" to TcpDesyncMode.SPLIT),
            resolvedServiceStrategies = mapOf("pack_base:youtube" to priorServiceBinding),
        )
        val verifiedPartialReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.VERIFY_ONLY,
            elapsedMs = 200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                directOkCount = 1,
                resolvedServiceStrategies = mapOf(
                    "pack_base:youtube" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
                    "pack_base:youtube@hosta.example" to ResolvedDomainStrategy(DomainStrategyMethod.DIRECT),
                ),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_a",
                    category = "youtube",
                    serviceId = "youtube",
                    profileId = "pack_base",
                    label = "YT A",
                    host = "hosta.example",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tcpOk = true,
                    tlsOk = true,
                ),
            ),
        )
        val result = AutoTuneResult.from(verifiedPartialReport, AvailabilityDiagMode.VERIFY_ONLY)
        assertEquals(ProbeOutcome.VERIFIED, result.outcome)
        val learned = result.learn(profile, previous, nowMs = 5_000L)
        assertNotNull(learned)
        assertEquals(priorServiceBinding, learned!!.resolvedServiceStrategies["pack_base:youtube"])
    }

    @Test
    fun iter2_scopedProbeDoesNotLeakGlobalTcpMssAndLowercasesHostBinding() {
        val base = learned.copy(
            desyncMode = TcpDesyncMode.AUTO,
            tcpMss = null,
            resolvedServiceStrategies = emptyMap(),
        )
        val scope = ProbeScope(
            profile = "pack_base",
            service = "youtube",
            role = "youtube.api",
            host = "YouTubeI.GoogleAPIs.com",
        )
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                bypassOkCount = 1,
                recommendedDesyncMode = TcpDesyncMode.WINCLAMP_MSS_DISORDER,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.WINCLAMP_MSS_DISORDER),
                resolvedServiceStrategies = mapOf(
                    "pack_base:youtube" to ResolvedDomainStrategy(
                        method = DomainStrategyMethod.DPI_DESYNC,
                        desyncMode = TcpDesyncMode.WINCLAMP_MSS_DISORDER,
                        tcpMss = 88,
                    ),
                ),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_api",
                    category = "youtube",
                    serviceId = "youtube",
                    profileId = "pack_base",
                    label = "YT API",
                    host = "youtubei.googleapis.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "winclamp_mss_disorder",
                    tcpOk = true,
                    tlsOk = true,
                ),
            ),
        )
        val result = AutoTuneResult.from(report, AvailabilityDiagMode.FULL)
        val updated = result.learn(profile, base, nowMs = 10_000L, scope = scope)
        assertNotNull(updated)
        assertNull(updated!!.tcpMss)
        assertTrue("pack_base:youtube@youtubei.googleapis.com" in updated.resolvedServiceStrategies)
        assertFalse("pack_base:youtube@YouTubeI.GoogleAPIs.com" in updated.resolvedServiceStrategies)
    }

    @Test
    fun iter2_verifyOnlyDoesNotEscalateGeoBlockWithoutExternalNodes() {
        val localOnlyProfile = profile.copy(
            nodes = profile.nodes.filter { !it.kind.isExternalTunnel() },
        )
        val launch = SchedulerEffect.LaunchProbe(
            operationId = 42L,
            context = context,
            isOneShotManual = false,
            requireFullSearch = false,
        )
        val geoReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.VERIFY_ONLY,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, blockedCount = 1),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "openai",
                    category = "ai",
                    serviceId = "ai",
                    profileId = "pack_base",
                    label = "AI",
                    host = "api.openai.com",
                    port = 443,
                    status = ServiceCheckStatus.GEO_BLOCKED,
                    tcpOk = true,
                    tlsOk = true,
                ),
            ),
        )
        val seenLocal = mutableListOf<AvailabilityDiagMode>()
        AutoTuneProbe(
            profile = localOnlyProfile,
            consents = PrivacyConsentState(),
            learned = learned,
            penalties = emptyMap(),
            launch = launch,
            networkKey = "wifi:test",
        ).run(isCurrent = { true }) { req ->
            seenLocal += req.mode
            geoReport.copy(mode = req.mode)
        }
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY), seenLocal)

        val withExternalProfile = localOnlyProfile.copy(
            nodes = localOnlyProfile.nodes + org.bootfi.android.model.NodeConfig(
                id = "ext_proxy",
                name = "Proxy",
                enabled = true,
                kind = org.bootfi.android.model.NodeKind.HttpsProxy(host = "proxy.example", port = 443),
            ),
        )
        val seenExternal = mutableListOf<AvailabilityDiagMode>()
        AutoTuneProbe(
            profile = withExternalProfile,
            consents = PrivacyConsentState(),
            learned = learned,
            penalties = emptyMap(),
            launch = launch,
            networkKey = "wifi:test",
        ).run(isCurrent = { true }) { req ->
            seenExternal += req.mode
            geoReport.copy(mode = req.mode)
        }
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY, AvailabilityDiagMode.FULL), seenExternal)
    }

    @Test
    fun iter2_reserveOnlySuccessDoesNotPopulateSchedulerCleanSuccesses() {
        val prev = mapOf(
            "youtube.video" to ServiceRuntimeHealthDto(fallbackCount = 0, fallbackSuccessCount = 0, successCount = 2),
        )
        val cur = mapOf(
            "youtube.video" to ServiceRuntimeHealthDto(
                fallbackCount = 1,
                fallbackSuccessCount = 2,
                successCount = 2,
                consecutiveFailures = 0,
                lastFailedStrategy = "raw_oob",
            ),
        )
        val eval = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prev, cur)
        assertTrue("youtube.video" in eval.reserveRoles)
        assertEquals(0, eval.schedulerSuccesses)
    }

    @Test
    fun iter2_manualGlobalPreemptingScopedProbePreservesInterruptedRetry() {
        val scope = ProbeScope("pack_base", "youtube", "youtube.video", "rr1.googlevideo.com")
        val initial = SchedulerState(
            phase = AutoTunePhase.PROBING,
            activeOperationId = 1L,
            lastOperationId = 1L,
            activeContext = context,
            runningScope = scope,
            pendingIsOneShotManual = false,
            interruptedRetry = org.bootfi.android.service.RetryReason.FAILURE,
            nextRetryAllowedMonoMs = 120_000L,
        )
        val (afterPreempt, preemptEffects) = AutoTuneScheduler.reduce(
            state = initial,
            event = SchedulerEvent.SignalEvaluate(
                reason = "manual_global",
                context = context,
                hasNetwork = true,
                hasCaptivePortal = false,
                backgroundPermitted = true,
                hasFreshCache = false,
                isManualMode = false,
                isOneShotManual = true,
                scope = null,
            ),
            monotonicNowMs = 10_000L,
        )
        assertTrue(preemptEffects.any { it is SchedulerEffect.CancelActiveProbe })
        assertEquals(org.bootfi.android.service.RetryReason.FAILURE, afterPreempt.interruptedRetry)

        val (afterCancel, cancelEffects) = AutoTuneScheduler.reduce(
            state = afterPreempt,
            event = SchedulerEvent.ProbeCompleted(
                operationId = afterPreempt.activeOperationId!!,
                context = context,
                baseInternetOk = false,
                effectiveBlockedCount = 0,
                isCancelled = true,
            ),
            monotonicNowMs = 15_000L,
        )
        assertEquals(AutoTunePhase.DEGRADED_RETRY, afterCancel.phase)
        assertEquals(org.bootfi.android.service.RetryReason.FAILURE, afterCancel.retryReason)
        assertEquals(120_000L, afterCancel.nextRetryAllowedMonoMs)
        assertTrue(cancelEffects.any { it is SchedulerEffect.ScheduleRetryTimer })
    }

    @Test
    fun iter2_probeScopeForRoleNormalizesHostCaseAndNanoAliasesMap() {
        val basePack = profile.domainProfiles.first()
        val mixedRule = basePack.rules.first { it.id == "youtube" }.copy(
            probes = listOf(
                org.bootfi.android.model.DomainProbeSpec(
                    host = "YouTubeI.GoogleAPIs.COM.",
                    port = 443,
                    isTls = true,
                ),
            ),
        )
        val mixedProfile = profile.copy(
            domainProfiles = listOf(basePack.copy(rules = listOf(mixedRule))),
        )
        val scope = ProbeScope.forRole(mixedProfile, "youtube.api")
        assertNotNull(scope)
        assertEquals("youtubei.googleapis.com", scope!!.host)

        assertEquals(TcpDesyncMode.RAW_SPLIT, TcpDesyncMode.fromRustStrategy("raw_split_sni"))
        assertEquals(TcpDesyncMode.RAW_SPLIT, TcpDesyncMode.fromRustStrategy("split_sni"))
        assertEquals(TcpDesyncMode.FAKE_TTL_TLSREC, TcpDesyncMode.fromRustStrategy("geneva_composite"))
        assertEquals(TcpDesyncMode.SNI_MICRO_LADDER, TcpDesyncMode.fromRustStrategy("sni_padding_split"))
    }

    @Test
    fun iter2_fullPartialMergePreservesPriorCategoryModeWhenSiblingRateLimited() {
        val prior = learned.copy(
            categoryModes = mapOf("youtube" to TcpDesyncMode.SPLIT),
        )
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                bypassOkCount = 1,
                recommendedDesyncMode = TcpDesyncMode.RAW_SPLIT,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.RAW_SPLIT),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_web",
                    category = "youtube",
                    serviceId = "youtube",
                    profileId = "pack_base",
                    label = "YT Web",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_split",
                    tcpOk = true,
                    tlsOk = true,
                ),
                ServiceTargetReportDto(
                    id = "yt_api",
                    category = "youtube",
                    serviceId = "youtube",
                    profileId = "pack_base",
                    label = "YT API",
                    host = "youtubei.googleapis.com",
                    port = 443,
                    status = ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    httpStatus = 429,
                    tcpOk = true,
                    tlsOk = true,
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    serviceId = "discord",
                    profileId = "pack_base",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tcpOk = true,
                    tlsOk = true,
                ),
            ),
        )
        val result = AutoTuneResult.from(report, AvailabilityDiagMode.FULL)
        val merged = result.learn(profile, prior, nowMs = 20_000L)
        assertNotNull(merged)
        assertEquals(TcpDesyncMode.SPLIT, merged!!.categoryModes["youtube"])
    }
}
