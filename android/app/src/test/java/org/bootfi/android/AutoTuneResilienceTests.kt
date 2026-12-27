package org.bootfi.android

import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.service.ServiceRecovery
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneHealth
import org.bootfi.android.service.AutoTuneProbe
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.ProbeOutcome
import org.bootfi.android.service.SchedulerBudget
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoTuneResilienceTests : AutoTuneResilienceFixture() {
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

}
