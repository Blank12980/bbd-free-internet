package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.LearnedNetworkStrategy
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
        health.setKnownBlocked(context, setOf("telegram", "discord"))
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
}
