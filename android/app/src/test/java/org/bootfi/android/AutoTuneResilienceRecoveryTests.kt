package org.bootfi.android

import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.ProbeScope
import org.bootfi.android.service.RouteTrials
import org.bootfi.android.service.ServiceRecovery
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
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

class AutoTuneResilienceRecoveryTests : AutoTuneResilienceFixture() {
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

}
