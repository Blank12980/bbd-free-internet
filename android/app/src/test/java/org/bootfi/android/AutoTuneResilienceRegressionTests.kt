package org.bootfi.android

import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.service.ProbeScope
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
import org.bootfi.android.service.AutoTuneProbe
import org.bootfi.android.service.AutoTuneResult
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.ProbeOutcome
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoTuneResilienceRegressionTests : AutoTuneResilienceFixture() {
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
