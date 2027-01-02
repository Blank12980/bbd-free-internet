package org.bootfi.android

import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.PersonalWorkerStore
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.QuicEvidenceDto
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.StrategyProbeResultDto
import org.bootfi.android.model.StrategySearchFlagsDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneHealth
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.SchedulerBudget
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StrategySearchEvolutionTests {
    @Test
    fun localCompatDefaultJsonOmitsOptionalStage4And5FieldsAndNanoIsOffByDefault() {
        val defaultCompat = NodeKind.LocalCompat()
        val encoded = BootfiJson.encodeToString(defaultCompat)
        assertFalse("default JSON must omit quic_fake_crypto", encoded.contains("quic_fake_crypto"))
        assertFalse("default JSON must omit fake_sni_whitelist", encoded.contains("fake_sni_whitelist"))
        assertFalse("default JSON must omit search_flags", encoded.contains("search_flags"))

        val flags = StrategySearchFlagsDto()
        assertFalse("Nano must be disabled in live traffic by default", flags.nanoLiveEnabled)
        assertFalse("H3 QUIC auto-allow must be disabled by default", flags.quicAutoAllowH3)
        assertTrue(flags.freezeDetection)
        assertTrue(flags.sharedHostSearch)
        assertTrue(flags.bayesianScoring)

        // New Stage 4.1 & 4.3 TcpDesyncMode tokens round-trip cleanly.
        assertEquals(TcpDesyncMode.FAKE_TTL_WHITELIST, TcpDesyncMode.fromRustStrategy("fake_ttl_whitelist"))
        assertEquals(TcpDesyncMode.DISORDER_TLSREC, TcpDesyncMode.fromRustStrategy("disorder_tlsrec"))
        assertEquals(TcpDesyncMode.OOB_TLSREC, TcpDesyncMode.fromRustStrategy("oob_tlsrec"))

        // Stage 2 + 4 + 5 DTO parity round-trip.
        val snap = BootfiJson.decodeFromString<DiagnosticSnapshotDto>(
            """{"session_id":1,"active":true,"false_success_truncated_count":0,"max_handshakes_per_host_10s":7,"revoked_winners_count":2,"last_first_working_answer_ms":340}""",
        )
        assertEquals(7, snap.maxHandshakesPerHost10s)
        assertEquals(2L, snap.revokedWinnersCount)
        assertEquals(340, snap.lastFirstWorkingAnswerMs)

        val probe = BootfiJson.decodeFromString<StrategyProbeResultDto>(
            """{"strategy":"fake_ttl_whitelist","ok":true,"body_verified_64kb":true,"pq_hello_ok":true}""",
        )
        assertEquals(true, probe.bodyVerified64kb)
        assertEquals(true, probe.pqHelloOk)

        val quic = BootfiJson.decodeFromString<QuicEvidenceDto>(
            """{"version":1,"udp_reply":true,"decoy_v2_ok":false,"fake_crypto_ok":true}""",
        )
        assertEquals(false, quic.decoyV2Ok)
        assertEquals(true, quic.fakeCryptoOk)
    }

    @Test
    fun networkKnowledgeStoreHolds16FullEntriesWithStrategyStatsInside64KbBudget() {
        val storage = InMemoryProfileStorage()
        val store = NetworkKnowledgeStore(storage)
        val nowMs = 1_700_000_000_000L

        val richStats = (1..36).associate { idx ->
            "silent_drop:strat_$idx" to listOf(idx, idx + 3)
        }
        for (i in 1..16) {
            store.put(
                entry = NetworkKnowledgeEntryV2(
                    networkKey = "cellular:net_$i",
                    desyncMode = TcpDesyncMode.EARLY_TWO,
                    categoryModes = mapOf(
                        "youtube" to TcpDesyncMode.FAKE_TTL_WHITELIST,
                        "discord" to TcpDesyncMode.TLSREC_MICRO_16,
                    ),
                    updatedAtMs = nowMs + i * 1000L,
                    directOkCount = 1,
                    bypassOkCount = 3,
                    serviceStatuses = mapOf("youtube" to "fake_ttl_whitelist", "discord" to "tlsrec_micro_16"),
                    strategyStats = richStats,
                    verifiedQuicServices = listOf("youtube"),
                    recommendedFakeSni = "gosuslugi.ru",
                ),
                rememberPersistent = true,
                nowMs = nowMs + 20_000L,
            )
        }

        val raw = storage.getString(NetworkKnowledgeStore.KEY_NETWORK_KNOWLEDGE_V2)
        assertNotNull(raw)
        val byteLen = raw!!.toByteArray(Charsets.UTF_8).size
        assertTrue(
            "16 full network entries with strategyStats must fit inside 64 KiB (got $byteLen bytes)",
            byteLen <= NetworkKnowledgeStore.MAX_BYTES,
        )
        assertEquals(16, store.count(rememberPersistent = true, nowMs = nowMs + 20_000L))
        val loaded = store.get("cellular:net_16", rememberPersistent = true, nowMs = nowMs + 20_000L)
        assertNotNull(loaded)
        assertEquals("gosuslugi.ru", loaded!!.recommendedFakeSni)
        assertEquals(listOf("youtube"), loaded.verifiedQuicServices)
        assertTrue(loaded.strategyStats.isNotEmpty())
    }

    @Test
    fun suspectedBoundaryStallTriggersTargetedAutoTuneWithoutPrematurePenaltyAndRespectsRateCap() {
        val prev = mapOf(
            "discord" to ServiceRuntimeHealthDto(
                successCount = 1,
                activeStrategy = "raw_split",
                suspectedBoundaryStallCount = 0,
            ),
        )
        val cur = mapOf(
            "discord" to ServiceRuntimeHealthDto(
                successCount = 1,
                activeStrategy = "raw_split",
                lastFailedStrategy = "raw_split",
                suspectedBoundaryStallCount = 1,
            ),
        )

        val eval = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prev, cur)
        assertTrue("discord" in eval.degradedCategories)
        assertTrue("discord" in eval.suspectedBoundaryStallRoles)
        assertTrue(
            "Level 2 boundary stall suspicion must NOT prematurely penalize strategy",
            eval.newlyPenalized["discord"].isNullOrEmpty(),
        )

        // Verify AutoTuneHealth promotes suspected boundary stall into affectedRoles immediately.
        val health = AutoTuneHealth()
        val ctx = AutoTuneContextFingerprint(1L, 1L, "default", 1L, 1L, 1L)
        health.observe(ctx, prev, nowMs = 1_000L)
        val observed = health.observe(ctx, cur, nowMs = 6_500L)
        assertTrue("discord" in observed.affectedRoles)

        // Verify AutoTuneScheduler enforces its 3-retries-per-30-minutes hard limit.
        val budget = SchedulerBudget()
        assertEquals(3, budget.maxRetriesPerWindow)
        assertEquals(30L * 60_000L, budget.windowMs)
        var state = SchedulerState()
        var launchedCount = 0
        var t = 100_000L
        for (attempt in 1..6) {
            val (s1, eff1) = AutoTuneScheduler.reduce(
                state = state,
                event = SchedulerEvent.SignalEvaluate(
                    reason = "boundary_stall_$attempt",
                    context = ctx,
                    hasNetwork = true,
                    hasCaptivePortal = false,
                    backgroundPermitted = true,
                    hasFreshCache = false,
                    isManualMode = false,
                    isMetered = false,
                ),
                monotonicNowMs = t,
                budget = budget,
                nextOperationId = attempt.toLong(),
            )
            state = s1
            val launch = eff1.filterIsInstance<SchedulerEffect.LaunchProbe>().firstOrNull()
            if (launch != null) {
                launchedCount++
                val (s2, _) = AutoTuneScheduler.reduce(
                    state = state,
                    event = SchedulerEvent.ProbeCompleted(
                        operationId = launch.operationId,
                        context = ctx,
                        baseInternetOk = true,
                        effectiveBlockedCount = 1,
                        isCancelled = false,
                    ),
                    monotonicNowMs = t + 2_000L,
                    budget = budget,
                    nextOperationId = 100L + attempt,
                )
                state = s2
            }
            t += 35_000L
        }
        assertTrue("Scheduler must cap rapid retries within 30 min window (launched=$launchedCount)", launchedCount <= 4)
    }

    @Test
    fun providerPriorsPersistAutomaticallyAndQuicOverlayNeverMutatesUserProfile() {
        val storage = InMemoryProfileStorage()
        val pwStore = PersonalWorkerStore(storage)
        val nowMs = 1_700_000_000_000L
        pwStore.save(
            PersonalWorkerConfig(
                enabled = true,
                baseUrl = "https://worker.example.workers.dev",
                roles = PersonalWorkerRoles(enableTelemetryAndPriors = true),
            ),
        )
        pwStore.saveProviderPriors(
            priors = mapOf("early_two" to listOf(9, 10), "fake_ttl_whitelist" to listOf(4, 5)),
            nowMs = nowMs,
        )
        val cached = pwStore.cachedProviderPriors(nowMs + 60_000L)
        assertEquals(listOf(9, 10), cached["early_two"])
        assertEquals(listOf(4, 5), cached["fake_ttl_whitelist"])

        val profile = BootfiDefaultPresets.defaultServicesProfile()
        val consents = PrivacyConsentState()
        val req = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = profile,
            consents = consents,
            compat = NodeKind.LocalCompat(),
            mode = AvailabilityDiagMode.FULL,
            strategyStats = mapOf("silent_drop:early_two" to listOf(3, 4)),
            strategyStatsUpdatedMs = nowMs,
            providerPriors = cached,
            researchExploration = true,
        )
        assertEquals(cached, req.providerPriors)
        assertEquals(mapOf("silent_drop:early_two" to listOf(3, 4)), req.strategyStats)
        assertTrue(req.researchExploration)

        // Stage 2.4: Core services include 64 KB body-verifiable probes (checkBody20kb = true).
        val basePack = DomainProfileDefaults.basePackProfile()
        for (svc in listOf("youtube", "discord", "whatsapp", "telegram")) {
            val rule = basePack.rules.first { it.id == svc }
            assertTrue(
                "Service $svc should include at least one 64 KB body-checked probe",
                rule.probes.any { it.checkBody20kb },
            )
        }

        // Stage 4.2: Research quicAutoAllowH3 unblocks QUIC 443 in temporary overlay ONLY,
        // leaving UserProfile untouched.
        val profileWithQuicFlag = profile.copy(
            nodes = profile.nodes.map { n ->
                val c = n.kind as? NodeKind.LocalCompat ?: return@map n
                n.copy(kind = c.copy(searchFlags = StrategySearchFlagsDto(quicAutoAllowH3 = true)))
            },
        )
        val overlay = AutoTuneRuntimeOverlay(
            desyncMode = TcpDesyncMode.EARLY_TWO,
            source = AutoTuneOverlaySource.MEASURED_NOW,
            appliedAtMs = nowMs,
            profileId = profileWithQuicFlag.profileId,
            userRevision = profileWithQuicFlag.revision,
            consentRevision = consents.consentRevision,
            networkGeneration = 1L,
            verifiedQuicServices = listOf("youtube"),
            recommendedFakeSni = "gosuslugi.ru",
        )
        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = profileWithQuicFlag,
            consents = consents,
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 1L,
        )
        val runtimeYt = resolved.runtimeProfile.domainProfiles
            .first { it.id == DomainProfileDefaults.PACK_BASE_ID }
            .rules.first { it.id == "youtube" }
        val userYt = profileWithQuicFlag.domainProfiles
            .first { it.id == DomainProfileDefaults.PACK_BASE_ID }
            .rules.first { it.id == "youtube" }
        assertFalse("Verified QUIC service should have blockQuic443=false in runtime overlay", runtimeYt.blockQuic443)
        assertTrue("UserProfile must remain untouched with blockQuic443=true", userYt.blockQuic443)
        val runtimeCompat = resolved.runtimeProfile.nodes
            .firstNotNullOf { it.kind as? NodeKind.LocalCompat }
        assertTrue(runtimeCompat.quicFakeCrypto)
        assertEquals(listOf("gosuslugi.ru"), runtimeCompat.fakeSniWhitelist)

        // Report summary propagates strategy_stats_delta, verified_quic_services, recommended_fake_sni.
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 2000,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                bypassOkCount = 1,
                strategyStatsDelta = mapOf("rst:fake_ttl_whitelist" to listOf(2, 2)),
                verifiedQuicServices = listOf("youtube"),
                recommendedFakeSni = "gosuslugi.ru",
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "fake_ttl_whitelist",
                ),
            ),
        )
        val (_, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(profile, report, nowMs)
        assertEquals(mapOf("rst:fake_ttl_whitelist" to listOf(2, 2)), learned.strategyStats)
        assertEquals(listOf("youtube"), learned.verifiedQuicServices)
        assertEquals("gosuslugi.ru", learned.recommendedFakeSni)
    }
}
