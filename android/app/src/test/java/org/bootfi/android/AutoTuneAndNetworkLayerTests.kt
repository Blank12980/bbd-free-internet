package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.CandidateNetworkInfo
import org.bootfi.android.service.NetworkIdentityClassifier
import org.bootfi.android.service.OtherVpnDetector
import org.bootfi.android.service.PhysicalLinkObservation
import org.bootfi.android.service.PhysicalNetworkSelector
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

class AutoTuneAndNetworkLayerTests {
    @Test
    fun t09_effectiveResolverKeepsUserProfileIntactEnforcesAllowlistAndRejectsStaleContext() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val baseProfile = BootfiDefaultPresets.defaultServicesProfile().copy(
            revision = 4L,
            killSwitch = KillSwitchMode.SELECTIVE,
            scope = ScopeConfig.DenyList(setOf("com.bank")),
            dns = DnsConfig.DoH("https://dns.quad9.net/dns-query", listOf("9.9.9.9")),
        )
        val initialExport = repo.exportProfileJson(baseProfile)
        val consents = PrivacyConsentState(
            autoCheckUpdates = true,
            backgroundAutoTuneProbes = true,
            allowExternalCfProxyRelay = false,
            consentRevision = 2L,
        )
        val overlay = AutoTuneRuntimeOverlay(
            desyncMode = TcpDesyncMode.MSS_SPLIT,
            categoryModes = mapOf("youtube" to TcpDesyncMode.SNI_MICRO_LADDER),
            tcpMss = 88,
            telegramDcIps = mapOf(2 to "149.154.167.51"),
            source = AutoTuneOverlaySource.MEASURED_NOW,
            appliedAtMs = 10_000L,
            profileId = baseProfile.profileId,
            userRevision = baseProfile.revision,
            consentRevision = 2L,
            networkGeneration = 5L,
        )

        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = baseProfile,
            consents = consents,
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 5L,
        )
        assertNotNull(resolved.activeOverlay)
        assertTrue(resolved.diffs.any { it.fieldKey == "desync_mode" })

        // Verify restricted fields (`scope`, `dns`, `killSwitch`, CF proxy consent) are NEVER changed by overlay.
        assertEquals(baseProfile.scope, resolved.runtimeProfile.scope)
        assertEquals(baseProfile.dns, resolved.runtimeProfile.dns)
        assertEquals(baseProfile.killSwitch, resolved.runtimeProfile.killSwitch)
        resolved.runtimeProfile.nodes.mapNotNull { it.kind as? NodeKind.LocalCompat }.forEach {
            assertFalse(it.telegramCfProxyEnabled)
            assertEquals(TcpDesyncMode.MSS_SPLIT, it.desyncMode)
        }
        // UserProfile and portable export remain bit-for-bit identical after overlay!
        assertEquals(initialExport, repo.exportProfileJson(baseProfile))

        // Stale context checks: wrong networkGeneration, userRevision, or consentRevision discards overlay.
        assertNull(
            EffectiveConfigurationResolver.resolve(
                userProfile = baseProfile,
                consents = consents,
                overlay = overlay,
                strategyControlMode = StrategyControlMode.AUTONOMOUS,
                currentNetworkGeneration = 6L,
            ).activeOverlay,
        )
        assertNull(
            EffectiveConfigurationResolver.resolve(
                userProfile = baseProfile.copy(revision = 5L),
                consents = consents,
                overlay = overlay,
                strategyControlMode = StrategyControlMode.AUTONOMOUS,
                currentNetworkGeneration = 5L,
            ).activeOverlay,
        )
        assertNull(
            EffectiveConfigurationResolver.resolve(
                userProfile = baseProfile,
                consents = consents.copy(consentRevision = 3L),
                overlay = overlay,
                strategyControlMode = StrategyControlMode.AUTONOMOUS,
                currentNetworkGeneration = 5L,
            ).activeOverlay,
        )
        // Manual mode discards non-manual auto overlay.
        assertNull(
            EffectiveConfigurationResolver.resolve(
                userProfile = baseProfile,
                consents = consents,
                overlay = overlay,
                strategyControlMode = StrategyControlMode.MANUAL,
                currentNetworkGeneration = 5L,
            ).activeOverlay,
        )

        // Explicit promotion mutates only intended LocalCompat fields on a new candidate profile.
        val promoted = EffectiveConfigurationResolver.applyOverlayToUserProfile(baseProfile, overlay)
        val firstCompat = promoted.nodes.firstNotNullOf { it.kind as? NodeKind.LocalCompat }
        assertEquals(TcpDesyncMode.MSS_SPLIT, firstCompat.desyncMode)
        assertEquals(88, firstCompat.tcpMss)
        assertEquals(baseProfile.killSwitch, promoted.killSwitch)
    }

    @Test
    fun t10_networkClassifierAndKnowledgeStoreEnforceBoundsAndIdentity() {
        // 1. Reordered DNS servers do NOT cause a spurious network transition.
        val obs1 = PhysicalLinkObservation(
            primaryHandle = 101L,
            transport = "wifi",
            hasIpv4 = true,
            hasIpv6 = false,
            hasNat64 = false,
            isMetered = false,
            captivePortal = false,
            privateDnsMode = "off",
            privateDnsServer = null,
            dnsServers = listOf("8.8.8.8", "1.1.1.1"),
        )
        val t1 = NetworkIdentityClassifier.classify(obs1, null, null, null, currentGeneration = 1L)
        assertTrue(t1.changed)
        assertEquals(2L, t1.generation)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), t1.normalizedDns)

        val obsPermuted = obs1.copy(dnsServers = listOf("1.1.1.1", "8.8.8.8", "1.1.1.1"))
        val t1Permuted = NetworkIdentityClassifier.classify(
            obsPermuted,
            prevSignature = t1.signature,
            prevPrimaryHandle = obs1.primaryHandle,
            prevTransport = obs1.transport,
            currentGeneration = t1.generation,
        )
        assertFalse(t1Permuted.changed)
        assertEquals(2L, t1Permuted.generation)

        // 2. Wi-Fi A -> Cellular B -> Wi-Fi A produces 3 distinct generations; reconnect on new handle is hypothesis.
        val cellObs = obs1.copy(primaryHandle = 202L, transport = "cellular", isMetered = true)
        val t2 = NetworkIdentityClassifier.classify(cellObs, t1.signature, 101L, "wifi", t1.generation)
        assertTrue(t2.changed)
        assertEquals(3L, t2.generation)
        assertEquals(NetworkConfidence.SIMILAR_HYPOTHESIS, t2.confidence)

        val wifiReturnObs = obs1.copy(primaryHandle = 303L)
        val t3 = NetworkIdentityClassifier.classify(wifiReturnObs, t2.signature, 202L, "cellular", t2.generation)
        assertTrue(t3.changed)
        assertEquals(4L, t3.generation)

        // 3. NetworkKnowledgeStore enforces <= 16 entries, future-clock downgrade, non-renewing TTL, & purge.
        val storage = InMemoryProfileStorage()
        val store = NetworkKnowledgeStore(storage)
        val now = 1_000_000_000L
        for (i in 1..20) {
            store.put(
                entry = NetworkKnowledgeEntryV2(
                    networkKey = "wifi:net_$i",
                    desyncMode = TcpDesyncMode.MSS_SPLIT,
                    updatedAtMs = now + i * 1_000L,
                    confidence = NetworkConfidence.CONTINUOUS_LINK,
                ),
                rememberPersistent = true,
                nowMs = now + 25_000L,
            )
        }
        assertEquals(NetworkKnowledgeStore.MAX_ENTRIES, store.count(rememberPersistent = true, nowMs = now + 30_000L))
        // Reading must not renew TTL; expired record disappears cleanly.
        val afterTtl = now + NetworkKnowledgeStore.PERSISTENT_MAX_AGE_MS + 100_000L
        assertNull(store.get("wifi:net_20", rememberPersistent = true, nowMs = afterTtl))

        // Future timestamp is downgraded to UNVERIFIED.
        store.put(
            entry = NetworkKnowledgeEntryV2(
                networkKey = "wifi:future",
                desyncMode = TcpDesyncMode.AUTO,
                updatedAtMs = now + 500_000L,
                confidence = NetworkConfidence.CONTINUOUS_LINK,
            ),
            rememberPersistent = true,
            nowMs = now,
        )
        assertEquals(NetworkConfidence.UNVERIFIED, store.get("wifi:future", true, now)?.confidence)

        // Disabling persistence purges disk key immediately.
        store.setPersistenceEnabled(false)
        assertNull(storage.getString(NetworkKnowledgeStore.KEY_NETWORK_KNOWLEDGE_V2))
    }

    @Test
    fun t11_autoTuneSchedulerVirtualClockDeadlinesDegradationAndStaleFence() {
        val ctx1 = AutoTuneContextFingerprint(
            sessionId = 10L,
            networkGeneration = 2L,
            profileId = "p1",
            userRevision = 1L,
            policyVersion = 1L,
            consentRevision = 1L,
        )

        // Case A: Start at 0s, fail offline at 5s -> deadline is max(5s+60s, 0s+90s) = 90s!
        val s0 = SchedulerState()
        val (s1, e1) = AutoTuneScheduler.reduce(
            s0,
            SchedulerEvent.SignalEvaluate(
                reason = "start",
                context = ctx1,
                hasNetwork = true,
                hasCaptivePortal = false,
                backgroundPermitted = true,
                hasFreshCache = false,
                isManualMode = false,
            ),
            monotonicNowMs = 0L,
        )
        val op1 = (e1.single() as SchedulerEffect.LaunchProbe).operationId
        val (s2, e2) = AutoTuneScheduler.reduce(
            s1,
            SchedulerEvent.ProbeCompleted(op1, ctx1, baseInternetOk = false, effectiveBlockedCount = 0, isCancelled = false),
            monotonicNowMs = 5_000L,
        )
        val timer1 = e2.single() as SchedulerEffect.ScheduleRetryTimer
        assertEquals(90_000L, timer1.deadlineMonoMs)
        assertEquals(85_000L, timer1.delayMs)

        // Early wake-up at 65s (before 90s) reschedules remaining 25s instead of firing or dropping.
        val (s2Early, eEarly) = AutoTuneScheduler.reduce(
            s2,
            SchedulerEvent.TimerFired(ctx1, hasNetwork = true, hasCaptivePortal = false, backgroundPermitted = true, isManualMode = false),
            monotonicNowMs = 65_000L,
        )
        val timerEarly = eEarly.single() as SchedulerEffect.ScheduleRetryTimer
        assertEquals(25_000L, timerEarly.delayMs)
        assertTrue(s2Early.retryScheduled)

        // Exact wakeup at 90s launches probe op2!
        val (s3, e3) = AutoTuneScheduler.reduce(
            s2Early,
            SchedulerEvent.TimerFired(ctx1, hasNetwork = true, hasCaptivePortal = false, backgroundPermitted = true, isManualMode = false),
            monotonicNowMs = 90_000L,
        )
        assertTrue(e3.single() is SchedulerEffect.LaunchProbe)

        // Case B: Start at 0s, fail at 50s -> deadline is max(50s+60s=110s, 90s) = 110s!
        val (_, eFail50) = AutoTuneScheduler.reduce(
            s1,
            SchedulerEvent.ProbeCompleted(op1, ctx1, baseInternetOk = false, effectiveBlockedCount = 0, isCancelled = false),
            monotonicNowMs = 50_000L,
        )
        assertEquals(110_000L, (eFail50.single() as SchedulerEffect.ScheduleRetryTimer).deadlineMonoMs)

        // Case C: Degradation (>=6 failures, 0 successes) triggers probe even after fresh cache, whereas policy denials do not.
        val (sCached, eCached) = AutoTuneScheduler.reduce(
            SchedulerState(),
            SchedulerEvent.SignalEvaluate(
                reason = "net",
                context = ctx1,
                hasNetwork = true,
                hasCaptivePortal = false,
                backgroundPermitted = true,
                hasFreshCache = true,
                isManualMode = false,
            ),
            monotonicNowMs = 1_000L,
        )
        assertEquals(AutoTunePhase.RESTORED_CACHE, sCached.phase)
        assertTrue(eCached.isEmpty())

        val (sPolicyOnly, ePolicyOnly) = AutoTuneScheduler.reduce(
            sCached,
            SchedulerEvent.DegradedObserved(10, 0, isPolicyOrCancelOrOffline = true, ctx1, backgroundPermitted = true, isManualMode = false),
            monotonicNowMs = 2_000L,
        )
        assertEquals(0, sPolicyOnly.degradedFailureStreak)
        assertTrue(ePolicyOnly.isEmpty())

        val (sDegraded, eDegraded) = AutoTuneScheduler.reduce(
            sCached,
            SchedulerEvent.DegradedObserved(6, 0, isPolicyOrCancelOrOffline = false, ctx1, backgroundPermitted = true, isManualMode = false),
            monotonicNowMs = 2_000L,
        )
        assertEquals(AutoTunePhase.PROBING, sDegraded.phase)
        assertTrue(eDegraded.single() is SchedulerEffect.LaunchProbe)

        // Case D: Stale context or invalidated probe completion is cleanly dropped.
        val (_, eStale) = AutoTuneScheduler.reduce(
            s3,
            SchedulerEvent.ProbeCompleted(op1, ctx1.copy(networkGeneration = 99L), baseInternetOk = true, effectiveBlockedCount = 0, isCancelled = false),
            monotonicNowMs = 95_000L,
        )
        assertTrue(eStale.single() is SchedulerEffect.DropStaleResult)

        // Case E: One-shot manual probe never schedules background retries even on failure, and metered gating holds off background.
        val (sOneShot, eOneShot) = AutoTuneScheduler.reduce(
            SchedulerState(),
            SchedulerEvent.SignalEvaluate(
                reason = "manual_once",
                context = ctx1,
                hasNetwork = true,
                hasCaptivePortal = false,
                backgroundPermitted = false,
                hasFreshCache = false,
                isManualMode = true,
                isOneShotManual = true,
            ),
            monotonicNowMs = 0L,
        )
        val opManual = (eOneShot.single() as SchedulerEffect.LaunchProbe).operationId
        val (sAfterManualFail, eAfterManualFail) = AutoTuneScheduler.reduce(
            sOneShot,
            SchedulerEvent.ProbeCompleted(opManual, ctx1, baseInternetOk = false, effectiveBlockedCount = 0, isCancelled = false),
            monotonicNowMs = 5_000L,
        )
        assertFalse(sAfterManualFail.retryScheduled)
        assertTrue(eAfterManualFail.isEmpty())

        val (_, eMetered) = AutoTuneScheduler.reduce(
            SchedulerState(),
            SchedulerEvent.SignalEvaluate(
                reason = "metered",
                context = ctx1,
                hasNetwork = true,
                hasCaptivePortal = false,
                backgroundPermitted = true,
                hasFreshCache = false,
                isManualMode = false,
                isMetered = true,
            ),
            monotonicNowMs = 0L,
            budget = SchedulerBudget(meteredAllowed = false),
        )
        assertTrue(eMetered.isEmpty())
    }

    @Test
    fun t16_domainDefaultsAndKnowledgeStoreResolvedStrategies() {
        val catalog = DomainProfileDefaults.defaultSmartDnsCatalog()
        assertTrue(catalog.isEmpty())

        val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(ProfileConfig())
        assertEquals(listOf("pack_base", "pack_social", "pack_ai"), seeded.domainProfiles.map { it.id })
        assertTrue(seeded.domainProfiles.first { it.id == "pack_base" }.enabled)
        assertFalse(seeded.domainProfiles.first { it.id == "pack_social" }.enabled)
        assertFalse(seeded.domainProfiles.first { it.id == "pack_ai" }.enabled)
        assertTrue(seeded.smartDnsCatalog.isEmpty())

        // Base Pack Telegram rule always includes kws2 WS gateway probe
        val tgRule = seeded.domainProfiles.first { it.id == "pack_base" }.rules.first { it.id == "telegram" }
        assertTrue(tgRule.probes.any { it.host == "kws2.web.telegram.org" && it.checkWsUpgrade })

        // Enabling Social/AI requires an enabled external node; without one, enforceExternalNodeGate disables them
        val withoutExtNode = seeded.copy(
            domainProfiles = seeded.domainProfiles.map { it.copy(enabled = true) },
        )
        val gated = DomainProfileDefaults.enforceExternalNodeGate(withoutExtNode)
        assertTrue(gated.domainProfiles.first { it.id == "pack_base" }.enabled)
        assertFalse(gated.domainProfiles.first { it.id == "pack_social" }.enabled)
        assertFalse(gated.domainProfiles.first { it.id == "pack_ai" }.enabled)

        val withExtNode = withoutExtNode.copy(
            nodes = withoutExtNode.nodes + NodeConfig(
                id = "relay_1",
                name = "Relay",
                enabled = true,
                priority = 10,
                kind = NodeKind.WssRelay(url = "wss://relay.example.com/tunnel"),
            ),
        )
        assertTrue(DomainProfileDefaults.enforceExternalNodeGate(withExtNode).domainProfiles.all { it.enabled })

        val firstAiRule = seeded.domainProfiles.first { it.id == "pack_ai" }.rules.first()
        val binding = ResolvedDomainStrategy(
            method = DomainStrategyMethod.WSS_RELAY,
            proxyNodeId = "relay_1",
        )
        val resolvedKey = "pack_ai:${firstAiRule.id}"

        val storage = InMemoryProfileStorage()
        val store = NetworkKnowledgeStore(storage)
        val now = 1_700_000_000_000L
        store.put(
            entry = NetworkKnowledgeEntryV2(
                networkKey = "wifi:home",
                desyncMode = TcpDesyncMode.SPLIT,
                updatedAtMs = now,
                resolvedServiceStrategies = mapOf(resolvedKey to binding),
                confidence = NetworkConfidence.CONTINUOUS_LINK,
            ),
            rememberPersistent = true,
            nowMs = now,
        )
        val loaded = store.get("wifi:home", rememberPersistent = true, nowMs = now)!!
        assertEquals(binding, loaded.resolvedServiceStrategies[resolvedKey])

        val overlay = AutoTuneRuntimeOverlay(
            profileId = seeded.profileId,
            userRevision = seeded.revision,
            consentRevision = 1L,
            networkGeneration = 2L,
            networkKey = "wifi:home",
            source = AutoTuneOverlaySource.MEASURED_NOW,
            desyncMode = TcpDesyncMode.SPLIT,
            resolvedServiceStrategies = loaded.resolvedServiceStrategies,
            appliedAtMs = 100L,
        )
        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = seeded,
            consents = PrivacyConsentState(
                backgroundAutoTuneProbes = true,
                rememberNetworkStrategies = true,
                consentRevision = 1L,
            ),
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 2L,
        )
        val effectiveAiRule = resolved.runtimeProfile.domainProfiles
            .first { it.id == "pack_ai" }.rules
            .first { it.id == firstAiRule.id }
        assertEquals(binding, effectiveAiRule.resolvedBinding)
        assertNull(seeded.domainProfiles.first { it.id == "pack_ai" }.rules.first().resolvedBinding)
    }

    @Test
    fun t17_otherVpnDetectorFiltersInactiveImsAndOwnVpn() {
        // Xiaomi VoWiFi/IMS creates an inactive TRANSPORT_VPN on secondary networks -> must not trigger false positive.
        assertFalse(
            OtherVpnDetector.isCompetingVpnActive(
                ownVpnActive = false,
                activeNetworkHasVpnTransport = false,
                activeNetworkHasInternetCapability = true,
                vpnPrepareIntentRequired = true,
            ),
        )
        assertFalse(
            OtherVpnDetector.isCompetingVpnActive(
                ownVpnActive = false,
                activeNetworkHasVpnTransport = true,
                activeNetworkHasInternetCapability = false,
                vpnPrepareIntentRequired = true,
            ),
        )
        // BootFI's own VPN active -> never competing with itself.
        assertFalse(
            OtherVpnDetector.isCompetingVpnActive(
                ownVpnActive = true,
                activeNetworkHasVpnTransport = true,
                activeNetworkHasInternetCapability = true,
                vpnPrepareIntentRequired = false,
            ),
        )
        // Real third-party active VPN with internet -> true.
        assertTrue(
            OtherVpnDetector.isCompetingVpnActive(
                ownVpnActive = false,
                activeNetworkHasVpnTransport = true,
                activeNetworkHasInternetCapability = true,
                vpnPrepareIntentRequired = true,
            ),
        )
    }

    @Test
    fun t17_verifyOnlyOutcomeAndProgressEventCleanup() {
        assertEquals(
            AutonomousStrategyPlanner.VerifyOutcome.DEVICE_OFFLINE,
            AutonomousStrategyPlanner.evaluateVerifyReport(null),
        )
        val offlineReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.VERIFY_ONLY,
            elapsedMs = 300,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = false),
        )
        assertEquals(
            AutonomousStrategyPlanner.VerifyOutcome.DEVICE_OFFLINE,
            AutonomousStrategyPlanner.evaluateVerifyReport(offlineReport),
        )

        val outageAndOkReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.VERIFY_ONLY,
            elapsedMs = 450,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_youtube",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    profileId = "pack_base",
                    serviceId = "youtube",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_discord",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    httpStatus = 503,
                    profileId = "pack_base",
                    serviceId = "discord",
                    rootCause = BlockRootCause.SERVICE_OUTAGE,
                ),
            ),
        )
        // Service outage (HTTP 5xx) must NOT trigger a full strategy re-search.
        assertEquals(
            AutonomousStrategyPlanner.VerifyOutcome.STILL_HEALTHY,
            AutonomousStrategyPlanner.evaluateVerifyReport(outageAndOkReport),
        )

        val brokenReport = outageAndOkReport.copy(
            targets = outageAndOkReport.targets + ServiceTargetReportDto(
                id = "telegram_ws2",
                category = "telegram",
                label = "Telegram",
                host = "kws2.web.telegram.org",
                port = 443,
                status = ServiceCheckStatus.DPI_TLS_BLOCK,
                profileId = "pack_base",
                serviceId = "telegram",
                rootCause = BlockRootCause.PATH_DPI_TLS,
            ),
        )
        assertEquals(
            AutonomousStrategyPlanner.VerifyOutcome.NEEDS_FULL_SEARCH,
            AutonomousStrategyPlanner.evaluateVerifyReport(brokenReport),
        )

        val startSnap = AutoTuneSnapshot(
            phase = AutoTunePhase.PROBING,
            services = listOf(
                AutoTuneServiceBadge("youtube", "YouTube", "probing", isProbing = true),
                AutoTuneServiceBadge("discord", "Discord", "probing", isProbing = true),
            ),
        )
        val afterOutage = AutonomousStrategyPlanner.applyProgressEvent(
            startSnap,
            DiagProgressEventDto(
                category = "discord",
                status = "service_unavailable",
                rootCause = "service_outage",
                stage = "direct",
                progressPct = 40,
            ),
        )
        val discordBadge = afterOutage.services.first { it.category == "discord" }
        assertEquals("outage", discordBadge.status)
        assertFalse(discordBadge.isProbing)

        // Done event clears lingering probing badge on youtube cleanly
        val afterDone = AutonomousStrategyPlanner.applyProgressEvent(
            afterOutage,
            DiagProgressEventDto(stage = "done", progressPct = 100),
        )
        assertFalse(afterDone.services.any { it.isProbing })
        assertEquals("unchecked", afterDone.services.first { it.category == "youtube" }.status)
    }

    @Test
    fun t18_physicalNetworkSelectorPrefersValidatedWifiDeterministically() {
        val candidates = listOf(
            CandidateNetworkInfo(
                handle = 10L,
                transport = "other",
                isVpn = true,
                hasInternet = true,
                hasValidated = true,
                isNotSuspended = true,
                isNotRestricted = true,
                isNotMetered = true,
            ),
            CandidateNetworkInfo(
                handle = 20L,
                transport = "cellular",
                isVpn = false,
                hasInternet = true,
                hasValidated = true,
                isNotSuspended = true,
                isNotRestricted = true,
                isNotMetered = false,
            ),
            CandidateNetworkInfo(
                handle = 30L,
                transport = "wifi",
                isVpn = false,
                hasInternet = true,
                hasValidated = true,
                isNotSuspended = true,
                isNotRestricted = true,
                isNotMetered = true,
            ),
        )
        assertEquals(30L, PhysicalNetworkSelector.selectBest(candidates))
        assertEquals(30L, PhysicalNetworkSelector.selectBest(candidates.reversed()))
    }

}
