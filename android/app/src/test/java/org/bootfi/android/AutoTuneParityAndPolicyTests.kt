package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.CandidateNetworkInfo
import org.bootfi.android.service.NetworkIdentityClassifier
import org.bootfi.android.service.PhysicalLinkObservation
import org.bootfi.android.service.PhysicalNetworkSelector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoTuneParityAndPolicyTests {
    @Test
    fun t22_whatsappMedia20kbTelegramWebOnlyFalsePositiveSelectorAndRuntimeHealthFeedback() {
        val base = DomainProfileDefaults.basePackProfile()
        val waRule = base.rules.first { it.id == "whatsapp" }
        assertTrue(waRule.blockQuic443)
        assertTrue(waRule.probes.any { it.host == "web.whatsapp.com" && it.httpPath == "/favicon.ico" })
        assertTrue(waRule.probes.any { it.host == "mmg.whatsapp.net" && it.checkQuic })
        assertTrue(waRule.probes.any { it.host == "www.whatsapp.com" && it.checkBody20kb })

        val compatMessengers = BootfiDefaultPresets.defaultServicesProfile().nodes
            .first { it.id == "compat_messengers" }.kind as NodeKind.LocalCompat
        assertTrue(compatMessengers.blockQuic443)

        // WhatsApp media CDN blocked while favicon passed with raw_oob -> NEVER false green!
        val profile = BootfiDefaultPresets.defaultServicesProfile()
        val waPartial = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3500,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, bypassOkCount = 1, blockedCount = 1),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_whatsapp",
                    category = "whatsapp",
                    label = "WhatsApp",
                    host = "web.whatsapp.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                    profileId = "pack_base",
                    serviceId = "whatsapp",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_whatsapp_2",
                    category = "whatsapp",
                    label = "WhatsApp Media",
                    host = "mmg.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                    rootCause = BlockRootCause.PATH_DPI_TLS,
                    profileId = "pack_base",
                    serviceId = "whatsapp",
                ),
            ),
        )
        assertEquals(1, AutonomousStrategyPlanner.effectiveBlockedCount(waPartial))
        val waBadge = AutonomousStrategyPlanner.buildServiceBadges(waPartial, null, profile)
            .first { it.category == "whatsapp" }
        assertEquals("dpi_tls", waBadge.status)

        // Telegram HTML web passing while DC IP and WS are blocked -> NEVER false green!
        val tgWebOnly = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3000,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 1, blockedCount = 2),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_telegram",
                    category = "telegram",
                    label = "Telegram DC",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_telegram_2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_telegram_3",
                    category = "telegram",
                    label = "Telegram Web",
                    host = "web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
            ),
        )
        assertEquals(1, AutonomousStrategyPlanner.effectiveBlockedCount(tgWebOnly))
        val tgBadge = AutonomousStrategyPlanner.buildServiceBadges(tgWebOnly, null, profile)
            .first { it.category == "telegram" }
        assertEquals("dpi_tls", tgBadge.status)

        // PhysicalNetworkSelector rejects suspended, no-internet, and no-routable-IP candidates -> null ("none")
        val deadCandidates = listOf(
            CandidateNetworkInfo(
                handle = 1L,
                transport = "wifi",
                isVpn = false,
                hasInternet = true,
                hasValidated = true,
                isNotSuspended = false,
                isNotRestricted = true,
                isNotMetered = true,
                hasRoutableIp = true,
            ),
            CandidateNetworkInfo(
                handle = 2L,
                transport = "cellular",
                isVpn = false,
                hasInternet = true,
                hasValidated = true,
                isNotSuspended = true,
                isNotRestricted = true,
                isNotMetered = false,
                hasRoutableIp = false,
            ),
        )
        assertNull(PhysicalNetworkSelector.selectBest(deadCandidates))

        // Per-service runtime degradation isolation: 10 YouTube successes cannot wipe out 2 WhatsApp stalls
        val prevHealth = mapOf(
            "youtube" to ServiceRuntimeHealthDto(successCount = 5L),
            "whatsapp" to ServiceRuntimeHealthDto(successCount = 1L),
        )
        val curHealth = mapOf(
            "youtube" to ServiceRuntimeHealthDto(successCount = 15L, activeStrategy = "split1_disorder_sni"),
            "whatsapp" to ServiceRuntimeHealthDto(
                successCount = 1L,
                failureCount = 2L,
                stallCount = 2L,
                consecutiveFailures = 2,
                lastFailedStrategy = "raw_oob",
            ),
        )
        val eval = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(prevHealth, curHealth)
        assertEquals(setOf("whatsapp"), eval.degradedCategories)
        assertTrue(eval.newlyPenalized["whatsapp"]?.contains("raw_oob") == true)
        assertTrue(eval.schedulerFailures >= 2)
        assertEquals(0, eval.schedulerSuccesses)

        // penalizedStrategies serializes cleanly into AvailabilityDiagRequestDto
        val req = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = profile,
            consents = PrivacyConsentState(allowExternalCfProxyRelay = false),
            compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(
                profile,
                PrivacyConsentState(allowExternalCfProxyRelay = false),
            ),
            mode = AvailabilityDiagMode.FULL,
            penalizedStrategies = eval.newlyPenalized,
        )
        val encoded = BootfiJson.encodeToString(org.bootfi.android.model.AvailabilityDiagRequestDto.serializer(), req)
        assertTrue(encoded.contains("\"penalized_strategies\""))
        assertTrue(encoded.contains("raw_oob"))
        assertFalse(req.compatProfile.telegramCfProxyEnabled)
        assertTrue(req.compatProfile.telegramWsBridge)
    }

    @Test
    fun vpnNetworkPolicyExcludesSystemConnectivityOnlyInPermissiveModesAndDedupsGenerations() {
        val autoAll = ProfileConfig(
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            scope = ScopeConfig.AllApps,
        )
        val autoDeny = autoAll.copy(scope = ScopeConfig.DenyList(setOf("com.bank")))
        val autoAllow = autoAll.copy(scope = ScopeConfig.AllowList(setOf("com.whatsapp")))
        val selectiveAll = autoAll.copy(killSwitch = KillSwitchMode.SELECTIVE)
        val strictAll = autoAll.copy(killSwitch = KillSwitchMode.STRICT)

        assertTrue(org.bootfi.android.service.VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(autoAll))
        assertTrue(org.bootfi.android.service.VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(autoDeny))
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(autoAllow))
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(selectiveAll))
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(strictAll))

        val pkgs = org.bootfi.android.service.VpnNetworkPolicy.SYSTEM_CONNECTIVITY_BYPASS_PACKAGES
        assertEquals(pkgs.size, pkgs.distinct().size)
        assertTrue(pkgs.contains("com.android.captiveportallogin"))
        assertTrue(pkgs.contains("com.google.android.captiveportallogin"))
        assertTrue(pkgs.contains("com.android.networkstack"))
        assertTrue(pkgs.contains("com.google.android.networkstack"))
        assertTrue(pkgs.contains("com.android.networkstack.inprocess"))
        assertTrue(pkgs.contains("com.google.android.networkstack.inprocess"))

        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 0L, currentGen = 0L))
        assertTrue(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 0L, currentGen = 1L))
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 3L, currentGen = 3L))
        assertTrue(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 3L, currentGen = 4L))
    }

    @Test
    fun iter3_networkClassifierDetectsPrivateDnsHostnameChange() {
        val base = PhysicalLinkObservation(
            primaryHandle = 77L,
            transport = "wifi",
            hasIpv4 = true,
            hasIpv6 = false,
            hasNat64 = false,
            isMetered = false,
            captivePortal = false,
            privateDnsMode = "strict",
            privateDnsServer = "dns.google",
            dnsServers = listOf("8.8.8.8"),
        )
        val t1 = NetworkIdentityClassifier.classify(base, null, null, null, currentGeneration = 1L)
        assertTrue(t1.changed)
        assertEquals(2L, t1.generation)

        val sameHostDiffCase = base.copy(privateDnsServer = " DNS.GOOGLE ")
        val tSame = NetworkIdentityClassifier.classify(
            sameHostDiffCase,
            prevSignature = t1.signature,
            prevPrimaryHandle = base.primaryHandle,
            prevTransport = base.transport,
            currentGeneration = t1.generation,
        )
        assertFalse(tSame.changed)
        assertEquals(2L, tSame.generation)

        val switchedHost = base.copy(privateDnsServer = "one.one.one.one")
        val tChanged = NetworkIdentityClassifier.classify(
            switchedHost,
            prevSignature = t1.signature,
            prevPrimaryHandle = base.primaryHandle,
            prevTransport = base.transport,
            currentGeneration = t1.generation,
        )
        assertTrue(tChanged.changed)
        assertEquals(3L, tChanged.generation)
        assertEquals("one.one.one.one", tChanged.dto.privateDnsServer)
    }

    @Test
    fun bug070_buildLearnedClearsStaleCategoryModesAndComputesMssAcrossCategories() {
        val compat = NodeKind.LocalCompat(
            desyncMode = TcpDesyncMode.AUTO,
            sniStrategyMap = mapOf("youtube" to TcpDesyncMode.OOB),
        )
        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig(id = "compat_1", name = "Compat", enabled = true, priority = 10, kind = compat),
            ),
        )
        val reportAllDirect = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.AUTO,
                recommendedCategoryModes = emptyMap(),
            ),
        )
        val (nodesDirect, learnedDirect) = org.bootfi.android.service.AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile, reportAllDirect, nowMs = 10_000L,
        )
        assertTrue((nodesDirect.single().kind as NodeKind.LocalCompat).sniStrategyMap.isEmpty())
        assertTrue(learnedDirect.categoryModes.isEmpty())

        val reportCatMss = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.AUTO,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.MSS_SPLIT),
            ),
        )
        val (_, learnedMss) = org.bootfi.android.service.AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile, reportCatMss, nowMs = 20_000L,
        )
        // Category-only MSS clamp must not leak onto the global fallback when global mode is AUTO.
        assertEquals(null, learnedMss.tcpMss)
    }

    @Test
    fun bug072_shouldNotifyNativeNetworkChangeRejectsRollbackGeneration() {
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 5L, currentGen = 4L))
        assertFalse(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 5L, currentGen = 5L))
        assertTrue(org.bootfi.android.service.VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedGen = 5L, currentGen = 6L))
    }

    @Test
    fun bug078_effectiveResolverAndPromotePreserveUncalibratedCategories() {
        val compat = NodeKind.LocalCompat(
            desyncMode = TcpDesyncMode.AUTO,
            sniStrategyMap = mapOf(
                "telegram" to TcpDesyncMode.DISORDER,
                "youtube" to TcpDesyncMode.RAW_SPLIT,
            ),
        )
        val userProfile = ProfileConfig(
            profileId = "p1",
            revision = 1L,
            nodes = listOf(
                NodeConfig(id = "compat_1", name = "Compat", enabled = true, priority = 10, kind = compat),
            ),
        )
        val consents = PrivacyConsentState(consentRevision = 1L)
        val overlay = AutoTuneRuntimeOverlay(
            profileId = "p1",
            userRevision = 1L,
            networkGeneration = 2L,
            networkKey = "wifi:1",
            source = AutoTuneOverlaySource.MEASURED_NOW,
            consentRevision = 1L,
            desyncMode = TcpDesyncMode.AUTO,
            categoryModes = mapOf("youtube" to TcpDesyncMode.OOB),
            appliedAtMs = 1_000L,
        )
        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = userProfile,
            consents = consents,
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 2L,
        )
        val resolvedMap = (resolved.runtimeProfile.nodes.single().kind as NodeKind.LocalCompat).sniStrategyMap
        assertEquals(TcpDesyncMode.DISORDER, resolvedMap["telegram"])
        assertEquals(TcpDesyncMode.OOB, resolvedMap["youtube"])

        val promoted = EffectiveConfigurationResolver.applyOverlayToUserProfile(userProfile, overlay)
        val promotedMap = (promoted.nodes.single().kind as NodeKind.LocalCompat).sniStrategyMap
        assertEquals(TcpDesyncMode.DISORDER, promotedMap["telegram"])
        assertEquals(TcpDesyncMode.OOB, promotedMap["youtube"])
    }
}
