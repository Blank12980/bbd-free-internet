package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.Ipv4LinkDetector
import org.bootfi.android.service.Ipv6LinkDetector
import org.bootfi.android.service.SchedulerBudget
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class AutoTuneRoutingAndProbeTests {
    @Test
    fun t19_whatsappOobDoesNotContaminateDirectYoutubeAndBasePackSeedsYoutubeApiProbe() {
        val profile = BootfiDefaultPresets.defaultServicesProfile()
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 4500,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.OOB,
                recommendedCategoryModes = mapOf("whatsapp" to TcpDesyncMode.OOB),
                directOkCount = 3,
                bypassOkCount = 1,
                blockedCount = 0,
                resolvedServiceStrategies = mapOf(
                    "pack_base:youtube" to ResolvedDomainStrategy(
                        method = DomainStrategyMethod.DIRECT,
                        rootCause = BlockRootCause.NONE,
                    ),
                    "pack_base:whatsapp" to ResolvedDomainStrategy(
                        method = DomainStrategyMethod.DPI_DESYNC,
                        rootCause = BlockRootCause.PATH_DPI_TLS,
                        desyncMode = TcpDesyncMode.OOB,
                    ),
                ),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_youtube",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    profileId = "pack_base",
                    serviceId = "youtube",
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_discord",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    profileId = "pack_base",
                    serviceId = "discord",
                ),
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
            ),
        )

        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = profile,
            report = report,
            nowMs = 1_700_000_000_000L,
        )
        assertEquals(TcpDesyncMode.AUTO, learned.desyncMode)
        val videoCompat = nodes.first { it.id == "compat_video" }.kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.AUTO, videoCompat.desyncMode)
        assertEquals(TcpDesyncMode.OOB, videoCompat.sniStrategyMap["whatsapp"])

        // Even with an explicit OOB global overlay, confirmed-Direct YouTube keeps compat_video in AUTO.
        val overlay = AutoTuneRuntimeOverlay(
            desyncMode = TcpDesyncMode.OOB,
            categoryModes = mapOf("whatsapp" to TcpDesyncMode.OOB),
            source = AutoTuneOverlaySource.MEASURED_NOW,
            appliedAtMs = 100L,
            profileId = profile.profileId,
            userRevision = profile.revision,
            consentRevision = 1L,
            networkGeneration = 2L,
            resolvedServiceStrategies = report.summary.resolvedServiceStrategies,
        )
        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = profile,
            consents = PrivacyConsentState(consentRevision = 1L),
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 2L,
        )
        val effectiveVideoCompat = resolved.runtimeProfile.nodes.first { it.id == "compat_video" }.kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.AUTO, effectiveVideoCompat.desyncMode)

        // Existing Base Pack without youtubei.googleapis.com / jnn-pa.googleapis.com gets migrated automatically.
        val legacyBase = DomainProfileDefaults.basePackProfile().let { bp ->
            bp.copy(
                rules = bp.rules.map { r ->
                    if (r.id == "youtube") {
                        r.copy(
                            domains = r.domains.filterNot { it == "jnn-pa.googleapis.com" },
                            probes = r.probes.filterNot { it.host == "youtubei.googleapis.com" },
                        )
                    } else {
                        r
                    }
                },
            )
        }
        val migrated = DomainProfileDefaults.seedDefaultsIfEmpty(
            profile.copy(domainProfiles = listOf(legacyBase)),
        )
        val migratedYt = migrated.domainProfiles.first { it.id == "pack_base" }.rules.first { it.id == "youtube" }
        assertTrue(migratedYt.domains.contains("jnn-pa.googleapis.com"))
        assertTrue(migratedYt.probes.any { it.host == "youtubei.googleapis.com" })
    }

    @Test
    fun t20_youtubeAppApiPartialFailureAndDesyncOverrideAreNeverHiddenBehindDirectWeb() {
        val profile = BootfiDefaultPresets.defaultServicesProfile()

        // 1. Live device scenario: www.youtube.com is OK_DIRECT while youtubei.googleapis.com is DPI_TLS_BLOCK
        val ytPartialReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3800,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 2, blockedCount = 1),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_youtube",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tlsRttMs = 150,
                    profileId = "pack_base",
                    serviceId = "youtube",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_youtube_2",
                    category = "youtube",
                    label = "YouTube (youtubei.googleapis.com)",
                    host = "youtubei.googleapis.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                    rootCause = BlockRootCause.PATH_DPI_TLS,
                    profileId = "pack_base",
                    serviceId = "youtube",
                ),
            ),
        )
        assertEquals(1, AutonomousStrategyPlanner.effectiveBlockedCount(ytPartialReport))
        assertEquals(
            AutonomousStrategyPlanner.VerifyOutcome.NEEDS_FULL_SEARCH,
            AutonomousStrategyPlanner.evaluateVerifyReport(ytPartialReport),
        )
        val partialBadges = AutonomousStrategyPlanner.buildServiceBadges(ytPartialReport, null, profile)
        assertEquals("dpi_tls", partialBadges.first { it.category == "youtube" }.status)
        val (_, partialLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = profile,
            report = ytPartialReport,
            nowMs = 1_700_000_000_000L,
        )
        assertEquals(1, partialLearned.blockedCount)
        assertEquals("dpi_tls", partialLearned.serviceStatuses["youtube"])

        // 2. Live probing stream: www.youtube.com ok_direct followed by youtubei blocked overwrites "ok"
        val streamingSnap = AutoTuneSnapshot(phase = AutoTunePhase.PROBING)
        val afterYtWebDirect = AutonomousStrategyPlanner.applyProgressEvent(
            streamingSnap,
            DiagProgressEventDto(
                stage = "direct",
                progressPct = 20,
                category = "youtube",
                targetId = "pack_base_youtube",
                status = "ok_direct",
                rttMs = 150,
            ),
        )
        val afterYtApiBlocked = AutonomousStrategyPlanner.applyProgressEvent(
            afterYtWebDirect,
            DiagProgressEventDto(
                stage = "wave2",
                progressPct = 70,
                category = "youtube",
                targetId = "pack_base_youtube_2",
                status = "blocked",
                rootCause = "path_dpi_tls",
            ),
        )
        assertEquals("blocked", afterYtApiBlocked.services.first { it.category == "youtube" }.status)

        // 3. When youtubei.googleapis.com wins with split1_oob_sni while www.youtube.com is OK_DIRECT,
        // pickBestTargetForCategory surfaces split1_oob_sni (NOT "ok").
        val ytBypassedReport = ytPartialReport.copy(
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                directOkCount = 1,
                bypassOkCount = 1,
                recommendedCategoryModes = mapOf("youtubei.googleapis.com" to TcpDesyncMode.SPLIT1_OOB_SNI),
            ),
            targets = listOf(
                ytPartialReport.targets[0],
                ytPartialReport.targets[1].copy(
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "split1_oob_sni",
                    tlsRttMs = 210,
                ),
            ),
        )
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(ytBypassedReport))
        val bypassedBadges = AutonomousStrategyPlanner.buildServiceBadges(ytBypassedReport, null, profile)
        assertEquals("split1_oob_sni", bypassedBadges.first { it.category == "youtube" }.status)
    }

    @Test
    fun bug021_bug022_bug026_bug027_bug028_resolverSchedulerAndLinkDetectors() {
        // BUG-021 + BUG-022: Preserve user sniStrategyMap when overlay categoryModes is empty and preserve telegramWsBridge=false
        val customProfile = BootfiDefaultPresets.defaultServicesProfile().copy(
            nodes = BootfiDefaultPresets.defaultServicesProfile().nodes.map { node ->
                val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
                if (node.id == "compat_messengers") {
                    node.copy(
                        kind = compat.copy(
                            telegramWsBridge = false,
                            sniStrategyMap = mapOf("youtube" to TcpDesyncMode.RAW_SPLIT),
                        ),
                    )
                } else {
                    node
                }
            },
        )
        val overlay = AutoTuneRuntimeOverlay(
            desyncMode = TcpDesyncMode.SPLIT,
            categoryModes = emptyMap(),
            source = AutoTuneOverlaySource.MEASURED_NOW,
            appliedAtMs = 100L,
            profileId = customProfile.profileId,
            userRevision = customProfile.revision,
            consentRevision = 1L,
            networkGeneration = 2L,
        )
        val resolved = EffectiveConfigurationResolver.resolve(
            userProfile = customProfile,
            consents = PrivacyConsentState(consentRevision = 1L),
            overlay = overlay,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            currentNetworkGeneration = 2L,
        ).runtimeProfile
        val messengersCompat = resolved.nodes.first { it.id == "compat_messengers" }.kind as NodeKind.LocalCompat
        assertFalse(messengersCompat.telegramWsBridge)
        assertEquals(TcpDesyncMode.RAW_SPLIT, messengersCompat.sniStrategyMap["youtube"])

        // BUG-026: AutoTuneScheduler honors custom minSuccessCooldownMs and meteredAllowed=true
        val ctx = AutoTuneContextFingerprint(1L, 1L, "p", 1L, 0L, 1L)
        val (s1, e1) = AutoTuneScheduler.reduce(
            SchedulerState(),
            SchedulerEvent.SignalEvaluate("net", ctx, hasNetwork = true, hasCaptivePortal = false, backgroundPermitted = true, hasFreshCache = false, isManualMode = false, isMetered = true),
            monotonicNowMs = 1000L,
            budget = SchedulerBudget(meteredAllowed = true),
        )
        val op = (e1.single() as SchedulerEffect.LaunchProbe).operationId
        val (s2, _) = AutoTuneScheduler.reduce(
            s1,
            SchedulerEvent.ProbeCompleted(op, ctx, baseInternetOk = true, effectiveBlockedCount = 0, isCancelled = false, minSuccessCooldownMs = 300_000L),
            monotonicNowMs = 5_000L,
            budget = SchedulerBudget(meteredAllowed = true),
        )
        assertEquals(305_000L, s2.nextRetryAllowedMonoMs)

        // BUG-027 + BUG-028: Ipv4LinkDetector rejects 169.254.x.x / missing default route; Ipv6LinkDetector rejects ULA fc00::/7
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("169.254.1.5")), hasDefaultIpv4Route = true))
        assertFalse(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("192.168.1.5")), hasDefaultIpv4Route = false))
        assertTrue(Ipv4LinkDetector.hasRoutableIpv4(listOf(InetAddress.getByName("192.168.1.5")), hasDefaultIpv4Route = true))

        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("fd00::1")), hasDefaultIpv6Route = true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("fc12::1")), hasDefaultIpv6Route = true))
        assertTrue(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(InetAddress.getByName("2001:db8::1")), hasDefaultIpv6Route = true))
    }

    @Test
    fun v105_serde16kParityBasePackMigrationAndTelegramBadgePreservation() {
        // 1. BootfiJson decodes AvailabilityDiagReportDto containing 16k throttle variants cleanly.
        val rawReportJson = """
            {
              "ok": true,
              "mode": "full",
              "elapsed_ms": 1820,
              "summary": {
                "base_internet_ok": true,
                "working_doh_servers": ["9.9.9.9 (40 ms)"],
                "quic_blocked": true,
                "telegram_ip_blocked": false,
                "recommended_desync_mode": "raw_split",
                "direct_ok_count": 2,
                "bypass_ok_count": 2,
                "blocked_count": 1,
                "verdict_code": "desync_recommended"
              },
              "targets": [
                {
                  "id": "pack_base_youtube",
                  "category": "youtube",
                  "label": "YouTube",
                  "host": "www.youtube.com",
                  "port": 443,
                  "status": "dpi_throttle_16k",
                  "tcp_ok": true,
                  "root_cause": "path_dpi_16k_throttle",
                  "profile_id": "pack_base",
                  "service_id": "youtube"
                }
              ]
            }
        """.trimIndent()
        val decoded = org.bootfi.android.data.BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rawReportJson)
        assertTrue(decoded.ok)
        assertEquals(ServiceCheckStatus.DPI_THROTTLE_16K, decoded.targets.single().status)
        assertEquals(BlockRootCause.PATH_DPI_16K_THROTTLE, decoded.targets.single().rootCause)

        // 2. Legacy Base Pack migration updates Discord gateway probe (404 allowed) and YT API domains.
        val legacyBase = DomainProfileDefaults.basePackProfile().let { bp ->
            bp.copy(
                rules = bp.rules.map { r ->
                    when (r.id) {
                        "youtube" -> r.copy(
                            domains = r.domains.filterNot {
                                it == "youtubeembeddedplayer.googleapis.com" || it == "play.googleapis.com"
                            },
                        )
                        "discord" -> r.copy(
                            probes = r.probes.map { p ->
                                if (p.host == "gateway.discord.gg") {
                                    p.copy(okHttpStatuses = listOf(200, 301, 302, 400, 426), checkWsUpgrade = false)
                                } else {
                                    p
                                }
                            },
                        )
                        else -> r
                    }
                },
            )
        }
        val baseProfile = BootfiDefaultPresets.defaultServicesProfile()
        val migrated = DomainProfileDefaults.seedDefaultsIfEmpty(
            baseProfile.copy(domainProfiles = listOf(legacyBase)),
        )
        val migratedYt = migrated.domainProfiles.single().rules.first { it.id == "youtube" }
        assertTrue("youtubeembeddedplayer.googleapis.com" in migratedYt.domains)
        assertTrue("play.googleapis.com" in migratedYt.domains)
        val migratedGwProbe = migrated.domainProfiles.single().rules.first { it.id == "discord" }
            .probes.first { it.host == "gateway.discord.gg" }
        assertEquals(listOf(101), migratedGwProbe.okHttpStatuses)
        assertTrue(migratedGwProbe.checkWsUpgrade)

        // 3. Telegram WS passing badge on pack_base_telegram_2 (kws2.web.telegram.org) is never
        // overwritten when raw DC IP pack_base_telegram (149.154.167.50) reports blocked.
        val afterWsOk = AutonomousStrategyPlanner.applyProgressEvent(
            AutoTuneSnapshot(phase = AutoTunePhase.PROBING),
            DiagProgressEventDto(
                stage = "direct",
                progressPct = 30,
                category = "telegram",
                targetId = "pack_base_telegram_2",
                targetLabel = "Telegram (kws2.web.telegram.org)",
                status = "ok_direct",
                rttMs = 180,
                detail = "WS 101 Switching Protocols OK",
                profileId = "pack_base",
            ),
        )
        val tgAfterWs = afterWsOk.services.first { it.category == "telegram" }
        assertEquals("ws", tgAfterWs.status)
        val afterRawDcIpBlocked = AutonomousStrategyPlanner.applyProgressEvent(
            afterWsOk,
            DiagProgressEventDto(
                stage = "done",
                progressPct = 98,
                category = "telegram",
                targetId = "pack_base_telegram",
                targetLabel = "Telegram",
                status = "blocked",
                detail = "TCP port 443 unreachable",
                rootCause = "path_ip_blocked",
                profileId = "pack_base",
            ),
        )
        val tgFinal = afterRawDcIpBlocked.services.first { it.category == "telegram" }
        assertEquals("ws", tgFinal.status)

        val tgReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3000,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 1),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "pack_base_telegram",
                    category = "telegram",
                    label = "Telegram",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                    rootCause = BlockRootCause.PATH_IP_BLOCKED,
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
                ServiceTargetReportDto(
                    id = "pack_base_telegram_2",
                    category = "telegram",
                    label = "Telegram (kws2.web.telegram.org)",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tlsRttMs = 190,
                    detail = "WS 101 Switching Protocols OK",
                    profileId = "pack_base",
                    serviceId = "telegram",
                ),
            ),
        )
        val tgBadge = AutonomousStrategyPlanner.buildServiceBadges(tgReport, null, migrated)
            .first { it.category == "telegram" }
        assertEquals("ws", tgBadge.status)
    }

}
