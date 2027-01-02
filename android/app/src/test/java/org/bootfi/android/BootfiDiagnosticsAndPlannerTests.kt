package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AdaptiveMtuPolicy
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.Ipv6LinkDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class BootfiDiagnosticsAndPlannerTests {
    @Test
    fun availabilityDiagnosticsDtos_roundtripRustWireFormat() {
        val req = AvailabilityDiagRequestDto(
            mode = AvailabilityDiagMode.FULL,
            compatProfile = NodeKind.LocalCompat(desyncMode = TcpDesyncMode.SPLIT),
        )
        val reqJson = BootfiJson.encodeToString(AvailabilityDiagRequestDto.serializer(), req)
        assertTrue(reqJson.contains("\"mode\":\"full\""))
        assertTrue(reqJson.contains("\"desync_mode\":\"split\""))

        val rustReportJson = """
            {
              "ok": true,
              "mode": "full",
              "elapsed_ms": 3180,
              "summary": {
                "base_internet_ok": true,
                "working_doh_servers": ["9.9.9.9 (42 ms)"],
                "quic_blocked": true,
                "telegram_ip_blocked": true,
                "recommended_desync_mode": "split",
                "recommended_strategy_label": "split",
                "direct_ok_count": 1,
                "bypass_ok_count": 2,
                "blocked_count": 1,
                "verdict_code": "desync_recommended"
              },
              "targets": [
                {
                  "id": "youtube_web",
                  "category": "youtube",
                  "label": "YouTube Web",
                  "host": "www.youtube.com",
                  "port": 443,
                  "status": "ok_with_desync",
                  "resolved_ip": "142.251.154.4",
                  "dns_ms": 12,
                  "dns_hijacked": false,
                  "tcp_ok": true,
                  "tcp_rtt_ms": 24,
                  "tls_ok": false,
                  "http_status": 301,
                  "http_dpi_redirect": false,
                  "body_probe_kb": 20,
                  "quic_ok": false,
                  "best_desync": "split",
                  "strategies": [
                    {"strategy": "split", "ok": true, "tls_rtt_ms": 95, "body_ok": true}
                  ],
                  "detail": "Bypassed with split"
                }
              ]
            }
        """.trimIndent()

        val parsed = BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rustReportJson)
        assertTrue(parsed.ok)
        assertEquals(AvailabilityDiagMode.FULL, parsed.mode)
        assertEquals(TcpDesyncMode.SPLIT, parsed.summary.recommendedDesyncMode)
        assertEquals(1, parsed.targets.size)
        assertEquals(ServiceCheckStatus.OK_WITH_DESYNC, parsed.targets[0].status)
        assertEquals("split", parsed.targets[0].bestDesync)
        assertTrue(parsed.targets[0].strategies[0].ok)

        val rawSplitReq = BootfiJson.encodeToString(
            AvailabilityDiagRequestDto.serializer(),
            AvailabilityDiagRequestDto(
                mode = AvailabilityDiagMode.QUICK,
                compatProfile = NodeKind.LocalCompat(desyncMode = TcpDesyncMode.RAW_SPLIT),
            ),
        )
        assertTrue(rawSplitReq.contains("\"desync_mode\":\"raw_split\""))
    }

    @Test
    fun ipv6LinkDetector_rejectsLinkLocalAndRequiresDefaultRoute() {
        val linkLocal = InetAddress.getByName("fe80::1")
        val loopback = InetAddress.getByName("::1")
        val global = InetAddress.getByName("2001:4860:4860::8888")

        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(linkLocal, loopback), hasDefaultIpv6Route = true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(global), hasDefaultIpv6Route = false))
        assertTrue(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(linkLocal, global), hasDefaultIpv6Route = true))
    }

    @Test
    fun localCompatV3Fields_andCategoryRecommendations_roundtripJson() {
        val compat = NodeKind.LocalCompat(
            desyncMode = TcpDesyncMode.RAW_MULTI_SPLIT,
            tcpMss = 88,
            sniStrategyMap = mapOf(
                "youtube" to TcpDesyncMode.MSS_SPLIT,
                "discord.com" to TcpDesyncMode.RAW_SPLIT,
            ),
            telegramDcIps = mapOf(
                2 to "149.154.167.220",
                5 to "91.108.56.130",
            ),
        )
        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig(id = "lc", name = "LC", kind = compat),
                NodeConfig.directDefault(),
            ),
        )
        val json = BootfiJson.encodeToString(ProfileConfig.serializer(), profile)
        assertTrue(json.contains("\"desync_mode\":\"raw_multisplit\""))
        assertTrue(json.contains("\"tcp_mss\":88"))
        assertTrue(json.contains("\"mss_split\""))
        assertTrue(json.contains("\"telegram_dc_ips\""))

        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), json)
        val decodedCompat = decoded.nodes.first().kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, decodedCompat.desyncMode)
        assertEquals(88, decodedCompat.tcpMss)
        assertEquals(TcpDesyncMode.MSS_SPLIT, decodedCompat.sniStrategyMap["youtube"])
        assertEquals("149.154.167.220", decodedCompat.telegramDcIps[2])

        val reportJson = """
            {
              "ok": true,
              "mode": "full",
              "elapsed_ms": 2100,
              "summary": {
                "base_internet_ok": true,
                "recommended_desync_mode": "raw_multisplit",
                "recommended_strategy_label": "raw_multisplit",
                "recommended_category_modes": {
                  "youtube": "mss_split",
                  "discord": "raw_split"
                },
                "verdict_code": "desync_recommended"
              },
              "targets": []
            }
        """.trimIndent()
        val parsedReport = BootfiJson.decodeFromString(AvailabilityDiagReportDto.serializer(), reportJson)
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, parsedReport.summary.recommendedDesyncMode)
        assertEquals(TcpDesyncMode.MSS_SPLIT, parsedReport.summary.recommendedCategoryModes["youtube"])
        assertEquals(TcpDesyncMode.RAW_SPLIT, parsedReport.summary.recommendedCategoryModes["discord"])
    }

    @Test
    fun localCompatFormatters_parseAndFormatTelegramDcIps() {
        val parsed = LocalCompatFormatters.parseTelegramDcIps(
            " 5 : 91.108.56.130 ; 2:149.154.167.220, 0:1.1.1.1, 6:2.2.2.2, bad:3.3.3.3, 4:bad ip, 3: ",
        )
        assertEquals(2, parsed.size)
        assertEquals("149.154.167.220", parsed[2])
        assertEquals("91.108.56.130", parsed[5])
        assertEquals("2:149.154.167.220, 5:91.108.56.130", LocalCompatFormatters.formatTelegramDcIps(parsed))
    }

    @Test
    fun profileRepository_learnedNetworkStrategy_isolatedPerNetworkAndBounded() {
        assertNull(NetworkStrategyKey.fromNetworkState("other", emptyList()))
        assertNull(NetworkStrategyKey.fromNetworkState("", listOf("1.1.1.1")))

        val wifiKeyA = NetworkStrategyKey.fromNetworkState("wifi", listOf("192.168.1.1", "8.8.8.8"))!!
        val wifiKeyAReordered = NetworkStrategyKey.fromNetworkState("WIFI", listOf("8.8.8.8", "192.168.1.1"))!!
        val cellKey = NetworkStrategyKey.fromNetworkState("cellular", listOf("192.168.1.1", "8.8.8.8"))!!
        assertEquals(wifiKeyA, wifiKeyAReordered)
        assertTrue(wifiKeyA != cellKey)

        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val wifiStrategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.RAW_MULTI_SPLIT,
            categoryModes = mapOf("youtube" to TcpDesyncMode.MSS_SPLIT),
            tcpMss = 88,
        )
        val cellStrategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.OOB,
            categoryModes = mapOf("discord" to TcpDesyncMode.OOB),
            tcpMss = null,
        )
        repo.saveLearnedNetworkStrategy(wifiKeyA, wifiStrategy)
        repo.saveLearnedNetworkStrategy(cellKey, cellStrategy)
        assertEquals(wifiStrategy, repo.loadLearnedNetworkStrategy(wifiKeyA))
        assertEquals(cellStrategy, repo.loadLearnedNetworkStrategy(cellKey))

        for (i in 1..20) {
            val k = NetworkStrategyKey.fromNetworkState("wifi", listOf("10.0.0.$i"))!!
            repo.saveLearnedNetworkStrategy(k, LearnedNetworkStrategy(desyncMode = TcpDesyncMode.RAW_SPLIT))
        }
        // Earliest inserted keys beyond 16-entry LRU capacity are evicted.
        assertNull(repo.loadLearnedNetworkStrategy(wifiKeyA))
        val newest = NetworkStrategyKey.fromNetworkState("wifi", listOf("10.0.0.20"))!!
        assertNotNull(repo.loadLearnedNetworkStrategy(newest))
    }

    @Test
    fun adaptiveCellularMtuPreservesWifiAndClampsCellular() {
        assertEquals(1420, AdaptiveMtuPolicy.effectiveTunMtu(1420, "wifi", hasIpv6 = true, hasNat64 = false))
        assertEquals(1420, AdaptiveMtuPolicy.effectiveTunMtu(1420, "ethernet", hasIpv6 = false, hasNat64 = false))
        assertEquals(1360, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = false, hasNat64 = false))
        assertEquals(1280, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = true, hasNat64 = false))
        assertEquals(1280, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = false, hasNat64 = true))
        assertEquals(1240, AdaptiveMtuPolicy.effectiveTunMtu(1240, "cellular", hasIpv6 = true, hasNat64 = false))
    }

    @Test
    fun autonomousPlannerResetsStaleModeAndAppliesReportWithMss() {
        val base = BootfiDefaultPresets.defaultServicesProfile()
        assertTrue(AutonomousStrategyPlanner.hasManagedLocalCompat(base))

        val explicitNodes = base.nodes.map { n ->
            val k = n.kind as? NodeKind.LocalCompat ?: return@map n
            n.copy(kind = k.copy(desyncMode = TcpDesyncMode.OOB, tcpMss = 88))
        }
        val explicitProf = base.copy(nodes = explicitNodes)
        val resetNodes = AutonomousStrategyPlanner.resetLocalCompatToAuto(explicitProf)
        resetNodes.mapNotNull { it.kind as? NodeKind.LocalCompat }.forEach {
            assertEquals(TcpDesyncMode.AUTO, it.desyncMode)
            assertTrue(it.sniStrategyMap.isEmpty())
            assertNull(it.tcpMss)
        }

        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3100,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.MSS_SPLIT,
                recommendedStrategyLabel = "mss_split",
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.MSS_SPLIT,
                    "telegram" to TcpDesyncMode.OOB,
                ),
                directOkCount = 1,
                bypassOkCount = 2,
                blockedCount = 1,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "mss_split",
                    tlsRttMs = 95,
                ),
                ServiceTargetReportDto(
                    id = "telegram_dc2_ip",
                    category = "telegram",
                    label = "Telegram DC2 IP",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS Gateway",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                    tlsRttMs = 120,
                ),
            ),
        )
        val (appliedNodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = explicitProf,
            report = report,
            nowMs = 1_700_000_000_000L,
        )
        assertEquals(TcpDesyncMode.MSS_SPLIT, learned.desyncMode)
        assertEquals(88, learned.tcpMss)
        // Raw telegram_dc2_ip IP block is ignored because telegram_ws2 succeeded.
        assertEquals(0, learned.blockedCount)
        assertEquals("mss_split", learned.serviceStatuses["youtube"])
        assertEquals("raw_oob", learned.serviceStatuses["telegram"])
        val firstCompat = appliedNodes.first().kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.MSS_SPLIT, firstCompat.desyncMode)
        assertEquals(88, firstCompat.tcpMss)
    }

    @Test
    fun profileRepositoryPersistsStrategyControlModeAndLearnedMetadata() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        assertEquals(StrategyControlMode.AUTONOMOUS, repo.getStrategyControlMode())
        repo.setStrategyControlMode(StrategyControlMode.MANUAL)
        assertEquals(StrategyControlMode.MANUAL, repo.getStrategyControlMode())
        repo.setStrategyControlMode(StrategyControlMode.AUTONOMOUS)
        assertEquals(StrategyControlMode.AUTONOMOUS, repo.getStrategyControlMode())

        val strategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.OOB,
            categoryModes = mapOf("youtube" to TcpDesyncMode.RAW_SPLIT),
            updatedAtMs = 123456L,
            elapsedMs = 2400,
            bypassOkCount = 4,
            serviceStatuses = mapOf("youtube" to "raw_split", "telegram" to "ws"),
        )
        repo.saveLearnedNetworkStrategy("cellular:abc123", strategy)
        assertEquals(1, repo.listLearnedNetworkStrategies().size)
        assertEquals("ws", repo.loadLearnedNetworkStrategy("cellular:abc123")?.serviceStatuses?.get("telegram"))
        repo.clearLearnedNetworkStrategies()
        assertTrue(repo.listLearnedNetworkStrategies().isEmpty())
    }

    @Test
    fun errorTranslator_localizesValidationAndTransportErrorsInRussianAndEnglish() {
        val ruInvalidMtu = BootfiErrorTranslator.translateValidation("invalid_mtu", "MTU must be 1280..9000", isRussian = true)
        assertTrue(ruInvalidMtu.contains("MTU"))
        assertTrue(ruInvalidMtu.contains("1280"))

        val enInvalidMtu = BootfiErrorTranslator.translateValidation("invalid_mtu", "MTU must be 1280..9000", isRussian = false)
        assertEquals("MTU must be 1280..9000", enInvalidMtu)

        assertEquals(
            "Все целевые сервисы заблокированы сетью",
            BootfiErrorTranslator.translateError("all_services_blocked", isRussian = true),
        )
        assertEquals(
            "All target services are unreachable",
            BootfiErrorTranslator.translateError("all_services_blocked", isRussian = false),
        )
        assertEquals(
            "Частичная доступность (2/4 сервисов)",
            BootfiErrorTranslator.translateError("partial:2/4", isRussian = true),
        )
        assertEquals(
            "Partial access (2/4 services)",
            BootfiErrorTranslator.translateError("partial:2/4", isRussian = false),
        )
        assertTrue(
            BootfiErrorTranslator.translateError("Bypassed with hybrid_mss_oob", isRussian = true)
                .contains("hybrid_mss_oob"),
        )
        assertTrue(
            BootfiErrorTranslator.translateError("TLS handshake failed: unexpected EOF", isRussian = true)
                .contains("TLS"),
        )
    }

    @Test
    fun autoTunePlanner_appliesProgressEventsAndNeverLoopsOnCarrierPartial() {
        val initial = AutoTuneSnapshot(
            controlMode = StrategyControlMode.AUTONOMOUS,
            phase = AutoTunePhase.PROBING,
        )
        val afterYoutube = AutonomousStrategyPlanner.applyProgressEvent(
            initial,
            DiagProgressEventDto(
                stage = "wave2_service",
                progressPct = 42,
                elapsedMs = 3100,
                category = "youtube",
                targetId = "youtube_web",
                status = "ok_desync",
                strategy = "hybrid_mss_oob",
                rttMs = 88,
                detail = "Bypassed with hybrid_mss_oob",
            ),
        )
        assertEquals(42, afterYoutube.progressPct)
        assertEquals("wave2_service", afterYoutube.currentStage)
        assertEquals(3100, afterYoutube.probingElapsedMs)
        val ytBadge = afterYoutube.services.first { it.category == "youtube" }
        assertEquals("hybrid_mss_oob", ytBadge.status)
        assertFalse(ytBadge.isProbing)
        assertEquals(88, ytBadge.rttMs)

        // Later raw block on another target in the same passing category must NOT clobber the passing badge.
        val afterSecondaryBlock = AutonomousStrategyPlanner.applyProgressEvent(
            afterYoutube,
            DiagProgressEventDto(
                stage = "wave2_service",
                progressPct = 55,
                elapsedMs = 4200,
                category = "youtube",
                targetId = "youtube_googlevideo",
                status = "blocked",
            ),
        )
        assertEquals("hybrid_mss_oob", afterSecondaryBlock.services.first { it.category == "youtube" }.status)

        val partialCarrierReport = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, blockedCount = 1),
        )
        assertFalse(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(partialCarrierReport))

        val offlineReport = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = false, blockedCount = 4),
        )
        assertTrue(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(offlineReport))

        val cancelled = AutonomousStrategyPlanner.applyProgressEvent(
            afterSecondaryBlock,
            DiagProgressEventDto(stage = "cancelled", progressPct = 55, elapsedMs = 4300),
        )
        assertEquals(AutoTunePhase.IDLE, cancelled.phase)
    }

    @Test
    fun autoTunePlanner_propagatesRecommendedTelegramDcIpsAndMss() {
        val prof = BootfiDefaultPresets.defaultServicesProfile()
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.TTL2_DISORDER_MSS,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.HYBRID_MSS_OOB,
                    "telegram" to TcpDesyncMode.OOB,
                ),
                recommendedTelegramDcIps = mapOf(2 to "149.154.167.220", 4 to "149.154.167.220"),
                bypassOkCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "hybrid_mss_oob",
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
            ),
        )
        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = report,
            nowMs = 1_700_000_000_500L,
        )
        // Global learned MSS follows the global fallback (TTL2_DISORDER_MSS -> 104) and does not leak
        // youtube's 88-byte clamp globally; the dedicated video node still gets 88.
        assertEquals(104, learned.tcpMss)
        assertEquals(mapOf(2 to "149.154.167.220", 4 to "149.154.167.220"), learned.telegramDcIps)
        val firstCompat = nodes.first().kind as NodeKind.LocalCompat
        assertEquals("149.154.167.220", firstCompat.telegramDcIps[2])
        assertEquals(88, firstCompat.tcpMss)
    }

    @Test
    fun probeNodeResponse_parsesRealServiceReachabilityChecks() {
        val rawJson = """
            {
              "ok": true,
              "rtt_ms": 94,
              "tcp": true,
              "udp": false,
              "ipv4": true,
              "ipv6": false,
              "encrypted": false,
              "remote_dns": false,
              "service_checks": [
                {"service": "YouTube", "host": "www.youtube.com", "ok": true, "rtt_ms": 94, "strategy": "hybrid_mss_oob", "detail": "Bypassed with hybrid_mss_oob"},
                {"service": "Telegram WS", "host": "kws2.web.telegram.org", "ok": false, "detail": "All Telegram WS gateway endpoints unreachable"}
              ]
            }
        """.trimIndent()
        val decoded = BootfiJson.decodeFromString(ProbeNodeResponseDto.serializer(), rawJson)
        assertTrue(decoded.ok)
        assertEquals(94, decoded.rttMs)
        assertEquals(2, decoded.serviceChecks.size)
        assertEquals("YouTube", decoded.serviceChecks[0].service)
        assertTrue(decoded.serviceChecks[0].ok)
        assertEquals("hybrid_mss_oob", decoded.serviceChecks[0].strategy)
        assertFalse(decoded.serviceChecks[1].ok)
    }

}
