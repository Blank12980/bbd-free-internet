package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.CfProxyDomainUpdater
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.LockLayer
import org.bootfi.android.model.LockLayerStateDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootfiAutoTuneModesAndTransportsTests {
    @Test
    fun mobileDesyncModes_partialFallbackPreservesCategoryWinnersAndTranslatesTelegramBlocks() {
        for (mode in listOf(
            TcpDesyncMode.SPLIT1_OOB_SNI,
            TcpDesyncMode.OOB_POS1,
            TcpDesyncMode.FAKE_TTL_TLSREC,
            TcpDesyncMode.FAKE_TTL_OOB,
            TcpDesyncMode.SPLIT1_DISORDER_SNI,
            TcpDesyncMode.DISORDER1_TLSREC_SNI,
            TcpDesyncMode.HOST_FAKE_SPLIT,
            TcpDesyncMode.FAKE_TTL3_TLSREC_OOB,
            TcpDesyncMode.MULTI_DISORDER_SNI,
            TcpDesyncMode.WINCLAMP_MSS_DISORDER,
            TcpDesyncMode.EARLY_TWO,
            TcpDesyncMode.EARLY_FOUR,
            TcpDesyncMode.EARLY_NAME,
            TcpDesyncMode.EARLY_TWO_PACED,
            TcpDesyncMode.EARLY_FOUR_PACED,
            TcpDesyncMode.EARLY_NAME_PACED,
        )) {
            val encoded = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decoded = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encoded)
            assertEquals(mode, decoded)
        }

        val winClampReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.WINCLAMP_MSS_DISORDER,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.WINCLAMP_MSS_DISORDER),
                bypassOkCount = 1,
                blockedCount = 0,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "winclamp_mss_disorder",
                ),
            ),
        )
        val (winNodes, winLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = BootfiDefaultPresets.defaultServicesProfile(),
            report = winClampReport,
            nowMs = 1_700_000_000_800L,
        )
        assertEquals(88, winLearned.tcpMss)
        assertEquals(88, (winNodes.first().kind as NodeKind.LocalCompat).tcpMss)

        val prof = BootfiDefaultPresets.defaultServicesProfile()
        val partialReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 9200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.OOB,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.OOB,
                ),
                bypassOkCount = 1,
                blockedCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                    detail = "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — external node required",
                ),
            ),
        )
        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = partialReport,
            nowMs = 1_700_000_000_900L,
        )
        assertEquals(TcpDesyncMode.AUTO, learned.desyncMode)
        assertEquals(TcpDesyncMode.OOB, learned.categoryModes["youtube"])
        assertEquals(TcpDesyncMode.AUTO, (nodes.first().kind as NodeKind.LocalCompat).desyncMode)
        assertEquals(TcpDesyncMode.OOB, (nodes.first().kind as NodeKind.LocalCompat).sniStrategyMap["youtube"])

        val ruBlock = BootfiErrorTranslator.translateError(
            "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — set Telegram WS Relay (CF Worker) or external node",
            isRussian = true,
        )
        assertTrue(ruBlock.contains("443/5222/80"))
        assertTrue(ruBlock.contains("Telegram WS Relay"))

        val ruAltPort = BootfiErrorTranslator.translateError(
            "TCP 443 blocked; Telegram MTProto port 5222 reachable (149.154.167.50)",
            isRussian = true,
        )
        assertTrue(ruAltPort.contains("5222"))

        // Home Wi-Fi regression: all 4 core categories pass -> secondary skipped/failed targets
        // (e.g. youtube_cdn/whatsapp_web/github_web) MUST NOT cause PARTIAL or force global AUTO.
        val homeAllCategoriesPassReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 10920,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.OOB,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.OOB,
                    "discord" to TcpDesyncMode.SPLIT,
                ),
                directOkCount = 2,
                bypassOkCount = 2,
                blockedCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
                ServiceTargetReportDto(
                    id = "youtube_thumbs",
                    category = "youtube",
                    label = "YouTube Thumbs",
                    host = "i.ytimg.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "split",
                ),
                ServiceTargetReportDto(
                    id = "discord_gw",
                    category = "discord",
                    label = "Discord GW",
                    host = "gateway.discord.gg",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "whatsapp_chat",
                    category = "whatsapp",
                    label = "WhatsApp",
                    host = "e1.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
                ServiceTargetReportDto(
                    id = "github_web",
                    category = "reference",
                    label = "GitHub",
                    host = "github.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
            ),
        )
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(homeAllCategoriesPassReport))
        val (homeNodes, homeLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = homeAllCategoriesPassReport,
            nowMs = 1_700_000_001_000L,
        )
        assertEquals(0, homeLearned.blockedCount)
        assertEquals(TcpDesyncMode.OOB, homeLearned.desyncMode)
        assertEquals(TcpDesyncMode.OOB, (homeNodes.first().kind as NodeKind.LocalCompat).desyncMode)

        // Verify telegram_ws_relay_url JSON serialization roundtrip on NodeKind.LocalCompat
        val relayCompat = NodeKind.LocalCompat(
            telegramWsBridge = true,
            telegramWsRelayUrl = "https://tg.example.workers.dev",
        )
        val relayJson = BootfiJson.encodeToString(NodeKind.serializer(), relayCompat)
        assertTrue(relayJson.contains("telegram_ws_relay_url"))
        val decodedRelay = BootfiJson.decodeFromString(NodeKind.serializer(), relayJson) as NodeKind.LocalCompat
        assertEquals("https://tg.example.workers.dev", decodedRelay.telegramWsRelayUrl)
    }

    @Test
    fun cfProxyDomainUpdater_decoderListParserFormattersAndAutoTuneIntegration() {
        assertEquals("pclead.co.uk", CfProxyDomainUpdater.decodeShiftedCfDomain("virkgj.com"))
        assertEquals("offshor.co.uk", CfProxyDomainUpdater.decodeShiftedCfDomain("vmmzovy.com"))

        val parsedUpstream = CfProxyDomainUpdater.parseUpstreamDomainList(
            """
            # comment
            virkgj.com
            https://Custom-Edge.example.org/apiws
            kws2.web.telegram.org
            162.159.136.232
            virkgj.com
            """.trimIndent(),
        )
        assertEquals(listOf("pclead.co.uk", "custom-edge.example.org"), parsedUpstream)

        val formatted = LocalCompatFormatters.formatCfProxyDomains(
            LocalCompatFormatters.parseCfProxyDomains(" Custom.CO.UK, web.telegram.org ; https://edge2.example.net/ws "),
        )
        assertEquals("custom.co.uk, edge2.example.net", formatted)

        // Backward compatibility: legacy LocalCompat JSON without new CF proxy keys defaults safely.
        val legacyJson = """{"type":"local_compat","telegram_ws_bridge":true}"""
        val legacyCompat = BootfiJson.decodeFromString(NodeKind.serializer(), legacyJson) as NodeKind.LocalCompat
        assertTrue(legacyCompat.telegramWsBridge)
        assertTrue(legacyCompat.telegramCfProxyEnabled)
        assertTrue(legacyCompat.telegramCfProxyWs80)
        assertTrue(legacyCompat.telegramCfProxyDomains.isEmpty())

        // AutoTunePlanner marks Telegram GREEN with cf_ws80 when direct DC IP is L3-blocked.
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "compat_messengers",
                    name = "Messengers",
                    enabled = true,
                    priority = 30,
                    kind = NodeKind.LocalCompat(telegramWsBridge = true),
                ),
            ),
        )
        val cfWinningReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                telegramIpBlocked = false,
                directOkCount = 1,
                bypassOkCount = 3,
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
                    bestDesync = "raw_oob",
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
                    label = "Telegram WS",
                    host = "kws2.pclead.co.uk",
                    port = 80,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    resolvedIp = "162.159.136.232",
                    tlsRttMs = 295,
                    bestDesync = "cf_ws80",
                    detail = "CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)",
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "split1_oob_sni",
                ),
                ServiceTargetReportDto(
                    id = "whatsapp_chat",
                    category = "whatsapp",
                    label = "WhatsApp",
                    host = "e1.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
            ),
        )
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(cfWinningReport))
        val badges = AutonomousStrategyPlanner.buildServiceBadges(cfWinningReport, null, prof)
        val tgBadge = badges.first { it.category == "telegram" }
        assertEquals("cf_ws80", tgBadge.status)
        assertEquals("162.159.136.232", tgBadge.gatewayIp)
        val (_, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = cfWinningReport,
            nowMs = 1_700_000_002_000L,
        )
        assertTrue(learned.telegramDcIps.isEmpty())
        assertTrue(
            BootfiErrorTranslator.translateError(
                "CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)",
                isRussian = true,
            ).contains("Cloudflare Proxy работает"),
        )
    }

    @Test
    fun lockPicker_roundTripsNewModesAndThreeLayerDiagnosis() {
        for (mode in listOf(
            TcpDesyncMode.EARLY_TWO_HOLD,
            TcpDesyncMode.EARLY_NAME_HOLD,
            TcpDesyncMode.TLSREC_MICRO_16,
            TcpDesyncMode.TLSREC_MICRO_SNI_OOB,
            TcpDesyncMode.DISORDER_SNI_HOLD,
            TcpDesyncMode.FAKE_TTL_EARLY_NAME,
        )) {
            val encoded = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decoded = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encoded)
            assertEquals(mode, decoded)
        }

        val lockState = LockLayerStateDto(
            whitelistBlocked = true,
            whitelistBypass = "cf_clean_edge:172.67.0.1:2053",
            tspuBlocked = true,
            tspuKind = "tls_sni",
            tspuBypass = "early_name_hold",
            targetSiteBlocked = true,
            targetSiteKind = "geo_block",
            targetSiteBypass = "wss_relay:relay-1",
            unlocked = true,
        )
        assertTrue(lockState.allThreeLayers)
        assertEquals(3, lockState.activeLayersCount)

        val resolved = ResolvedDomainStrategy(
            method = DomainStrategyMethod.WSS_RELAY,
            rootCause = BlockRootCause.BOTH_PATH_AND_SERVICE,
            proxyNodeId = "relay-1",
            activeLayers = listOf(LockLayer.WHITELIST, LockLayer.TSPU, LockLayer.TARGET_SITE),
            outerDesyncMode = TcpDesyncMode.EARLY_NAME_HOLD,
            edgeIpOverride = "172.67.0.1",
            edgePortOverride = 2053,
        )
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3100,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                whitelistActive = true,
                bypassOkCount = 1,
                layeredUnlockCount = 1,
                verdictCode = "desync_recommended",
                resolvedServiceStrategies = mapOf("pack_ai:chatgpt" to resolved),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "chatgpt_api",
                    category = "chatgpt",
                    label = "ChatGPT",
                    host = "api.openai.com",
                    port = 2053,
                    status = ServiceCheckStatus.OK_VIA_RELAY,
                    proxyNodeId = "relay-1",
                    winningMethod = DomainStrategyMethod.WSS_RELAY,
                    bestDesync = "CF Relay",
                    lockDiagnosis = lockState,
                ),
            ),
        )
        val reportJson = BootfiJson.encodeToString(AvailabilityDiagReportDto.serializer(), report)
        val parsed = BootfiJson.decodeFromString(AvailabilityDiagReportDto.serializer(), reportJson)
        assertEquals(report, parsed)

        val relayNode = NodeConfig(
            id = "relay-1",
            name = "CF Relay",
            enabled = true,
            priority = 10,
            kind = NodeKind.WssRelay(url = "wss://relay.example.com/tunnel"),
        )
        val prof = ProfileConfig(
            nodes = listOf(relayNode),
            domainProfiles = DomainProfileDefaults.defaultDomainProfiles().map {
                if (it.id == DomainProfileDefaults.PACK_AI_ID) it.copy(enabled = true) else it
            },
        )
        val (_, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(prof, parsed, 1_700_000_010_000L)
        assertTrue(learned.whitelistActive)
        assertEquals(1, learned.layeredUnlockCount)
        assertEquals(TcpDesyncMode.EARLY_NAME_HOLD, learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.outerDesyncMode)
        assertEquals("172.67.0.1", learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.edgeIpOverride)
        assertEquals(2053, learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.edgePortOverride)

        val badges = AutonomousStrategyPlanner.buildServiceBadges(parsed, learned, prof)
        val chatgptBadge = badges.first { it.category == "chatgpt" }
        assertEquals(lockState, chatgptBadge.lockDiagnosis)
    }

    @Test
    fun xhttpAndXdriveNodesAndTurn3DesyncModesRoundTripJson() {
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "xhttp-1",
                    name = "XHTTP Relay",
                    enabled = true,
                    priority = 11,
                    kind = NodeKind.XhttpRelay(
                        url = "https://up.example.com/xhttp",
                        downloadUrl = "https://cdn.example.com/dn",
                        desyncMode = TcpDesyncMode.EARLY_TWO_OOB,
                    ),
                ),
                NodeConfig(
                    id = "xdrive-1",
                    name = "XDRIVE Relay",
                    enabled = true,
                    priority = 12,
                    kind = NodeKind.XdriveRelay(
                        putUrlTemplate = "https://store.example.com/up/{slot}",
                        getUrlTemplate = "https://store.example.com/dn/{slot}",
                        deleteUrlTemplate = "https://store.example.com/dn/{slot}",
                        desyncMode = TcpDesyncMode.STMS_TINY_SPLIT,
                        slotCount = 8,
                    ),
                ),
            ),
        )
        val json = BootfiJson.encodeToString(ProfileConfig.serializer(), prof)
        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), json)
        assertEquals(prof, decoded)

        for (mode in listOf(
            TcpDesyncMode.EARLY_TWO_OOB,
            TcpDesyncMode.TLSREC_MICRO_8,
            TcpDesyncMode.TLSREC_RAND_MICRO,
            TcpDesyncMode.TLSREC_SNI_SPLIT_HOLD,
            TcpDesyncMode.FAKE_TTL_MICRO_SNI,
            TcpDesyncMode.STMS_TINY_SPLIT,
            TcpDesyncMode.DISORDER_EARLY_TWO_OOB,
            TcpDesyncMode.HTTP_HOST_MICRO_SPLIT,
        )) {
            val encodedMode = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decodedMode = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encodedMode)
            assertEquals(mode, decodedMode)
        }
    }

    @Test
    fun awg2AndAdvancedNodeKindsRespectConsentMaskAndRoundTrip() {
        val validAwg = NodeKind.AmneziaWgConfig(
            jc = 2,
            jmin = 20,
            jmax = 40,
            s1 = 10,
            s2 = 20,
            s3 = 6,
            s4 = 4,
            h1 = 1000L,
            h1Max = 1050L,
            h2 = 2000L,
            h2Max = 2050L,
            h3 = 3000L,
            h3Max = 3050L,
            h4 = 4000L,
            h4Max = 4050L,
            i1 = "<b 0xc000000001><r 8>",
        )
        assertNull(validAwg.validate())
        assertNotNull(validAwg.copy(h2 = 1040L).validate())

        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "wasm-1",
                    name = "WASM",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.WasmTransport(
                        upstreamUrl = "wss://water.example.com/ws",
                        moduleBase64 = "AGFzbQEAAAA=",
                        signatureHex = "aa".repeat(64),
                        trustedSignerPubkeysHex = listOf("bb".repeat(32)),
                    ),
                ),
                NodeConfig(
                    id = "pool-1",
                    name = "Pool",
                    enabled = true,
                    priority = 11,
                    kind = NodeKind.ProxyPool(
                        sourceUrl = "https://pool.example.com/list.txt",
                        poolKind = NodeKind.ProxyPoolKind.EDGE_TUNNEL,
                        workerUrl = "wss://worker.example.com/ws",
                    ),
                ),
                NodeConfig(
                    id = "dnst-1",
                    name = "DNS Tunnel",
                    enabled = true,
                    priority = 12,
                    kind = NodeKind.DnsTunnel(
                        domain = "t.example.com",
                        resolver = "https://dns.quad9.net/dns-query",
                        transport = NodeKind.DnsTunnelTransport.DOH,
                        serverPubkeyHex = "cc".repeat(32),
                    ),
                ),
            ),
        )
        val round = BootfiJson.decodeFromString(
            ProfileConfig.serializer(),
            BootfiJson.encodeToString(ProfileConfig.serializer(), prof),
        )
        assertEquals(prof, round)

        // Default consents keep all three disabled at runtime without mutating stored profile.
        val maskedDefault = ProfileSanitizer.applyConsentMask(prof, PrivacyConsentState())
        assertTrue(maskedDefault.nodes.none { it.enabled })
        assertTrue(prof.nodes.all { it.enabled })

        val granted = ProfileSanitizer.applyConsentMask(
            prof,
            PrivacyConsentState(
                allowSignedWasmTransports = true,
                allowExternalProxyScrapers = true,
                allowDnsTunneling = true,
            ),
        )
        assertTrue(granted.nodes.all { it.enabled })
    }

}
