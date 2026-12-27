package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.NodeStatusSnapshotDto
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.SUPPORTED_PREVIEW_SCHEMA_VERSION
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import java.nio.file.Files
import java.time.LocalDate

class DataLayerCoverageTests {

    @Test
    fun errorTranslator_coversValidationCodesAndStructuredMessagesRuAndEn() {
        val codes = listOf(
            "unsupported_schema_version",
            "empty_identifier",
            "duplicate_node_id",
            "missing_node_reference",
            "no_tunnel_for_strict_rule",
            "empty_allow_list",
            "own_package_in_allow_list",
            "invalid_mtu",
            "invalid_address",
            "invalid_key_format",
            "invalid_obfuscation",
            "insecure_plaintext_auth",
            "empty_dns_servers",
            "native_unavailable",
            "unknown_code",
        )
        for (code in codes) {
            val ru = BootfiErrorTranslator.translateValidation(code, "raw detail", isRussian = true)
            assertTrue("Expected non-blank RU translation for $code", ru.isNotBlank())
            val en = BootfiErrorTranslator.translateValidation(code, "raw detail", isRussian = false)
            assertEquals("raw detail", en)
        }
        assertEquals("fallback_code", BootfiErrorTranslator.translateValidation("fallback_code", "  ", false))

        assertEquals("Неизвестная ошибка", BootfiErrorTranslator.translateError("", true))
        assertEquals("Unknown error", BootfiErrorTranslator.translateError(null, false))

        val messages = listOf(
            "carrier_foreign_ip_restricted",
            "cancelled",
            "all_services_blocked",
            "partial: 2/5",
            "Native startup failed",
            "Invalid probe response",
            "Profile validation failed",
            "plugin_blocked",
            "plugin_route_preferred",
            "Invalid profile",
            "Invalid rule",
            "Probe failed",
            "Empty import text",
            "Missing [Interface] PrivateKey",
            "Missing [Peer] PublicKey",
            "Missing [Peer] Endpoint",
            "Missing URI scheme",
            "Missing host in URI",
            "Endpoint must be host:port",
            "Invalid IPv6 endpoint port",
            "Invalid endpoint port",
            "Unsupported URI scheme: ftp",
            "Invalid integer for MTU",
            "Invalid header integer for H1",
            "Invalid AmneziaWG config: bad jc",
            "Import parse failed: unexpected token",
            "Failed to check GitHub Releases",
            "Download failed",
            "HTTP 403 from GitHub",
            "HTTP 404 downloading asset",
            "HTTP 502 from GitHub",
            "HTTP 429",
            "HTTP 407 proxy auth",
            "HTTP 401",
            "HTTP 403",
            "HTTP 503",
            "HTTP 418",
            "Unexpected HTTP status 500",
            "Truncated or missing HTTP response headers",
            "Incomplete HTTP body (10/20)",
            "Redirect to a possible block page",
            "no_selected_targets",
            "policy_apply_failed",
            "diagnostics_busy",
            "No APK asset published",
            "Missing SHA256SUMS.txt",
            "No SHA-256 entry for app.apk",
            "SHA-256 verification failed",
            "DNS lookup failed",
            "DNS returned private/hijacked IP",
            "Bypassed with split-1",
            "Smart DNS fallback",
            "Geo-blocked: location is not supported",
            "WAF challenge detected",
            "HTTP 200",
            "WS 101 Switching Protocols OK",
            "CF Proxy edge-1",
            "WS 101 OK gw1",
            "TCP 443 OK",
            "Body stalled at 16 KB",
            "TCP port 443 unreachable",
            "TCP 443 unreachable dc2",
            "TLS handshake failed: reset",
            "TLS certificate mismatch",
            "WS upgrade failed",
            "Carrier IP-blocked all Telegram DC subnets",
            "TCP 443 blocked; Telegram MTProto port 5222 OK",
            "All Telegram WS gateway endpoints unreachable",
            "WireGuard handshake timed out",
            "VpnService.protect returned false",
            "request timed out",
            "connection refused",
            "connection reset by peer",
            "UnknownHostException: host",
            "Malformed response",
            "custom-opaque-error",
        )
        for (msg in messages) {
            assertTrue(BootfiErrorTranslator.translateError(msg, isRussian = true).isNotBlank())
            assertTrue(BootfiErrorTranslator.translateError(msg, isRussian = false).isNotBlank())
        }
    }

    @Test
    fun gitHubUpdater_pureHelpers_semver_checksums_urls_signatures_streams_and_cache() {
        assertEquals(SemVer(1, 6, 2), SemVer.parseForUpdateComparison("v1.6.2-research+build.1"))
        assertTrue(SemVer.parse("1.6.2")!! > SemVer.parse("1.6.2-rc.1")!!)
        assertTrue(SemVer.parse("1.6.2-rc.10")!! > SemVer.parse("1.6.2-rc.2")!!)
        assertTrue(SemVer.parse("1.6.2-alpha")!! > SemVer.parse("1.6.2-1")!!)
        assertTrue(SemVer.parse("1.6.2-alpha.1")!! > SemVer.parse("1.6.2-alpha")!!)
        assertEquals(0, SemVer.parse("1.2")!!.compareTo(SemVer.parse("1.2.0")!!))
        assertNull(SemVer.parse(""))
        assertNull(SemVer.parse("1"))
        assertNull(SemVer.parse("1.2.3.4"))
        assertNull(SemVer.parse("a.b.c"))

        val validHash = "a".repeat(64)
        val parsedSums = Sha256ChecksumsParser.parse("$validHash  *path/to/bootfi.apk\n\ninvalid line\n")
        assertEquals(mapOf("bootfi.apk" to validHash), parsedSums)

        assertTrue(UpdaterUrlPolicy.validateUrl("https://api.github.com/repos/a/b/releases/latest").isSuccess)
        assertTrue(UpdaterUrlPolicy.validateUrl("http://github.com/a/b").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://user:pw@github.com/a/b").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://evil.example/a.apk").isFailure)
        assertTrue(UpdaterUrlPolicy.resolveRedirectUrl(URL("https://github.com/a"), "/b").isSuccess)
        assertTrue(UpdaterUrlPolicy.resolveRedirectUrl(URL("https://github.com/a"), "").isFailure)

        val inst = ApkArchiveIdentity("org.bootfi.android", 10L, setOf("sig1"))
        assertEquals(
            ApkSignatureComparator.CompatibilityResult.Compatible,
            ApkSignatureComparator.verify(inst, ApkArchiveIdentity("org.bootfi.android", 11L, setOf("sig1"))),
        )
        assertEquals(
            "package_mismatch",
            (ApkSignatureComparator.verify(inst, ApkArchiveIdentity("other.pkg", 11L, setOf("sig1")))
                as ApkSignatureComparator.CompatibilityResult.Incompatible).code,
        )
        assertEquals(
            "downgrade_rejected",
            (ApkSignatureComparator.verify(inst, ApkArchiveIdentity("org.bootfi.android", 9L, setOf("sig1")))
                as ApkSignatureComparator.CompatibilityResult.Incompatible).code,
        )
        assertEquals(
            "missing_signature",
            (ApkSignatureComparator.verify(inst, ApkArchiveIdentity("org.bootfi.android", 11L, emptySet()))
                as ApkSignatureComparator.CompatibilityResult.Incompatible).code,
        )
        assertEquals(
            "signature_mismatch",
            (ApkSignatureComparator.verify(inst, ApkArchiveIdentity("org.bootfi.android", 11L, setOf("sig2")))
                as ApkSignatureComparator.CompatibilityResult.Incompatible).code,
        )

        assertEquals(
            "hello",
            UpdaterStreamReader.readBoundedUtf8(ByteArrayInputStream("hello".toByteArray()), 10),
        )
        assertTrue(runCatching {
            UpdaterStreamReader.readBoundedUtf8(ByteArrayInputStream("toolong".toByteArray()), 3)
        }.exceptionOrNull() is UpdateSecurityException)
        assertTrue(runCatching {
            UpdaterStreamReader.readBoundedUtf8(ByteArrayInputStream("x".toByteArray()), 10) { true }
        }.exceptionOrNull() is UpdateCancelledException)

        val bigPayload = ByteArray(40_000) { 0x42 }
        val out = ByteArrayOutputStream()
        val progressStages = mutableListOf<String>()
        val sha = UpdaterStreamReader.copyBoundedWithSha256(
            input = ByteArrayInputStream(bigPayload),
            output = out,
            maxBytes = 50_000L,
            totalHint = 40_000L,
            onProgress = { _, _, stage -> progressStages.add(stage) },
        )
        assertEquals(64, sha.length)
        assertEquals(40_000, out.size())
        assertTrue(progressStages.size >= 3)

        val notes = ReleaseNotesFormatter.formatForDisplay(
            "# Heading\n---\n## Sub\n### H3\n- **Bold** [link](https://example.com)\n* `code`\n\n",
            maxLines = 4,
        )
        assertEquals(listOf("Heading", "Sub", "H3", "• Bold link"), notes)
        assertTrue(ReleaseNotesFormatter.formatForDisplay("   ").isEmpty())

        val tmpDir = Files.createTempDirectory("bootfi-upd-test").toFile()
        try {
            val apkFile = File(tmpDir, "bootfi-v2.apk")
            apkFile.writeBytes("fake-apk-bytes".toByteArray())
            val fileHash = CachedApkStore.computeFileSha256(apkFile)
            CachedApkStore.writeMetadata(
                tmpDir,
                CachedApkMetadata("v2.0.0", "bootfi-v2.apk", fileHash, apkFile.length()),
            )
            assertNotNull(CachedApkStore.findValidCachedApk(tmpDir, "bootfi-v2.apk", "v2.0.0"))
            assertNotNull(CachedApkStore.findValidCachedApk(tmpDir, "bootfi-v2.apk", "v2.0.0", fileHash))
            assertNull(CachedApkStore.findValidCachedApk(tmpDir, "bootfi-v2.apk", "v1.0.0"))
            assertNull(CachedApkStore.findValidCachedApk(tmpDir, "bootfi-v2.apk", "v2.0.0", "0".repeat(64)))

            val stale = File(tmpDir, "old.apk")
            stale.writeBytes(byteArrayOf(1, 2, 3))
            CachedApkStore.pruneStaleApks(tmpDir, keepFileName = "bootfi-v2.apk")
            assertFalse(stale.exists())
            assertTrue(apkFile.exists())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun seasonalCalendar_coversAllHolidaysPeakDaysLeapAndNonLeapCoderDay() {
        val ny = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 1, 1), isRussian = true)
        assertEquals(SeasonalThemeId.NEW_YEAR, ny.themeId)
        assertTrue(ny.isPeakDay)
        assertNotNull(ny.activeSeasonalAccentHex)
        assertTrue(ny.holidayFact.isNotBlank())
        assertTrue(ny.themeId.displayName(true).isNotBlank())
        assertTrue(ny.themeId.windowLabel(false).isNotBlank())
        assertTrue(ny.themeId.greeting(false).isNotBlank())
        assertTrue(ny.todayEvents.isNotEmpty())

        val hw = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 10, 31), isRussian = false)
        assertEquals(SeasonalThemeId.HALLOWEEN, hw.themeId)
        assertTrue(hw.isPeakDay)

        val spring = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 3, 8), isRussian = true)
        assertEquals(SeasonalThemeId.SPRING, spring.themeId)
        assertTrue(spring.isPeakDay)

        val april = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 4, 1), isRussian = false)
        assertEquals(SeasonalThemeId.APRIL_FOOLS, april.themeId)
        assertTrue(april.isPeakDay)

        val coderLeap = SeasonalCalendarResolver.resolve(LocalDate.of(2024, 9, 12), isRussian = true)
        assertEquals(SeasonalThemeId.CODER_DAY, coderLeap.themeId)
        assertTrue(coderLeap.isPeakDay)

        val coderNonLeap = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 9, 13), isRussian = false)
        assertEquals(SeasonalThemeId.CODER_DAY, coderNonLeap.themeId)
        assertTrue(coderNonLeap.isPeakDay)

        val regular = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 6, 15), isRussian = false)
        assertEquals(SeasonalThemeId.NONE, regular.themeId)
        assertFalse(regular.isPeakDay)
        assertNull(regular.activeSeasonalAccentHex)
        assertNotNull(regular.nextEvent)
        assertEquals("15 июн 2026", SeasonalCalendarResolver.formatDateShort(LocalDate.of(2026, 6, 15), true))
        assertEquals("Jun 15, 2026", SeasonalCalendarResolver.formatDateShort(LocalDate.of(2026, 6, 15), false))
    }

    @Test
    fun policyDryRun_tunSignature_and_routePreviewEvaluator_coverBranches() {
        val baseProfile = BootfiDefaultPresets.defaultServicesProfile()
        assertFalse(baseProfile.copy(appRules = emptyMap()).requiresInTunLanEnforcement())
        assertTrue(baseProfile.copy(killSwitch = KillSwitchMode.STRICT).requiresInTunLanEnforcement())
        assertTrue(baseProfile.copy(defaultRule = AppRule(AppRuleKind.MANDATORY_TUNNEL, QualityProfile.DEFAULT, false)).requiresInTunLanEnforcement())

        val sigA = TunSignatureHash.buildCanonicalSignature(baseProfile, 1420, true, 35)
        val sigHash1 = TunSignatureHash.compute(baseProfile, 1420, true, 35)
        val sigHash2 = TunSignatureHash.compute(baseProfile.copy(allowIpv6 = false), 1420, false, 35)
        assertNotEquals(sigHash1, sigHash2)
        assertEquals(
            TunReconfigAction.REBUILD_TUN,
            TunRebuildClassifier.classify(null, null, baseProfile, 1420, true, 35),
        )
        assertEquals(
            TunReconfigAction.NO_OP,
            TunRebuildClassifier.classify(sigA, baseProfile, baseProfile, 1420, true, 35),
        )
        val renamed = baseProfile.copy(name = "Renamed")
        assertEquals(
            TunReconfigAction.ENGINE_POLICY_ONLY,
            TunRebuildClassifier.classify(sigA, baseProfile, renamed, 1420, true, 35),
        )

        // RoutePreviewEvaluator failure & ready paths.
        val unavail = RoutePreviewEvaluator.preview(
            bridge = { _, _ -> null },
            sessionId = null,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.ACTIVE_SESSION,
            profile = baseProfile,
            networkState = NetworkStateDto(transport = "none"),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "TCP",
            destination = PreviewDestinationKindDto.VIRTUAL_DNS,
        )
        assertEquals("no_active_session", (unavail as RoutePreviewState.Unavailable).reasonCode)

        val jniNull = RoutePreviewEvaluator.preview(
            bridge = { _, _ -> null },
            sessionId = 1L,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = baseProfile,
            networkState = NetworkStateDto(transport = "none"),
            owner = PreviewOwnerKindDto.KnownApp("com.example.app"),
            protocol = "UDP",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
            domain = "example.com",
        )
        assertEquals("jni_unavailable", (jniNull as RoutePreviewState.Unavailable).reasonCode)

        val badJson = RoutePreviewEvaluator.preview(
            bridge = { _, _ -> "{bad" },
            sessionId = 1L,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = baseProfile,
            networkState = NetworkStateDto(transport = "wifi"),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "TCP",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertEquals("invalid_preview_response", (badJson as RoutePreviewState.Unavailable).reasonCode)

        val readyJson = """{"preview_schema_version":$SUPPORTED_PREVIEW_SCHEMA_VERSION,"ok":true,"scope_status":"captured_by_vpn","policy_decision":"allow_direct","reason_code":"auto_direct"}"""
        val ready = RoutePreviewEvaluator.preview(
            bridge = { _, _ -> readyJson },
            sessionId = 1L,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = baseProfile,
            networkState = NetworkStateDto(transport = "wifi"),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "TCP",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertTrue(ready is RoutePreviewState.Ready)

        // PolicyDryRunEvaluator verdicts.
        val wgNode = NodeConfig(
            id = "wg1",
            name = "WG",
            enabled = true,
            priority = 1,
            kind = NodeKind.WireGuard("1.2.3.4", 51820, peerPublicKeyB64 = "a".repeat(44), privateKeyRef = "k1"),
        )
        val pinnedProfile = baseProfile.copy(
            killSwitch = KillSwitchMode.STRICT,
            lanPolicy = LanPolicy.BLOCK,
            allowIpv6 = false,
            scope = ScopeConfig.DenyList(setOf("excluded.app")),
            nodes = listOf(wgNode) + baseProfile.nodes,
            appRules = mapOf(
                "blocked.app" to AppRule(AppRuleKind.BLOCKED),
                "direct.app" to AppRule(AppRuleKind.DIRECT_ONLY),
                "pinned.app" to AppRule(AppRuleKind.MANDATORY_NODE, allowedNodes = listOf("wg1")),
            ),
        )
        assertEquals(
            "VpnStoppedDirect",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, false, false, false, emptyMap(), "x", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "BaseNetworkLost",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, true, emptyMap(), "x", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "UnknownOwnerFailClosed",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), null, DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "ScopeDenyListBypass",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, true, false, emptyMap(), "excluded.app", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "Ipv6DisabledPolicy",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), "a.app", DryRunProtocol.TCP, DryRunDestination.IPV6).code,
        )
        assertEquals(
            "AppRuleBlocked",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), "blocked.app", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "LanBlockedByStrict",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), "a.app", DryRunProtocol.TCP, DryRunDestination.LAN).code,
        )
        assertEquals(
            "DirectDeniedByStrict",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), "direct.app", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        assertEquals(
            "AllowedViaPinnedNode",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, emptyMap(), "pinned.app", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )
        val cooldown = mapOf(
            "wg1" to NodeStatusSnapshotDto(
                nodeId = "wg1",
                health = buildJsonObject {
                    put("cooldown", buildJsonObject { put("until_ms", 9_999L) })
                },
            ),
        )
        assertEquals(
            "PinnedNodeUnavailable",
            PolicyDryRunEvaluator.evaluate(pinnedProfile, true, false, false, cooldown, "pinned.app", DryRunProtocol.TCP, DryRunDestination.PUBLIC).code,
        )

        assertEquals("0 Б", formatBytesHuman(0))
        assertEquals("512 Б", formatBytesHuman(512))
        assertEquals("2.0 КБ", formatBytesHuman(2048))
        assertEquals("1.0 МБ", formatBytesHuman(1024L * 1024L))
        assertEquals("1.00 ГБ", formatBytesHuman(1024L * 1024L * 1024L))
        val summary = formatSafeNodeSummaryJson("n", "wg", "1.2.3.4:51820", 10, true)
        assertTrue(summary.contains("\"secretsIncluded\":false"))
    }

    @Test
    fun boundedIo_signedBootstrap_locale_urNetwork_and_stores_coverBranches() {
        val okRead = BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream("привет".toByteArray()), 32)
        assertTrue(okRead is DocumentReadResult.Success)
        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream("12345".toByteArray()), 3) is DocumentReadResult.TooLarge)
        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream("12".toByteArray()), 0) is DocumentReadResult.TooLarge)
        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream(byteArrayOf(0xff.toByte(), 0xfe.toByte())), 10) is DocumentReadResult.InvalidUtf8)
        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream("x".toByteArray()), 10) { true } is DocumentReadResult.Cancelled)

        assertTrue(BoundedDocumentIo.validateJsonObjectBounded("""{"a":{"b":1}}""", 1024, maxDepth = 4).isSuccess)
        assertTrue(BoundedDocumentIo.validateJsonObjectBounded("""{"a":{"b":{"c":1}}}""", 1024, maxDepth = 2).isFailure)
        assertTrue(BoundedDocumentIo.validateJsonObjectBounded("""[1,2,3]""", 1024).isFailure)
        assertTrue(BoundedDocumentIo.validateJsonObjectBounded("{\"s\":\"{{{escaped\\\"}}}\"}", 1024, maxDepth = 2).isSuccess)
        assertTrue(BoundedDocumentIo.validateJsonObjectBounded("""{"a":1}""", 2).isFailure)

        // SignedBootstrapVerifier v1/v2 validation + happy path.
        val sig = "a".repeat(128)
        val pk = "b".repeat(64)
        assertFalse(SignedBootstrapVerifier.verify("", sig, listOf(pk)) { _, _, _ -> true })
        assertFalse(SignedBootstrapVerifier.verify("p", "short", listOf(pk)) { _, _, _ -> true })
        assertTrue(SignedBootstrapVerifier.verify("p", sig, listOf("bad", pk)) { _, _, k -> k == pk })
        assertNull(SignedBootstrapVerifier.verifyV2("", "p", sig, listOf(pk), 100L, 1L) { _, _, _, _, _, _ -> 2L })
        assertNull(SignedBootstrapVerifier.verifyV2("d", "p", sig, listOf(pk), 100L, 5L) { _, _, _, _, _, _ -> 5L })
        assertEquals(6L, SignedBootstrapVerifier.verifyV2("d", "p", sig, listOf(pk), 100L, 5L) { _, _, _, _, _, _ -> 6L })

        assertEquals(AppLanguage.SYSTEM, AppLanguage.fromCode(null))
        assertEquals(AppLanguage.RU, AppLanguage.fromCode("RU"))
        assertEquals(AppLanguage.EN, AppLanguage.fromCode("en"))
        assertEquals(UrNetworkBridge.Availability.DisabledByConsent, UrNetworkBridge.probeAvailability(false))
        assertEquals(UrNetworkBridge.Availability.NotBundled, UrNetworkBridge.probeAvailability(true))

        // CfProxyDomainUpdater pure logic.
        assertTrue(CfProxyDomainUpdater.isAllowedUpstreamUrl(CfProxyDomainUpdater.UPSTREAM_URL))
        assertFalse(CfProxyDomainUpdater.isAllowedUpstreamUrl("http://raw.githubusercontent.com/x"))
        assertFalse(CfProxyDomainUpdater.isAllowedUpstreamUrl("https://evil.example/x"))
        assertEquals("plain.org", CfProxyDomainUpdater.decodeShiftedCfDomain("plain.org"))
        val shifted = CfProxyDomainUpdater.decodeShiftedCfDomain("bcd.com") // len=3 -> shift 3 -> yza.co.uk
        assertEquals("yza.co.uk", shifted)
        val parsedList = CfProxyDomainUpdater.parseUpstreamDomainList("# comment\n\nedge.example.org\nbcd.com\n")
        assertTrue(parsedList.contains("edge.example.org"))
        val draft = CfProxyDomainUpdater.buildDraft(listOf("old.example.org"), listOf("new.example.org"))
        assertEquals(listOf("new.example.org"), draft.addedDomains)
        assertEquals(listOf("old.example.org"), draft.removedDomains)
        assertEquals(
            listOf("custom.example.org", "new.example.org"),
            CfProxyDomainUpdater.mergeDomainsForApply(listOf("old.example.org", "custom.example.org"), draft, preserveCustomDomains = true),
        )
        assertEquals(
            listOf("new.example.org"),
            CfProxyDomainUpdater.mergeDomainsForApply(listOf("old.example.org", "custom.example.org"), draft, preserveCustomDomains = false),
        )

        // NetworkKnowledgeStore & QualityHistoryStore.
        val memStorage = InMemoryProfileStorage()
        val nk = NetworkKnowledgeStore(memStorage)
        val now = 1_700_000_000_000L
        val e1 = NetworkKnowledgeEntryV2(
            networkKey = "wifi:a",
            desyncMode = TcpDesyncMode.RAW_SPLIT,
            updatedAtMs = now,
        )
        nk.put(e1, rememberPersistent = true, nowMs = now)
        assertEquals(1, nk.count(true, now))
        assertNotNull(nk.get("wifi:a", true, now + 1000L))
        assertNull(nk.get("wifi:a", true, now + NetworkKnowledgeStore.PERSISTENT_MAX_AGE_MS + 1L))
        val future = e1.copy(networkKey = "wifi:future", updatedAtMs = now + 500_000L)
        nk.put(future, rememberPersistent = false, nowMs = now)
        assertEquals(NetworkConfidence.UNVERIFIED, nk.get("wifi:future", false, now)?.confidence)
        assertEquals(0, nk.count(true, now))
        nk.clearAll()

        val qh = QualityHistoryStore(memStorage)
        qh.record(QualityEventCategory.NETWORK, "ok\tline", "r1", "d1", HistoryRetentionPolicy.DAYS_7, now)
        assertEquals(1, qh.list(HistoryRetentionPolicy.DAYS_7, now).size)
        qh.applyRetentionPolicy(HistoryRetentionPolicy.SESSION_ONLY, now)
        assertNull(memStorage.getString(QualityHistoryStore.KEY_QUALITY_HISTORY_V1))
        qh.record(QualityEventCategory.POLICY, "applied", null, null, HistoryRetentionPolicy.SESSION_ONLY, now)
        assertEquals(2, qh.list(HistoryRetentionPolicy.SESSION_ONLY, now).size)
        qh.clearAll()
        assertTrue(qh.list(HistoryRetentionPolicy.SESSION_ONLY, now).isEmpty())

        // TelemetryManifestUrlValidator & TelemetryManifestResolver.
        assertNotNull(TelemetryManifestUrlValidator.normalize("https://cdn.example.com/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("http://cdn.example.com/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("https://127.0.0.1/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("https://localhost/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("https://user@cdn.example.com/m.json"))
        val resolver = TelemetryManifestResolver(
            storage = InMemoryProfileStorage(),
            defaultManifestUrl = "https://cdn.example.com/manifest.json",
            fetcher = {
                BootfiJson.encodeToString(
                    TelemetryManifestDto(
                        defaultIngestWorker = "https://ingest.example.workers.dev/v1/ingest",
                        signature = "c".repeat(128),
                    ),
                )
            },
            trustedPubkeysHex = listOf("d".repeat(64)),
            signatureVerifier = { _, _, _ -> true },
        )
        assertEquals(TelemetryManifestStatus.UNCONFIGURED_TBD, resolver.currentState().status)
        val refreshed = resolver.refresh(nowMs = now)
        assertEquals(TelemetryManifestStatus.LOADED, refreshed.status)
        assertEquals("https://ingest.example.workers.dev/v1/ingest", resolver.cachedWorkerUrl())
        assertEquals(TelemetryManifestStatus.FAILED, resolver.refresh("http://bad.example/m.json").status)
    }

    @Test
    fun policyStrictnessGuard_presetMigration_diagnosticReport_and_schemaCodec() {
        val base = BootfiDefaultPresets.defaultServicesProfile().copy(
            killSwitch = KillSwitchMode.STRICT,
            lanPolicy = LanPolicy.BLOCK,
            allowIpv6 = false,
            captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
            dns = DnsConfig.DoH("https://dns.example/dns-query", bootstrapIps = listOf("1.1.1.1")),
            domainProfiles = listOf(
                DomainProfileConfig(
                    id = "dp1",
                    name = "Blocklist",
                    enabled = true,
                    rules = listOf(
                        DomainServiceRule(
                            id = "r1",
                            label = "Ads",
                            enabled = true,
                            domains = listOf("ads.example"),
                            action = DomainRouteAction.Block,
                        ),
                    ),
                ),
            ),
            nodes = listOf(
                NodeConfig(
                    id = "hy1",
                    name = "HY2",
                    enabled = true,
                    priority = 1,
                    kind = NodeKind.Hysteria2(
                        host = "h.example.com",
                        port = 443,
                        passwordRef = "pw",
                        insecure = false,
                        pinSha256Hex = "a".repeat(64),
                    ),
                ),
                NodeConfig(
                    id = "plug1",
                    name = "Plugin",
                    enabled = true,
                    priority = 2,
                    kind = NodeKind.Plugin(
                        pluginId = "p1",
                        secretRefs = mapOf("tok" to "orig_ref"),
                        isEncryptedTunnel = true,
                    ),
                ),
            ),
        )
        val relaxed = base.copy(
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
            allowIpv6 = true,
            dns = DnsConfig.SystemTunnel,
            domainProfiles = emptyList(),
            nodes = base.nodes.map { n ->
                when (val k = n.kind) {
                    is NodeKind.Hysteria2 -> n.copy(kind = k.copy(insecure = true, pinSha256Hex = null))
                    is NodeKind.Plugin -> n.copy(kind = k.copy(isEncryptedTunnel = false))
                    else -> n
                }
            },
        )
        val relaxations = PolicyStrictnessGuard.findRelaxations(relaxed, base)
        assertTrue(relaxations.any { it.fieldKey == "kill_switch" })
        assertTrue(relaxations.any { it.fieldKey == "lan_policy" })
        assertTrue(relaxations.any { it.fieldKey == "allow_ipv6" })
        assertTrue(relaxations.any { it.fieldKey == "dns" })
        assertTrue(relaxations.any { it.fieldKey.startsWith("domain_profile.") })
        assertTrue(relaxations.any { it.fieldKey.endsWith(".insecure") })
        assertTrue(relaxations.any { it.fieldKey.endsWith(".is_encrypted_tunnel") })

        // PresetMigrationEngine
        val v1 = PresetMigrationEngine.legacyV1ServicesBase()
        assertNotNull(PresetMigrationEngine.knownOldBaseFor(BootfiDefaultPresets.PRESET_SERVICES_ID, 1))
        assertNotNull(PresetMigrationEngine.knownOldBaseFor(BootfiDefaultPresets.PRESET_BROWSERS_ID, 2))
        assertNotNull(PresetMigrationEngine.knownOldBaseFor(BootfiDefaultPresets.PRESET_ALL_QUIC_ID, 2))
        assertNull(PresetMigrationEngine.knownOldBaseFor("unknown", 1))
        assertTrue(PresetMigrationEngine.hasEquivalentSecurityConstraints(v1, v1))
        val diffs = PresetMigrationEngine.diffProfiles(v1, BootfiDefaultPresets.defaultServicesProfile())
        assertTrue(diffs.isNotEmpty())
        val unknownBaseOutcome = PresetMigrationEngine.threeWayMigrateBuiltinPreset(
            current = v1,
            oldBase = null,
            newBase = BootfiDefaultPresets.defaultServicesProfile(),
            existingOrigin = null,
        )
        assertNotNull(unknownBaseOutcome.proposal)
        val extOutcome = PresetMigrationEngine.threeWayMigrateBuiltinPreset(
            current = base,
            oldBase = v1,
            newBase = BootfiDefaultPresets.defaultServicesProfile(),
            existingOrigin = null,
        )
        assertFalse(extOutcome.changed)

        // ProfileSchemaCodec isolation resets plugin isEncryptedTunnel and secretRefs.
        val isolated = ProfileSchemaCodec.isolateImportedSecretRefs(base)
        assertTrue(isolated.nodesRequiringKeys.contains("hy1"))
        assertTrue(isolated.nodesRequiringKeys.contains("plug1"))
        val isolatedPlug = isolated.profile.nodes.first { it.id == "plug1" }.kind as NodeKind.Plugin
        assertFalse(isolatedPlug.isEncryptedTunnel)
        assertTrue(ProfileSchemaCodec.isUnboundImportRef(isolatedPlug.secretRefs["tok"]))

        val encoded = BootfiStrictJson.encodeToString(base)
        assertTrue(ProfileSchemaCodec.decodePortableProfile(encoded, "org.bootfi.android") is ProfileDecodeResult.Ok)
        val badVer = encoded.replace("\"schema_version\":1", "\"schema_version\":99")
        assertTrue(ProfileSchemaCodec.decodePortableProfile(badVer, "org.bootfi.android") is ProfileDecodeResult.UnsupportedVersion)

        // DiagnosticReportBuilder active + inactive paths.
        val inactive = DiagnosticReportBuilder.build(
            requestId = 1L,
            level = DiagnosticReportLevel.EXTENDED,
            appVersion = "1.6.2",
            serviceSnapshot = ServiceSnapshot(runState = VpnRunState.STOPPED),
            rawNativeJson = null,
            profile = base,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = "IDLE",
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = 1L,
            contextFingerprint = "fp",
            generatedAtMs = 1_700_000_000_000L,
            errorCodes = listOf("timeout", "raw secret message"),
        )
        assertTrue(inactive.isSuccess)
        assertFalse(inactive.getOrThrow().contentJson.contains("raw secret message"))

        val missingNative = DiagnosticReportBuilder.build(
            requestId = 2L,
            level = DiagnosticReportLevel.STANDARD,
            appVersion = "1.6.2",
            serviceSnapshot = ServiceSnapshot(runState = VpnRunState.RUNNING, sessionId = 7L),
            rawNativeJson = null,
            profile = base,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = "APPLIED",
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = 1L,
            contextFingerprint = "fp",
            generatedAtMs = 1_700_000_000_000L,
        )
        assertTrue(missingNative.isFailure)

        val activeJson = BootfiJson.encodeToString(
            DiagnosticSnapshotDto(
                active = true,
                policyVersion = 3L,
                nodes = mapOf("hy1" to NodeStatusSnapshotDto(nodeId = "hy1", health = JsonPrimitive("healthy"), successCount = 5)),
                recentEvents = listOf(
                    EngineEventDto(
                        timestampMs = 1_699_999_995_000L,
                        kind = buildJsonObject {
                            put("event", "route_selected")
                            put("app_id", "com.secret.pkg")
                        },
                    ),
                ),
            ),
        )
        val active = DiagnosticReportBuilder.build(
            requestId = 3L,
            level = DiagnosticReportLevel.EXTENDED,
            appVersion = "1.6.2",
            serviceSnapshot = ServiceSnapshot(runState = VpnRunState.RUNNING, sessionId = 7L),
            rawNativeJson = activeJson,
            profile = base,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = "CONFIRMED",
            desiredRevision = 2L,
            appliedRevision = 2L,
            confirmedRevision = 2L,
            contextFingerprint = "fp",
            generatedAtMs = 1_700_000_000_000L,
        )
        assertTrue(active.isSuccess)
        val json = active.getOrThrow().contentJson
        assertFalse(json.contains("com.secret.pkg"))
        assertTrue(json.contains("app_1"))
        assertTrue(json.contains("node_1"))
    }
}
