package org.bootfi.android

import org.bootfi.android.BuildConfig
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.OutboundConsentMode
import org.bootfi.android.data.OutboundEndpointCategory
import org.bootfi.android.data.OutboundEndpointRegistry
import org.bootfi.android.data.StrategyIrMapper
import org.bootfi.android.data.TelemetryBatchPayloadDto
import org.bootfi.android.data.GitHubAssetDto
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.TelemetryCollector
import org.bootfi.android.data.TelemetryEndpointValidator
import org.bootfi.android.data.TelemetryPow
import org.bootfi.android.data.TelemetryTransport
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyProbeResultDto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.util.zip.GZIPInputStream

class TelemetryCollectorTests {
    private fun sampleReport(): AvailabilityDiagReportDto = AvailabilityDiagReportDto(
        ok = true,
        mode = AvailabilityDiagMode.FULL,
        elapsedMs = 1234,
        targets = listOf(
            ServiceTargetReportDto(
                id = "yt_web",
                category = "youtube",
                label = "YouTube",
                host = "secret-user-host.example.com",
                port = 443,
                status = ServiceCheckStatus.OK_WITH_DESYNC,
                resolvedIp = "142.250.74.14",
                dnsMs = 18,
                tcpOk = true,
                tcpRttMs = 31,
                tlsOk = true,
                tlsRttMs = 64,
                httpStatus = 200,
                bestDesync = "early_two",
                rootCause = BlockRootCause.PATH_DPI_TLS,
                strategies = listOf(
                    StrategyProbeResultDto(
                        strategy = "plain",
                        ok = false,
                        tlsRttMs = 12,
                        error = "connection reset by peer at 142.250.74.14 (secret-user-host.example.com)",
                    ),
                    StrategyProbeResultDto(
                        strategy = "early_two",
                        ok = true,
                        tlsRttMs = 64,
                        bodyOk = true,
                    ),
                ),
            ),
        ),
    )

    @Test
    fun endpointValidatorAcceptsHttpsAndRejectsUnsafeUrls() {
        assertEquals(
            "https://bootfi-telemetry-ingest.demo.workers.dev/v2/telemetry",
            TelemetryEndpointValidator.normalize("https://bootfi-telemetry-ingest.demo.workers.dev"),
        )
        assertEquals(
            "https://bootfi-telemetry-ingest.demo.workers.dev/v1/telemetry",
            TelemetryEndpointValidator.normalize("https://bootfi-telemetry-ingest.demo.workers.dev/v1/telemetry"),
        )
        assertNull(TelemetryEndpointValidator.normalize("http://bootfi-telemetry-ingest.demo.workers.dev/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://127.0.0.1/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://localhost/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://user:pass@demo.workers.dev/v1/telemetry"))
    }

    @Test
    fun defaultConsentIsOffAndBlocksCollection() {
        val storage = InMemoryProfileStorage()
        var sentCount = 0
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.5.0",
            defaultEndpointUrl = "https://bootfi-telemetry-ingest.demo.workers.dev",
            transport = TelemetryTransport { _, _, _ -> sentCount++; true },
        )

        val defaultConsents = PrivacyConsentState()
        assertFalse(defaultConsents.allowAnonymousTelemetry)
        val ok = collector.observeDiagnosticsReport(
            report = sampleReport(),
            consents = defaultConsents,
            networkType = "wifi",
            metered = false,
            nowMs = 1_700_000_000_000L,
        )
        assertFalse(ok)
        assertEquals(0, sentCount)
        assertEquals(0, collector.bufferedCount())
    }

    @Test
    fun optInStripsPiiEmitsV2WithStrategyIrAndCounterfactualLabels() {
        val storage = InMemoryProfileStorage()
        var capturedUrl: String? = null
        var capturedBytes: ByteArray? = null
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.5.0",
            transport = TelemetryTransport { url, body, _ ->
                capturedUrl = url
                capturedBytes = body
                true
            },
        )

        val consents = PrivacyConsentState(
            allowAnonymousTelemetry = true,
            telemetryEndpointUrl = "https://bootfi-telemetry-ingest.demo.workers.dev",
        )
        val uploaded = collector.observeDiagnosticsReport(
            report = sampleReport(),
            consents = consents,
            networkType = "wifi",
            metered = false,
            nowMs = 1_766_400_456_000L,
        )
        assertTrue(uploaded)
        assertEquals("https://bootfi-telemetry-ingest.demo.workers.dev/v2/telemetry", capturedUrl)
        assertEquals(0, collector.bufferedCount())

        val gunzipped = GZIPInputStream(ByteArrayInputStream(capturedBytes!!)).readBytes().toString(Charsets.UTF_8)
        assertFalse("Must never leak raw host", gunzipped.contains("secret-user-host.example.com"))
        assertFalse("Must never leak raw IP", gunzipped.contains("142.250.74.14"))

        val decoded = BootfiJson.decodeFromString<TelemetryBatchPayloadDto>(gunzipped)
        assertEquals(2, decoded.schemaVersion)
        assertEquals(1, decoded.irVersion)
        assertEquals("1.5.0", decoded.appVersion)
        assertEquals(32, decoded.sessionSalt.length)
        assertEquals(2, decoded.events.size)

        val ev0 = decoded.events[0]
        val ev1 = decoded.events[1]
        assertEquals(0L, ev0.tsBucketS % 900L)
        assertTrue(ev0.episodeId.isNotBlank())
        assertEquals(ev0.episodeId, ev1.episodeId)
        assertEquals("media", ev0.serviceClass)
        assertEquals("v4", ev0.ipFamily)
        assertEquals("conn_reset", ev0.errorCode)
        assertEquals("v1:1000", ev0.action?.strategyIr)
        assertEquals("early_two", ev1.strategy)
        assertEquals("v1:1122100001140100", ev1.action?.strategyIr)
        assertTrue(ev1.ok)
        assertEquals("desync_counterfactual", ev1.diag?.labelSource)
        assertEquals("tspu_sni_rst", ev1.diag?.rootCause)
        assertNotNull(ev0.metrics?.rstLatencyRatio)
    }

    @Test
    fun strategyIrMapperProducesValidCanonicalHex() {
        val irRegex = Regex("^v1:[0-9a-f]{4,56}$")
        val names = listOf(
            "plain",
            "raw_split",
            "early_two",
            "raw_oob",
            "raw_disorder",
            "disorder1_tlsrec_sni",
            "fake_ttl_oob",
            "winclamp_mss_disorder",
            "midstream_chunk_cap",
            "quic_block_fallback",
        )
        for (name in names) {
            val ir = StrategyIrMapper.toCanonicalIr(name)
            assertNotNull("Missing Strategy IR mapping for $name", ir)
            assertTrue("Invalid Strategy IR format $ir for $name", irRegex.matches(ir!!))
        }
    }

    @Test
    fun meteredBuffersWithoutSendingAndRevocationWipesBuffer() {
        val storage = InMemoryProfileStorage()
        var sentCount = 0
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.5.0",
            defaultEndpointUrl = "https://bootfi-telemetry-ingest.demo.workers.dev",
            transport = TelemetryTransport { _, _, _ -> sentCount++; true },
        )

        val consentsOn = PrivacyConsentState(allowAnonymousTelemetry = true)
        val uploaded = collector.observeDiagnosticsReport(
            report = sampleReport(),
            consents = consentsOn,
            networkType = "cellular",
            metered = true,
            nowMs = 1_700_000_000_000L,
        )
        assertFalse(uploaded)
        assertEquals(0, sentCount)
        assertEquals(2, collector.bufferedCount())

        // Revoking consent wipes buffer immediately
        val consentsOff = consentsOn.copy(allowAnonymousTelemetry = false)
        assertFalse(collector.flushIfDue(consentsOff, metered = false, force = true))
        assertEquals(0, collector.bufferedCount())
    }

    @Test
    fun registryDocumentsAnonymousTelemetryAsOptInDefaultOff() {
        val entry = OutboundEndpointRegistry.entries.find { it.category == OutboundEndpointCategory.ANONYMOUS_TELEMETRY }
        assertNotNull(entry)
        assertEquals(OutboundConsentMode.OPT_IN_DEFAULT_OFF, entry!!.consentMode)
        assertFalse(entry.isEnabled(PrivacyConsentState()))
        assertTrue(entry.isEnabled(PrivacyConsentState(allowAnonymousTelemetry = true)))
    }

    @Test
    fun samplePreviewJson_isZeroPiiAndValidV2() {
        val sample = TelemetryCollector.samplePreviewJson("1.6.0", BuildConfig.BUILD_CHANNEL)
        assertTrue(sample.contains("\"schema_version\": 2"))
        assertTrue(sample.contains("\"ir_version\": 1"))
        assertTrue(sample.contains("\"strategy_ir\": \"v1:1123110200100100130001\""))
        assertTrue(sample.contains("\"label_source\": \"desync_counterfactual\""))
        assertTrue(sample.contains("\"build_channel\": \"${BuildConfig.BUILD_CHANNEL}\""))
        assertFalse(sample.contains("youtube"))
        assertFalse(sample.contains("142.251."))
    }

    @Test
    fun researchFlavorDefaultsAndUpdaterAssetSelectionMatchChannel() {
        val expectedDefault = BuildConfig.BUILD_CHANNEL == "research"
        assertEquals(expectedDefault, BuildConfig.DEFAULT_TELEMETRY_ENABLED)

        val repoResearch = ProfileRepository(
            storage = InMemoryProfileStorage(),
            ownPackageName = "org.bootfi.android.research",
            defaultTelemetryEnabled = true,
        )
        assertTrue(repoResearch.getPrivacyConsents().allowAnonymousTelemetry)

        val repoStandard = ProfileRepository(
            storage = InMemoryProfileStorage(),
            ownPackageName = "org.bootfi.android",
            defaultTelemetryEnabled = false,
        )
        assertFalse(repoStandard.getPrivacyConsents().allowAnonymousTelemetry)

        val assets = listOf(
            GitHubAssetDto("bootfi-v1.6.0-universal-release.apk", "u.apk", 10L),
            GitHubAssetDto("bootfi-v1.6.0-research-release.apk", "r.apk", 10L),
        )
        assertEquals(
            "bootfi-v1.6.0-universal-release.apk",
            GitHubUpdater.selectReleaseApkAsset(assets, "release")?.name,
        )
        assertEquals(
            "bootfi-v1.6.0-research-release.apk",
            GitHubUpdater.selectReleaseApkAsset(assets, "research")?.name,
        )
        assertNull(
            GitHubUpdater.selectReleaseApkAsset(
                listOf(GitHubAssetDto("bootfi-v1.6.0-universal-release.apk", "u.apk", 10L)),
                "research",
            ),
        )
        assertNull(
            GitHubUpdater.selectReleaseApkAsset(
                listOf(GitHubAssetDto("bootfi-v1.6.0-research-release.apk", "r.apk", 10L)),
                "release",
            ),
        )
    }

    @Test
    fun semVerAndReleaseHistoryHandleResearchChannelSuffix() {
        val researchCur = org.bootfi.android.data.SemVer.parseForUpdateComparison("1.6.0-research")!!
        val sameTag = org.bootfi.android.data.SemVer.parseForUpdateComparison("v1.6.0")!!
        val nextTag = org.bootfi.android.data.SemVer.parseForUpdateComparison("v1.6.1")!!
        val betaCur = org.bootfi.android.data.SemVer.parseForUpdateComparison("1.6.0-beta.1")!!
        assertFalse(sameTag > researchCur)
        assertTrue(nextTag > researchCur)
        assertTrue(sameTag > betaCur)

        val mapped = org.bootfi.android.data.BootfiReleaseHistory.mapRemoteReleases(
            listOf(org.bootfi.android.data.GitHubReleaseDto(tagName = "v1.6.0", name = "v1.6.0")),
            currentVersion = "1.6.0-research",
        )
        assertTrue(mapped.single().isCurrent)
    }

    @Test
    fun telemetryHandlesConcurrentClearAndQuantizesTsMsAndCounterfactualWithoutPlain() {
        val storage = InMemoryProfileStorage()
        lateinit var collector: TelemetryCollector
        val consents = PrivacyConsentState(
            allowAnonymousTelemetry = true,
            telemetryEndpointUrl = "https://bootfi-telemetry-ingest.demo.workers.dev",
        )
        collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.6.0",
            transport = TelemetryTransport { _, _, _ ->
                // Simulate user disabling/wiping telemetry mid-flight.
                collector.clear()
                true
            },
        )
        collector.observeDiagnosticsReport(
            report = sampleReport(),
            consents = consents,
            networkType = "wifi",
            metered = true,
            nowMs = 1_766_400_456_789L,
        )
        assertEquals(2, collector.bufferedCount())
        assertFalse(collector.flushIfDue(consents, metered = false, force = true, nowMs = 1_766_400_456_789L))
        assertEquals(0, collector.bufferedCount())
        assertEquals(0, collector.sentBatchesCount())

        val noPlainReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 500,
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "hidden.example",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    resolvedIp = "1.2.3.4",
                    tcpOk = true,
                    tcpRttMs = 40,
                    tlsOk = true,
                    tlsRttMs = 80,
                    rootCause = BlockRootCause.PATH_DPI_TLS,
                    strategies = listOf(
                        StrategyProbeResultDto(strategy = "early_two", ok = true, tlsRttMs = 80, bodyOk = true),
                    ),
                ),
            ),
        )
        val events = TelemetryCollector.extractEvents(
            report = noPlainReport,
            networkType = "wifi",
            metered = false,
            nowMs = 1_766_400_456_789L,
        )
        assertEquals(1, events.size)
        assertEquals(0L, events[0].tsMs % 900_000L)
        assertEquals("desync_counterfactual", events[0].diag?.labelSource)
        assertEquals("tspu_sni_drop", events[0].diag?.rootCause)
        assertNull(events[0].metrics?.rstLatencyRatio)
    }

    @Test
    fun iter2_healthyTargetLeavesErrorCodeNullAndDuplicateEventsRemoveOneToOne() {
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 300,
            targets = listOf(
                ServiceTargetReportDto(
                    id = "ok_site",
                    category = "youtube",
                    label = "YT",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    tcpOk = true,
                    tlsOk = true,
                    detail = "HTTP 200 OK",
                ),
            ),
        )
        val events = TelemetryCollector.extractEvents(
            report = report,
            networkType = "wifi",
            metered = false,
            nowMs = 1_766_400_456_789L,
        )
        assertEquals(1, events.size)
        assertNull(events[0].errorCode)

        // Multiset 1-to-1 removal + in_flight CAS guard.
        val store = InMemoryProfileStorage()
        val consents = PrivacyConsentState(
            allowAnonymousTelemetry = true,
            telemetryEndpointUrl = "https://bootfi-telemetry-ingest.demo.workers.dev",
        )
        var reentrantReason: String? = null
        var collectorRef: TelemetryCollector? = null
        var reentered = false
        val collector = TelemetryCollector(
            storage = store,
            appVersion = "1.5.0",
            transport = TelemetryTransport { _, _, _ ->
                if (!reentered) {
                    reentered = true
                    val c = collectorRef!!
                    reentrantReason = c.flushNow(consents, metered = false, nowMs = 1_766_400_456_789L).reason
                    // Enqueue an identical duplicate while the first flush is in-flight.
                    c.observeDiagnosticsReport(report, consents, "wifi", metered = true, nowMs = 1_766_400_456_789L)
                }
                true
            },
        )
        collectorRef = collector
        // Buffer 1 event without flushing (metered = true suppresses auto-flush).
        assertFalse(collector.observeDiagnosticsReport(report, consents, "wifi", metered = true, nowMs = 1_766_400_456_789L))
        assertEquals(1, collector.bufferedCount())

        val flush1 = collector.flushNow(consents, metered = false, nowMs = 1_766_400_456_789L)
        assertTrue(flush1.accepted)
        assertEquals("in_flight", reentrantReason)
        assertEquals("Duplicate event enqueued during flush must survive 1-to-1 removal", 1, collector.bufferedCount())

        val flush2 = collector.flushNow(consents, metered = false, nowMs = 1_766_400_456_789L)
        assertTrue(flush2.accepted)
        assertEquals(0, collector.bufferedCount())
    }

    @Test
    fun iter3_telemetryEndpointValidatorRejectsLocalhostNumericAndZeroPort() {
        assertNull(TelemetryEndpointValidator.normalize("https://foo.localhost/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://127.1/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://2130706433/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://collector.example.com:0/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://collector.internal/v1/telemetry"))
        assertNull(TelemetryEndpointValidator.normalize("https://intranet/v1/telemetry"))
        assertEquals(
            "https://collector.example.com/v2/telemetry",
            TelemetryEndpointValidator.normalize("https://collector.example.com"),
        )
    }

    @Test
    fun bug048_statsSnapshotProducesValidEscapedJson() {
        val storage = InMemoryProfileStorage()
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.6.2\"rc1",
            defaultEndpointUrl = "https://collector.example.com",
            buildChannel = "release",
        )
        val snap = collector.statsSnapshot(PrivacyConsentState(allowAnonymousTelemetry = true))
        val obj = BootfiJson.parseToJsonElement(snap.previewJson) as kotlinx.serialization.json.JsonObject
        assertEquals("1.6.2\"rc1", (obj["app_version"] as kotlinx.serialization.json.JsonPrimitive).content)
    }

    @Test
    fun bug076_sanitizeErrorCodeUsesWordBoundaries() {
        assertEquals("other_error", TelemetryCollector.sanitizeErrorCode("failed after 1403ms"))
        assertEquals("other_error", TelemetryCollector.sanitizeErrorCode("payload 1500 bytes"))
        assertEquals("other_error", TelemetryCollector.sanitizeErrorCode("code 24290"))
        assertEquals("http_403", TelemetryCollector.sanitizeErrorCode("upstream HTTP 403 denied"))
        assertEquals("http_5xx", TelemetryCollector.sanitizeErrorCode("gateway 502 bad"))
        assertEquals("rate_limited", TelemetryCollector.sanitizeErrorCode("HTTP 429 retry"))
    }

    @Test
    fun telemetryPowComputesVerifiableHeaderAndRejectsTampering() {
        val body = """{"schema_version":2,"events":[{"episode_id":"ep1"}]}""".toByteArray(Charsets.UTF_8)
        val nowS = 1_766_800_000L
        val header = TelemetryPow.computeHeader(body, nowEpochSec = nowS, bits = 10)
        assertTrue("Unexpected PoW header format: $header", Regex("""^v1:10:\d+:\d+$""").matches(header))
        assertTrue(TelemetryPow.verifyHeader(header, body, minBits = 10, nowEpochSec = nowS))
        assertFalse(TelemetryPow.verifyHeader(header, body + byteArrayOf(1), minBits = 10, nowEpochSec = nowS))
        assertFalse(TelemetryPow.verifyHeader(header, body, minBits = 12, nowEpochSec = nowS))
        assertFalse(TelemetryPow.verifyHeader(header, body, minBits = 10, nowEpochSec = nowS + 3600L))
    }
}
