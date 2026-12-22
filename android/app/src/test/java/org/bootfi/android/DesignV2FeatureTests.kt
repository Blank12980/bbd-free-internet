package org.bootfi.android

import org.bootfi.android.data.BootfiProjectInfo
import org.bootfi.android.data.BootfiReleaseHistory
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.GitHubReleaseDto
import org.bootfi.android.data.ProfileStorage
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.TelemetryCollector
import org.bootfi.android.data.TelemetryManifestResolver
import org.bootfi.android.data.TelemetryManifestStatus
import org.bootfi.android.data.TelemetryManifestUrlValidator
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.ui.theme.BootfiAccentPresets
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

private class InMemoryProfileStorage : ProfileStorage {
    private val map = linkedMapOf<String, String>()
    private val bools = linkedMapOf<String, Boolean>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun getBoolean(key: String, default: Boolean): Boolean = bools[key] ?: default
    override fun putBoolean(key: String, value: Boolean) {
        bools[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
        bools.remove(key)
    }
}

class DesignV2FeatureTests {

    @Test
    fun contrastSolver_meetsWcagAcrossAllFiveMonetSurfaces() {
        val configs = listOf(
            BootfiThemeMode.LIGHT to 4.5,
            BootfiThemeMode.DARK to 4.5,
            BootfiThemeMode.LIGHT_HIGH_CONTRAST to 7.0,
            BootfiThemeMode.DARK_HIGH_CONTRAST to 7.0,
        )
        for (preset in BootfiAccentPresets) {
            for ((mode, minRatio) in configs) {
                val solved = BootfiContrastSolver.solveAccentTokens(
                    mode = mode,
                    rawHex = preset.hex,
                )
                val surfaces = listOf(
                    "bg" to solved.monet.surface,
                    "surface" to solved.monet.low,
                    "monet.container" to solved.monet.container,
                    "monet.high" to solved.monet.high,
                    "accentSoft" to solved.accentSoftArgb,
                )
                for ((name, surfaceArgb) in surfaces) {
                    val ratio = BootfiContrastSolver.contrastRatio(solved.accentFgArgb, surfaceArgb)
                    assertTrue(
                        "Preset ${preset.hex} mode=$mode surface=$name ratio=$ratio < $minRatio",
                        ratio >= minRatio,
                    )
                }
            }
        }
    }

    @Test
    fun seasonalCalendar_autoWindowsAndLeapYearDay256() {
        assertEquals(SeasonalThemeId.NONE, SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 24)).themeId)
        val dec25 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 25))
        assertEquals(SeasonalThemeId.NEW_YEAR, dec25.themeId)
        assertFalse(dec25.isPeakDay)

        val dec31 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 31))
        assertEquals(SeasonalThemeId.NEW_YEAR, dec31.themeId)
        assertTrue(dec31.isPeakDay)
        assertTrue(dec31.holidayFact.isNotBlank())

        val jan1 = SeasonalCalendarResolver.resolve(LocalDate.of(2027, 1, 1), DateTimeSource.NETWORK_HTTP_DATE)
        assertEquals(SeasonalThemeId.NEW_YEAR, jan1.themeId)
        assertTrue(jan1.isPeakDay)
        assertEquals(DateTimeSource.NETWORK_HTTP_DATE, jan1.source)

        assertEquals(SeasonalThemeId.NEW_YEAR, SeasonalCalendarResolver.resolve(LocalDate.of(2027, 1, 7)).themeId)
        assertEquals(SeasonalThemeId.NONE, SeasonalCalendarResolver.resolve(LocalDate.of(2027, 1, 8)).themeId)

        val oct31 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 10, 31))
        assertEquals(SeasonalThemeId.HALLOWEEN, oct31.themeId)
        assertTrue(oct31.isPeakDay)
        assertEquals(SeasonalThemeId.HALLOWEEN, SeasonalCalendarResolver.resolve(LocalDate.of(2026, 10, 25)).themeId)
        assertEquals(SeasonalThemeId.HALLOWEEN, SeasonalCalendarResolver.resolve(LocalDate.of(2026, 11, 2)).themeId)

        assertEquals(SeasonalThemeId.SPRING, SeasonalCalendarResolver.resolve(LocalDate.of(2026, 3, 6)).themeId)
        assertTrue(SeasonalCalendarResolver.resolve(LocalDate.of(2026, 3, 8)).isPeakDay)
        assertEquals(SeasonalThemeId.APRIL_FOOLS, SeasonalCalendarResolver.resolve(LocalDate.of(2026, 4, 1)).themeId)

        // Day 256: Sep 13 in non-leap year 2025, Sep 12 in leap year 2024
        assertEquals(SeasonalThemeId.CODER_DAY, SeasonalCalendarResolver.resolve(LocalDate.of(2025, 9, 13)).themeId)
        assertEquals(SeasonalThemeId.NONE, SeasonalCalendarResolver.resolve(LocalDate.of(2025, 9, 12)).themeId)
        assertEquals(SeasonalThemeId.CODER_DAY, SeasonalCalendarResolver.resolve(LocalDate.of(2024, 9, 12)).themeId)
        assertEquals(SeasonalThemeId.NONE, SeasonalCalendarResolver.resolve(LocalDate.of(2024, 9, 13)).themeId)
    }

    @Test
    fun seasonalCalendar_techHistoryAndFallback() {
        assertEquals(18, SeasonalCalendarResolver.EVENTS.size)
        val oct29 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 10, 29), DateTimeSource.DEVICE_CLOCK, isRussian = false)
        assertEquals(DateTimeSource.DEVICE_CLOCK, oct29.source)
        assertTrue(oct29.todayEvents.any { it.year == 1969 && it.titleEn.contains("ARPANET") })
        assertNotNull(oct29.nextEvent)
    }

    @Test
    fun telemetryManifest_isNotHardcodedAndResolvesWithCacheFallback() {
        val storage = InMemoryProfileStorage()
        val resolver = TelemetryManifestResolver(
            storage = storage,
            defaultManifestUrl = "",
            fetcher = { null },
        )
        val emptyState = resolver.currentState("")
        assertEquals(TelemetryManifestStatus.UNCONFIGURED_TBD, emptyState.status)
        assertNull(resolver.cachedWorkerUrl())

        val collectorNoDefault = TelemetryCollector(
            storage = storage,
            appVersion = "1.4.3",
            defaultEndpointUrl = "",
            manifestResolver = resolver,
        )
        assertNull(collectorNoDefault.resolveEndpoint(PrivacyConsentState(allowAnonymousTelemetry = true)))
        assertEquals("unconfigured_tbd", collectorNoDefault.endpointSource(PrivacyConsentState(allowAnonymousTelemetry = true)))

        // Reject unsafe manifest URLs
        assertNull(TelemetryManifestUrlValidator.normalize("http://example.com/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("https://127.0.0.1/manifest.json"))
        assertNull(TelemetryManifestUrlValidator.normalize("https://localhost/manifest.json"))

        // Fetch valid manifest JSON and verify cache fallback
        var online = true
        val manifestJson = """
            {
              "schema": "bootfi.telemetry-config/v1",
              "updated_at": "2026-12-21T00:00:00Z",
              "default_ingest_worker": "https://telemetry.example.org/v1/telemetry",
              "backup_workers": ["https://backup.example.org/v1/telemetry"],
              "min_app_version": "1.4.2",
              "signature": "ed25519:test"
            }
        """.trimIndent()
        val cachedResolver = TelemetryManifestResolver(
            storage = storage,
            defaultManifestUrl = "",
            fetcher = { if (online) manifestJson else null },
        )
        val loaded = cachedResolver.refresh("https://config.example.org/telemetry.json")
        assertEquals(TelemetryManifestStatus.LOADED, loaded.status)
        assertEquals("https://telemetry.example.org/v1/telemetry", loaded.resolvedWorkerUrl)

        online = false
        val fallback = cachedResolver.refresh("https://config.example.org/telemetry.json")
        assertEquals(TelemetryManifestStatus.CACHE_FALLBACK, fallback.status)
        assertEquals("https://telemetry.example.org/v1/telemetry", fallback.resolvedWorkerUrl)
    }

    @Test
    fun telemetryCollector_dpiLabRespectsConsentStripsPiiAndFlushes() {
        val storage = InMemoryProfileStorage()
        var uploadedBytes = 0
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.4.3",
            defaultEndpointUrl = "",
            manifestResolver = TelemetryManifestResolver(
                storage = storage,
                defaultManifestUrl = "https://config.example.org/telemetry.json",
                fetcher = {
                    """{"schema":"bootfi.telemetry-config/v1","default_ingest_worker":"https://ingest.example.org/v1/telemetry"}"""
                },
            ).also { it.refresh() },
            transport = { _, body, _ ->
                uploadedBytes += body.size
                true
            },
        )

        val offConsent = PrivacyConsentState(allowAnonymousTelemetry = false)
        assertFalse(collector.recordDpiLabSample(offConsent, "raw_oob", "SignatureDpi", "wifi", false, 7.6, 0.56, 82))
        assertEquals(0, collector.bufferedCount())

        val onConsent = PrivacyConsentState(allowAnonymousTelemetry = true)
        assertTrue(collector.recordDpiLabSample(onConsent, "raw_oob", "ThreeLockGauntlet", "wifi", false, 7.8, 0.54, 88))
        assertEquals(1, collector.bufferedCount())

        val preview = collector.previewPendingBatchJson(onConsent)
        assertTrue(preview.contains("bootfi.dpi-lab.telemetry/v1"))
        assertTrue(preview.contains("public_manifest"))
        assertFalse(preview.contains("youtube.com"))
        assertFalse(preview.contains("192.168."))

        val res = collector.flushNow(onConsent, metered = false)
        assertTrue(res.accepted)
        assertEquals(1, res.sentEvents)
        assertTrue(uploadedBytes > 0)
        assertEquals(0, collector.bufferedCount())
        assertEquals(1, collector.sentBatchesCount())
        assertEquals(1, collector.totalSentEvents())

        // Revocation clears queue cleanly
        assertTrue(collector.recordDpiLabSample(onConsent, "raw_split", "SignatureDpi", "cellular", true, 7.4, 0.62, 65))
        assertEquals(1, collector.bufferedCount())
        collector.clear()
        assertEquals(0, collector.bufferedCount())
    }

    @Test
    fun serviceAvailabilityCalculator_computesPercentAndLayers() {
        val report = AvailabilityDiagReportDto(
            targets = listOf(
                ServiceTargetReportDto(
                    id = "yt_web",
                    host = "yt.example",
                    port = 443,
                    label = "YouTube Web",
                    category = "youtube",
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                ),
                ServiceTargetReportDto(
                    id = "yt_video",
                    host = "rr.example",
                    port = 443,
                    label = "YouTube Video",
                    category = "youtube",
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                    rootCause = BlockRootCause.PATH_DPI_TLS,
                ),
            ),
        )
        val badge = AutoTuneServiceBadge(
            category = "youtube",
            label = "YouTube",
            status = "ok",
            confirmed = true,
            strategy = "raw_oob",
        )
        val summary = ServiceAvailabilityCalculator.compute(badge, report)
        assertEquals(50, summary.percent)
        assertEquals(1, summary.passedChecks)
        assertEquals(2, summary.totalChecks)
        assertEquals("blocked", summary.layers.tspu)

        val allOkSummary = ServiceAvailabilityCalculator.compute(
            badge,
            AvailabilityDiagReportDto(
                targets = listOf(
                    ServiceTargetReportDto(
                        id = "yt_web",
                        host = "yt.example",
                        port = 443,
                        label = "YouTube Web",
                        category = "youtube",
                        status = ServiceCheckStatus.OK_WITH_DESYNC,
                    ),
                ),
            ),
        )
        assertEquals(100, allOkSummary.percent)
        assertEquals("unlocked", allOkSummary.layers.tspu)

        val offlineSummary = ServiceAvailabilityCalculator.compute(
            badge.copy(status = "offline", confirmed = false),
            null,
        )
        assertEquals(0, offlineSummary.percent)
    }

    @Test
    fun releaseHistory_containsAuthorRepoAndMapsRemoteReleases() {
        assertEquals("Blank12980", BootfiProjectInfo.AUTHOR)
        assertEquals("Blank12980/bbd-free-internet", BootfiProjectInfo.REPO)
        assertEquals("Apache-2.0", BootfiProjectInfo.LICENSE)
        assertTrue(BootfiReleaseHistory.BUNDLED_RELEASES.isNotEmpty())
        BootfiReleaseHistory.BUNDLED_RELEASES.forEach { entry ->
            assertTrue(entry.notesRu.isNotEmpty())
            assertTrue(entry.notesEn.isNotEmpty())
        }

        val mapped = BootfiReleaseHistory.mapRemoteReleases(
            releases = listOf(
                GitHubReleaseDto(tagName = "v1.4.3", name = "Release 1.4.3", body = "- Security fix\n- UI polish", publishedAt = "2026-12-20T12:00:00Z"),
                GitHubReleaseDto(tagName = "v1.5.0-draft", draft = true, body = "hidden"),
            ),
            currentVersion = "1.4.3",
        )
        assertEquals(1, mapped.size)
        assertTrue(mapped.first().isCurrent)
        assertEquals("2026-12-20", mapped.first().date)
    }

    @Test
    fun buildConfig_andRepoTelemetryManifest_areConsistentAndNonHardcoded() {
        assertEquals("", BuildConfig.TELEMETRY_ENDPOINT)
        assertEquals(
            "https://raw.githubusercontent.com/Blank12980/bbd-free-internet/main/docs/telemetry-config.json",
            BuildConfig.TELEMETRY_MANIFEST_URL,
        )
        val candidates = listOf(
            java.io.File("docs/telemetry-config.json"),
            java.io.File("../docs/telemetry-config.json"),
            java.io.File("../../docs/telemetry-config.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
        assertNotNull("docs/telemetry-config.json must exist", file)
        val manifest = org.bootfi.android.data.BootfiJson.decodeFromString<org.bootfi.android.data.TelemetryManifestDto>(
            file!!.readText(Charsets.UTF_8),
        )
        assertEquals(org.bootfi.android.data.TelemetryManifestDto.MANIFEST_SCHEMA_V1, manifest.schema)
        assertEquals(
            "https://bootfi-telemetry-ingest.tok627109.workers.dev/v1/telemetry",
            manifest.defaultIngestWorker,
        )
    }

    @Test
    fun whatsapp_probesNoiseChatFirstAndMigratesLegacyProfiles() {
        val base = org.bootfi.android.data.DomainProfileDefaults.basePackProfile()
        val waRule = base.rules.first { it.id == "whatsapp" }
        assertEquals("g.whatsapp.net", waRule.probes.first().host)
        assertEquals(443, waRule.probes.first().port)
        assertFalse(waRule.probes.first().isTls)

        val legacyWa = base.copy(
            rules = base.rules.map { r ->
                if (r.id == "whatsapp") r.copy(probes = r.probes.filterNot { it.host == "g.whatsapp.net" }) else r
            },
        )
        val migrated = org.bootfi.android.data.DomainProfileDefaults.seedDefaultsIfEmpty(
            org.bootfi.android.data.BootfiDefaultPresets.defaultServicesProfile().copy(domainProfiles = listOf(legacyWa)),
        )
        val migratedFirst = migrated.domainProfiles
            .first { it.id == org.bootfi.android.data.DomainProfileDefaults.PACK_BASE_ID }
            .rules.first { it.id == "whatsapp" }
            .probes.first()
        assertEquals("g.whatsapp.net", migratedFirst.host)
        assertFalse(migratedFirst.isTls)
    }

    @Test
    fun whatsapp_autoTuneFlagsBlockedChatHostAndIsolatesMessengersNode() {
        val profile = org.bootfi.android.data.BootfiDefaultPresets.defaultServicesProfile()
        val report = AvailabilityDiagReportDto(
            ok = true,
            summary = org.bootfi.android.model.AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = org.bootfi.android.model.TcpDesyncMode.WINCLAMP_MSS_DISORDER,
                recommendedCategoryModes = mapOf("youtube" to org.bootfi.android.model.TcpDesyncMode.WINCLAMP_MSS_DISORDER),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "wa_web",
                    category = "whatsapp",
                    label = "WhatsApp Web",
                    host = "web.whatsapp.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    profileId = org.bootfi.android.data.DomainProfileDefaults.PACK_BASE_ID,
                    serviceId = "whatsapp",
                ),
                ServiceTargetReportDto(
                    id = "wa_chat",
                    category = "whatsapp",
                    label = "WhatsApp Chat",
                    host = "g.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                    rootCause = BlockRootCause.PATH_DPI_TLS,
                    profileId = org.bootfi.android.data.DomainProfileDefaults.PACK_BASE_ID,
                    serviceId = "whatsapp",
                ),
            ),
        )
        val picked = org.bootfi.android.service.AutonomousStrategyPlanner.serviceTargets(report)
        assertEquals("g.whatsapp.net", picked["whatsapp"]?.host)
        assertEquals(ServiceCheckStatus.DPI_TLS_BLOCK, picked["whatsapp"]?.status)

        val (nextNodes, _) = org.bootfi.android.service.AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = profile,
            report = report,
            nowMs = 1_700_000_000_000L,
        )
        val messengers = nextNodes.first { it.id == "compat_messengers" }.kind as org.bootfi.android.model.NodeKind.LocalCompat
        assertEquals(org.bootfi.android.model.TcpDesyncMode.AUTO, messengers.desyncMode)
        assertNull(messengers.tcpMss)
    }
}
