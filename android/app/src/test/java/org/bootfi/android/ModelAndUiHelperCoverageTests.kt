package org.bootfi.android.model

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.serviceTone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelAndUiHelperCoverageTests {

    @Test
    fun localCompatFormatters_and_modelHelpers_coverEdgeCases() {
        assertEquals("google.co.uk", LocalCompatFormatters.normalizeCfProxyDomain("https://Google.CO.UK/path"))
        assertNull(LocalCompatFormatters.normalizeCfProxyDomain("https://google.co.uk:443/path"))
        assertNull(LocalCompatFormatters.normalizeCfProxyDomain("   "))
        assertNull(LocalCompatFormatters.normalizeCfProxyDomain("localhost"))
        assertEquals(
            listOf("a.example.com", "b.example.com"),
            LocalCompatFormatters.parseCfProxyDomains("a.example.com, B.EXAMPLE.COM\n\na.example.com"),
        )

        val defaultProfile = BootfiDefaultPresets.defaultServicesProfile()
        assertNotNull(defaultProfile.profileId)
        assertTrue(defaultProfile.nodes.isNotEmpty())

        val consentOff = PrivacyConsentState(autoCheckUpdates = false)
        assertFalse(consentOff.allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowAnonymousTelemetry = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowRustPlugins = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowUnsignedLocalPlugins = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowDnsTunneling = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowUnifiedPushBootstrap = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowExternalUrnetworkSdk = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowExternalProxyScrapers = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowSignedWasmTransports = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(allowExternalCfProxyRelay = true).allowsAnyOptionalBackgroundTraffic())
        assertTrue(consentOff.copy(backgroundAutoTuneProbes = true).allowsAnyOptionalBackgroundTraffic())
    }

    @Test
    fun trafficShareCalculator_computesByteAndFlowSharesWithoutMixingFailures() {
        val empty = TrafficShareCalculator.compute(DiagnosticSnapshotDto())
        assertFalse(empty.hasByteData)
        assertFalse(empty.hasFlowData)
        assertEquals(0, empty.directBytePct)
        assertEquals(0, empty.tunnelBytePct)

        val populated = TrafficShareCalculator.compute(
            DiagnosticSnapshotDto(
                directUpBytes = 300L,
                directDownBytes = 450L,
                tunnelUpBytes = 100L,
                tunnelDownBytes = 150L,
                directEstablishedFlows = 3L,
                tunnelEstablishedFlows = 1L,
                blockedFlows = 5L,
                cancelledFlows = 2L,
                queueDropFull = 1L,
                queueDropClosed = 4L,
                dnsFailedFlows = 6L,
            ),
        )
        assertTrue(populated.hasByteData)
        assertEquals(750L, populated.directBytes)
        assertEquals(250L, populated.tunnelBytes)
        assertEquals(75, populated.directBytePct)
        assertEquals(25, populated.tunnelBytePct)
        assertTrue(populated.hasFlowData)
        assertEquals(5L, populated.blockedFlows)
        assertEquals(2L, populated.cancelledFlows)
        assertEquals(1L, populated.queueDropsFull)
        assertEquals(4L, populated.queueDropsClosed)
        assertEquals(6L, populated.dnsFailedFlows)
    }

    @Test
    fun serviceAvailabilityCalculator_coversNoHostsAndMultiHostBranches() {
        val noHostStatuses = listOf(
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "idle", isProbing = true) to 35,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "offline") to 0,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", runtimeDegraded = true) to 60,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", usingReserve = true) to 92,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", confirmed = true, rttMs = 45) to 100,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "route_checked") to 85,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "outage") to 50,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "rate_limit") to 50,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "mitm") to 25,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "auth") to 25,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "proxy_auth") to 25,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "denied") to 25,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "dpi_tls_block") to 15,
            AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "unknown") to 0,
        )
        for ((badge, expectedPct) in noHostStatuses) {
            val summary = ServiceAvailabilityCalculator.compute(badge, null)
            assertEquals("Unexpected pct for $badge", expectedPct, summary.percent)
        }

        // Telegram WS passing should filter out failing raw IP targets.
        val tgBadge = AutoTuneServiceBadge(category = "telegram", label = "Telegram", status = "working", confirmed = true)
        val tgReport = AvailabilityDiagReportDto(
            summary = AvailabilityDiagSummaryDto(whitelistActive = true),
            targets = listOf(
                ServiceTargetReportDto(id = "t1", label = "DC2", port = 443, host = "149.154.167.50", category = "telegram", status = ServiceCheckStatus.IP_TCP_BLOCKED),
                ServiceTargetReportDto(id = "t2", label = "KWS2", port = 443, host = "kws2.web.telegram.org", category = "telegram", status = ServiceCheckStatus.OK_VIA_RELAY, tcpRttMs = 80),
            ),
        )
        val tgSum = ServiceAvailabilityCalculator.compute(tgBadge, tgReport)
        assertEquals(1, tgSum.totalChecks)
        assertEquals(1, tgSum.passedChecks)
        assertEquals(92, tgSum.percent)
        assertEquals("reserve", tgSum.layers.tspu)
        assertEquals(80, tgSum.avgRttMs)

        // Mixed failure statuses.
        val ytBadge = AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "dpi_tls_block", runtimeDegraded = true)
        val ytReport = AvailabilityDiagReportDto(
            targets = listOf(
                ServiceTargetReportDto(id = "y1", label = "A", port = 443, host = "a.googlevideo.com", category = "youtube", status = ServiceCheckStatus.DPI_THROTTLE_16K),
                ServiceTargetReportDto(id = "y2", label = "B", port = 443, host = "b.googlevideo.com", category = "youtube", status = ServiceCheckStatus.SERVICE_UNAVAILABLE),
                ServiceTargetReportDto(id = "y3", label = "C", port = 443, host = "c.googlevideo.com", category = "youtube", status = ServiceCheckStatus.GEO_BLOCKED),
                ServiceTargetReportDto(id = "y4", label = "D", port = 443, host = "d.googlevideo.com", category = "youtube", status = ServiceCheckStatus.WAF_BLOCKED),
                ServiceTargetReportDto(id = "y5", label = "E", port = 443, host = "e.googlevideo.com", category = "youtube", status = ServiceCheckStatus.DNS_BLOCKED),
            ),
        )
        val ytSum = ServiceAvailabilityCalculator.compute(ytBadge, ytReport)
        assertEquals(5, ytSum.totalChecks)
        assertEquals(0, ytSum.passedChecks)
        assertEquals("blocked", ytSum.layers.tspu)
        assertEquals("degraded", ytSum.layers.target)

        assertTrue(ServiceAvailabilityCalculator.isRawIpLiteral("1.2.3.4"))
        assertTrue(ServiceAvailabilityCalculator.isRawIpLiteral("[2001:db8::1]"))
        assertFalse(ServiceAvailabilityCalculator.isRawIpLiteral("example.com"))
        assertFalse(ServiceAvailabilityCalculator.isRawIpLiteral(""))
    }

    @Test
    fun uiPureHelpers_serviceTone_and_devUiSettings() {
        assertEquals(SemanticTone.DIRECT, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "idle", isProbing = true)))
        assertEquals(SemanticTone.WARNING, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "idle", runtimeDegraded = true)))
        assertEquals(SemanticTone.PROTECTED, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "working", confirmed = true)))
        assertEquals(SemanticTone.WARNING, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "dpi_reset")))
        assertEquals(SemanticTone.WARNING, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "ip_blocked")))
        assertEquals(SemanticTone.NEUTRAL, serviceTone(AutoTuneServiceBadge(category = "yt", label = "YT", status = "idle")))

        val dev = DevUiSettings()
        assertEquals(0L, dev.artificialDelayMs)
        assertFalse(dev.simulateOffline)
        assertFalse(dev.forceSkeleton)
        assertFalse(dev.slowMotion)
    }

    @Test
    fun pluginModels_and_diagnosticExportModels_defaultsAndRoundtrip() {
        val manifest = PluginManifestDto(
            id = "org.bootfi.sample",
            name = "Sample",
            version = "1.0.0",
            capabilities = listOf(PluginCapability.TRANSPORT_TCP, PluginCapability.CRYPTO_RANDOM),
            hooks = listOf(PluginHookKind.TRANSPORT_TCP),
            configSchema = listOf(PluginConfigFieldSchema("key", "Key", fieldType = PluginFieldType.SECRET_REF, required = true)),
        )
        assertEquals("bootfi.plugin/v1", manifest.format)
        assertEquals(1, manifest.abiVersion)

        val record = InstalledPluginRecord(id = manifest.id, manifest = manifest, isSigned = true)
        assertTrue(record.enabled)

        val attachment = PluginAttachmentConfig(pluginId = manifest.id, priority = 50)
        assertEquals(50, attachment.priority)

        val inspect = PluginInspectionResultDto(
            ok = true,
            pluginId = manifest.id,
            trustStatus = PluginTrustStatusDto.VerifiedSigned("a".repeat(64)),
        )
        assertTrue(inspect.trustStatus is PluginTrustStatusDto.VerifiedSigned)

        val uninspect = PluginInspectionResultDto()
        assertTrue(uninspect.trustStatus is PluginTrustStatusDto.Untrusted)

        val exportState = DiagnosticExportState.Idle
        assertEquals(DiagnosticExportState.Idle, exportState)
        assertEquals(DiagnosticReportLevel.MINIMAL, DiagnosticReportLevel.entries.first())
    }
}
