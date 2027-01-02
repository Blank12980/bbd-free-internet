package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DomainProbeSpec
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.ui.components.isSlowServiceBadge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class YouTubeProbesAndMssTest {
    @Test
    fun defaultYoutubeProbesIncludeGooglevideoAndUpgradeLegacyHqThumb() {
        val base = DomainProfileDefaults.basePackProfile()
        val yt = base.rules.first { it.id == "youtube" }
        assertTrue(yt.probes.any { it.host == "redirector.googlevideo.com" })
        assertTrue(yt.probes.any { it.host == "i.ytimg.com" && it.httpPath.endsWith("/sddefault.jpg") })

        val legacyProfile = BootfiDefaultPresets.defaultServicesProfile().let { p ->
            p.copy(
                domainProfiles = p.domainProfiles.map { dp ->
                    if (dp.id != DomainProfileDefaults.PACK_BASE_ID) dp else dp.copy(
                        rules = dp.rules.map { r ->
                            if (r.id != "youtube") r else r.copy(
                                probes = listOf(
                                    DomainProbeSpec(host = "www.youtube.com", httpPath = "/", checkBody20kb = true),
                                    DomainProbeSpec(host = "i.ytimg.com", httpPath = "/vi/dQw4w9WgXcQ/hqdefault.jpg", checkBody20kb = true),
                                ),
                            )
                        },
                    )
                },
            )
        }
        val migrated = DomainProfileDefaults.seedDefaultsIfEmpty(legacyProfile)
        val migratedYt = migrated.domainProfiles.first { it.id == DomainProfileDefaults.PACK_BASE_ID }
            .rules.first { it.id == "youtube" }
        assertTrue(migratedYt.probes.any { it.host == "redirector.googlevideo.com" })
        assertTrue(migratedYt.probes.any { it.host == "i.ytimg.com" && it.httpPath.endsWith("/sddefault.jpg") })
    }

    @Test
    fun mssFromUnrelatedCategoryNeverLeaksOntoVideoNode() {
        val profile = BootfiDefaultPresets.defaultServicesProfile()
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 1000,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.RAW_SPLIT,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.RAW_SPLIT,
                    "discord" to TcpDesyncMode.MSS_SPLIT,
                ),
            ),
        )
        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(profile, report, 1_000L)
        val videoCompat = nodes.first { it.id == "compat_video" }.kind as NodeKind.LocalCompat
        val discordCompat = nodes.first { it.id == "compat_discord" }.kind as NodeKind.LocalCompat
        assertNull(videoCompat.tcpMss)
        assertEquals(88, discordCompat.tcpMss)
        assertNull(learned.tcpMss)
    }

    @Test
    fun slowServiceBadgeFlagsHighTtfbOrLowThroughput() {
        assertFalse(
            isSlowServiceBadge(
                AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", confirmed = true, ttfbMs = 250, throughputKbps = 900),
            ),
        )
        assertTrue(
            isSlowServiceBadge(
                AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", confirmed = true, ttfbMs = 1900, throughputKbps = 600),
            ),
        )
        assertTrue(
            isSlowServiceBadge(
                AutoTuneServiceBadge(category = "youtube", label = "YouTube", status = "working", confirmed = true, ttfbMs = 300, throughputKbps = 100),
            ),
        )
    }
}
