package org.bootfi.android

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.CfProxyDomainUpdater
import org.bootfi.android.data.DiagnosticExportCoordinator
import org.bootfi.android.data.DiagnosticReportBuilder
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.ApplyPhase
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticsAndCfDraftTests {
    private fun canaryProfile(): ProfileConfig = ProfileConfig(
        profileId = "prof_canary",
        name = "CANARY_PROFILE_NAME",
        revision = 7L,
        nodes = listOf(
            NodeConfig(
                id = "wg_canary_id",
                name = "CANARY_NODE_SECRET_TITLE",
                enabled = true,
                priority = 10,
                kind = NodeKind.WireGuard(
                    endpointHost = "203.0.113.77",
                    endpointPort = 51820,
                    peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    privateKeyRef = "CANARY_SECRET_REF",
                ),
            ),
            NodeConfig.directDefault(),
        ),
    )

    private fun canarySnapshotJson(): String {
        val rawEvent = """
            {
              "timestamp_ms": 1700000000000,
              "session_id": 42,
              "network_generation": 3,
              "policy_version": 5,
              "kind": {
                "event": "route_decision",
                "app_id": "com.canary.secret.app",
                "node_id": "wg_canary_id",
                "reason": "manual_node_selected",
                "action": {"action": "allow", "node_id": "wg_canary_id"}
              }
            }
        """.trimIndent()
        val ev = BootfiJson.decodeFromString<EngineEventDto>(rawEvent)
        val snap = DiagnosticSnapshotDto(
            sessionId = 42L,
            active = true,
            networkGeneration = 3L,
            policyVersion = 5L,
            networkIdentity = "CANARY_NETWORK_IDENTITY_XYZ",
            activeFlows = 4L,
            blockedFlows = 1L,
            totalUpBytes = 1024L,
            totalDownBytes = 2048L,
            recentEvents = listOf(ev),
        )
        return BootfiJson.encodeToString(snap)
    }

    @Test
    fun diagnosticReport_stoppedServiceBuildsOfflineReportAndNeverSubstitutesProfile() {
        val prof = canaryProfile()
        val res = DiagnosticReportBuilder.build(
            requestId = 1L,
            level = DiagnosticReportLevel.MINIMAL,
            appVersion = "0.3.0",
            serviceSnapshot = ServiceSnapshot(
                runState = VpnRunState.STOPPED,
                sessionId = null,
                networkState = NetworkStateDto(
                    transport = "wifi",
                    privateDnsMode = "strict",
                    privateDnsServer = "CANARY_PRIVATE_DNS_HOST.example",
                    dnsServers = listOf("198.51.100.99"),
                ),
                lastError = "Exception in /data/user/0/org.bootfi.android/CANARY_RAW_ERR",
            ),
            rawNativeJson = null,
            profile = prof,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = ApplyPhase.SAVED_STOPPED.name,
            desiredRevision = prof.revision,
            appliedRevision = null,
            confirmedRevision = null,
            contextFingerprint = "fp1",
            generatedAtMs = 1_700_000_005_000L,
        )
        assertTrue(res.isSuccess)
        val artifact = res.getOrThrow()
        assertFalse(artifact.sessionActive)
        assertTrue(artifact.contentJson.contains("\"no_active_session\""))
        assertFalse(artifact.contentJson.contains("CANARY_PROFILE_NAME"))
        assertFalse(artifact.contentJson.contains("CANARY_NODE_SECRET_TITLE"))
        assertFalse(artifact.contentJson.contains("CANARY_SECRET_REF"))
        assertFalse(artifact.contentJson.contains("CANARY_PRIVATE_DNS_HOST"))
        assertFalse(artifact.contentJson.contains("198.51.100.99"))
        assertFalse(artifact.contentJson.contains("203.0.113.77"))
        assertFalse(artifact.contentJson.contains("CANARY_RAW_ERR"))
        assertFalse(artifact.contentJson.contains("/data/user/0"))
    }

    @Test
    fun diagnosticReport_activeSessionWithoutNativeJsonFailsClosed() {
        val prof = canaryProfile()
        val res = DiagnosticReportBuilder.build(
            requestId = 2L,
            level = DiagnosticReportLevel.STANDARD,
            appVersion = "0.3.0",
            serviceSnapshot = ServiceSnapshot(runState = VpnRunState.RUNNING, sessionId = 42L),
            rawNativeJson = null,
            profile = prof,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = ApplyPhase.APPLIED_UNVERIFIED.name,
            desiredRevision = prof.revision,
            appliedRevision = prof.revision,
            confirmedRevision = null,
            contextFingerprint = "fp2",
            generatedAtMs = 1_700_000_005_000L,
        )
        assertTrue(res.isFailure)
        assertEquals("native_diagnostics_unavailable", res.exceptionOrNull()?.message)
    }

    @Test
    fun diagnosticReport_redactsCanaryStringsAcrossAllLevelsAndRespectsSizeCap() {
        val prof = canaryProfile()
        val rawJson = canarySnapshotJson()
        val svc = ServiceSnapshot(
            runState = VpnRunState.RUNNING,
            sessionId = 42L,
            networkState = NetworkStateDto(
                generation = 3L,
                transport = "cellular",
                privateDnsMode = "strict",
                privateDnsServer = "CANARY_DNS_SERVER",
                dnsServers = listOf("203.0.113.53"),
            ),
        )

        for (lvl in DiagnosticReportLevel.entries) {
            val art = DiagnosticReportBuilder.build(
                requestId = 10L,
                level = lvl,
                appVersion = "0.3.0",
                serviceSnapshot = svc,
                rawNativeJson = rawJson,
                profile = prof,
                strategyControlMode = StrategyControlMode.AUTONOMOUS,
                applyPhase = ApplyPhase.OBSERVING.name,
                desiredRevision = prof.revision,
                appliedRevision = prof.revision,
                confirmedRevision = null,
                contextFingerprint = "fp_${lvl.name}",
                generatedAtMs = 1_700_000_010_000L,
            ).getOrThrow()

            val body = art.contentJson
            val forbidden = listOf(
                "CANARY_PROFILE_NAME",
                "CANARY_NODE_SECRET_TITLE",
                "CANARY_SECRET_REF",
                "CANARY_NETWORK_IDENTITY_XYZ",
                "CANARY_DNS_SERVER",
                "com.canary.secret.app",
                "wg_canary_id",
                "203.0.113.77",
                "203.0.113.53",
            )
            for (marker in forbidden) {
                assertFalse("Marker $marker leaked in $lvl", body.contains(marker))
            }
        }
    }

    @Test
    fun diagnosticReport_truncatesEventsBeforeExceeding64KiB() {
        val manyEvents = (1..2500).map { idx ->
            val raw = """
                {
                  "timestamp_ms": 1700000000000,
                  "session_id": 42,
                  "network_generation": 1,
                  "policy_version": 1,
                  "kind": {
                    "event": "route_decision",
                    "app_id": "com.example.app$idx",
                    "reason": "auto_verified_preferred",
                    "action": {"action": "allow", "node_id": "node_$idx"}
                  }
                }
            """.trimIndent()
            BootfiJson.decodeFromString<EngineEventDto>(raw)
        }
        val hugeSnap = BootfiJson.encodeToString(
            DiagnosticSnapshotDto(
                sessionId = 42L,
                active = true,
                recentEvents = manyEvents,
            ),
        )
        val art = DiagnosticReportBuilder.build(
            requestId = 11L,
            level = DiagnosticReportLevel.STANDARD,
            appVersion = "0.3.0",
            serviceSnapshot = ServiceSnapshot(runState = VpnRunState.RUNNING, sessionId = 42L),
            rawNativeJson = hugeSnap,
            profile = canaryProfile(),
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = ApplyPhase.OBSERVING.name,
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = null,
            contextFingerprint = "fp_cap",
            generatedAtMs = 1_700_000_010_000L,
        ).getOrThrow()

        assertTrue(art.byteSize <= 64 * 1024)
        assertTrue(art.truncatedEventsCount > 0)
        // Must remain valid JSON after truncation.
        BootfiJson.parseToJsonElement(art.contentJson)
    }

    @Test
    fun diagnosticExportCoordinator_preventsOutOfOrderOverwriteAndInvalidatesOnContextChange() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val coord = DiagnosticExportCoordinator(scope, Dispatchers.Default) { 1_700_000_000_000L }
            val prof = canaryProfile()
            val svc = ServiceSnapshot(runState = VpnRunState.STOPPED)

            coord.requestBuild(DiagnosticReportLevel.MINIMAL, "fp_A") { reqId, nowMs ->
                delay(120L)
                DiagnosticReportBuilder.build(
                    requestId = reqId,
                    level = DiagnosticReportLevel.MINIMAL,
                    appVersion = "0.3.0",
                    serviceSnapshot = svc,
                    rawNativeJson = null,
                    profile = prof,
                    strategyControlMode = StrategyControlMode.AUTONOMOUS,
                    applyPhase = ApplyPhase.SAVED_STOPPED.name,
                    desiredRevision = 1L,
                    appliedRevision = null,
                    confirmedRevision = null,
                    contextFingerprint = "fp_A",
                    generatedAtMs = nowMs,
                )
            }
            val reqB = coord.requestBuild(DiagnosticReportLevel.EXTENDED, "fp_B") { reqId, nowMs ->
                delay(20L)
                DiagnosticReportBuilder.build(
                    requestId = reqId,
                    level = DiagnosticReportLevel.EXTENDED,
                    appVersion = "0.3.0",
                    serviceSnapshot = svc,
                    rawNativeJson = null,
                    profile = prof,
                    strategyControlMode = StrategyControlMode.AUTONOMOUS,
                    applyPhase = ApplyPhase.SAVED_STOPPED.name,
                    desiredRevision = 1L,
                    appliedRevision = null,
                    confirmedRevision = null,
                    contextFingerprint = "fp_B",
                    generatedAtMs = nowMs,
                )
            }
            delay(200L)
            val ready = coord.state.value as DiagnosticExportState.Ready
            assertEquals(reqB, ready.artifact.requestId)
            assertEquals(DiagnosticReportLevel.EXTENDED, ready.artifact.level)

            coord.invalidateForContext("fp_C")
            assertEquals(DiagnosticExportState.Idle, coord.state.value)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun cfProxyDraft_buildsDiffPreservesCustomDomainsAndRejectsDisallowedRedirects() {
        val draft = CfProxyDomainUpdater.buildDraft(
            previousDomains = listOf("old.co.uk", "custom.co.uk"),
            fetchedDomains = listOf("new.co.uk", "old.co.uk"),
            baseProfileId = "p1",
            baseProfileRevision = 3L,
        )
        assertEquals(listOf("new.co.uk"), draft.addedDomains)
        assertEquals(listOf("custom.co.uk"), draft.removedDomains)

        // When user has custom.co.uk that wasn't part of previous upstream, preserveCustomDomains keeps it
        val draft2 = CfProxyDomainUpdater.buildDraft(
            previousDomains = listOf("old.co.uk"),
            fetchedDomains = listOf("new.co.uk"),
            baseProfileId = "p1",
            baseProfileRevision = 3L,
        )
        val merged = CfProxyDomainUpdater.mergeDomainsForApply(
            existingDomains = listOf("old.co.uk", "custom.co.uk"),
            draft = draft2,
            preserveCustomDomains = true,
        )
        assertTrue("custom.co.uk" in merged)
        assertTrue("new.co.uk" in merged)
        assertFalse("old.co.uk" in merged)

        assertTrue(CfProxyDomainUpdater.isAllowedUpstreamUrl(CfProxyDomainUpdater.UPSTREAM_URL))
        assertFalse(CfProxyDomainUpdater.isAllowedUpstreamUrl("http://raw.githubusercontent.com/x"))
        assertFalse(CfProxyDomainUpdater.isAllowedUpstreamUrl("https://evil.example.com/list.txt"))
    }

    @Test
    fun iter2_diagnosticReport_doesNotDoubleReverseServiceRecentEvents() {
        val svc = ServiceSnapshot(
            runState = VpnRunState.RUNNING,
            sessionId = 7L,
            recentEvents = listOf(
                EngineEventDto(
                    timestampMs = 1_700_000_008_000L,
                    kind = buildJsonObject {
                        put("event", "route_selected")
                        put("reason", "newest_event")
                    },
                ),
                EngineEventDto(
                    timestampMs = 1_700_000_002_000L,
                    kind = buildJsonObject {
                        put("event", "state_change")
                        put("reason", "older_event")
                    },
                ),
            ),
        )
        val nativeJson = BootfiJson.encodeToString(
            DiagnosticSnapshotDto(
                sessionId = 7L,
                active = true,
                recentEvents = emptyList(),
            ),
        )
        val art = DiagnosticReportBuilder.build(
            requestId = 99L,
            level = DiagnosticReportLevel.STANDARD,
            appVersion = "1.6.0",
            serviceSnapshot = svc,
            rawNativeJson = nativeJson,
            profile = ProfileConfig(),
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = ApplyPhase.OBSERVING.name,
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = 1L,
            contextFingerprint = "fp_order",
            generatedAtMs = 1_700_000_010_000L,
        ).getOrThrow()

        val newestIdx = art.contentJson.indexOf("newest_event")
        val olderIdx = art.contentJson.indexOf("older_event")
        assertTrue("Expected both events in report", newestIdx >= 0 && olderIdx >= 0)
        assertTrue("Service recentEvents must stay newest-first without double-reversal", newestIdx < olderIdx)
    }
}
