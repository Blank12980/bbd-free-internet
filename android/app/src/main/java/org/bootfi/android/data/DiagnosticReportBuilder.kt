package org.bootfi.android.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportArtifact
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.SanitizedDiagnosticReportDto
import org.bootfi.android.model.SanitizedEventEntryDto
import org.bootfi.android.model.SanitizedExtendedProfileSummaryDto
import org.bootfi.android.model.SanitizedNodeAggregateDto
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.ServiceSnapshot
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

/**
 * Builds strictly allowlisted diagnostic reports using ephemeral per-report aliases.
 * Never embeds raw package names, IPs, DNS hostnames, SSIDs, custom node names, secrets,
 * full profiles, file paths, or raw exception messages.
 */
object DiagnosticReportBuilder {
    private val ALLOWLISTED_ERROR_TOKENS = listOf(
        "native_diagnostics_unavailable",
        "native_unavailable",
        "tun_establish_failed",
        "tun_dup_failed",
        "keystore_unavailable",
        "keystore_locked",
        "recovery_required",
        "vpn_permission_revoked",
        "base_network_lost",
        "captive_portal",
        "strict_private_dns",
        "timeout",
        "cancelled",
    )

    fun build(
        requestId: Long,
        level: DiagnosticReportLevel,
        appVersion: String,
        serviceSnapshot: ServiceSnapshot,
        rawNativeJson: String?,
        profile: ProfileConfig?,
        strategyControlMode: StrategyControlMode,
        applyPhase: String,
        desiredRevision: Long,
        appliedRevision: Long?,
        confirmedRevision: Long?,
        contextFingerprint: String,
        generatedAtMs: Long,
        errorCodes: List<String> = emptyList(),
    ): Result<DiagnosticReportArtifact> {
        val sessionActive = serviceSnapshot.sessionId != null
        val parsedNative: DiagnosticSnapshotDto? = if (sessionActive) {
            if (rawNativeJson.isNullOrBlank()) {
                return Result.failure(IllegalStateException("native_diagnostics_unavailable"))
            }
            val parsed = runCatching { BootfiJson.decodeFromString<DiagnosticSnapshotDto>(rawNativeJson) }
                .getOrNull()
                ?: return Result.failure(IllegalStateException("native_diagnostics_unavailable"))
            if (!parsed.active) {
                return Result.failure(IllegalStateException("native_diagnostics_unavailable"))
            }
            parsed
        } else {
            null
        }

        val sanitizedCodes = sanitizeErrorCodes(errorCodes, serviceSnapshot.lastError)
        val diagSnap = parsedNative ?: serviceSnapshot.diagnostics

        val nodeAliases = linkedMapOf<String, String>()
        fun aliasForNode(nodeId: String): String =
            nodeAliases.getOrPut(nodeId) { "node_${nodeAliases.size + 1}" }

        val appAliases = linkedMapOf<String, String>()
        fun aliasForApp(appId: String): String =
            appAliases.getOrPut(appId) { "app_${appAliases.size + 1}" }

        val nodeKindById = profile?.nodes?.associate { it.id to classifyNodeKind(it.kind) }.orEmpty()

        val nodeAggregates = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) {
            diagSnap.nodes.entries
                .sortedBy { it.key }
                .map { (nodeId, snap) ->
                    val (badge, _) = snap.parsedHealth()
                    SanitizedNodeAggregateDto(
                        alias = aliasForNode(nodeId),
                        kindClass = nodeKindById[nodeId] ?: classifyNodeIdPrefix(nodeId),
                        health = badge.name.lowercase(),
                        successCount = snap.successCount,
                        failureCount = snap.failureCount,
                        lastRttMs = snap.lastRttMs,
                    )
                }
        } else {
            null
        }

        val rawEvents: List<EngineEventDto> = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) {
            if (diagSnap.recentEvents.isNotEmpty()) diagSnap.recentEvents.asReversed() else serviceSnapshot.recentEvents
        } else {
            emptyList()
        }

        val maxEvents = when (level) {
            DiagnosticReportLevel.MINIMAL -> 0
            DiagnosticReportLevel.STANDARD -> 30
            DiagnosticReportLevel.EXTENDED -> 60
        }
        var truncatedCount = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) {
            (rawEvents.size - maxEvents).coerceAtLeast(0)
        } else {
            0
        }

        var transitions: List<SanitizedEventEntryDto>? = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) {
            rawEvents.take(maxEvents).map { ev ->
                val actionKind = ev.kind["action"]
                    ?.let { el -> runCatching { el.jsonObject["action"]?.jsonPrimitive?.content }.getOrNull() }
                val rawNodeId = runCatching {
                    ev.kind["node_id"]?.jsonPrimitive?.content
                        ?: ev.kind["action"]?.jsonObject?.get("node_id")?.jsonPrimitive?.content
                }.getOrNull()
                val rawAppId = ev.appId?.takeIf { it.isNotBlank() }
                val offsetSec = if (ev.timestampMs in 1L..generatedAtMs) {
                    (generatedAtMs - ev.timestampMs) / 1000L
                } else {
                    0L
                }
                SanitizedEventEntryDto(
                    offsetSec = offsetSec,
                    eventType = sanitizeToken(ev.eventType),
                    reason = ev.reason?.let(::sanitizeToken),
                    actionKind = actionKind?.let(::sanitizeToken),
                    nodeAlias = rawNodeId?.let(::aliasForNode),
                    appAlias = rawAppId?.let(::aliasForApp),
                )
            }
        } else {
            null
        }

        val profileSummary = if (level == DiagnosticReportLevel.EXTENDED && profile != null) {
            val ruleCounts = linkedMapOf<String, Int>()
            for (kind in AppRuleKind.entries) {
                val c = profile.appRules.values.count { it.kind == kind }
                if (c > 0) ruleCounts[kind.name.lowercase()] = c
            }
            val (scopeMode, scopeCount) = when (val s = profile.scope) {
                ScopeConfig.AllApps -> "all_apps" to 0
                is ScopeConfig.AllowList -> "allow_list" to s.packages.size
                is ScopeConfig.DenyList -> "deny_list" to s.packages.size
            }
            val dnsMode = when (profile.dns) {
                DnsConfig.SystemTunnel -> "system_tunnel"
                is DnsConfig.DoH -> "doh"
                is DnsConfig.DoT -> "dot"
                is DnsConfig.PlainUdp -> "plain_udp"
            }
            SanitizedExtendedProfileSummaryDto(
                schemaVersion = profile.schemaVersion,
                killSwitch = profile.killSwitch.name.lowercase(),
                scopeMode = scopeMode,
                scopePackageCount = scopeCount,
                lanPolicy = profile.lanPolicy.name.lowercase(),
                allowIpv6 = profile.allowIpv6,
                dnsMode = dnsMode,
                tunMtu = profile.mtu.tunMtu,
                wgMtu = profile.mtu.wireguardMtu,
                nodeCount = profile.nodes.size,
                appRuleCounts = ruleCounts,
                strategyControlMode = strategyControlMode.name.lowercase(),
                desiredRevision = desiredRevision,
                appliedRevision = appliedRevision,
                confirmedRevision = confirmedRevision,
            )
        } else {
            null
        }

        fun buildDto(currentTransitions: List<SanitizedEventEntryDto>?, truncated: Int): SanitizedDiagnosticReportDto =
            SanitizedDiagnosticReportDto(
                reportSchemaVersion = 1,
                level = level,
                generatedAtEpochSec = generatedAtMs / 1000L,
                appVersion = appVersion,
                sessionActive = sessionActive,
                statusNote = if (sessionActive) "active_session" else "no_active_session",
                vpnRunState = serviceSnapshot.runState.name.lowercase(),
                applyPhase = applyPhase.lowercase(),
                policyVersion = if (sessionActive) diagSnap.policyVersion else 0L,
                networkGeneration = serviceSnapshot.networkState.generation,
                networkTransport = sanitizeToken(serviceSnapshot.networkState.transport),
                privateDnsMode = sanitizeToken(serviceSnapshot.networkState.privateDnsMode),
                captivePortal = serviceSnapshot.networkState.captivePortal,
                isAlwaysOn = serviceSnapshot.isAlwaysOn,
                isLockdownEnabled = serviceSnapshot.isLockdownEnabled,
                errorCodes = sanitizedCodes,
                truncatedEventsCount = truncated,
                activeFlows = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) diagSnap.activeFlows else null,
                blockedFlows = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) diagSnap.blockedFlows else null,
                totalUpBytes = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) diagSnap.totalUpBytes else null,
                totalDownBytes = if (level != DiagnosticReportLevel.MINIMAL && sessionActive) diagSnap.totalDownBytes else null,
                nodeAggregates = nodeAggregates,
                recentTransitions = currentTransitions,
                profileSummary = profileSummary,
            )

        var json = BootfiPrettyJson.encodeToString(buildDto(transitions, truncatedCount))
        var bytes = json.toByteArray(Charsets.UTF_8).size
        while (bytes > BoundedDocumentIo.MAX_DIAG_REPORT_BYTES && !transitions.isNullOrEmpty()) {
            val drop = maxOf(1, transitions.size / 4)
            val nextSize = (transitions.size - drop).coerceAtLeast(0)
            truncatedCount += transitions.size - nextSize
            transitions = transitions.take(nextSize)
            json = BootfiPrettyJson.encodeToString(buildDto(transitions, truncatedCount))
            bytes = json.toByteArray(Charsets.UTF_8).size
        }

        if (bytes > BoundedDocumentIo.MAX_DIAG_REPORT_BYTES) {
            return Result.failure(IllegalStateException("report_exceeds_size_limit"))
        }

        return Result.success(
            DiagnosticReportArtifact(
                artifactId = UUID.randomUUID().toString(),
                requestId = requestId,
                generatedAtMs = generatedAtMs,
                level = level,
                sessionActive = sessionActive,
                contentJson = json,
                byteSize = bytes,
                truncatedEventsCount = truncatedCount,
                contextFingerprint = contextFingerprint,
            ),
        )
    }

    private fun classifyNodeKind(kind: NodeKind): String = when (kind) {
        NodeKind.Direct -> "direct"
        is NodeKind.LocalCompat -> "local_compat"
        is NodeKind.WireGuard -> if (kind.obfuscation != null) "amnezia_wg" else "wireguard"
        is NodeKind.Socks5 -> "socks5"
        is NodeKind.HttpProxy -> "http_proxy"
        is NodeKind.HttpsProxy -> "https_proxy"
        is NodeKind.WssRelay -> "wss_relay"
        is NodeKind.Vless -> "vless"
        is NodeKind.Hysteria2 -> "hysteria2"
        is NodeKind.Warp -> "warp"
        is NodeKind.TrustTunnel -> "trust_tunnel"
        is NodeKind.AnyTls -> "any_tls"
        is NodeKind.TurnRelay -> "turn_relay"
        is NodeKind.WebRtcSfu -> "web_rtc_sfu"
        is NodeKind.XhttpRelay -> "xhttp_relay"
        is NodeKind.XdriveRelay -> "xdrive_relay"
        is NodeKind.WasmTransport -> "wasm_transport"
        is NodeKind.Plugin -> "plugin"
        is NodeKind.ProxyPool -> "proxy_pool"
        is NodeKind.DnsTunnel -> "dns_tunnel"
    }

    private fun classifyNodeIdPrefix(nodeId: String): String = when {
        nodeId == "direct" -> "direct"
        nodeId.startsWith("compat") || nodeId.startsWith("local_compat") -> "local_compat"
        nodeId.startsWith("awg") -> "amnezia_wg"
        nodeId.startsWith("wg") -> "wireguard"
        nodeId.startsWith("xhttp") -> "xhttp_relay"
        nodeId.startsWith("vless") -> "vless"
        nodeId.startsWith("hy2") || nodeId.startsWith("hysteria") -> "hysteria2"
        nodeId.startsWith("warp") -> "warp"
        nodeId.startsWith("tt") || nodeId.startsWith("trust") -> "trust_tunnel"
        nodeId.startsWith("anytls") -> "any_tls"
        nodeId.startsWith("turn") -> "turn_relay"
        nodeId.startsWith("sfu") || nodeId.startsWith("webrtc") -> "web_rtc_sfu"
        nodeId.startsWith("xdrive") -> "xdrive_relay"
        nodeId.startsWith("wasm") || nodeId.startsWith("water") -> "wasm_transport"
        nodeId.startsWith("pool") || nodeId.startsWith("edge") -> "proxy_pool"
        nodeId.startsWith("dnst") -> "dns_tunnel"
        nodeId.startsWith("wss") || nodeId.startsWith("relay") -> "wss_relay"
        nodeId.startsWith("socks") -> "socks5"
        nodeId.startsWith("https") -> "https_proxy"
        nodeId.startsWith("http") -> "http_proxy"
        else -> "node"
    }

    private fun sanitizeToken(raw: String): String {
        val clean = raw.trim().lowercase().filter { it in 'a'..'z' || it in '0'..'9' || it == '_' }
        return clean.take(48).ifEmpty { "unknown" }
    }

    private fun sanitizeErrorCodes(explicitCodes: List<String>, lastError: String?): List<String> {
        val out = linkedSetOf<String>()
        for (c in explicitCodes) {
            val tok = sanitizeToken(c)
            if (tok in ALLOWLISTED_ERROR_TOKENS) out += tok
        }
        if (!lastError.isNullOrBlank()) {
            val lower = lastError.lowercase()
            val matched = ALLOWLISTED_ERROR_TOKENS.firstOrNull { lower.contains(it.replace('_', ' ')) || lower.contains(it) }
            out += matched ?: "session_error"
        }
        return out.toList().take(16)
    }
}

/**
 * Serialized coordinator for generating, cancelling, and invalidating immutable diagnostic
 * report artifacts without out-of-order stale overwrites.
 */
class DiagnosticExportCoordinator(
    private val scope: CoroutineScope,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private val _state = MutableStateFlow<DiagnosticExportState>(DiagnosticExportState.Idle)
    val state: StateFlow<DiagnosticExportState> = _state.asStateFlow()

    private val seq = AtomicLong(0L)
    private var activeJob: Job? = null
    @Volatile
    private var currentContextFingerprint: String = ""
    @Volatile
    private var activeRequestId: Long = 0L

    fun requestBuild(
        level: DiagnosticReportLevel,
        contextFingerprint: String,
        buildBlock: suspend (requestId: Long, nowMs: Long) -> Result<DiagnosticReportArtifact>,
    ): Long {
        val reqId = seq.incrementAndGet()
        activeRequestId = reqId
        currentContextFingerprint = contextFingerprint
        activeJob?.cancel()
        _state.value = DiagnosticExportState.Building(reqId, level)

        activeJob = scope.launch {
            try {
                val res = withContext(ioDispatcher) {
                    buildBlock(reqId, clockMs())
                }
                if (activeRequestId != reqId || currentContextFingerprint != contextFingerprint) {
                    return@launch
                }
                res.fold(
                    onSuccess = { artifact ->
                        if (activeRequestId == reqId && currentContextFingerprint == contextFingerprint) {
                            _state.value = DiagnosticExportState.Ready(artifact)
                        }
                    },
                    onFailure = { err ->
                        if (activeRequestId == reqId && currentContextFingerprint == contextFingerprint) {
                            _state.value = DiagnosticExportState.Failed(
                                requestId = reqId,
                                level = level,
                                reasonCode = err.message ?: "report_build_failed",
                            )
                        }
                    },
                )
            } catch (_: CancellationException) {
                // Only emit Cancelled via explicit cancel(); superseded requests leave Building of successor intact.
            } catch (_: Throwable) {
                if (activeRequestId == reqId && currentContextFingerprint == contextFingerprint) {
                    _state.value = DiagnosticExportState.Failed(reqId, level, "report_build_failed")
                }
            }
        }
        return reqId
    }

    fun invalidateForContext(newFingerprint: String) {
        if (currentContextFingerprint == newFingerprint) return
        currentContextFingerprint = newFingerprint
        activeRequestId = seq.incrementAndGet()
        activeJob?.cancel()
        activeJob = null
        if (_state.value !is DiagnosticExportState.Idle) {
            _state.value = DiagnosticExportState.Idle
        }
    }

    fun cancel() {
        activeRequestId = seq.incrementAndGet()
        activeJob?.cancel()
        activeJob = null
        _state.value = DiagnosticExportState.Cancelled
    }
}
