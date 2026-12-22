package org.bootfi.android.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.PrivacyConsentState
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.zip.GZIPOutputStream

@Serializable
data class TelemetryEventDto(
    @SerialName("ts_ms") val tsMs: Long,
    @SerialName("diag_mode") val diagMode: String,
    @SerialName("service_class") val serviceClass: String,
    val port: Int,
    @SerialName("network_type") val networkType: String,
    @SerialName("ip_family") val ipFamily: String? = null,
    val metered: Boolean = false,
    val strategy: String? = null,
    @SerialName("best_desync") val bestDesync: String? = null,
    @SerialName("winning_method") val winningMethod: String? = null,
    val status: String,
    @SerialName("root_cause") val rootCause: String,
    @SerialName("dns_ms") val dnsMs: Int? = null,
    @SerialName("dns_hijacked") val dnsHijacked: Boolean = false,
    @SerialName("tcp_ok") val tcpOk: Boolean = false,
    @SerialName("tcp_rtt_ms") val tcpRttMs: Int? = null,
    @SerialName("tls_ok") val tlsOk: Boolean? = null,
    @SerialName("tls_rtt_ms") val tlsRttMs: Int? = null,
    @SerialName("http_status") val httpStatus: Int? = null,
    @SerialName("http_dpi_redirect") val httpDpiRedirect: Boolean = false,
    @SerialName("body_probe_kb") val bodyProbeKb: Int? = null,
    @SerialName("body_ok") val bodyOk: Boolean? = null,
    @SerialName("quic_ok") val quicOk: Boolean? = null,
    @SerialName("quic_rtt_ms") val quicRttMs: Int? = null,
    val ok: Boolean,
    @SerialName("error_code") val errorCode: String? = null,
)

@Serializable
data class TelemetryBatchPayloadDto(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    @SerialName("app_version") val appVersion: String,
    @SerialName("session_salt") val sessionSalt: String,
    val events: List<TelemetryEventDto>,
)

@Serializable
internal data class TelemetryQueueStateDto(
    val events: List<TelemetryEventDto> = emptyList(),
    val sessionSalt: String = "",
    val sessionSaltCreatedAtMs: Long = 0L,
    val lastFlushAttemptMs: Long = 0L,
    val sentBatches: Int = 0,
    val totalSentEvents: Int = 0,
    val lastSentAtMs: Long = 0L,
)

data class TelemetryFlushResult(
    val accepted: Boolean,
    val sentEvents: Int = 0,
    val endpointUsed: String? = null,
    val reason: String? = null,
)

object TelemetryEndpointValidator {
    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    /**
     * Validates and normalizes an HTTPS telemetry endpoint URL.
     * Automatically appends `/v1/telemetry` when path is empty or `/`.
     * Rejects non-HTTPS schemes, credentials, loopback/IP literals, and whitespace.
     */
    fun normalize(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 }) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (uri.userInfo != null) return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        if (host.isEmpty() || host == "localhost" || host.endsWith(".local") || ':' in host) return null
        if (ipv4Regex.matches(host)) return null
        val portPart = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
        val rawPath = uri.rawPath.orEmpty()
        val path = when {
            rawPath.isEmpty() || rawPath == "/" -> "/v1/telemetry"
            else -> rawPath
        }
        return "https://$host$portPart$path"
    }
}

fun interface TelemetryTransport {
    /** Sends gzip-compressed JSON body to [endpointUrl]; returns true on 2xx acceptance. */
    fun postGzip(endpointUrl: String, gzippedBody: ByteArray, appVersion: String): Boolean
}

object HttpTelemetryTransport : TelemetryTransport {
    override fun postGzip(endpointUrl: String, gzippedBody: ByteArray, appVersion: String): Boolean {
        val conn = (URL(endpointUrl).openConnection() as? HttpURLConnection) ?: return false
        return try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 8_000
            conn.readTimeout = 8_000
            conn.instanceFollowRedirects = false
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setRequestProperty("Content-Encoding", "gzip")
            conn.setRequestProperty("User-Agent", "BootFI/$appVersion")
            conn.setFixedLengthStreamingMode(gzippedBody.size)
            conn.outputStream.use { it.write(gzippedBody) }
            conn.responseCode in 200..299
        } catch (_: Throwable) {
            false
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Privacy-first, opt-in anonymous diagnostics telemetry collector.
 *
 * - Strictly disabled unless [PrivacyConsentState.allowAnonymousTelemetry] is true.
 * - Never records raw domains, SNI, IPs, device IDs, or app lists.
 * - Buffers up to [MAX_BUFFERED_EVENTS] events locally and flushes gzipped JSON batches
 *   at most once every [MIN_FLUSH_INTERVAL_MS] on unmetered links.
 * - Immediately wipes buffered events and rotating salt when consent is revoked.
 */
class TelemetryCollector(
    private val storage: ProfileStorage,
    private val appVersion: String,
    private val defaultEndpointUrl: String = "",
    private val manifestResolver: TelemetryManifestResolver? = null,
    private val transport: TelemetryTransport = HttpTelemetryTransport,
) {
    private val lock = Any()
    private val rng = SecureRandom()

    fun resolveEndpoint(consents: PrivacyConsentState): String? {
        val custom = TelemetryEndpointValidator.normalize(consents.telemetryEndpointUrl)
        if (custom != null) return custom
        val fromManifest = manifestResolver?.cachedWorkerUrl()
        if (fromManifest != null) return fromManifest
        return TelemetryEndpointValidator.normalize(defaultEndpointUrl)
    }

    fun endpointSource(consents: PrivacyConsentState): String = when {
        TelemetryEndpointValidator.normalize(consents.telemetryEndpointUrl) != null -> "user_custom"
        manifestResolver?.cachedWorkerUrl() != null -> "public_manifest"
        TelemetryEndpointValidator.normalize(defaultEndpointUrl) != null -> "build_override"
        else -> "unconfigured_tbd"
    }

    fun bufferedCount(): Int = synchronized(lock) { loadState().events.size }

    fun sentBatchesCount(): Int = synchronized(lock) { loadState().sentBatches }

    fun totalSentEvents(): Int = synchronized(lock) { loadState().totalSentEvents }

    fun lastSentAtMs(): Long? = synchronized(lock) { loadState().lastSentAtMs.takeIf { it > 0L } }

    fun clear() = synchronized(lock) {
        storage.putString(KEY_TELEMETRY_QUEUE_V1, "")
    }

    fun recordDpiLabSample(
        consents: PrivacyConsentState,
        strategy: String,
        censorProfile: String,
        networkType: String,
        metered: Boolean,
        entropy: Double,
        auc: Double,
        passChancePct: Int,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (!consents.allowAnonymousTelemetry) return false
        val safeStrategy = strategy.filter { it.isLetterOrDigit() || it == '_' || it == '-' }.take(48).ifEmpty { "auto" }
        val safeClass = "dpi_${censorProfile.lowercase().filter { it in 'a'..'z' || it in '0'..'9' }.take(16).ifEmpty { "lab" }}"
        val event = TelemetryEventDto(
            tsMs = nowMs,
            diagMode = "dpi_lab",
            serviceClass = safeClass,
            port = 443,
            networkType = normalizeNetworkType(networkType),
            ipFamily = null,
            metered = metered,
            strategy = safeStrategy,
            bestDesync = safeStrategy,
            winningMethod = "dpi_lab",
            status = if (passChancePct >= 50) "ok_with_desync" else "dpi_tls_block",
            rootCause = "none",
            dnsMs = null,
            dnsHijacked = false,
            tcpOk = true,
            tcpRttMs = null,
            tlsOk = passChancePct >= 50,
            tlsRttMs = null,
            httpStatus = null,
            httpDpiRedirect = false,
            bodyProbeKb = (entropy * 10.0).toInt(),
            bodyOk = passChancePct >= 50,
            quicOk = null,
            quicRttMs = null,
            ok = auc <= 0.65,
            errorCode = null,
        )
        synchronized(lock) {
            val state = loadState()
            val merged = (state.events + event).takeLast(MAX_BUFFERED_EVENTS)
            saveState(state.copy(events = merged))
        }
        return true
    }

    data class TelemetryStatsSnapshot(
        val buffered: Int = 0,
        val sentBatches: Int = 0,
        val totalSent: Int = 0,
        val previewJson: String = "",
    )

    /** Reads telemetry queue once to produce all UI counters + preview JSON. */
    fun statsSnapshot(consents: PrivacyConsentState): TelemetryStatsSnapshot = synchronized(lock) {
        val state = loadState()
        val target = resolveEndpoint(consents) ?: "(tbd: configure manifest or custom worker)"
        val source = endpointSource(consents)
        val eventsJson = BootfiJson.encodeToString(state.events.take(MAX_EVENTS_PER_BATCH))
        val preview = """
{
  "schema": "bootfi.dpi-lab.telemetry/v1",
  "app_version": "$appVersion",
  "target_worker": "$target",
  "endpoint_source": "$source",
  "pii": { "domains": false, "ip_addresses": false, "secrets": false, "device_id": false },
  "events_count": ${state.events.size},
  "events": $eventsJson
}
        """.trimIndent()
        TelemetryStatsSnapshot(
            buffered = state.events.size,
            sentBatches = state.sentBatches,
            totalSent = state.totalSentEvents,
            previewJson = preview,
        )
    }

    fun previewPendingBatchJson(consents: PrivacyConsentState): String =
        statsSnapshot(consents).previewJson

    fun flushNow(
        consents: PrivacyConsentState,
        metered: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    ): TelemetryFlushResult {
        if (!consents.allowAnonymousTelemetry) {
            clear()
            return TelemetryFlushResult(accepted = false, reason = "consent_off")
        }
        val endpoint = resolveEndpoint(consents)
            ?: return TelemetryFlushResult(accepted = false, reason = "endpoint_unconfigured")
        val countBefore = bufferedCount()
        if (countBefore == 0) {
            return TelemetryFlushResult(accepted = false, endpointUsed = endpoint, reason = "empty_queue")
        }
        val sent = flushIfDue(consents = consents, metered = metered, force = true, nowMs = nowMs)
        return if (sent) {
            val sentNow = (countBefore - bufferedCount()).coerceAtLeast(0)
            TelemetryFlushResult(accepted = true, sentEvents = sentNow, endpointUsed = endpoint)
        } else {
            TelemetryFlushResult(accepted = false, endpointUsed = endpoint, reason = "upload_failed")
        }
    }

    fun observeDiagnosticsReport(
        report: AvailabilityDiagReportDto,
        consents: PrivacyConsentState,
        networkType: String,
        metered: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (!consents.allowAnonymousTelemetry) return false
        if (report.targets.isEmpty()) return false
        val extracted = extractEvents(report, networkType, metered, nowMs)
        if (extracted.isEmpty()) return false

        synchronized(lock) {
            val state = loadState()
            val merged = (state.events + extracted).takeLast(MAX_BUFFERED_EVENTS)
            saveState(state.copy(events = merged))
        }
        return flushIfDue(consents = consents, metered = metered, force = false, nowMs = nowMs)
    }

    fun flushIfDue(
        consents: PrivacyConsentState,
        metered: Boolean,
        force: Boolean = false,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (!consents.allowAnonymousTelemetry) {
            clear()
            return false
        }
        if (metered && !force) return false
        val endpoint = resolveEndpoint(consents) ?: return false

        val payloadBytes: ByteArray
        val sentCount: Int
        synchronized(lock) {
            val state = loadState()
            if (state.events.isEmpty()) return false
            if (!force && state.lastFlushAttemptMs > 0L && (nowMs - state.lastFlushAttemptMs) < MIN_FLUSH_INTERVAL_MS) {
                return false
            }
            val (salt, saltCreated) = ensureSalt(state, nowMs)
            val batchEvents = state.events.take(MAX_EVENTS_PER_BATCH)
            val payload = TelemetryBatchPayloadDto(
                schemaVersion = 1,
                appVersion = appVersion,
                sessionSalt = salt,
                events = batchEvents,
            )
            val gzipped = gzip(BootfiJson.encodeToString(payload).toByteArray(Charsets.UTF_8))
            if (gzipped.size > MAX_BODY_BYTES) {
                // Drop oldest events if somehow over 64 KiB cap.
                saveState(state.copy(events = state.events.takeLast(MAX_EVENTS_PER_BATCH / 2), lastFlushAttemptMs = nowMs))
                return false
            }
            saveState(state.copy(sessionSalt = salt, sessionSaltCreatedAtMs = saltCreated, lastFlushAttemptMs = nowMs))
            payloadBytes = gzipped
            sentCount = batchEvents.size
        }

        val accepted = transport.postGzip(endpoint, payloadBytes, appVersion)
        if (accepted) {
            synchronized(lock) {
                val state = loadState()
                val remaining = if (state.events.size <= sentCount) emptyList() else state.events.drop(sentCount)
                saveState(
                    state.copy(
                        events = remaining,
                        sentBatches = state.sentBatches + 1,
                        totalSentEvents = state.totalSentEvents + sentCount,
                        lastSentAtMs = nowMs,
                    ),
                )
            }
        }
        return accepted
    }

    private fun ensureSalt(state: TelemetryQueueStateDto, nowMs: Long): Pair<String, Long> {
        if (state.sessionSalt.length == 32 && (nowMs - state.sessionSaltCreatedAtMs) in 0L..SALT_ROTATION_MS) {
            return state.sessionSalt to state.sessionSaltCreatedAtMs
        }
        val bytes = ByteArray(16)
        rng.nextBytes(bytes)
        val hex = bytes.joinToString("") { "%02x".format(it) }
        return hex to nowMs
    }

    private fun loadState(): TelemetryQueueStateDto {
        val raw = storage.getString(KEY_TELEMETRY_QUEUE_V1).orEmpty()
        if (raw.isBlank()) return TelemetryQueueStateDto()
        return runCatching { BootfiJson.decodeFromString<TelemetryQueueStateDto>(raw) }
            .getOrDefault(TelemetryQueueStateDto())
    }

    private fun saveState(state: TelemetryQueueStateDto) {
        storage.putString(KEY_TELEMETRY_QUEUE_V1, BootfiJson.encodeToString(state))
    }

    companion object {
        const val KEY_TELEMETRY_QUEUE_V1 = "telemetry_queue_v1"
        const val MAX_BUFFERED_EVENTS = 100
        const val MAX_EVENTS_PER_BATCH = 50
        const val MAX_BODY_BYTES = 65_536
        const val MIN_FLUSH_INTERVAL_MS = 15L * 60_000L
        const val SALT_ROTATION_MS = 24L * 60L * 60_000L

        fun extractEvents(
            report: AvailabilityDiagReportDto,
            networkType: String,
            metered: Boolean,
            nowMs: Long,
        ): List<TelemetryEventDto> {
            val modeName = report.mode.name.lowercase()
            val netType = normalizeNetworkType(networkType)
            val out = mutableListOf<TelemetryEventDto>()
            for (t in report.targets) {
                val serviceClass = normalizeServiceClass(t.category)
                val ipFamily = t.resolvedIp?.let { ip -> if (':' in ip) "v6" else "v4" }
                val statusStr = t.status.name.lowercase()
                val rootCauseStr = t.rootCause.name.lowercase()
                val winningMethodStr = t.winningMethod?.name?.lowercase()
                if (t.strategies.isEmpty()) {
                    out += TelemetryEventDto(
                        tsMs = nowMs,
                        diagMode = modeName,
                        serviceClass = serviceClass,
                        port = t.port,
                        networkType = netType,
                        ipFamily = ipFamily,
                        metered = metered,
                        strategy = null,
                        bestDesync = t.bestDesync,
                        winningMethod = winningMethodStr,
                        status = statusStr,
                        rootCause = rootCauseStr,
                        dnsMs = t.dnsMs,
                        dnsHijacked = t.dnsHijacked,
                        tcpOk = t.tcpOk,
                        tcpRttMs = t.tcpRttMs,
                        tlsOk = t.tlsOk,
                        tlsRttMs = t.tlsRttMs,
                        httpStatus = t.httpStatus,
                        httpDpiRedirect = t.httpDpiRedirect,
                        bodyProbeKb = t.bodyProbeKb,
                        bodyOk = null,
                        quicOk = t.quicOk,
                        quicRttMs = t.quicRttMs,
                        ok = t.tcpOk && (t.tlsOk != false),
                        errorCode = sanitizeErrorCode(t.detail),
                    )
                } else {
                    for (s in t.strategies) {
                        out += TelemetryEventDto(
                            tsMs = nowMs,
                            diagMode = modeName,
                            serviceClass = serviceClass,
                            port = t.port,
                            networkType = netType,
                            ipFamily = ipFamily,
                            metered = metered,
                            strategy = s.strategy.take(48),
                            bestDesync = t.bestDesync,
                            winningMethod = winningMethodStr,
                            status = statusStr,
                            rootCause = rootCauseStr,
                            dnsMs = t.dnsMs,
                            dnsHijacked = t.dnsHijacked,
                            tcpOk = t.tcpOk,
                            tcpRttMs = t.tcpRttMs,
                            tlsOk = s.ok,
                            tlsRttMs = s.tlsRttMs ?: t.tlsRttMs,
                            httpStatus = t.httpStatus,
                            httpDpiRedirect = t.httpDpiRedirect,
                            bodyProbeKb = t.bodyProbeKb,
                            bodyOk = s.bodyOk,
                            quicOk = t.quicOk,
                            quicRttMs = t.quicRttMs,
                            ok = s.ok,
                            errorCode = sanitizeErrorCode(s.error),
                        )
                    }
                }
            }
            return out
        }

        private fun normalizeNetworkType(raw: String): String {
            val l = raw.trim().lowercase()
            return when {
                "wifi" in l -> "wifi"
                "cell" in l || "mobile" in l || "lte" in l || "5g" in l -> "cellular"
                "eth" in l -> "ethernet"
                else -> "other"
            }
        }

        private fun normalizeServiceClass(category: String): String {
            val l = category.trim().lowercase()
            return when {
                l.isEmpty() -> "other"
                l in setOf("youtube", "video", "media") -> "media"
                l in setOf("telegram", "whatsapp", "discord", "messenger", "chat", "messaging") -> "messaging"
                l in setOf("web", "https", "api", "cdn", "ws", "quic", "dns", "connectivity", "base") -> l
                else -> l.filter { it in 'a'..'z' || it in '0'..'9' || it == '_' }.take(24).ifEmpty { "other" }
            }
        }

        /** Maps free-text error strings to coarse non-PII codes (never leaks hostnames or IPs). */
        fun sanitizeErrorCode(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val l = raw.lowercase()
            return when {
                "reset" in l || "rst" in l -> "conn_reset"
                "timeout" in l || "timed out" in l -> "timeout"
                "refused" in l -> "conn_refused"
                "eof" in l || "unexpected eof" in l -> "unexpected_eof"
                "broken pipe" in l -> "broken_pipe"
                "alert" in l || "handshake" in l || "tls" in l -> "tls_error"
                "cert" in l || "mitm" in l -> "cert_error"
                "dns" in l || "nxdomain" in l -> "dns_error"
                "429" in l || "rate" in l -> "rate_limited"
                "403" in l || "waf" in l -> "http_403"
                "5" in l && ("500" in l || "502" in l || "503" in l || "504" in l) -> "http_5xx"
                else -> "other_error"
            }
        }

        internal fun gzip(bytes: ByteArray): ByteArray {
            val bos = ByteArrayOutputStream()
            GZIPOutputStream(bos).use { it.write(bytes) }
            return bos.toByteArray()
        }
    }
}
