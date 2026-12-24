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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPOutputStream

@Serializable
data class TelemetryNetContextDto(
    val transport: String = "other",
    @SerialName("ip_family") val ipFamily: String? = null,
    val metered: Boolean = false,
)

@Serializable
data class TelemetryTargetContextDto(
    @SerialName("service_class") val serviceClass: String = "other",
    val protocol: String = "tls",
    @SerialName("port_class") val portClass: String = "https_443",
    val port: Int = 443,
)

@Serializable
data class TelemetryActionContextDto(
    val method: String = "direct",
    @SerialName("strategy_ir") val strategyIr: String? = null,
    @SerialName("legacy_name") val legacyName: String? = null,
    @SerialName("attempt_idx") val attemptIdx: Int = 0,
    @SerialName("is_direct_baseline") val isDirectBaseline: Boolean = false,
)

@Serializable
data class TelemetryOutcomeDto(
    val ok: Boolean = false,
    val status: String = "unknown",
    @SerialName("fail_kind") val failKind: String? = null,
    @SerialName("fail_stage") val failStage: String? = null,
    @SerialName("http_status_class") val httpStatusClass: String? = null,
    @SerialName("dns_hijacked") val dnsHijacked: Boolean = false,
)

@Serializable
data class TelemetryMetricsDto(
    @SerialName("dns_ms") val dnsMs: Int? = null,
    @SerialName("syn_rtt_ms") val synRttMs: Int? = null,
    @SerialName("fail_or_ttfb_ms") val failOrTtfbMs: Int? = null,
    @SerialName("rst_latency_ratio") val rstLatencyRatio: Double? = null,
)

@Serializable
data class TelemetryDiagDto(
    @SerialName("root_cause") val rootCause: String = "none",
    @SerialName("label_source") val labelSource: String = "heuristic",
    @SerialName("label_confidence") val labelConfidence: Double = 0.5,
)

@Serializable
data class TelemetryEventDto(
    @SerialName("ts_ms") val tsMs: Long,
    @SerialName("ts_bucket_s") val tsBucketS: Long = (tsMs / 1000L / 900L) * 900L,
    @SerialName("probe_seq") val probeSeq: Int = 0,
    @SerialName("episode_id") val episodeId: String = "",
    @SerialName("run_mode") val runMode: String = "",
    @SerialName("is_exploration") val isExploration: Boolean = false,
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
    val net: TelemetryNetContextDto? = null,
    val target: TelemetryTargetContextDto? = null,
    val action: TelemetryActionContextDto? = null,
    val outcome: TelemetryOutcomeDto? = null,
    val metrics: TelemetryMetricsDto? = null,
    val diag: TelemetryDiagDto? = null,
)

@Serializable
data class TelemetryBatchPayloadDto(
    @SerialName("schema_version") val schemaVersion: Int = 2,
    @SerialName("ir_version") val irVersion: Int = 1,
    @SerialName("build_channel") val buildChannel: String = "release",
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

/** Maps legacy BootFI strategy identifiers into canonical Strategy IR v1 hex strings. */
object StrategyIrMapper {
    fun toCanonicalIr(legacyName: String?): String? {
        val norm = legacyName?.trim()?.lowercase().orEmpty()
        if (norm.isEmpty()) return null
        return when (norm) {
            "plain", "direct", "direct_noop", "none" -> "v1:1000"
            "raw_split", "raw_split_sni", "split_sni" -> "v1:1121100200"
            "split1_oob_sni", "early_two", "oob_pos1" -> "v1:1122100001140100"
            "raw_oob", "oob" -> "v1:1121140100"
            "raw_disorder", "split1_disorder_sni" -> "v1:1122100100130001"
            "disorder1_tlsrec_sni", "hybrid_disorder_tlsrec" -> "v1:1123110200100100130001"
            "fake_ttl_oob", "fake_ttl3_tlsrec_oob", "ttl3_disorder_oob" -> "v1:1122200112140100"
            "geneva_composite", "fake_ttl_tlsrec" -> "v1:1125301606200112110200100100130001"
            "winclamp_mss_disorder", "ttl2_disorder_mss", "hybrid_winclamp_oob" -> "v1:1124301606311600100100130001"
            "midstream_chunk_cap", "chunk_cap" -> "v1:1412000833080a301600"
            "sni_padding_split", "sni_micro_ladder" -> "v1:1122236000100200"
            "http_host_micro_split", "host_fake_split" -> "v1:1202220f02100400"
            "quic_block_fallback", "block_quic_443" -> "v1:1501400000"
            "quic_crypto_frag_fake", "quic_fake_init" -> "v1:1502412320421001"
            "dns_doh_desync" -> "v1:1701440301"
            "edge_pool_cf_alt", "cf_clean_edge" -> "v1:1301500101"
            else -> null
        }
    }
}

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
        if (uri.port == 0) return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        if (host.isEmpty() ||
            '.' !in host ||
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            ':' in host
        ) return null
        if (ipv4Regex.matches(host)) return null
        if (host.split('.').all { lbl -> lbl.startsWith("0x") || lbl.all(Char::isDigit) }) return null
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
 * Privacy-first, opt-in anonymous diagnostics telemetry collector (Telemetry v2 + Strategy IR v1).
 *
 * - Strictly disabled unless [PrivacyConsentState.allowAnonymousTelemetry] is true.
 * - Never records raw domains, SNI, IPs, device IDs, or app lists.
 * - Quantizes timestamps into 15-minute buckets (`ts_bucket_s`) and rotates `session_salt` every 24h.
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
    private val buildChannel: String = "release",
) {
    private val lock = Any()
    private val rng = SecureRandom()
    private val uploadInFlight = AtomicBoolean(false)
    private var clearGeneration: Long = 0L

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
        clearGeneration += 1L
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
        val baseStrategy = safeStrategy.replace(Regex("_s\\d+_t\\d+$"), "")
        val safeClass = "dpi_${censorProfile.lowercase().filter { it in 'a'..'z' || it in '0'..'9' }.take(16).ifEmpty { "lab" }}"
        val netType = normalizeNetworkType(networkType)
        val bucketS = quantizeTsBucketS(nowMs)
        val quantizedMs = bucketS * 1000L
        val episodeId = nextEpisodeId()
        val passed = passChancePct >= 50
        val event = TelemetryEventDto(
            tsMs = quantizedMs,
            tsBucketS = bucketS,
            probeSeq = 0,
            episodeId = episodeId,
            runMode = "dpi_lab",
            isExploration = false,
            diagMode = "dpi_lab",
            serviceClass = safeClass,
            port = 443,
            networkType = netType,
            ipFamily = null,
            metered = metered,
            strategy = safeStrategy,
            bestDesync = safeStrategy,
            winningMethod = "dpi_lab",
            status = if (passed) "ok_with_desync" else "dpi_tls_block",
            rootCause = if (passed) "none" else "tspu_sni_drop",
            dnsMs = null,
            dnsHijacked = false,
            tcpOk = true,
            tcpRttMs = null,
            tlsOk = passed,
            tlsRttMs = null,
            httpStatus = null,
            httpDpiRedirect = false,
            bodyProbeKb = (entropy * 10.0).toInt(),
            bodyOk = passed,
            quicOk = null,
            quicRttMs = null,
            ok = passed,
            errorCode = null,
            net = TelemetryNetContextDto(transport = netType, metered = metered),
            target = TelemetryTargetContextDto(serviceClass = safeClass, protocol = "tls13", portClass = "https_443", port = 443),
            action = TelemetryActionContextDto(
                method = "dpi_lab",
                strategyIr = StrategyIrMapper.toCanonicalIr(baseStrategy),
                legacyName = baseStrategy,
                attemptIdx = 0,
                isDirectBaseline = false,
            ),
            outcome = TelemetryOutcomeDto(ok = passed, status = if (passed) "ok_with_desync" else "dpi_tls_block"),
            metrics = TelemetryMetricsDto(),
            diag = TelemetryDiagDto(
                rootCause = if (passed) "none" else "tspu_sni_drop",
                labelSource = "simulator_ground_truth",
                labelConfidence = 1.0,
            ),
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
  "schema_version": 2,
  "ir_version": 1,
  "build_channel": "$buildChannel",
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
        if (bufferedCount() == 0) {
            return TelemetryFlushResult(accepted = false, endpointUsed = endpoint, reason = "empty_queue")
        }
        val sentNow = flushIfDueCount(consents = consents, metered = metered, force = true, nowMs = nowMs)
        return when {
            sentNow == -1 -> TelemetryFlushResult(accepted = false, endpointUsed = endpoint, reason = "in_flight")
            sentNow > 0 -> TelemetryFlushResult(accepted = true, sentEvents = sentNow, endpointUsed = endpoint)
            else -> TelemetryFlushResult(accepted = false, endpointUsed = endpoint, reason = "upload_failed")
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
        val extracted = extractEvents(
            report = report,
            networkType = networkType,
            metered = metered,
            nowMs = nowMs,
            episodeId = nextEpisodeId(),
        )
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
    ): Boolean = flushIfDueCount(consents, metered, force, nowMs) > 0

    private fun flushIfDueCount(
        consents: PrivacyConsentState,
        metered: Boolean,
        force: Boolean,
        nowMs: Long,
    ): Int {
        if (!consents.allowAnonymousTelemetry) {
            clear()
            return 0
        }
        if (metered && !force) return 0
        val endpoint = resolveEndpoint(consents) ?: return 0
        if (!uploadInFlight.compareAndSet(false, true)) return -1

        try {
            val payloadBytes: ByteArray
            val uploadedKeyCounts: Map<Pair<String, Int>, Int>
            val sentCount: Int
            val genBefore: Long
            synchronized(lock) {
                val state = loadState()
                if (state.events.isEmpty()) return 0
                if (!force && state.lastFlushAttemptMs > 0L && (nowMs - state.lastFlushAttemptMs) < MIN_FLUSH_INTERVAL_MS) {
                    return 0
                }
                val (salt, saltCreated) = ensureSalt(state, nowMs)
                val batchEvents = state.events.take(MAX_EVENTS_PER_BATCH)
                val payload = TelemetryBatchPayloadDto(
                    schemaVersion = 2,
                    irVersion = 1,
                    buildChannel = buildChannel,
                    appVersion = appVersion,
                    sessionSalt = salt,
                    events = batchEvents,
                )
                val gzipped = gzip(BootfiJson.encodeToString(payload).toByteArray(Charsets.UTF_8))
                if (gzipped.size > MAX_BODY_BYTES) {
                    saveState(state.copy(events = state.events.takeLast(MAX_EVENTS_PER_BATCH / 2), lastFlushAttemptMs = nowMs))
                    return 0
                }
                saveState(state.copy(sessionSalt = salt, sessionSaltCreatedAtMs = saltCreated, lastFlushAttemptMs = nowMs))
                payloadBytes = gzipped
                val counts = mutableMapOf<Pair<String, Int>, Int>()
                for (ev in batchEvents) {
                    val key = ev.episodeId to ev.probeSeq
                    counts[key] = (counts[key] ?: 0) + 1
                }
                uploadedKeyCounts = counts
                sentCount = batchEvents.size
                genBefore = clearGeneration
            }

            val accepted = transport.postGzip(endpoint, payloadBytes, appVersion)
            if (accepted) {
                synchronized(lock) {
                    if (clearGeneration != genBefore) {
                        // User revoked/wiped telemetry while upload was in flight; do not resurrect counters.
                        return 0
                    }
                    val state = loadState()
                    val toRemove = uploadedKeyCounts.toMutableMap()
                    val remaining = state.events.filter { ev ->
                        val key = ev.episodeId to ev.probeSeq
                        val left = toRemove[key] ?: 0
                        if (left > 0) {
                            toRemove[key] = left - 1
                            false
                        } else {
                            true
                        }
                    }
                    saveState(
                        state.copy(
                            events = remaining,
                            sentBatches = state.sentBatches + 1,
                            totalSentEvents = state.totalSentEvents + sentCount,
                            lastSentAtMs = nowMs,
                        ),
                    )
                }
                return sentCount
            }
            return 0
        } finally {
            uploadInFlight.set(false)
        }
    }

    private fun nextEpisodeId(): String {
        val bytes = ByteArray(12)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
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
        const val MAX_BODY_BYTES = 98_304
        const val MIN_FLUSH_INTERVAL_MS = 15L * 60_000L
        const val SALT_ROTATION_MS = 24L * 60L * 60_000L
        const val TS_BUCKET_SECONDS = 900L

        fun quantizeTsBucketS(nowMs: Long): Long =
            Math.floorDiv(Math.floorDiv(nowMs, 1000L), TS_BUCKET_SECONDS) * TS_BUCKET_SECONDS

        fun extractEvents(
            report: AvailabilityDiagReportDto,
            networkType: String,
            metered: Boolean,
            nowMs: Long,
            episodeId: String = "",
        ): List<TelemetryEventDto> {
            val modeName = report.mode.name.lowercase()
            val netType = normalizeNetworkType(networkType)
            val bucketS = quantizeTsBucketS(nowMs)
            val quantizedMs = bucketS * 1000L
            val epId = episodeId.ifEmpty { "ep_${bucketS}" }
            val out = mutableListOf<TelemetryEventDto>()
            var seq = 0

            for (t in report.targets) {
                val serviceClass = normalizeServiceClass(t.category)
                val ipFamily = t.resolvedIp?.let { ip -> if (':' in ip) "v6" else "v4" }
                val statusStr = t.status.name.lowercase()
                val rawRootCause = t.rootCause.name.lowercase()
                val winningMethodStr = t.winningMethod?.name?.lowercase()
                val portClass = classifyPort(t.port)
                val protocol = classifyProtocol(t.port)
                val httpStatusClass = t.httpStatus?.let { "${it / 100}xx" }

                val directProbe = t.strategies.firstOrNull {
                    val low = it.strategy.lowercase()
                    low == "plain" || low == "direct" || low == "direct_noop"
                }
                val desyncSucceeded = t.strategies.any {
                    val low = it.strategy.lowercase()
                    it.ok && low != "plain" && low != "direct" && low != "direct_noop"
                }
                val directFailed = if (directProbe != null) {
                    !directProbe.ok
                } else {
                    t.status != org.bootfi.android.model.ServiceCheckStatus.OK_DIRECT
                }
                val directFailKind = if (directFailed) {
                    sanitizeErrorCode(directProbe?.error ?: t.detail)
                } else {
                    sanitizeErrorCode(directProbe?.error)
                }
                val counterfactualTspu = directFailed && desyncSucceeded

                val netCtx = TelemetryNetContextDto(
                    transport = netType,
                    ipFamily = ipFamily,
                    metered = metered,
                )
                val targetCtx = TelemetryTargetContextDto(
                    serviceClass = serviceClass,
                    protocol = protocol,
                    portClass = portClass,
                    port = t.port,
                )

                if (t.strategies.isEmpty()) {
                    val directOk = t.tcpOk && (t.tlsOk != false)
                    val errCode = if (!directOk) sanitizeErrorCode(t.detail) else null
                    val ratio = if (!t.tcpOk || t.tlsOk == false) {
                        if (errCode == "conn_reset") computeRstRatio(t.tcpRttMs, t.tlsRttMs) else null
                    } else {
                        null
                    }
                    val (resolvedRc, labelSrc, conf) = resolveRootCauseV2(
                        rawRootCause = rawRootCause,
                        dnsHijacked = t.dnsHijacked,
                        counterfactualTspu = false,
                        failKind = errCode,
                        rstLatencyRatio = ratio,
                    )
                    out += TelemetryEventDto(
                        tsMs = quantizedMs,
                        tsBucketS = bucketS,
                        probeSeq = seq++,
                        episodeId = epId,
                        runMode = modeName,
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
                        rootCause = rawRootCause,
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
                        errorCode = errCode,
                        net = netCtx,
                        target = targetCtx,
                        action = TelemetryActionContextDto(
                            method = "direct",
                            strategyIr = "v1:1000",
                            legacyName = "direct",
                            attemptIdx = 0,
                            isDirectBaseline = true,
                        ),
                        outcome = TelemetryOutcomeDto(
                            ok = t.tcpOk && (t.tlsOk != false),
                            status = statusStr,
                            failKind = errCode,
                            httpStatusClass = httpStatusClass,
                            dnsHijacked = t.dnsHijacked,
                        ),
                        metrics = TelemetryMetricsDto(
                            dnsMs = t.dnsMs,
                            synRttMs = t.tcpRttMs,
                            failOrTtfbMs = t.tlsRttMs,
                            rstLatencyRatio = ratio,
                        ),
                        diag = TelemetryDiagDto(
                            rootCause = resolvedRc,
                            labelSource = labelSrc,
                            labelConfidence = conf,
                        ),
                    )
                } else {
                    for ((idx, s) in t.strategies.withIndex()) {
                        val safeStrat = s.strategy.take(48)
                        val isDirect = safeStrat.equals("plain", ignoreCase = true) ||
                            safeStrat.equals("direct", ignoreCase = true) ||
                            safeStrat.equals("direct_noop", ignoreCase = true)
                        val errCode = sanitizeErrorCode(s.error)
                        val failOrTtfb = s.tlsRttMs
                        val ratio = if (!s.ok && errCode == "conn_reset") {
                            computeRstRatio(t.tcpRttMs, s.tlsRttMs)
                        } else {
                            null
                        }
                        val (resolvedRc, labelSrc, conf) = resolveRootCauseV2(
                            rawRootCause = rawRootCause,
                            dnsHijacked = t.dnsHijacked,
                            counterfactualTspu = counterfactualTspu,
                            failKind = directFailKind ?: errCode,
                            rstLatencyRatio = ratio,
                        )
                        out += TelemetryEventDto(
                            tsMs = quantizedMs,
                            tsBucketS = bucketS,
                            probeSeq = seq++,
                            episodeId = epId,
                            runMode = modeName,
                            diagMode = modeName,
                            serviceClass = serviceClass,
                            port = t.port,
                            networkType = netType,
                            ipFamily = ipFamily,
                            metered = metered,
                            strategy = safeStrat,
                            bestDesync = t.bestDesync,
                            winningMethod = winningMethodStr,
                            status = statusStr,
                            rootCause = rawRootCause,
                            dnsMs = t.dnsMs,
                            dnsHijacked = t.dnsHijacked,
                            tcpOk = t.tcpOk,
                            tcpRttMs = t.tcpRttMs,
                            tlsOk = s.ok,
                            tlsRttMs = failOrTtfb,
                            httpStatus = t.httpStatus,
                            httpDpiRedirect = t.httpDpiRedirect,
                            bodyProbeKb = t.bodyProbeKb,
                            bodyOk = s.bodyOk,
                            quicOk = t.quicOk,
                            quicRttMs = t.quicRttMs,
                            ok = s.ok,
                            errorCode = errCode,
                            net = netCtx,
                            target = targetCtx,
                            action = TelemetryActionContextDto(
                                method = if (isDirect) "direct" else "local_ir",
                                strategyIr = StrategyIrMapper.toCanonicalIr(safeStrat),
                                legacyName = safeStrat,
                                attemptIdx = idx,
                                isDirectBaseline = isDirect,
                            ),
                            outcome = TelemetryOutcomeDto(
                                ok = s.ok,
                                status = statusStr,
                                failKind = errCode,
                                httpStatusClass = httpStatusClass,
                                dnsHijacked = t.dnsHijacked,
                            ),
                            metrics = TelemetryMetricsDto(
                                dnsMs = t.dnsMs,
                                synRttMs = t.tcpRttMs,
                                failOrTtfbMs = failOrTtfb,
                                rstLatencyRatio = ratio,
                            ),
                            diag = TelemetryDiagDto(
                                rootCause = resolvedRc,
                                labelSource = labelSrc,
                                labelConfidence = conf,
                            ),
                        )
                    }
                }
            }
            return out
        }

        private fun computeRstRatio(synRttMs: Int?, failMs: Int?): Double? {
            if (synRttMs == null || synRttMs <= 0 || failMs == null || failMs < 0) return null
            val raw = failMs.toDouble() / synRttMs.toDouble()
            return kotlin.math.round(raw * 1000.0) / 1000.0
        }

        private fun resolveRootCauseV2(
            rawRootCause: String,
            dnsHijacked: Boolean,
            counterfactualTspu: Boolean,
            failKind: String?,
            rstLatencyRatio: Double?,
        ): Triple<String, String, Double> {
            if (dnsHijacked) {
                return Triple("dns_poisoned", "heuristic", 0.95)
            }
            if (counterfactualTspu) {
                val rc = if (failKind == "conn_reset") "tspu_sni_rst" else "tspu_sni_drop"
                return Triple(rc, "desync_counterfactual", 0.96)
            }
            if (failKind == "conn_reset" && rstLatencyRatio != null && rstLatencyRatio < 0.65) {
                return Triple("tspu_sni_rst", "signature_rst_ratio", 0.84)
            }
            val mapped = when (rawRootCause) {
                "none" -> "none"
                "path_dpi_tls" -> "tspu_sni_drop"
                "path_dpi_16k_throttle" -> "tspu_midstream_16k"
                "path_ip_blocked" -> "ip_blackhole"
                "service_geo_blocked" -> "origin_geo_block"
                "service_rate_limited" -> "origin_rate_limit"
                "network_offline" -> "local_offline"
                "dns_hijacked" -> "dns_poisoned"
                "tspu_sni_rst", "tspu_sni_drop", "tspu_midstream_16k", "tspu_quic_drop",
                "tspu_http_block", "ip_blackhole", "whitelist_foreign_drop", "dns_poisoned",
                "origin_geo_block", "origin_rate_limit", "local_offline", "inconclusive",
                -> rawRootCause
                else -> "inconclusive"
            }
            return Triple(mapped, "heuristic", 0.60)
        }

        private fun classifyProtocol(port: Int): String = when (port) {
            80 -> "http11"
            5222 -> "wa_noise"
            53, 853 -> "dns"
            else -> "tls13"
        }

        private fun classifyPort(port: Int): String = when (port) {
            443 -> "https_443"
            80 -> "http_80"
            5222 -> "noise_5222"
            53, 853 -> "dns"
            else -> "other"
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

        /** Builds a representative zero-PII Telemetry v2 batch sample for the Onboarding raw JSON inspector. */
        fun samplePreviewJson(
            appVersion: String,
            buildChannel: String = "release",
        ): String {
            val bucket = 1_766_400_300L
            val sampleEvent = TelemetryEventDto(
                tsMs = bucket * 1000L,
                tsBucketS = bucket,
                probeSeq = 1,
                episodeId = "ep_sample_01",
                runMode = "quick",
                isExploration = false,
                diagMode = "quick",
                serviceClass = "media",
                port = 443,
                networkType = "cellular",
                ipFamily = "v4",
                metered = true,
                strategy = "disorder1_tlsrec_sni",
                bestDesync = "disorder1_tlsrec_sni",
                winningMethod = "local_ir",
                status = "ok_with_desync",
                rootCause = "tspu_sni_rst",
                dnsMs = 14,
                dnsHijacked = false,
                tcpOk = true,
                tcpRttMs = 46,
                tlsOk = true,
                tlsRttMs = 112,
                ok = true,
                net = TelemetryNetContextDto(
                    transport = "cellular",
                    ipFamily = "v4",
                    metered = true,
                ),
                target = TelemetryTargetContextDto(
                    serviceClass = "media",
                    protocol = "tls13",
                    portClass = "https_443",
                    port = 443,
                ),
                action = TelemetryActionContextDto(
                    method = "local_ir",
                    strategyIr = StrategyIrMapper.toCanonicalIr("disorder1_tlsrec_sni"),
                    legacyName = "disorder1_tlsrec_sni",
                    attemptIdx = 1,
                    isDirectBaseline = false,
                ),
                outcome = TelemetryOutcomeDto(
                    ok = true,
                    status = "ok_with_desync",
                    dnsHijacked = false,
                ),
                metrics = TelemetryMetricsDto(
                    dnsMs = 14,
                    synRttMs = 46,
                    failOrTtfbMs = 112,
                    rstLatencyRatio = 0.217,
                ),
                diag = TelemetryDiagDto(
                    rootCause = "tspu_sni_rst",
                    labelSource = "desync_counterfactual",
                    labelConfidence = 0.96,
                ),
            )
            val payload = TelemetryBatchPayloadDto(
                schemaVersion = 2,
                irVersion = 1,
                buildChannel = buildChannel,
                appVersion = appVersion,
                sessionSalt = "e3b0c44298fc1c14",
                events = listOf(sampleEvent),
            )
            return BootfiPrettyJson.encodeToString(payload)
        }

        internal fun gzip(bytes: ByteArray): ByteArray {
            val bos = ByteArrayOutputStream()
            GZIPOutputStream(bos).use { it.write(bytes) }
            return bos.toByteArray()
        }
    }
}
