package org.bootfi.android.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.PrivacyConsentState
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPOutputStream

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
    private val personalWorkerAuthProvider: (() -> Pair<String, String>?)? = null,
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
        val previewObj = buildJsonObject {
            put("schema", "bootfi.dpi-lab.telemetry/v1")
            put("schema_version", 2)
            put("ir_version", 1)
            put("build_channel", buildChannel)
            put("app_version", appVersion)
            put("target_worker", target)
            put("endpoint_source", source)
            putJsonObject("pii") {
                put("domains", false)
                put("ip_addresses", false)
                put("secrets", false)
                put("device_id", false)
            }
            put("events_count", state.events.size)
            put("events", BootfiJson.encodeToJsonElement(state.events.take(MAX_EVENTS_PER_BATCH)))
        }
        val preview = BootfiPrettyJson.encodeToString(JsonObject.serializer(), previewObj)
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

            val authPair = runCatching { personalWorkerAuthProvider?.invoke() }.getOrNull()
            val bearerToken = if (authPair != null && authPair.first == endpoint) authPair.second else null
            val accepted = transport.postGzipWithAuth(endpoint, payloadBytes, appVersion, bearerToken)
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


        fun quantizeTsBucketS(nowMs: Long): Long = quantizeTsBucketSImpl(nowMs)

        fun extractEvents(
            report: AvailabilityDiagReportDto,
            networkType: String,
            metered: Boolean,
            nowMs: Long,
            episodeId: String = "",
        ): List<TelemetryEventDto> = extractEventsImpl(report, networkType, metered, nowMs, episodeId)

        fun sanitizeErrorCode(raw: String?): String? = sanitizeErrorCodeImpl(raw)

        fun samplePreviewJson(
            appVersion: String,
            buildChannel: String = "release",
        ): String = samplePreviewJsonImpl(appVersion, buildChannel)

        internal fun gzip(bytes: ByteArray): ByteArray = gzipImpl(bytes)
    }
}
