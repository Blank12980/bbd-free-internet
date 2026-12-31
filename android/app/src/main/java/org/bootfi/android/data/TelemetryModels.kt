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
            "sni_padding_split", "sni_micro_ladder" -> "v1:1121120308"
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
     * Automatically appends `/v2/telemetry` when path is empty or `/`.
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
            rawPath.isEmpty() || rawPath == "/" -> "/v2/telemetry"
            else -> rawPath
        }
        return "https://$host$portPart$path"
    }
}

object TelemetryPow {
    const val DEFAULT_BITS = 14
    private const val DOMAIN_PREFIX = "bootfi-pow-v1"

    fun computeHeader(
        rawBodyBytes: ByteArray,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
        bits: Int = DEFAULT_BITS,
    ): String {
        val targetBits = bits.coerceIn(1, 28)
        val bodyHex = sha256Hex(rawBodyBytes)
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        var nonce = 0L
        while (true) {
            val candidate = "$DOMAIN_PREFIX:$nowEpochSec:$nonce:$bodyHex"
            val hash = digest.digest(candidate.toByteArray(Charsets.UTF_8))
            if (leadingZeroBits(hash) >= targetBits) {
                return "v1:$targetBits:$nowEpochSec:$nonce"
            }
            nonce += 1L
        }
    }

    fun verifyHeader(
        header: String,
        rawBodyBytes: ByteArray,
        minBits: Int = DEFAULT_BITS,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
    ): Boolean {
        val parts = header.trim().split(':')
        if (parts.size != 4 || parts[0] != "v1") return false
        val declaredBits = parts[1].toIntOrNull() ?: return false
        val tsSec = parts[2].toLongOrNull() ?: return false
        val nonce = parts[3]
        val reqBits = minBits.coerceIn(1, 28)
        if (declaredBits !in reqBits..28 || nonce.isEmpty()) return false
        if (kotlin.math.abs(nowEpochSec - tsSec) > 15L * 60L) return false
        val bodyHex = sha256Hex(rawBodyBytes)
        val candidate = "$DOMAIN_PREFIX:$tsSec:$nonce:$bodyHex"
        val hash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(candidate.toByteArray(Charsets.UTF_8))
        return leadingZeroBits(hash) >= reqBits
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(hash.size * 2)
        for (b in hash) {
            sb.append(String.format(java.util.Locale.ROOT, "%02x", b.toInt() and 0xff))
        }
        return sb.toString()
    }

    private fun leadingZeroBits(bytes: ByteArray): Int {
        var count = 0
        for (raw in bytes) {
            val b = raw.toInt() and 0xff
            if (b == 0) {
                count += 8
            } else {
                for (shift in 7 downTo 0) {
                    if ((b and (1 shl shift)) == 0) {
                        count += 1
                    } else {
                        return count
                    }
                }
            }
        }
        return count
    }
}

fun interface TelemetryTransport {
    /** Sends gzip-compressed JSON body to [endpointUrl]; returns true on 2xx acceptance. */
    fun postGzip(endpointUrl: String, gzippedBody: ByteArray, appVersion: String): Boolean

    fun postGzipWithAuth(
        endpointUrl: String,
        gzippedBody: ByteArray,
        appVersion: String,
        bearerToken: String?,
    ): Boolean = postGzip(endpointUrl, gzippedBody, appVersion)
}

object HttpTelemetryTransport : TelemetryTransport {
    override fun postGzip(endpointUrl: String, gzippedBody: ByteArray, appVersion: String): Boolean =
        postGzipWithAuth(endpointUrl, gzippedBody, appVersion, bearerToken = null)

    override fun postGzipWithAuth(
        endpointUrl: String,
        gzippedBody: ByteArray,
        appVersion: String,
        bearerToken: String?,
    ): Boolean {
        val conn = (URL(endpointUrl).openConnection() as? HttpURLConnection) ?: return false
        return try {
            val powHeader = TelemetryPow.computeHeader(gzippedBody)
            conn.requestMethod = "POST"
            conn.connectTimeout = 8_000
            conn.readTimeout = 8_000
            conn.instanceFollowRedirects = false
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setRequestProperty("Content-Encoding", "gzip")
            conn.setRequestProperty("X-BootFI-PoW", powHeader)
            val cleanToken = bearerToken?.trim().orEmpty()
            if (cleanToken.isNotEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer $cleanToken")
            }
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
