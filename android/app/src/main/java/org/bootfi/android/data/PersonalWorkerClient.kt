package org.bootfi.android.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import org.bootfi.android.model.AsnPriorsResponseDto
import org.bootfi.android.model.EncryptedProfileEnvelopeDto
import org.bootfi.android.model.PersonalWorkerCapabilitiesDto
import org.bootfi.android.model.PersonalWorkerDiagResultDto
import org.bootfi.android.model.PersonalWorkerEdgeDto
import org.bootfi.android.model.TurnCredentialsDto
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

@Serializable
private data class DiagMetaResponseDto(
    val ok: Boolean = false,
    val cf: PersonalWorkerEdgeDto = PersonalWorkerEdgeDto(),
)

data class PersonalWorkerHttpResponse(
    val statusCode: Int,
    val bodyBytes: ByteArray,
    val headers: Map<String, String> = emptyMap(),
) {
    fun bodyUtf8(): String = String(bodyBytes, Charsets.UTF_8)
}

fun interface PersonalWorkerHttpTransport {
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        timeoutMs: Int,
    ): PersonalWorkerHttpResponse
}

object UrlConnectionPersonalWorkerTransport : PersonalWorkerHttpTransport {
    private const val MAX_RESPONSE_BYTES = 512 * 1024

    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        timeoutMs: Int,
    ): PersonalWorkerHttpResponse {
        val conn = (URL(url).openConnection() as? HttpURLConnection)
            ?: error("Unsupported URL protocol")
        return try {
            conn.requestMethod = method
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = false
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
            if (headers.keys.none { it.equals("connection", ignoreCase = true) }) {
                conn.setRequestProperty("Connection", "close")
            }
            if (body != null) {
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val out = ByteArrayOutputStream()
            if (stream != null) {
                stream.use { input ->
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        total += read
                        if (total > MAX_RESPONSE_BYTES) break
                        out.write(buf, 0, read)
                    }
                }
            }
            val respHeaders = linkedMapOf<String, String>()
            conn.headerFields?.forEach { (k, values) ->
                if (k != null && !values.isNullOrEmpty()) {
                    respHeaders[k.lowercase()] = values.first()
                }
            }
            PersonalWorkerHttpResponse(code, out.toByteArray(), respHeaders)
        } finally {
            conn.disconnect()
        }
    }
}

class PersonalWorkerClient(
    private val transport: PersonalWorkerHttpTransport = UrlConnectionPersonalWorkerTransport,
    private val appVersion: String = "bootfi",
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val diagTransport: PersonalWorkerHttpTransport = transport,
) {
    private fun baseHeaders(token: String?): MutableMap<String, String> {
        val map = linkedMapOf(
            "User-Agent" to "BootFI/$appVersion",
            "Accept" to "application/json",
        )
        val cleanToken = token?.trim().orEmpty()
        if (cleanToken.isNotEmpty()) {
            map["Authorization"] = "Bearer $cleanToken"
        }
        return map
    }

    fun probeCapabilities(
        baseUrl: String,
        token: String?,
        timeoutMs: Int = 8_000,
    ): Result<PersonalWorkerCapabilitiesDto> = runCatching {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: error("Invalid worker base URL")
        val started = clockMs()
        val resp = transport.execute(
            method = "GET",
            url = "$normalized/capabilities",
            headers = baseHeaders(token),
            body = null,
            timeoutMs = timeoutMs,
        )
        val rtt = (clockMs() - started).toInt().coerceAtLeast(0)
        if (resp.statusCode == 401 || resp.statusCode == 403) {
            error("HTTP ${resp.statusCode}: unauthorized")
        }
        if (resp.statusCode !in 200..299) {
            error("HTTP ${resp.statusCode} from /capabilities")
        }
        val dto = BootfiJson.decodeFromString<PersonalWorkerCapabilitiesDto>(resp.bodyUtf8())
        dto.copy(checkedAtMs = clockMs(), rttMs = rtt)
    }

    fun runDiagBeacon(
        baseUrl: String,
        token: String?,
        timeoutMs: Int = 10_000,
    ): PersonalWorkerDiagResultDto {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: return PersonalWorkerDiagResultDto(ok = false, error = "invalid_url")
        val metaRes = runCatching {
            diagTransport.execute("GET", "$normalized/diag/meta", baseHeaders(token), null, timeoutMs)
        }.getOrElse {
            return PersonalWorkerDiagResultDto(ok = false, error = it.message ?: "diag_meta_failed")
        }
        var colo: String? = null
        var asn: Int? = null
        var country: String? = null
        if (metaRes.statusCode in 200..299) {
            runCatching {
                val parsed = BootfiJson.decodeFromString<DiagMetaResponseDto>(metaRes.bodyUtf8())
                colo = parsed.cf.colo
                asn = parsed.cf.asn
                country = parsed.cf.country
            }
        }
        val started = clockMs()
        val bodyRes = runCatching {
            val hdrs = baseHeaders(token).apply { put("Accept", "application/octet-stream") }
            diagTransport.execute("GET", "$normalized/diag/20kb", hdrs, null, timeoutMs)
        }.getOrElse {
            return PersonalWorkerDiagResultDto(
                ok = false,
                edgeColo = colo,
                edgeAsn = asn,
                edgeCountry = country,
                throttle16kDetected = false,
                rttMs = (clockMs() - started).toInt().coerceAtLeast(0),
                error = it.message ?: "diag_20kb_failed",
            )
        }
        val rtt = (clockMs() - started).toInt().coerceAtLeast(0)
        val bytesRead = bodyRes.bodyBytes.size
        val throttled = bytesRead in 10_000..19_999
        return PersonalWorkerDiagResultDto(
            ok = bodyRes.statusCode in 200..299 && bytesRead >= 20_480,
            edgeColo = colo,
            edgeAsn = asn,
            edgeCountry = country,
            bytesRead = bytesRead,
            expectedBytes = 20_480,
            throttle16kDetected = throttled,
            rttMs = rtt,
            error = when {
                bodyRes.statusCode !in 200..299 -> "http_${bodyRes.statusCode}"
                throttled -> "dpi_throttle_16k"
                bytesRead < 20_480 -> "truncated_body"
                else -> null
            },
        )
    }

    fun fetchAsnPriors(
        baseUrl: String,
        token: String?,
        asn: Int? = null,
        transportType: String? = null,
        timeoutMs: Int = 8_000,
    ): Result<AsnPriorsResponseDto> = runCatching {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: error("Invalid worker base URL")
        val qs = buildList {
            if (asn != null && asn > 0) add("asn=$asn")
            if (!transportType.isNullOrBlank()) {
                add("transport=${URLEncoder.encode(transportType.trim().lowercase(), "UTF-8")}")
            }
        }.joinToString("&")
        val url = if (qs.isEmpty()) "$normalized/v2/priors" else "$normalized/v2/priors?$qs"
        val resp = transport.execute("GET", url, baseHeaders(token), null, timeoutMs)
        if (resp.statusCode !in 200..299) {
            error("HTTP ${resp.statusCode} from /v2/priors")
        }
        BootfiJson.decodeFromString<AsnPriorsResponseDto>(resp.bodyUtf8())
    }

    fun fetchTurnCredentials(
        baseUrl: String,
        token: String?,
        timeoutMs: Int = 10_000,
    ): Result<TurnCredentialsDto> = runCatching {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: error("Invalid worker base URL")
        val resp = transport.execute("POST", "$normalized/turn/credentials", baseHeaders(token), ByteArray(0), timeoutMs)
        if (resp.statusCode !in 200..299) {
            error("HTTP ${resp.statusCode} from /turn/credentials")
        }
        BootfiJson.decodeFromString<TurnCredentialsDto>(resp.bodyUtf8()).copy(fetchedAtMs = clockMs())
    }

    fun pushEncryptedProfile(
        baseUrl: String,
        token: String?,
        envelope: EncryptedProfileEnvelopeDto,
        timeoutMs: Int = 12_000,
    ): Result<Unit> = runCatching {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: error("Invalid worker base URL")
        val bytes = BootfiJson.encodeToString(envelope).toByteArray(Charsets.UTF_8)
        require(bytes.size <= 262_144) { "Encrypted profile exceeds 256 KiB limit" }
        val hdrs = baseHeaders(token).apply { put("Content-Type", "application/json; charset=utf-8") }
        val resp = transport.execute("PUT", "$normalized/sync/profile", hdrs, bytes, timeoutMs)
        if (resp.statusCode !in 200..299) {
            error("HTTP ${resp.statusCode} from PUT /sync/profile")
        }
    }

    fun pullEncryptedProfile(
        baseUrl: String,
        token: String?,
        timeoutMs: Int = 12_000,
    ): Result<EncryptedProfileEnvelopeDto> = runCatching {
        val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(baseUrl)
            ?: error("Invalid worker base URL")
        val resp = transport.execute("GET", "$normalized/sync/profile", baseHeaders(token), null, timeoutMs)
        if (resp.statusCode == 404) {
            error("No encrypted profile found on worker")
        }
        if (resp.statusCode !in 200..299) {
            error("HTTP ${resp.statusCode} from GET /sync/profile")
        }
        BootfiJson.decodeFromString<EncryptedProfileEnvelopeDto>(resp.bodyUtf8())
    }
}
