package org.bootfi.android.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

@Serializable
data class TelemetryManifestDto(
    val schema: String = MANIFEST_SCHEMA_V1,
    @SerialName("updated_at") val updatedAt: String = "",
    @SerialName("default_ingest_worker") val defaultIngestWorker: String = "",
    @SerialName("backup_workers") val backupWorkers: List<String> = emptyList(),
    @SerialName("min_app_version") val minAppVersion: String = "1.4.2",
    val signature: String = "tbd",
) {
    companion object {
        const val MANIFEST_SCHEMA_V1 = "bootfi.telemetry-config/v1"
    }
}

enum class TelemetryManifestStatus {
    UNCONFIGURED_TBD,
    LOADING,
    LOADED,
    CACHE_FALLBACK,
    FAILED,
}

data class TelemetryManifestState(
    val status: TelemetryManifestStatus = TelemetryManifestStatus.UNCONFIGURED_TBD,
    val manifestUrl: String = "",
    val resolvedWorkerUrl: String = "",
    val updatedAt: String = "",
    val backupWorkers: List<String> = emptyList(),
    val schemaPreviewJson: String = DEFAULT_SCHEMA_PREVIEW_JSON,
    val error: String? = null,
) {
    companion object {
        val DEFAULT_SCHEMA_PREVIEW_JSON: String = """
{
  "schema": "bootfi.telemetry-config/v1",
  "status": "tbd_manifest_source",
  "updated_at": "",
  "default_ingest_worker": "",
  "backup_workers": [],
  "min_app_version": "1.4.2",
  "signature": "ed25519:tbd"
}
        """.trimIndent()
    }
}

fun interface TelemetryManifestFetcher {
    /** Fetches UTF-8 JSON body from a validated HTTPS manifest URL; returns null on failure. */
    fun fetchJson(url: String): String?
}

object HttpTelemetryManifestFetcher : TelemetryManifestFetcher {
    private const val MAX_MANIFEST_BYTES = 32 * 1024

    override fun fetchJson(url: String): String? {
        val conn = (URL(url).openConnection() as? HttpURLConnection) ?: return null
        return try {
            conn.requestMethod = "GET"
            conn.connectTimeout = 5_000
            conn.readTimeout = 5_000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("Accept", "application/json")
            if (conn.responseCode !in 200..299) return null
            conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_MANIFEST_BYTES) return null
                    out.write(buf, 0, read)
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Throwable) {
            null
        } finally {
            conn.disconnect()
        }
    }
}

object TelemetryManifestUrlValidator {
    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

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
        return trimmed
    }
}

@Serializable
internal data class CachedTelemetryManifestRecord(
    val manifestUrl: String = "",
    val manifest: TelemetryManifestDto = TelemetryManifestDto(),
    val fetchedAtMs: Long = 0L,
    val signatureVerified: Boolean = false,
)

/**
 * Resolves the default anonymous telemetry ingest CF Worker URL from an external public
 * manifest JSON file (`bootfi.telemetry-config/v1`) so the worker URL is never hardcoded.
 * Manifests MUST pass detached Ed25519 signature verification against pinned public keys.
 */
class TelemetryManifestResolver(
    private val storage: ProfileStorage,
    private val defaultManifestUrl: String = "",
    private val fetcher: TelemetryManifestFetcher = HttpTelemetryManifestFetcher,
    private val trustedPubkeysHex: List<String> = emptyList(),
    private val signatureVerifier: (payloadUtf8: String, signatureHex: String, pubkeyHex: String) -> Boolean = { payload, sig, pk ->
        runCatching {
            org.bootfi.android.nativebridge.NativeEngine.nativeVerifySignedBootstrap(payload, sig, pk)
        }.getOrDefault(false)
    },
) {
    private val lock = Any()

    fun resolveManifestUrl(overrideUrl: String): String =
        overrideUrl.trim().ifEmpty { defaultManifestUrl.trim() }

    fun cachedWorkerUrl(): String? = synchronized(lock) {
        val rec = loadCache() ?: return null
        if (!rec.signatureVerified) return null
        TelemetryEndpointValidator.normalize(rec.manifest.defaultIngestWorker)
    }

    fun currentState(overrideManifestUrl: String = ""): TelemetryManifestState = synchronized(lock) {
        val url = resolveManifestUrl(overrideManifestUrl)
        val cached = loadCache()
        if (cached != null && cached.signatureVerified && TelemetryEndpointValidator.normalize(cached.manifest.defaultIngestWorker) != null) {
            return TelemetryManifestState(
                status = if (url.isEmpty()) TelemetryManifestStatus.CACHE_FALLBACK else TelemetryManifestStatus.LOADED,
                manifestUrl = url.ifEmpty { cached.manifestUrl },
                resolvedWorkerUrl = TelemetryEndpointValidator.normalize(cached.manifest.defaultIngestWorker).orEmpty(),
                updatedAt = cached.manifest.updatedAt,
                backupWorkers = cached.manifest.backupWorkers.mapNotNull(TelemetryEndpointValidator::normalize),
                schemaPreviewJson = prettyPreview(cached.manifest),
            )
        }
        TelemetryManifestState(
            status = TelemetryManifestStatus.UNCONFIGURED_TBD,
            manifestUrl = url,
            resolvedWorkerUrl = "",
            schemaPreviewJson = TelemetryManifestState.DEFAULT_SCHEMA_PREVIEW_JSON,
        )
    }

    fun refresh(
        overrideManifestUrl: String = "",
        nowMs: Long = System.currentTimeMillis(),
    ): TelemetryManifestState {
        val rawUrl = resolveManifestUrl(overrideManifestUrl)
        if (rawUrl.isEmpty()) {
            return currentState(overrideManifestUrl).copy(
                status = TelemetryManifestStatus.UNCONFIGURED_TBD,
                error = null,
            )
        }
        val validUrl = TelemetryManifestUrlValidator.normalize(rawUrl)
            ?: return currentState(overrideManifestUrl).copy(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = rawUrl,
                error = "invalid_manifest_url",
            )
        val body = fetcher.fetchJson(validUrl)
        if (body.isNullOrBlank()) {
            val fallback = synchronized(lock) { loadCache() }
            if (fallback != null && fallback.signatureVerified && TelemetryEndpointValidator.normalize(fallback.manifest.defaultIngestWorker) != null) {
                return TelemetryManifestState(
                    status = TelemetryManifestStatus.CACHE_FALLBACK,
                    manifestUrl = validUrl,
                    resolvedWorkerUrl = TelemetryEndpointValidator.normalize(fallback.manifest.defaultIngestWorker).orEmpty(),
                    updatedAt = fallback.manifest.updatedAt,
                    backupWorkers = fallback.manifest.backupWorkers.mapNotNull(TelemetryEndpointValidator::normalize),
                    schemaPreviewJson = prettyPreview(fallback.manifest),
                    error = "network_unavailable",
                )
            }
            return TelemetryManifestState(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = validUrl,
                error = "fetch_failed",
            )
        }
        val parsed = runCatching { BootfiJson.decodeFromString<TelemetryManifestDto>(body) }.getOrNull()
            ?: return TelemetryManifestState(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = validUrl,
                error = "invalid_manifest_json",
            )
        if (parsed.schema != TelemetryManifestDto.MANIFEST_SCHEMA_V1) {
            return TelemetryManifestState(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = validUrl,
                error = "unsupported_manifest_schema",
            )
        }
        val normalizedWorker = TelemetryEndpointValidator.normalize(parsed.defaultIngestWorker)
            ?: return TelemetryManifestState(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = validUrl,
                error = "invalid_worker_url",
            )
        val cleanBackups = parsed.backupWorkers.mapNotNull(TelemetryEndpointValidator::normalize)
        val cleanDto = parsed.copy(
            defaultIngestWorker = normalizedWorker,
            backupWorkers = cleanBackups,
        )
        if (!verifyManifestSignature(cleanDto)) {
            return TelemetryManifestState(
                status = TelemetryManifestStatus.FAILED,
                manifestUrl = validUrl,
                error = "invalid_manifest_signature",
            )
        }
        synchronized(lock) {
            saveCache(
                CachedTelemetryManifestRecord(
                    manifestUrl = validUrl,
                    manifest = cleanDto,
                    fetchedAtMs = nowMs,
                    signatureVerified = true,
                ),
            )
        }
        return TelemetryManifestState(
            status = TelemetryManifestStatus.LOADED,
            manifestUrl = validUrl,
            resolvedWorkerUrl = normalizedWorker,
            updatedAt = cleanDto.updatedAt,
            backupWorkers = cleanBackups,
            schemaPreviewJson = prettyPreview(cleanDto),
        )
    }

    fun clearCache() = synchronized(lock) {
        storage.putString(KEY_TELEMETRY_MANIFEST_CACHE_V1, "")
    }

    private fun loadCache(): CachedTelemetryManifestRecord? {
        val raw = storage.getString(KEY_TELEMETRY_MANIFEST_CACHE_V1).orEmpty()
        if (raw.isBlank()) return null
        return runCatching { BootfiJson.decodeFromString<CachedTelemetryManifestRecord>(raw) }.getOrNull()
    }

    private fun saveCache(record: CachedTelemetryManifestRecord) {
        storage.putString(KEY_TELEMETRY_MANIFEST_CACHE_V1, BootfiJson.encodeToString(record))
    }

    private fun verifyManifestSignature(dto: TelemetryManifestDto): Boolean {
        val sigHex = dto.signature.trim().removePrefix("ed25519:").trim()
        if (sigHex.length != 128 || !sigHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return false
        }
        val keys = trustedPubkeysHex.map { it.trim() }.filter { it.length == 64 }
        if (keys.isEmpty()) return false
        val canonicalPayload = buildCanonicalManifestPayload(dto)
        return keys.any { pk -> runCatching { signatureVerifier(canonicalPayload, sigHex, pk) }.getOrDefault(false) }
    }

    private fun prettyPreview(dto: TelemetryManifestDto): String = BootfiPrettyJson.encodeToString(dto)

    companion object {
        const val KEY_TELEMETRY_MANIFEST_CACHE_V1 = "telemetry_manifest_cache_v1"

        fun buildCanonicalManifestPayload(dto: TelemetryManifestDto): String = listOf(
            dto.schema,
            dto.updatedAt,
            dto.defaultIngestWorker,
            dto.backupWorkers.joinToString(","),
            dto.minAppVersion,
        ).joinToString("\n")
    }
}
