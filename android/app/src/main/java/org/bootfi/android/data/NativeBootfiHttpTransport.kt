package org.bootfi.android.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.SecretBundleDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import java.io.IOException
import java.util.Base64

@Serializable
private data class NativeHttpRequestDto(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    @SerialName("body_b64") val bodyB64: String? = null,
    @SerialName("timeout_ms") val timeoutMs: Long = 15_000L,
    @SerialName("prefer_desync") val preferDesync: Boolean = false,
    @SerialName("preferred_strategy") val preferredStrategy: String? = null,
    @SerialName("allow_external_nodes") val allowExternalNodes: Boolean = true,
)

@Serializable
private data class NativeHttpResponseDto(
    val ok: Boolean = false,
    @SerialName("status_code") val statusCode: Int = 0,
    val headers: Map<String, String> = emptyMap(),
    @SerialName("body_b64") val bodyB64: String = "",
    val via: String? = null,
    val error: String? = null,
)

/**
 * Routes BootFI's own HTTPS control-plane calls (e.g. Cloudflare API v4) through the Rust core's
 * protected sockets, active external nodes, and `LocalCompat` DPI desync cascade so requests are
 * not crippled by Android VPN self-exclusion (`addDisallowedApplication(packageName)`).
 */
class NativeBootfiHttpTransport(
    private val profileProvider: () -> ProfileConfig?,
    private val secretsExporter: (Set<String>) -> SecretBundleDto?,
    private val protectSocket: (Int) -> Boolean = { BootfiVpnService.protectSocketIfRunning(it) },
    private val allowExternalNodes: Boolean = true,
    private val fallbackTransport: PersonalWorkerHttpTransport = UrlConnectionPersonalWorkerTransport,
    private val nativeInvoker: (String, String, String, NativeCallbacks) -> String = { req, prof, sec, cb ->
        NativeEngine.nativeHttpRequest(req, prof, sec, cb)
    },
) : PersonalWorkerHttpTransport {
    @Volatile
    var lastVia: String? = null
        private set

    @Volatile
    var preferredStrategy: String? = null
        private set

    private val callbacks = object : NativeCallbacks {
        override fun protectSocket(fd: Int): Boolean = this@NativeBootfiHttpTransport.protectSocket(fd)

        override fun getConnectionOwnerUid(
            protocol: Int,
            srcIp: String,
            srcPort: Int,
            dstIp: String,
            dstPort: Int,
        ): Int = -1

        override fun getPackageForUid(uid: Int): String = ""

        override fun onEngineEvent(eventJson: String) {}
    }

    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        timeoutMs: Int,
    ): PersonalWorkerHttpResponse {
        val profile = runCatching { profileProvider() }.getOrNull()
        val secretRefs = linkedSetOf<String>()
        if (allowExternalNodes && profile != null) {
            for (node in profile.nodes) {
                if (isExternalDialableNode(node)) {
                    secretRefs.addAll(ProfileSanitizer.collectSecretRefsForNode(node))
                }
            }
        }
        val secretsJson = if (secretRefs.isNotEmpty()) {
            val bundle = runCatching { secretsExporter(secretRefs) }.getOrNull()
            if (bundle != null && bundle.secrets.isNotEmpty()) {
                BootfiJson.encodeToString(bundle)
            } else {
                ""
            }
        } else {
            ""
        }
        val profileJson = if (profile != null) {
            BootfiJson.encodeToString(profile)
        } else {
            ""
        }
        val bodyB64 = body?.takeIf { it.isNotEmpty() }?.let { Base64.getEncoder().encodeToString(it) }
        val activePref = preferredStrategy
        val preferDesync = (body != null && body.size >= DESYNC_BODY_THRESHOLD_BYTES) || activePref != null
        val reqDto = NativeHttpRequestDto(
            method = method,
            url = url,
            headers = headers,
            bodyB64 = bodyB64,
            timeoutMs = timeoutMs.toLong().coerceIn(1_000L, 60_000L),
            preferDesync = preferDesync,
            preferredStrategy = activePref,
            allowExternalNodes = allowExternalNodes,
        )
        val reqJson = BootfiJson.encodeToString(reqDto)

        val rawJson = try {
            nativeInvoker(reqJson, profileJson, secretsJson, callbacks)
        } catch (_: LinkageError) {
            // Native library is absent in pure JVM / Robolectric unit tests.
            lastVia = "jvm-fallback"
            return fallbackTransport.execute(method, url, headers, body, timeoutMs)
        }

        val resp = runCatching { BootfiJson.decodeFromString<NativeHttpResponseDto>(rawJson) }
            .getOrElse { err -> throw IOException("Invalid native HTTP response: ${err.message}", err) }
        if (!resp.ok) {
            throw IOException(resp.error?.takeIf { it.isNotBlank() } ?: "native_http_failed")
        }
        val via = resp.via
        lastVia = via
        if (via != null && via.startsWith("desync:")) {
            val strat = via.removePrefix("desync:").trim()
            if (strat.isNotEmpty()) {
                preferredStrategy = strat
            }
        }
        val decodedBody = if (resp.bodyB64.isEmpty()) {
            ByteArray(0)
        } else {
            runCatching { Base64.getDecoder().decode(resp.bodyB64) }
                .getOrElse { err -> throw IOException("Invalid base64 body from native HTTP: ${err.message}", err) }
        }
        return PersonalWorkerHttpResponse(
            statusCode = resp.statusCode,
            bodyBytes = decodedBody,
            headers = resp.headers,
        )
    }

    private fun isExternalDialableNode(node: NodeConfig): Boolean =
        node.enabled && when (node.kind) {
            is NodeKind.Direct,
            is NodeKind.LocalCompat,
            is NodeKind.Warp,
            is NodeKind.TurnRelay,
            is NodeKind.WireGuard,
            is NodeKind.Plugin,
            is NodeKind.WasmTransport,
            -> false
            else -> true
        }

    companion object {
        private const val DESYNC_BODY_THRESHOLD_BYTES = 8 * 1024
    }
}
