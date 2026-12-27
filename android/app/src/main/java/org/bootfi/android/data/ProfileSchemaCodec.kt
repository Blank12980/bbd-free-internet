package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileContainerV2
import org.bootfi.android.model.SUPPORTED_PROFILE_SCHEMA_VERSION
import java.security.MessageDigest
import java.util.UUID

val BootfiStrictJson: Json = Json {
    ignoreUnknownKeys = false
    encodeDefaults = true
    prettyPrint = false
}

sealed class ProfileDecodeResult {
    data class Ok(val profile: ProfileConfig) : ProfileDecodeResult()
    data class UnsupportedVersion(val foundVersion: Int, val maxSupported: Int) : ProfileDecodeResult()
    data class TooLarge(val maxBytes: Int) : ProfileDecodeResult()
    data class Invalid(val code: String, val message: String) : ProfileDecodeResult()
}

data class IsolatedImportOutcome(
    val profile: ProfileConfig,
    val nodesRequiringKeys: List<String>,
)

/**
 * Strict portable profile decoder, container integrity checksum calculator, and import secret-ref isolator.
 */
object ProfileSchemaCodec {
    fun decodePortableProfile(
        rawJson: String,
        ownPackage: String,
        maxBytes: Int = BoundedDocumentIo.MAX_PROFILE_JSON_BYTES,
    ): ProfileDecodeResult {
        val obj = BoundedDocumentIo.validateJsonObjectBounded(rawJson, maxBytes).getOrElse { err ->
            return when (err.message) {
                "document_too_large" -> ProfileDecodeResult.TooLarge(maxBytes)
                "json_too_deep" -> ProfileDecodeResult.Invalid("json_too_deep", "Profile JSON exceeds max nesting depth")
                else -> ProfileDecodeResult.Invalid("invalid_json", err.message ?: "Invalid profile JSON")
            }
        }
        val schemaEl = obj["schema_version"]
        if (schemaEl != null) {
            val ver = runCatching { schemaEl.jsonPrimitive.intOrNull }.getOrNull()
                ?: return ProfileDecodeResult.Invalid("invalid_schema_version", "Invalid schema_version field")
            if (ver < 1 || ver > SUPPORTED_PROFILE_SCHEMA_VERSION) {
                return ProfileDecodeResult.UnsupportedVersion(ver, SUPPORTED_PROFILE_SCHEMA_VERSION)
            }
        }
        val decoded = runCatching { BootfiStrictJson.decodeFromString<ProfileConfig>(rawJson) }
            .getOrElse { err ->
                return ProfileDecodeResult.Invalid(
                    code = "unsupported_or_invalid_fields",
                    message = err.message ?: "Profile contains unsupported or malformed fields",
                )
            }
        if (decoded.schemaVersion < 1 || decoded.schemaVersion > SUPPORTED_PROFILE_SCHEMA_VERSION) {
            return ProfileDecodeResult.UnsupportedVersion(
                decoded.schemaVersion,
                SUPPORTED_PROFILE_SCHEMA_VERSION,
            )
        }
        if (decoded.nodes.size > BoundedDocumentIo.MAX_NODES) {
            return ProfileDecodeResult.Invalid("too_many_nodes", "Profile exceeds max node count (${BoundedDocumentIo.MAX_NODES})")
        }
        if (decoded.appRules.size > BoundedDocumentIo.MAX_APP_RULES) {
            return ProfileDecodeResult.Invalid("too_many_app_rules", "Profile exceeds max app rule count (${BoundedDocumentIo.MAX_APP_RULES})")
        }
        val clean = ProfileSanitizer.stripOwnPackage(decoded, ownPackage)
        return ProfileDecodeResult.Ok(clean)
    }

    /**
     * Replaces imported secret reference strings with fresh unbound refs so an imported profile
     * can never bind to or read an unrelated pre-existing secret in local `SecretStore`.
     */
    fun isolateImportedSecretRefs(profile: ProfileConfig): IsolatedImportOutcome {
        val nodesNeedingKeys = mutableListOf<String>()
        val nextNodes = profile.nodes.map { node ->
            when (val k = node.kind) {
                is NodeKind.WireGuard -> {
                    nodesNeedingKeys += node.id
                    val freshPriv = newUnboundRef(node.id, "priv")
                    val freshPsk = k.presharedKeyRef?.let { newUnboundRef(node.id, "psk") }
                    node.copy(
                        kind = k.copy(
                            privateKeyRef = freshPriv,
                            presharedKeyRef = freshPsk,
                        ),
                    )
                }
                is NodeKind.Socks5 -> if (!k.passwordRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                } else {
                    node
                }
                is NodeKind.HttpProxy -> if (!k.passwordRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                } else {
                    node
                }
                is NodeKind.HttpsProxy -> if (!k.passwordRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                } else {
                    node
                }
                is NodeKind.WssRelay -> if (!k.authTokenRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(authTokenRef = newUnboundRef(node.id, "tok")))
                } else {
                    node
                }
                is NodeKind.Vless -> {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(uuidRef = newUnboundRef(node.id, "uuid")))
                }
                is NodeKind.Hysteria2 -> {
                    nodesNeedingKeys += node.id
                    node.copy(
                        kind = k.copy(
                            passwordRef = newUnboundRef(node.id, "pw"),
                            salamanderPasswordRef = k.salamanderPasswordRef?.let { newUnboundRef(node.id, "sal") },
                        ),
                    )
                }
                is NodeKind.Warp -> if (!k.privateKeyRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(privateKeyRef = newUnboundRef(node.id, "priv")))
                } else {
                    node
                }
                is NodeKind.TrustTunnel -> if (!k.passwordRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                } else {
                    node
                }
                is NodeKind.AnyTls -> {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                }
                is NodeKind.TurnRelay -> {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(passwordRef = newUnboundRef(node.id, "pw")))
                }
                is NodeKind.WebRtcSfu -> if (!k.authTokenRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(authTokenRef = newUnboundRef(node.id, "tok")))
                } else {
                    node
                }
                is NodeKind.XhttpRelay -> if (!k.authTokenRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(authTokenRef = newUnboundRef(node.id, "tok")))
                } else {
                    node
                }
                is NodeKind.XdriveRelay -> {
                    var next = k
                    var changed = false
                    if (!k.authTokenRef.isNullOrBlank()) {
                        next = next.copy(authTokenRef = newUnboundRef(node.id, "tok"))
                        changed = true
                    }
                    if (!k.s3SecretKeyRef.isNullOrBlank()) {
                        next = next.copy(s3SecretKeyRef = newUnboundRef(node.id, "s3"))
                        changed = true
                    }
                    if (changed) {
                        nodesNeedingKeys += node.id
                        node.copy(kind = next)
                    } else {
                        node
                    }
                }
                is NodeKind.WasmTransport -> if (!k.authTokenRef.isNullOrBlank()) {
                    nodesNeedingKeys += node.id
                    node.copy(kind = k.copy(authTokenRef = newUnboundRef(node.id, "tok")))
                } else {
                    node
                }
                is NodeKind.Plugin -> {
                    val remapped = if (k.secretRefs.isNotEmpty()) {
                        nodesNeedingKeys += node.id
                        k.secretRefs.mapValues { (slot, _) ->
                            newUnboundRef(node.id, slot.take(8))
                        }
                    } else {
                        k.secretRefs
                    }
                    // Always reset isEncryptedTunnel on import until plugin signature is verified locally (BUG-007).
                    node.copy(kind = k.copy(secretRefs = remapped, isEncryptedTunnel = false))
                }
                is NodeKind.ProxyPool -> {
                    var next = k
                    var changed = false
                    if (!k.authTokenRef.isNullOrBlank()) {
                        next = next.copy(authTokenRef = newUnboundRef(node.id, "tok"))
                        changed = true
                    }
                    if (!k.vlessUuidRef.isNullOrBlank()) {
                        next = next.copy(vlessUuidRef = newUnboundRef(node.id, "uuid"))
                        changed = true
                    }
                    if (changed) {
                        nodesNeedingKeys += node.id
                        node.copy(kind = next)
                    } else {
                        node
                    }
                }
                is NodeKind.DnsTunnel -> node
                NodeKind.Direct, is NodeKind.LocalCompat -> node
            }
        }
        val nextPlugins = profile.plugins.map { att ->
            if (att.secretRefs.isEmpty()) {
                att
            } else {
                nodesNeedingKeys += "plugin:${att.pluginId}"
                val remapped = att.secretRefs.mapValues { (slot, _) ->
                    newUnboundRef(att.pluginId, slot.take(8))
                }
                att.copy(secretRefs = remapped)
            }
        }
        return IsolatedImportOutcome(
            profile = profile.copy(nodes = nextNodes, plugins = nextPlugins),
            nodesRequiringKeys = nodesNeedingKeys.distinct(),
        )
    }

    fun isUnboundImportRef(ref: String?): Boolean =
        ref != null && ref.startsWith("unbound_import_")

    private fun newUnboundRef(nodeId: String, slot: String): String {
        val suffix = UUID.randomUUID().toString().replace("-", "").take(12)
        val safeNode = nodeId.filter { it.isLetterOrDigit() || it == '_' }.take(16).ifEmpty { "node" }
        return "unbound_import_${safeNode}_${slot}_$suffix"
    }

    fun computeContainerChecksum(container: ProfileContainerV2): String {
        val canonical = BootfiJson.encodeToString(container.copy(checksumSha256 = ""))
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun verifyContainerChecksum(container: ProfileContainerV2): Boolean {
        if (container.checksumSha256.isBlank()) return false
        return computeContainerChecksum(container) == container.checksumSha256
    }
}
