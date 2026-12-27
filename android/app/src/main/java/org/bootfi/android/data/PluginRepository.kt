package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import org.bootfi.android.model.InstalledPluginRecord
import org.bootfi.android.model.PluginBundleDto
import org.bootfi.android.model.PluginInspectionResultDto
import org.bootfi.android.model.PluginRuntimeSpecDto
import org.bootfi.android.model.PluginTrustPolicyDto
import org.bootfi.android.model.PluginTrustStatusDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.nativebridge.NativeEngine
import java.io.File
import java.security.MessageDigest
import java.util.Base64

/**
 * Result of importing a `.bfplug` plugin bundle into local app storage.
 */
sealed class PluginImportResult {
    data class Ok(val record: InstalledPluginRecord) : PluginImportResult()
    data class Rejected(val code: String, val message: String) : PluginImportResult()
}

/**
 * Manages installed `.bfplug` Rust/WASM plugin bundles, pinned Ed25519 signer keys,
 * pinned unsigned dev SHA-256 digests, and runtime spec generation gated by user consent.
 */
class PluginRepository(
    private val pluginsDir: File,
    private val storage: ProfileStorage,
    private val inspector: (bundleJson: String, trustPolicyJson: String) -> String = { b, t ->
        try {
            NativeEngine.nativeInspectPluginBundle(b, t)
        } catch (err: UnsatisfiedLinkError) {
            fallbackInspectOnJvm(b, t)
        }
    },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private val lock = Any()

    fun listInstalled(): List<InstalledPluginRecord> = synchronized(lock) {
        val raw = storage.getString(KEY_INSTALLED_PLUGINS) ?: return emptyList()
        runCatching { BootfiJson.decodeFromString<List<InstalledPluginRecord>>(raw) }
            .getOrDefault(emptyList())
    }

    fun listTrustedSigners(): List<String> = synchronized(lock) {
        val raw = storage.getString(KEY_TRUSTED_SIGNERS) ?: return emptyList()
        runCatching { BootfiJson.decodeFromString<List<String>>(raw) }
            .getOrDefault(emptyList())
    }

    fun listPinnedDevHashes(): List<String> = synchronized(lock) {
        val raw = storage.getString(KEY_PINNED_DEV_HASHES) ?: return emptyList()
        runCatching { BootfiJson.decodeFromString<List<String>>(raw) }
            .getOrDefault(emptyList())
    }

    fun clearPinnedDevHashes() = synchronized(lock) {
        storage.putString(KEY_PINNED_DEV_HASHES, "[]")
    }

    fun addTrustedSigner(pubkeyHex: String): Boolean = synchronized(lock) {
        val normalized = pubkeyHex.trim().lowercase()
        if (!isHexLen(normalized, 64)) return false
        val next = (listTrustedSigners() + normalized).distinct()
        storage.putString(KEY_TRUSTED_SIGNERS, BootfiJson.encodeToString(next))
        true
    }

    fun removeTrustedSigner(pubkeyHex: String) = synchronized(lock) {
        val normalized = pubkeyHex.trim().lowercase()
        val next = listTrustedSigners().filterNot { it.equals(normalized, ignoreCase = true) }
        storage.putString(KEY_TRUSTED_SIGNERS, BootfiJson.encodeToString(next))
    }

    fun buildTrustPolicy(consents: PrivacyConsentState): PluginTrustPolicyDto =
        PluginTrustPolicyDto(
            allowUnsignedDev = consents.allowUnsignedLocalPlugins,
            trustedSignerPubkeysHex = listTrustedSigners(),
            pinnedDevSha256Hex = listPinnedDevHashes(),
        )

    fun importBundle(rawJson: String, consents: PrivacyConsentState): PluginImportResult = synchronized(lock) {
        val bytes = rawJson.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > MAX_BUNDLE_BYTES) {
            return PluginImportResult.Rejected(
                "bundle_size",
                "Plugin bundle must be 1..=${MAX_BUNDLE_BYTES / (1024 * 1024)} MiB",
            )
        }
        val bundle = runCatching { BootfiJson.decodeFromString<PluginBundleDto>(rawJson) }
            .getOrElse { err ->
                return PluginImportResult.Rejected("invalid_json", err.message ?: "Malformed .bfplug JSON")
            }
        val id = bundle.manifest.id
        if (!validatePluginId(id)) {
            return PluginImportResult.Rejected("invalid_id", "Invalid plugin ID '$id'")
        }
        if (bundle.format != PLUGIN_BUNDLE_FORMAT || bundle.manifest.format != PLUGIN_BUNDLE_FORMAT) {
            return PluginImportResult.Rejected("invalid_format", "Unsupported plugin bundle format '${bundle.format}'")
        }
        if (bundle.manifest.abiVersion != PLUGIN_ABI_VERSION) {
            return PluginImportResult.Rejected("abi_mismatch", "Unsupported plugin ABI version ${bundle.manifest.abiVersion}")
        }

        val baseTrust = buildTrustPolicy(consents)
        var inspectRaw = inspector(rawJson, BootfiJson.encodeToString(baseTrust))
        var inspection = runCatching { BootfiJson.decodeFromString<PluginInspectionResultDto>(inspectRaw) }
            .getOrElse {
                return PluginImportResult.Rejected("inspect_failed", "Failed to decode plugin inspection result")
            }

        val authoritativeHash = inspection.bundleSha256Hex?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (!inspection.ok &&
            consents.allowUnsignedLocalPlugins &&
            bundle.signatureHex.isNullOrBlank() &&
            authoritativeHash != null
        ) {
            val devTrust = baseTrust.copy(
                pinnedDevSha256Hex = (baseTrust.pinnedDevSha256Hex + authoritativeHash).distinct(),
            )
            inspectRaw = inspector(rawJson, BootfiJson.encodeToString(devTrust))
            inspection = runCatching { BootfiJson.decodeFromString<PluginInspectionResultDto>(inspectRaw) }
                .getOrElse {
                    return PluginImportResult.Rejected("inspect_failed", "Failed to decode plugin inspection result")
                }
        }

        if (!inspection.ok) {
            val reason = inspection.error ?: when (val ts = inspection.trustStatus) {
                is PluginTrustStatusDto.Untrusted -> ts.reason
                else -> "Plugin failed verification"
            }
            return PluginImportResult.Rejected("untrusted_or_invalid", reason)
        }

        val targetFile = safePluginFile(id)
            ?: return PluginImportResult.Rejected("path_traversal", "Refusing unsafe plugin path for '$id'")
        if (!pluginsDir.exists()) {
            pluginsDir.mkdirs()
        }
        val tmpFile = File(pluginsDir, "$id.bfplug.tmp")
        try {
            tmpFile.outputStream().use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            if (!tmpFile.renameTo(targetFile)) {
                tmpFile.copyTo(targetFile, overwrite = true)
                tmpFile.delete()
            }
        } catch (err: Exception) {
            tmpFile.delete()
            return PluginImportResult.Rejected("io_write", err.message ?: "Failed to save plugin bundle")
        }

        val bundleHash = inspection.bundleSha256Hex?.trim()?.lowercase().orEmpty()
        val isSigned = inspection.trustStatus is PluginTrustStatusDto.VerifiedSigned
        val signerPk = (inspection.trustStatus as? PluginTrustStatusDto.VerifiedSigned)?.signerPubkeyHex

        if (inspection.trustStatus is PluginTrustStatusDto.UnsignedDevPinned && bundleHash.isNotBlank()) {
            val nextPins = (listPinnedDevHashes() + bundleHash).distinct()
            storage.putString(KEY_PINNED_DEV_HASHES, BootfiJson.encodeToString(nextPins))
        }

        val record = InstalledPluginRecord(
            id = id,
            manifest = inspection.manifest ?: bundle.manifest,
            enabled = true,
            bundleSha256Hex = bundleHash,
            signerPubkeyHex = signerPk,
            isSigned = isSigned,
            installedAtMs = clockMs(),
            fileName = targetFile.name,
        )
        val nextRecords = listInstalled().filterNot { it.id == id } + record
        storage.putString(KEY_INSTALLED_PLUGINS, BootfiJson.encodeToString(nextRecords))
        return PluginImportResult.Ok(record)
    }

    fun setPluginEnabled(pluginId: String, enabled: Boolean): List<InstalledPluginRecord> = synchronized(lock) {
        val next = listInstalled().map { if (it.id == pluginId) it.copy(enabled = enabled) else it }
        storage.putString(KEY_INSTALLED_PLUGINS, BootfiJson.encodeToString(next))
        next
    }

    fun removePlugin(pluginId: String): List<InstalledPluginRecord> = synchronized(lock) {
        val removed = listInstalled().find { it.id == pluginId }
        if (validatePluginId(pluginId)) {
            safePluginFile(pluginId)?.let { file ->
                if (file.exists()) file.delete()
            }
        }
        if (removed != null && removed.bundleSha256Hex.isNotBlank()) {
            val nextPins = listPinnedDevHashes().filterNot {
                it.equals(removed.bundleSha256Hex, ignoreCase = true)
            }
            storage.putString(KEY_PINNED_DEV_HASHES, BootfiJson.encodeToString(nextPins))
        }
        val next = listInstalled().filterNot { it.id == pluginId }
        storage.putString(KEY_INSTALLED_PLUGINS, BootfiJson.encodeToString(next))
        next
    }

    fun buildRuntimeSpec(consents: PrivacyConsentState): PluginRuntimeSpecDto = synchronized(lock) {
        if (!consents.allowRustPlugins) {
            return PluginRuntimeSpecDto(enabled = false)
        }
        val trust = buildTrustPolicy(consents)
        val bundles = mutableListOf<PluginBundleDto>()
        for (rec in listInstalled()) {
            if (!rec.enabled) continue
            if (!rec.isSigned && !consents.allowUnsignedLocalPlugins) continue
            val file = safePluginFile(rec.id) ?: continue
            if (!file.isFile) continue
            val raw = file.inputStream().use { input ->
                when (val read = BoundedDocumentIo.readBoundedUtf8(input, MAX_BUNDLE_BYTES)) {
                    is DocumentReadResult.Success -> read.text
                    else -> null
                }
            } ?: continue
            val bundle = runCatching { BootfiJson.decodeFromString<PluginBundleDto>(raw) }.getOrNull() ?: continue
            bundles += bundle
        }
        PluginRuntimeSpecDto(
            enabled = bundles.isNotEmpty(),
            trust = trust,
            bundles = bundles,
        )
    }

    fun buildRuntimeSpecJson(consents: PrivacyConsentState): String =
        BootfiJson.encodeToString(buildRuntimeSpec(consents))

    fun safePluginFile(pluginId: String): File? {
        if (!validatePluginId(pluginId)) return null
        val baseCanonical = runCatching { pluginsDir.canonicalPath }.getOrNull() ?: return null
        val candidate = File(pluginsDir, "$pluginId.bfplug")
        val candCanonical = runCatching { candidate.canonicalPath }.getOrNull() ?: return null
        return if (candCanonical.startsWith(baseCanonical + File.separator)) candidate else null
    }

    companion object {
        const val PLUGIN_BUNDLE_FORMAT = "bootfi.plugin/v1"
        const val PLUGIN_ABI_VERSION = 1
        const val MAX_BUNDLE_BYTES = 6 * 1024 * 1024
        private const val KEY_INSTALLED_PLUGINS = "installed_plugins_v1"
        private const val KEY_TRUSTED_SIGNERS = "plugin_trusted_signers_v1"
        private const val KEY_PINNED_DEV_HASHES = "plugin_pinned_dev_sha256_v1"

        private val PLUGIN_ID_REGEX = Regex("^[a-z0-9][a-z0-9._-]{1,63}$")

        fun validatePluginId(id: String): Boolean =
            PLUGIN_ID_REGEX.matches(id) && !id.contains("..") && !id.contains('/') && !id.contains('\\')

        fun isHexLen(raw: String, expectedLen: Int): Boolean =
            raw.length == expectedLen && raw.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

        fun computeLocalBundleSha256(bundle: PluginBundleDto): String? {
            return runCatching {
                val wasmBytes = Base64.getDecoder().decode(bundle.wasmBase64.trim())
                val digest = MessageDigest.getInstance("SHA-256")
                digest.update("bootfi-plugin-v1\u0000".toByteArray(Charsets.UTF_8))
                digest.update(bundle.manifest.id.toByteArray(Charsets.UTF_8))
                digest.update(bundle.manifest.version.toByteArray(Charsets.UTF_8))
                digest.update(wasmBytes)
                digest.digest().joinToString("") { "%02x".format(it) }
            }.getOrNull()
        }

        private fun fallbackInspectOnJvm(bundleJson: String, trustPolicyJson: String): String {
            val bundle = runCatching { BootfiJson.decodeFromString<PluginBundleDto>(bundleJson) }
                .getOrElse {
                    return BootfiJson.encodeToString(
                        PluginInspectionResultDto(
                            ok = false,
                            error = "Invalid bundle JSON",
                            trustStatus = PluginTrustStatusDto.Untrusted("invalid bundle"),
                        ),
                    )
                }
            val trust = runCatching { BootfiJson.decodeFromString<PluginTrustPolicyDto>(trustPolicyJson) }
                .getOrDefault(PluginTrustPolicyDto())
            val wasmBytes = runCatching { Base64.getDecoder().decode(bundle.wasmBase64.trim()) }
                .getOrNull()
            val magicOk = wasmBytes != null && wasmBytes.size >= 8 &&
                wasmBytes[0] == 0x00.toByte() && wasmBytes[1] == 0x61.toByte() &&
                wasmBytes[2] == 0x73.toByte() && wasmBytes[3] == 0x6d.toByte()
            if (!magicOk) {
                return BootfiJson.encodeToString(
                    PluginInspectionResultDto(
                        ok = false,
                        pluginId = bundle.manifest.id,
                        error = "Invalid WASM binary header",
                        trustStatus = PluginTrustStatusDto.Untrusted("invalid wasm"),
                    ),
                )
            }
            val hash = computeLocalBundleSha256(bundle).orEmpty()
            // Fail closed on JVM fallback: Ed25519 signature verification requires the native Rust verifier.
            val devOk = trust.allowUnsignedDev &&
                bundle.signatureHex.isNullOrBlank() &&
                trust.pinnedDevSha256Hex.any { it.equals(hash, ignoreCase = true) }
            val status = when {
                devOk -> PluginTrustStatusDto.UnsignedDevPinned(hash)
                !bundle.signatureHex.isNullOrBlank() -> PluginTrustStatusDto.Untrusted("native signature verifier unavailable on JVM")
                else -> PluginTrustStatusDto.Untrusted("untrusted plugin")
            }
            return BootfiJson.encodeToString(
                PluginInspectionResultDto(
                    ok = devOk,
                    pluginId = bundle.manifest.id,
                    name = bundle.manifest.name,
                    version = bundle.manifest.version,
                    author = bundle.manifest.author,
                    description = bundle.manifest.description,
                    license = bundle.manifest.license,
                    abiVersion = bundle.manifest.abiVersion,
                    wasmSizeBytes = wasmBytes?.size ?: 0,
                    bundleSha256Hex = hash,
                    capabilities = bundle.manifest.capabilities,
                    hooks = bundle.manifest.hooks,
                    trustStatus = status,
                    manifest = bundle.manifest,
                    error = if (devOk) null else when (status) {
                        is PluginTrustStatusDto.Untrusted -> status.reason
                        else -> "Untrusted plugin"
                    },
                ),
            )
        }
    }
}
