package org.bootfi.android.data

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

object Sha256ChecksumsParser {
    private val lineRegex = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")

    fun parse(content: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val m = lineRegex.matchEntire(line) ?: continue
            val hash = m.groupValues[1].lowercase()
            val fileName = m.groupValues[2].trim().substringAfterLast('/')
            out[fileName] = hash
        }
        return out
    }
}

object UpdaterUrlPolicy {
    val ALLOWED_HOSTS: Set<String> = setOf(
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
    )

    const val MAX_REDIRECTS = 5
    const val MAX_RELEASE_JSON_BYTES = 512L * 1024L
    const val MAX_CHECKSUMS_BYTES = 64L * 1024L
    const val MAX_APK_BYTES = 150L * 1024L * 1024L

    fun validateUrl(rawUrl: String, extraAllowedHost: String? = null): Result<URL> = runCatching {
        val trimmed = rawUrl.trim()
        require(trimmed.isNotEmpty()) { "Empty updater URL" }
        val url = URL(trimmed)
        require(url.protocol.equals("https", ignoreCase = true)) {
            "Updater requires HTTPS, got scheme '${url.protocol}'"
        }
        require(url.userInfo.isNullOrBlank()) {
            "Updater URL must not contain userinfo"
        }
        val host = url.host.lowercase()
        val extra = extraAllowedHost?.trim()?.lowercase()?.trimEnd('.')
            ?.takeIf { PersonalWorkerUrlValidator.isAllowedPublicHostname(it) }
        require(host in ALLOWED_HOSTS || (extra != null && host == extra)) {
            "Disallowed updater host '$host'"
        }
        url
    }

    fun resolveRedirectUrl(
        currentUrl: URL,
        locationHeader: String?,
        extraAllowedHost: String? = null,
    ): Result<URL> = runCatching {
        val rawLoc = locationHeader?.trim().orEmpty()
        require(rawLoc.isNotEmpty()) { "Empty redirect Location header" }
        val resolved = URL(currentUrl, rawLoc)
        validateUrl(resolved.toExternalForm(), extraAllowedHost).getOrThrow()
    }
}

data class ApkArchiveIdentity(
    val packageName: String,
    val versionCode: Long,
    val signingSha256Digests: Set<String>,
)

object ApkSignatureComparator {
    sealed class CompatibilityResult {
        data object Compatible : CompatibilityResult()
        data class Incompatible(val reason: String, val code: String) : CompatibilityResult()
    }

    fun verify(
        installed: ApkArchiveIdentity,
        candidate: ApkArchiveIdentity,
    ): CompatibilityResult {
        if (candidate.packageName != installed.packageName) {
            return CompatibilityResult.Incompatible(
                reason = "APK package mismatch: ${candidate.packageName} != ${installed.packageName}",
                code = "package_mismatch",
            )
        }
        if (candidate.versionCode < installed.versionCode) {
            return CompatibilityResult.Incompatible(
                reason = "APK version downgrade rejected (${candidate.versionCode} < ${installed.versionCode})",
                code = "downgrade_rejected",
            )
        }
        if (installed.signingSha256Digests.isEmpty() || candidate.signingSha256Digests.isEmpty()) {
            return CompatibilityResult.Incompatible(
                reason = "Missing APK signing certificate digest",
                code = "missing_signature",
            )
        }
        if (installed.signingSha256Digests.intersect(candidate.signingSha256Digests).isEmpty()) {
            return CompatibilityResult.Incompatible(
                reason = "APK signing certificate mismatch",
                code = "signature_mismatch",
            )
        }
        return CompatibilityResult.Compatible
    }
}

class UpdateCancelledException : RuntimeException("Update cancelled")

class UpdateSecurityException(
    val code: String,
    message: String,
) : RuntimeException(message)

object UpdaterStreamReader {
    fun readBoundedUtf8(
        input: InputStream,
        maxBytes: Long,
        isCancelled: () -> Boolean = { false },
    ): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        while (true) {
            if (isCancelled()) throw UpdateCancelledException()
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw UpdateSecurityException("size_exceeded", "Response exceeds max size ($maxBytes bytes)")
            }
            out.write(buf, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    fun copyBoundedWithSha256(
        input: InputStream,
        output: OutputStream,
        maxBytes: Long,
        totalHint: Long,
        isCancelled: () -> Boolean = { false },
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit = { _, _, _ -> },
    ): String {
        onProgress(0L, totalHint, "download")
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(8192)
        var downloaded = 0L
        var lastReported = 0L
        while (true) {
            if (isCancelled()) throw UpdateCancelledException()
            val read = input.read(buf)
            if (read <= 0) break
            downloaded += read
            if (downloaded > maxBytes) {
                throw UpdateSecurityException("size_exceeded", "APK exceeds max size ($maxBytes bytes)")
            }
            digest.update(buf, 0, read)
            output.write(buf, 0, read)
            if (downloaded - lastReported >= 32_768L) {
                lastReported = downloaded
                onProgress(downloaded, totalHint, "download")
            }
        }
        onProgress(downloaded, totalHint.coerceAtLeast(downloaded), "download")
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}

object ReleaseNotesFormatter {
    private val linkRegex = Regex("\\[([^\\]]+)]\\(([^)]+)\\)")

    fun formatForDisplay(rawMarkdown: String, maxLines: Int = 24): List<String> {
        if (rawMarkdown.isBlank()) return emptyList()
        val out = mutableListOf<String>()
        for (rawLine in rawMarkdown.lineSequence()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line == "---" || line == "***") continue
            line = linkRegex.replace(line, "$1")
            line = line.replace("**", "").replace("__", "").replace("`", "")
            line = when {
                line.startsWith("### ") -> line.removePrefix("### ").trim()
                line.startsWith("## ") -> line.removePrefix("## ").trim()
                line.startsWith("# ") -> line.removePrefix("# ").trim()
                line.startsWith("- ") -> "• ${line.removePrefix("- ").trim()}"
                line.startsWith("* ") -> "• ${line.removePrefix("* ").trim()}"
                else -> line
            }
            if (line.isNotBlank()) {
                out.add(line)
                if (out.size >= maxLines) break
            }
        }
        return out
    }
}

@Serializable
data class CachedApkMetadata(
    val tag: String,
    val fileName: String,
    val sha256Hex: String,
    val sizeBytes: Long,
)

object CachedApkStore {
    fun metadataFile(updatesDir: File, apkName: String): File =
        File(updatesDir, "$apkName.meta.json")

    fun computeFileSha256(file: File, isCancelled: () -> Boolean = { false }): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(8192)
        file.inputStream().use { input ->
            while (true) {
                if (isCancelled()) throw UpdateCancelledException()
                val read = input.read(buf)
                if (read <= 0) break
                digest.update(buf, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun writeMetadata(updatesDir: File, meta: CachedApkMetadata) {
        if (!updatesDir.exists()) updatesDir.mkdirs()
        metadataFile(updatesDir, meta.fileName).writeText(BootfiJson.encodeToString(meta), Charsets.UTF_8)
    }

    fun readMetadata(updatesDir: File, apkName: String): CachedApkMetadata? {
        val f = metadataFile(updatesDir, apkName)
        if (!f.isFile) return null
        return runCatching {
            BootfiJson.decodeFromString<CachedApkMetadata>(f.readText(Charsets.UTF_8))
        }.getOrNull()
    }

    fun findValidCachedApk(
        updatesDir: File,
        expectedFileName: String,
        expectedTag: String,
        expectedSha256: String? = null,
        isCancelled: () -> Boolean = { false },
    ): Pair<File, String>? {
        val target = File(updatesDir, expectedFileName)
        if (!target.isFile || target.length() <= 0L) return null
        val meta = readMetadata(updatesDir, expectedFileName)
        if (expectedSha256 == null) {
            if (meta == null ||
                meta.tag != expectedTag ||
                meta.fileName != expectedFileName ||
                meta.sizeBytes != target.length() ||
                meta.sha256Hex.length != 64
            ) {
                return null
            }
            val actualHash = computeFileSha256(target, isCancelled)
            return if (actualHash.equals(meta.sha256Hex, ignoreCase = true)) {
                target to actualHash
            } else {
                null
            }
        } else {
            val actualHash = computeFileSha256(target, isCancelled)
            return if (actualHash.equals(expectedSha256, ignoreCase = true)) {
                target to actualHash
            } else {
                null
            }
        }
    }

    fun pruneStaleApks(updatesDir: File, keepFileName: String? = null) {
        val keepMetaName = keepFileName?.let { "$it.meta.json" }
        updatesDir.listFiles()?.forEach { file ->
            if (file.name != keepFileName && file.name != keepMetaName) {
                file.delete()
            }
        }
    }
}
