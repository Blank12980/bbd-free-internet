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
import org.bootfi.android.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Strict semantic version comparator (major.minor.patch, ignores leading `v` and build metadata).
 */
data class SemVer(
    val major: Int,
    val minor: Int,
    val patch: Int,
    val preRelease: String? = null,
) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int {
        val base = compareValuesBy(this, other, SemVer::major, SemVer::minor, SemVer::patch)
        if (base != 0) return base
        return when {
            preRelease == null && other.preRelease == null -> 0
            preRelease == null -> 1
            other.preRelease == null -> -1
            else -> preRelease.compareTo(other.preRelease)
        }
    }

    companion object {
        fun parse(raw: String): SemVer? {
            val cleaned = raw.trim().removePrefix("v").removePrefix("V").substringBefore('+')
            if (cleaned.isEmpty()) return null
            val parts = cleaned.split('-', limit = 2)
            val nums = parts[0].split('.')
            if (nums.size < 2 || nums.size > 3) return null
            val maj = nums[0].toIntOrNull() ?: return null
            val min = nums[1].toIntOrNull() ?: return null
            val pat = if (nums.size == 3) nums[2].toIntOrNull() ?: return null else 0
            return SemVer(maj, min, pat, parts.getOrNull(1))
        }
    }
}

@Serializable
data class GitHubAssetDto(
    val name: String,
    @SerialName("browser_download_url") val downloadUrl: String,
    val size: Long = 0L,
)

@Serializable
data class GitHubReleaseDto(
    @SerialName("tag_name") val tagName: String,
    val name: String = "",
    val body: String = "",
    val draft: Boolean = false,
    val prerelease: Boolean = false,
    @SerialName("html_url") val htmlUrl: String = "",
    val assets: List<GitHubAssetDto> = emptyList(),
)

enum class UpdateStatus {
    NOT_CHECKED,
    CHECKING,
    UP_TO_DATE,
    AVAILABLE,
    DOWNLOADING,
    VERIFYING,
    READY_TO_INSTALL,
    CANCELLED,
    FAILED,
}

data class AppUpdateInfo(
    val latestTag: String,
    val isUpdateAvailable: Boolean,
    val releaseNotes: String,
    val htmlUrl: String,
    val apkAsset: GitHubAssetDto?,
    val checksumsAsset: GitHubAssetDto?,
)

sealed class UpdateCheckResult {
    data class Success(val info: AppUpdateInfo) : UpdateCheckResult()
    data class Failure(val message: String, val code: String = "check_failed") : UpdateCheckResult()
}

sealed class UpdateDownloadResult {
    data class VerifiedApk(val file: File, val sha256Hex: String) : UpdateDownloadResult()
    data object Cancelled : UpdateDownloadResult()
    data class Failure(val message: String, val code: String = "download_failed") : UpdateDownloadResult()
}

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

    fun validateUrl(rawUrl: String): Result<URL> = runCatching {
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
        require(host in ALLOWED_HOSTS) {
            "Disallowed updater host '$host'"
        }
        url
    }

    fun resolveRedirectUrl(currentUrl: URL, locationHeader: String?): Result<URL> = runCatching {
        val rawLoc = locationHeader?.trim().orEmpty()
        require(rawLoc.isNotEmpty()) { "Empty redirect Location header" }
        val resolved = URL(currentUrl, rawLoc)
        validateUrl(resolved.toExternalForm()).getOrThrow()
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

object GitHubUpdater {
    fun fetchLatestRelease(
        repo: String = BuildConfig.GITHUB_REPO,
        currentVersion: String = BuildConfig.VERSION_NAME,
        isCancelled: () -> Boolean = { false },
    ): UpdateCheckResult = runCatching {
        val cleanRepo = repo.trim().trim('/')
        require(cleanRepo.count { it == '/' } == 1 && !cleanRepo.contains("..")) {
            "Invalid GitHub repository coordinate '$repo'"
        }
        val json = httpGetText(
            urlStr = "https://api.github.com/repos/$cleanRepo/releases/latest",
            maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
            accept = "application/vnd.github+json",
            isCancelled = isCancelled,
        )
        val release = BootfiJson.decodeFromString<GitHubReleaseDto>(json)
        val currentSem = SemVer.parse(currentVersion)
        val latestSem = SemVer.parse(release.tagName)
        val newer = !release.draft && currentSem != null && latestSem != null && latestSem > currentSem

        val apkAsset = release.assets.firstOrNull {
            it.name.endsWith("-release.apk", ignoreCase = true) ||
                it.name.endsWith(".apk", ignoreCase = true)
        }
        val checksumsAsset = release.assets.firstOrNull {
            it.name.equals("SHA256SUMS.txt", ignoreCase = true)
        }
        val fallbackHtmlUrl = "https://github.com/$cleanRepo/releases/latest"
        val safeHtmlUrl = release.htmlUrl
            .takeIf { it.isNotBlank() && UpdaterUrlPolicy.validateUrl(it).isSuccess }
            ?: fallbackHtmlUrl

        UpdateCheckResult.Success(
            AppUpdateInfo(
                latestTag = release.tagName,
                isUpdateAvailable = newer,
                releaseNotes = release.body.trim(),
                htmlUrl = safeHtmlUrl,
                apkAsset = apkAsset,
                checksumsAsset = checksumsAsset,
            ),
        )
    }.getOrElse { err ->
        val code = (err as? UpdateSecurityException)?.code ?: "check_failed"
        UpdateCheckResult.Failure(err.message ?: "Failed to check GitHub Releases", code = code)
    }

    fun downloadAndVerifyApk(
        context: Context,
        info: AppUpdateInfo,
        isCancelled: () -> Boolean = { false },
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit = { _, _, _ -> },
    ): UpdateDownloadResult {
        var partialFile: File? = null
        return runCatching {
            if (isCancelled()) return UpdateDownloadResult.Cancelled
            val apk = info.apkAsset
                ?: return UpdateDownloadResult.Failure("No APK asset published in ${info.latestTag}", "missing_apk")
            val checksums = info.checksumsAsset
                ?: return UpdateDownloadResult.Failure("Missing SHA256SUMS.txt in release ${info.latestTag}", "missing_checksums")

            val safeApkName = apk.name.substringAfterLast('/').substringAfterLast('\\').trim()
            if (safeApkName.isEmpty() || safeApkName == "." || safeApkName == ".." || !safeApkName.endsWith(".apk", ignoreCase = true)) {
                return UpdateDownloadResult.Failure("Invalid APK filename '${apk.name}'", "invalid_filename")
            }

            if (apk.size > UpdaterUrlPolicy.MAX_APK_BYTES) {
                return UpdateDownloadResult.Failure(
                    "APK exceeds max allowed size (${UpdaterUrlPolicy.MAX_APK_BYTES} bytes)",
                    "size_exceeded",
                )
            }

            val sumsText = httpGetText(
                urlStr = checksums.downloadUrl,
                maxBytes = UpdaterUrlPolicy.MAX_CHECKSUMS_BYTES,
                accept = "text/plain,*/*",
                isCancelled = isCancelled,
            )
            val parsedSums = Sha256ChecksumsParser.parse(sumsText)
            val expectedHash = parsedSums[safeApkName]
                ?: return UpdateDownloadResult.Failure("No SHA-256 entry for $safeApkName in SHA256SUMS.txt", "missing_checksum_entry")

            val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
            updatesDir.listFiles()?.forEach { old ->
                if (old.name != safeApkName) old.delete()
            }
            val targetFile = File(updatesDir, safeApkName)
            val partFile = File(updatesDir, "$safeApkName.part").also { it.delete() }
            partialFile = partFile

            val declaredTotal = apk.size.coerceAtLeast(0L)
            val actualHash = downloadFileWithSha256(
                urlStr = apk.downloadUrl,
                outFile = partFile,
                fallbackTotalBytes = declaredTotal,
                maxBytes = UpdaterUrlPolicy.MAX_APK_BYTES,
                isCancelled = isCancelled,
                onProgress = onProgress,
            )
            val verifiedBytes = declaredTotal.coerceAtLeast(partFile.length())
            onProgress(verifiedBytes, verifiedBytes, "verify")
            if (!actualHash.equals(expectedHash, ignoreCase = true)) {
                partFile.delete()
                return UpdateDownloadResult.Failure("SHA-256 verification failed", "sha256_mismatch")
            }

            val compat = verifyApkArchiveCompatibility(context, partFile)
            if (compat is ApkSignatureComparator.CompatibilityResult.Incompatible) {
                partFile.delete()
                return UpdateDownloadResult.Failure(compat.reason, compat.code)
            }

            if (targetFile.exists()) targetFile.delete()
            if (!partFile.renameTo(targetFile)) {
                partFile.copyTo(targetFile, overwrite = true)
                partFile.delete()
            }
            UpdateDownloadResult.VerifiedApk(targetFile, actualHash)
        }.getOrElse { err ->
            partialFile?.delete()
            when (err) {
                is UpdateCancelledException -> UpdateDownloadResult.Cancelled
                is UpdateSecurityException -> UpdateDownloadResult.Failure(err.message ?: "Update rejected", err.code)
                else -> UpdateDownloadResult.Failure(err.message ?: "Download failed")
            }
        }
    }

    fun verifyApkArchiveCompatibility(
        context: Context,
        apkFile: File,
    ): ApkSignatureComparator.CompatibilityResult {
        val pm = context.packageManager
        val installedInfo = getInstalledPackageInfo(pm, context.packageName)
            ?: return ApkSignatureComparator.CompatibilityResult.Incompatible(
                reason = "Cannot read installed package metadata",
                code = "installed_info_unavailable",
            )
        val archiveInfo = getArchivePackageInfo(pm, apkFile)
            ?: return ApkSignatureComparator.CompatibilityResult.Incompatible(
                reason = "Invalid or unreadable APK archive",
                code = "invalid_apk_archive",
            )

        val installedId = ApkArchiveIdentity(
            packageName = installedInfo.packageName,
            versionCode = packageVersionCode(installedInfo),
            signingSha256Digests = extractSigningSha256Digests(installedInfo),
        )
        val candidateId = ApkArchiveIdentity(
            packageName = archiveInfo.packageName,
            versionCode = packageVersionCode(archiveInfo),
            signingSha256Digests = extractSigningSha256Digests(archiveInfo),
        )
        return ApkSignatureComparator.verify(installedId, candidateId)
    }

    fun launchApkInstallOrPermissionSettings(context: Context, apkFile: File): Boolean {
        if (verifyApkArchiveCompatibility(context, apkFile) !is ApkSignatureComparator.CompatibilityResult.Compatible) {
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(settingsIntent)
            return false
        }
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile,
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }

    // API < 28 PackageManager compat fallback
    @Suppress("DEPRECATION")
    private fun getInstalledPackageInfo(pm: PackageManager, pkg: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        } else {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
        }
    }.getOrNull()

    // API < 28 PackageManager compat fallback
    @Suppress("DEPRECATION")
    private fun getArchivePackageInfo(pm: PackageManager, apkFile: File): PackageInfo? = runCatching {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
    }.getOrNull()

    // API < 28 PackageManager compat fallback
    @Suppress("DEPRECATION")
    private fun packageVersionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            info.versionCode.toLong()
        }

    // API < 28 PackageManager compat fallback
    @Suppress("DEPRECATION")
    private fun extractSigningSha256Digests(info: PackageInfo): Set<String> {
        val rawCerts = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val si = info.signingInfo ?: return emptySet()
            if (si.hasMultipleSigners()) {
                si.apkContentsSigners.orEmpty()
            } else {
                (si.signingCertificateHistory?.takeIf { it.isNotEmpty() } ?: si.apkContentsSigners).orEmpty()
            }
        } else {
            info.signatures.orEmpty()
        }
        val digest = MessageDigest.getInstance("SHA-256")
        return rawCerts.map { sig ->
            digest.reset()
            digest.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    private fun openValidatedConnection(
        initialUrlStr: String,
        accept: String?,
        readTimeoutMs: Int,
        isCancelled: () -> Boolean,
    ): HttpURLConnection {
        var currentUrl = UpdaterUrlPolicy.validateUrl(initialUrlStr).getOrElse { err ->
            throw UpdateSecurityException("disallowed_url", err.message ?: "Disallowed URL")
        }
        for (hop in 0..UpdaterUrlPolicy.MAX_REDIRECTS) {
            if (isCancelled()) throw UpdateCancelledException()
            val conn = (currentUrl.openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "BootFI/${BuildConfig.VERSION_NAME}")
                if (accept != null) {
                    setRequestProperty("Accept", accept)
                }
            }
            val code = conn.responseCode
            if (code in 300..399) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (hop == UpdaterUrlPolicy.MAX_REDIRECTS) {
                    throw UpdateSecurityException("too_many_redirects", "Exceeded max redirects (${UpdaterUrlPolicy.MAX_REDIRECTS})")
                }
                currentUrl = UpdaterUrlPolicy.resolveRedirectUrl(currentUrl, loc).getOrElse { err ->
                    throw UpdateSecurityException("disallowed_redirect", err.message ?: "Disallowed redirect")
                }
                continue
            }
            if (code !in 200..299) {
                conn.disconnect()
                throw IllegalStateException("HTTP $code from GitHub")
            }
            return conn
        }
        throw UpdateSecurityException("too_many_redirects", "Exceeded max redirects")
    }

    private fun httpGetText(
        urlStr: String,
        maxBytes: Long,
        accept: String?,
        isCancelled: () -> Boolean,
    ): String {
        val conn = openValidatedConnection(
            initialUrlStr = urlStr,
            accept = accept,
            readTimeoutMs = 15_000,
            isCancelled = isCancelled,
        )
        return try {
            val contentLength = conn.contentLengthLong
            if (contentLength > maxBytes) {
                throw UpdateSecurityException("size_exceeded", "Response exceeds max size ($maxBytes bytes)")
            }
            conn.inputStream.use { input ->
                UpdaterStreamReader.readBoundedUtf8(input, maxBytes = maxBytes, isCancelled = isCancelled)
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun downloadFileWithSha256(
        urlStr: String,
        outFile: File,
        fallbackTotalBytes: Long,
        maxBytes: Long,
        isCancelled: () -> Boolean,
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit,
    ): String {
        val conn = openValidatedConnection(
            initialUrlStr = urlStr,
            accept = "application/octet-stream,*/*",
            readTimeoutMs = 30_000,
            isCancelled = isCancelled,
        )
        return try {
            val headerLen = conn.contentLengthLong
            if (headerLen > maxBytes) {
                throw UpdateSecurityException("size_exceeded", "APK exceeds max size ($maxBytes bytes)")
            }
            val total = headerLen.takeIf { it > 0L } ?: fallbackTotalBytes
            conn.inputStream.use { input ->
                outFile.outputStream().use { output ->
                    UpdaterStreamReader.copyBoundedWithSha256(
                        input = input,
                        output = output,
                        maxBytes = maxBytes,
                        totalHint = total,
                        isCancelled = isCancelled,
                        onProgress = onProgress,
                    )
                }
            }
        } finally {
            conn.disconnect()
        }
    }
}
