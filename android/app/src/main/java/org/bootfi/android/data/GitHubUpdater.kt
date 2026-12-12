package org.bootfi.android.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.bootfi.android.BuildConfig
import java.io.File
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
    data class Failure(val message: String) : UpdateCheckResult()
}

sealed class UpdateDownloadResult {
    data class VerifiedApk(val file: File, val sha256Hex: String) : UpdateDownloadResult()
    data class Failure(val message: String) : UpdateDownloadResult()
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

object GitHubUpdater {
    fun fetchLatestRelease(
        repo: String = BuildConfig.GITHUB_REPO,
        currentVersion: String = BuildConfig.VERSION_NAME,
    ): UpdateCheckResult = runCatching {
        val json = httpGetText("https://api.github.com/repos/$repo/releases/latest")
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

        UpdateCheckResult.Success(
            AppUpdateInfo(
                latestTag = release.tagName,
                isUpdateAvailable = newer,
                releaseNotes = release.body.trim(),
                htmlUrl = release.htmlUrl.ifBlank { "https://github.com/$repo/releases/latest" },
                apkAsset = apkAsset,
                checksumsAsset = checksumsAsset,
            ),
        )
    }.getOrElse { err ->
        UpdateCheckResult.Failure(err.message ?: "Failed to check GitHub Releases")
    }

    fun downloadAndVerifyApk(
        context: Context,
        info: AppUpdateInfo,
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit = { _, _, _ -> },
    ): UpdateDownloadResult = runCatching {
        val apk = info.apkAsset
            ?: return UpdateDownloadResult.Failure("No APK asset published in ${info.latestTag}")
        val checksums = info.checksumsAsset
            ?: return UpdateDownloadResult.Failure("Missing SHA256SUMS.txt in release ${info.latestTag}")

        val sumsText = httpGetText(checksums.downloadUrl)
        val parsedSums = Sha256ChecksumsParser.parse(sumsText)
        val expectedHash = parsedSums[apk.name]
            ?: return UpdateDownloadResult.Failure("No SHA-256 entry for ${apk.name} in SHA256SUMS.txt")

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        updatesDir.listFiles()?.forEach { old ->
            if (old.name != apk.name) old.delete()
        }
        val targetFile = File(updatesDir, apk.name)
        val declaredTotal = apk.size.coerceAtLeast(0L)
        val actualHash = downloadFileWithSha256(apk.downloadUrl, targetFile, declaredTotal, onProgress)
        onProgress(declaredTotal.coerceAtLeast(targetFile.length()), declaredTotal.coerceAtLeast(targetFile.length()), "verify")
        if (!actualHash.equals(expectedHash, ignoreCase = true)) {
            targetFile.delete()
            return UpdateDownloadResult.Failure("SHA-256 verification failed ($actualHash != $expectedHash)")
        }
        UpdateDownloadResult.VerifiedApk(targetFile, actualHash)
    }.getOrElse { err ->
        UpdateDownloadResult.Failure(err.message ?: "Download failed")
    }

    fun launchApkInstallOrPermissionSettings(context: Context, apkFile: File): Boolean {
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

    private fun httpGetText(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "BootFI/${BuildConfig.VERSION_NAME}")
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from GitHub")
            }
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun downloadFileWithSha256(
        urlStr: String,
        outFile: File,
        fallbackTotalBytes: Long,
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit,
    ): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 30_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "BootFI/${BuildConfig.VERSION_NAME}")
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code downloading update")
            }
            val total = conn.contentLengthLong.takeIf { it > 0L } ?: fallbackTotalBytes
            onProgress(0L, total, "download")
            val digest = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(8192)
            var downloaded = 0L
            var lastReported = 0L
            conn.inputStream.use { input ->
                outFile.outputStream().use { output ->
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        digest.update(buf, 0, read)
                        output.write(buf, 0, read)
                        downloaded += read
                        if (downloaded - lastReported >= 32_768L) {
                            lastReported = downloaded
                            onProgress(downloaded, total, "download")
                        }
                    }
                }
            }
            onProgress(downloaded, total.coerceAtLeast(downloaded), "download")
            digest.digest().joinToString("") { "%02x".format(it) }
        } finally {
            conn.disconnect()
        }
    }
}
