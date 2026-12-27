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
            else -> comparePreRelease(preRelease, other.preRelease)
        }
    }

    private fun comparePreRelease(a: String, b: String): Int {
        val left = a.split('.')
        val right = b.split('.')
        val n = minOf(left.size, right.size)
        for (i in 0 until n) {
            val li = left[i]
            val ri = right[i]
            if (li == ri) continue
            val lNum = li.isNotEmpty() && li.all { it in '0'..'9' }
            val rNum = ri.isNotEmpty() && ri.all { it in '0'..'9' }
            return when {
                lNum && rNum -> {
                    val lTrim = li.trimStart('0').ifEmpty { "0" }
                    val rTrim = ri.trimStart('0').ifEmpty { "0" }
                    if (lTrim.length != rTrim.length) lTrim.length.compareTo(rTrim.length)
                    else lTrim.compareTo(rTrim)
                }
                lNum -> -1
                rNum -> 1
                else -> li.compareTo(ri)
            }
        }
        return left.size.compareTo(right.size)
    }

    companion object {
        fun stripChannelSuffix(raw: String): String {
            val base = raw.trim().substringBefore('+')
            return if (base.endsWith("-research", ignoreCase = true)) {
                base.dropLast("-research".length)
            } else {
                base
            }
        }

        fun parseForUpdateComparison(raw: String): SemVer? = parse(stripChannelSuffix(raw))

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
    @SerialName("published_at") val publishedAt: String = "",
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

enum class InstallLaunchResult {
    LAUNCHED_INSTALLER,
    OPENED_UNKNOWN_SOURCES_SETTINGS,
    INCOMPATIBLE_APK,
    LAUNCH_FAILED,
}

@Serializable
data class AppUpdateInfo(
    val latestTag: String,
    val isUpdateAvailable: Boolean,
    val releaseNotes: String,
    val htmlUrl: String,
    val apkAsset: GitHubAssetDto?,
    val checksumsAsset: GitHubAssetDto?,
    val etag: String? = null,
    @SerialName("published_at") val publishedAt: String? = null,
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
