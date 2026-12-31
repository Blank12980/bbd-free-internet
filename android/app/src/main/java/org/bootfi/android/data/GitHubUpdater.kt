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

object GitHubUpdater {
    fun fetchRecentReleases(
        repo: String = BuildConfig.GITHUB_REPO,
        currentVersion: String = BuildConfig.VERSION_NAME,
        limit: Int = 10,
        mirrorBaseUrl: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean = { false },
    ): List<ReleaseHistoryEntry>? = runCatching {
        val cleanRepo = repo.trim().trim('/')
        require(cleanRepo.count { it == '/' } == 1 && !cleanRepo.contains(".."))
        val safeLimit = limit.coerceIn(1, 20)
        val mirrorBase = mirrorBaseUrl?.let { PersonalWorkerUrlValidator.normalizeBaseUrl(it) }
        val mirrorHost = mirrorBase?.let { PersonalWorkerUrlValidator.extractHost(it) }
        val res = if (mirrorBase != null && mirrorHost != null) {
            runCatching {
                httpGetTextWithEtag(
                    urlStr = "$mirrorBase/updates/releases?limit=$safeLimit",
                    maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                    accept = "application/vnd.github+json,application/json",
                    ifNoneMatch = null,
                    extraAllowedHost = mirrorHost,
                    mirrorHost = mirrorHost,
                    mirrorAuthToken = mirrorAuthToken,
                    isCancelled = isCancelled,
                )
            }.getOrElse { err ->
                if (err is UpdateCancelledException) throw err
                httpGetTextWithEtag(
                    urlStr = "https://api.github.com/repos/$cleanRepo/releases?per_page=$safeLimit",
                    maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                    accept = "application/vnd.github+json",
                    ifNoneMatch = null,
                    isCancelled = isCancelled,
                )
            }
        } else {
            httpGetTextWithEtag(
                urlStr = "https://api.github.com/repos/$cleanRepo/releases?per_page=$safeLimit",
                maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                accept = "application/vnd.github+json",
                ifNoneMatch = null,
                isCancelled = isCancelled,
            )
        }
        val list = BootfiJson.decodeFromString<List<GitHubReleaseDto>>(res.body)
        BootfiReleaseHistory.mapRemoteReleases(list, currentVersion).ifEmpty { null }
    }.getOrNull()

    fun fetchLatestRelease(
        repo: String = BuildConfig.GITHUB_REPO,
        currentVersion: String = BuildConfig.VERSION_NAME,
        cachedEtag: String? = null,
        cachedInfo: AppUpdateInfo? = null,
        mirrorBaseUrl: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean = { false },
    ): UpdateCheckResult = runCatching {
        val cleanRepo = repo.trim().trim('/')
        require(cleanRepo.count { it == '/' } == 1 && !cleanRepo.contains("..")) {
            "Invalid GitHub repository coordinate '$repo'"
        }
        val currentSem = SemVer.parseForUpdateComparison(currentVersion)
        val mirrorBase = mirrorBaseUrl?.let { PersonalWorkerUrlValidator.normalizeBaseUrl(it) }
        val mirrorHost = mirrorBase?.let { PersonalWorkerUrlValidator.extractHost(it) }
        val ifNoneMatch = if (cachedInfo != null) cachedEtag else null
        val res = if (mirrorBase != null && mirrorHost != null) {
            runCatching {
                httpGetTextWithEtag(
                    urlStr = "$mirrorBase/updates/latest",
                    maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                    accept = "application/vnd.github+json,application/json",
                    ifNoneMatch = ifNoneMatch,
                    extraAllowedHost = mirrorHost,
                    mirrorHost = mirrorHost,
                    mirrorAuthToken = mirrorAuthToken,
                    isCancelled = isCancelled,
                )
            }.getOrElse { err ->
                if (err is UpdateCancelledException) throw err
                httpGetTextWithEtag(
                    urlStr = "https://api.github.com/repos/$cleanRepo/releases/latest",
                    maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                    accept = "application/vnd.github+json",
                    ifNoneMatch = ifNoneMatch,
                    isCancelled = isCancelled,
                )
            }
        } else {
            httpGetTextWithEtag(
                urlStr = "https://api.github.com/repos/$cleanRepo/releases/latest",
                maxBytes = UpdaterUrlPolicy.MAX_RELEASE_JSON_BYTES,
                accept = "application/vnd.github+json",
                ifNoneMatch = ifNoneMatch,
                isCancelled = isCancelled,
            )
        }
        if (res.notModified && cachedInfo != null) {
            val cachedSem = SemVer.parseForUpdateComparison(cachedInfo.latestTag)
            val newer = currentSem != null && cachedSem != null && cachedSem > currentSem
            return@runCatching UpdateCheckResult.Success(cachedInfo.copy(isUpdateAvailable = newer))
        }
        val release = BootfiJson.decodeFromString<GitHubReleaseDto>(res.body)
        val latestSem = SemVer.parseForUpdateComparison(release.tagName)
        val newer = !release.draft && !release.prerelease &&
            currentSem != null && latestSem != null && latestSem > currentSem

        val apkAsset = selectReleaseApkAsset(release.assets)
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
                etag = res.etag ?: cachedEtag,
                publishedAt = release.publishedAt.takeIf { it.isNotBlank() },
            ),
        )
    }.getOrElse { err ->
        if (err is UpdateCancelledException) {
            return UpdateCheckResult.Failure("Update check cancelled", code = "cancelled")
        }
        val code = (err as? UpdateSecurityException)?.code ?: "check_failed"
        UpdateCheckResult.Failure(err.message ?: "Failed to check GitHub Releases", code = code)
    }

    fun findReadyCachedApk(
        context: Context,
        info: AppUpdateInfo,
    ): Pair<File, String>? {
        val apkName = info.apkAsset?.name
            ?.substringAfterLast('/')
            ?.substringAfterLast('\\')
            ?.trim()
            ?.takeIf { it.endsWith(".apk", ignoreCase = true) }
            ?: return null
        val updatesDir = File(context.cacheDir, "updates")
        if (!updatesDir.isDirectory) return null
        val hit = runCatching {
            CachedApkStore.findValidCachedApk(
                updatesDir = updatesDir,
                expectedFileName = apkName,
                expectedTag = info.latestTag,
                expectedSha256 = null,
            )
        }.getOrNull() ?: return null
        val compat = verifyApkArchiveCompatibility(context, hit.first)
        return if (compat is ApkSignatureComparator.CompatibilityResult.Compatible) hit else null
    }

    fun clearObsoleteCachedApks(context: Context, keepFileName: String? = null) {
        val updatesDir = File(context.cacheDir, "updates")
        if (updatesDir.isDirectory) {
            CachedApkStore.pruneStaleApks(updatesDir, keepFileName = keepFileName)
        }
    }

    fun downloadAndVerifyApk(
        context: Context,
        info: AppUpdateInfo,
        mirrorBaseUrl: String? = null,
        mirrorAuthToken: String? = null,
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

            val mirrorBase = mirrorBaseUrl?.let { PersonalWorkerUrlValidator.normalizeBaseUrl(it) }
            val mirrorHost = mirrorBase?.let { PersonalWorkerUrlValidator.extractHost(it) }
            val safeTag = java.net.URLEncoder.encode(info.latestTag, "UTF-8")
            val encApk = java.net.URLEncoder.encode(safeApkName, "UTF-8")
            val sumsFallbackUrl = checksums.downloadUrl.takeIf { it.isNotBlank() }
                ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases/download/$safeTag/SHA256SUMS.txt"
            val apkFallbackUrl = apk.downloadUrl.takeIf { it.isNotBlank() }
                ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases/download/$safeTag/$encApk"

            val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
            val sumsText = if (mirrorBase != null && mirrorHost != null) {
                runCatching {
                    httpGetText(
                        urlStr = "$mirrorBase/updates/asset/$safeTag/SHA256SUMS.txt",
                        maxBytes = UpdaterUrlPolicy.MAX_CHECKSUMS_BYTES,
                        accept = "text/plain,*/*",
                        extraAllowedHost = mirrorHost,
                        mirrorHost = mirrorHost,
                        mirrorAuthToken = mirrorAuthToken,
                        isCancelled = isCancelled,
                    )
                }.getOrElse { err ->
                    if (err is UpdateCancelledException) throw err
                    httpGetText(
                        urlStr = if (UpdaterUrlPolicy.validateUrl(sumsFallbackUrl).isSuccess) {
                            sumsFallbackUrl
                        } else {
                            "https://github.com/${BuildConfig.GITHUB_REPO}/releases/download/$safeTag/SHA256SUMS.txt"
                        },
                        maxBytes = UpdaterUrlPolicy.MAX_CHECKSUMS_BYTES,
                        accept = "text/plain,*/*",
                        isCancelled = isCancelled,
                    )
                }
            } else {
                httpGetText(
                    urlStr = sumsFallbackUrl,
                    maxBytes = UpdaterUrlPolicy.MAX_CHECKSUMS_BYTES,
                    accept = "text/plain,*/*",
                    isCancelled = isCancelled,
                )
            }
            val parsedSums = Sha256ChecksumsParser.parse(sumsText)
            val expectedHash = parsedSums[safeApkName]
                ?: return UpdateDownloadResult.Failure("No SHA-256 entry for $safeApkName in SHA256SUMS.txt", "missing_checksum_entry")

            val hashCacheHit = CachedApkStore.findValidCachedApk(
                updatesDir = updatesDir,
                expectedFileName = safeApkName,
                expectedTag = info.latestTag,
                expectedSha256 = expectedHash,
                isCancelled = isCancelled,
            )
            if (hashCacheHit != null &&
                verifyApkArchiveCompatibility(context, hashCacheHit.first) is ApkSignatureComparator.CompatibilityResult.Compatible
            ) {
                val len = hashCacheHit.first.length()
                onProgress(len, len, "verify")
                CachedApkStore.writeMetadata(
                    updatesDir,
                    CachedApkMetadata(info.latestTag, safeApkName, hashCacheHit.second, len),
                )
                CachedApkStore.pruneStaleApks(updatesDir, keepFileName = safeApkName)
                return UpdateDownloadResult.VerifiedApk(hashCacheHit.first, hashCacheHit.second)
            }

            val targetFile = File(updatesDir, safeApkName)
            val partFile = File(updatesDir, "$safeApkName.part").also { it.delete() }
            partialFile = partFile

            val declaredTotal = apk.size.coerceAtLeast(0L)
            val actualHash = if (mirrorBase != null && mirrorHost != null) {
                runCatching {
                    downloadFileWithSha256(
                        urlStr = "$mirrorBase/updates/asset/$safeTag/$encApk",
                        outFile = partFile,
                        fallbackTotalBytes = declaredTotal,
                        maxBytes = UpdaterUrlPolicy.MAX_APK_BYTES,
                        extraAllowedHost = mirrorHost,
                        mirrorHost = mirrorHost,
                        mirrorAuthToken = mirrorAuthToken,
                        isCancelled = isCancelled,
                        onProgress = onProgress,
                    )
                }.getOrElse { err ->
                    if (err is UpdateCancelledException) throw err
                    partFile.delete()
                    downloadFileWithSha256(
                        urlStr = if (UpdaterUrlPolicy.validateUrl(apkFallbackUrl).isSuccess) {
                            apkFallbackUrl
                        } else {
                            "https://github.com/${BuildConfig.GITHUB_REPO}/releases/download/$safeTag/$encApk"
                        },
                        outFile = partFile,
                        fallbackTotalBytes = declaredTotal,
                        maxBytes = UpdaterUrlPolicy.MAX_APK_BYTES,
                        isCancelled = isCancelled,
                        onProgress = onProgress,
                    )
                }
            } else {
                downloadFileWithSha256(
                    urlStr = apkFallbackUrl,
                    outFile = partFile,
                    fallbackTotalBytes = declaredTotal,
                    maxBytes = UpdaterUrlPolicy.MAX_APK_BYTES,
                    isCancelled = isCancelled,
                    onProgress = onProgress,
                )
            }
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
            CachedApkStore.writeMetadata(
                updatesDir,
                CachedApkMetadata(info.latestTag, safeApkName, actualHash, targetFile.length()),
            )
            CachedApkStore.pruneStaleApks(updatesDir, keepFileName = safeApkName)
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

    fun canInstallPackages(context: Context): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || context.packageManager.canRequestPackageInstalls()

    fun launchApkInstallOrPermissionWithResult(context: Context, apkFile: File): InstallLaunchResult {
        if (verifyApkArchiveCompatibility(context, apkFile) !is ApkSignatureComparator.CompatibilityResult.Compatible) {
            return InstallLaunchResult.INCOMPATIBLE_APK
        }
        if (!canInstallPackages(context)) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            return if (runCatching { context.startActivity(settingsIntent) }.isSuccess) {
                InstallLaunchResult.OPENED_UNKNOWN_SOURCES_SETTINGS
            } else {
                InstallLaunchResult.LAUNCH_FAILED
            }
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
        return if (runCatching { context.startActivity(installIntent) }.isSuccess) {
            InstallLaunchResult.LAUNCHED_INSTALLER
        } else {
            InstallLaunchResult.LAUNCH_FAILED
        }
    }

    fun launchApkInstallOrPermissionSettings(context: Context, apkFile: File): Boolean =
        launchApkInstallOrPermissionWithResult(context, apkFile) == InstallLaunchResult.LAUNCHED_INSTALLER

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

    private data class EtagTextResponse(
        val body: String,
        val etag: String?,
        val notModified: Boolean,
    )

    private fun openValidatedConnection(
        initialUrlStr: String,
        accept: String?,
        readTimeoutMs: Int,
        ifNoneMatch: String? = null,
        allowNotModified: Boolean = false,
        extraAllowedHost: String? = null,
        mirrorHost: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean,
    ): HttpURLConnection {
        var currentUrl = UpdaterUrlPolicy.validateUrl(initialUrlStr, extraAllowedHost).getOrElse { err ->
            throw UpdateSecurityException("disallowed_url", err.message ?: "Disallowed URL")
        }
        val cleanToken = mirrorAuthToken?.trim().orEmpty()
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
                if (ifNoneMatch != null) {
                    setRequestProperty("If-None-Match", ifNoneMatch)
                }
                if (cleanToken.isNotEmpty() &&
                    mirrorHost != null &&
                    currentUrl.host.equals(mirrorHost, ignoreCase = true)
                ) {
                    setRequestProperty("Authorization", "Bearer $cleanToken")
                }
            }
            val code = conn.responseCode
            if (allowNotModified && code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return conn
            }
            if (code in 300..399) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (hop == UpdaterUrlPolicy.MAX_REDIRECTS) {
                    throw UpdateSecurityException("too_many_redirects", "Exceeded max redirects (${UpdaterUrlPolicy.MAX_REDIRECTS})")
                }
                currentUrl = UpdaterUrlPolicy.resolveRedirectUrl(currentUrl, loc, extraAllowedHost).getOrElse { err ->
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

    private fun httpGetTextWithEtag(
        urlStr: String,
        maxBytes: Long,
        accept: String?,
        ifNoneMatch: String?,
        extraAllowedHost: String? = null,
        mirrorHost: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean,
    ): EtagTextResponse {
        val conn = openValidatedConnection(
            initialUrlStr = urlStr,
            accept = accept,
            readTimeoutMs = 15_000,
            ifNoneMatch = ifNoneMatch,
            allowNotModified = ifNoneMatch != null,
            extraAllowedHost = extraAllowedHost,
            mirrorHost = mirrorHost,
            mirrorAuthToken = mirrorAuthToken,
            isCancelled = isCancelled,
        )
        return try {
            val code = conn.responseCode
            val etag = conn.getHeaderField("ETag")?.trim()?.takeIf { it.isNotEmpty() }
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return EtagTextResponse(body = "", etag = etag ?: ifNoneMatch, notModified = true)
            }
            val contentLength = conn.contentLengthLong
            if (contentLength > maxBytes) {
                throw UpdateSecurityException("size_exceeded", "Response exceeds max size ($maxBytes bytes)")
            }
            val body = conn.inputStream.use { input ->
                UpdaterStreamReader.readBoundedUtf8(input, maxBytes = maxBytes, isCancelled = isCancelled)
            }
            EtagTextResponse(body = body, etag = etag, notModified = false)
        } finally {
            conn.disconnect()
        }
    }

    internal fun selectReleaseApkAsset(
        assets: List<GitHubAssetDto>,
        buildChannel: String = BuildConfig.BUILD_CHANNEL,
    ): GitHubAssetDto? {
        if (buildChannel.equals("research", ignoreCase = true)) {
            return assets.firstOrNull { it.name.endsWith("-research-release.apk", ignoreCase = true) }
                ?: assets.firstOrNull {
                    it.name.contains("-research-", ignoreCase = true) &&
                        it.name.endsWith(".apk", ignoreCase = true)
                }
        }
        return assets.firstOrNull { it.name.endsWith("-universal-release.apk", ignoreCase = true) }
            ?: assets.firstOrNull {
                it.name.endsWith("-release.apk", ignoreCase = true) &&
                    !it.name.contains("-research-", ignoreCase = true)
            }
            ?: assets.firstOrNull {
                it.name.endsWith(".apk", ignoreCase = true) &&
                    !it.name.contains("-research-", ignoreCase = true)
            }
    }

    private fun httpGetText(
        urlStr: String,
        maxBytes: Long,
        accept: String?,
        extraAllowedHost: String? = null,
        mirrorHost: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean,
    ): String = httpGetTextWithEtag(
        urlStr = urlStr,
        maxBytes = maxBytes,
        accept = accept,
        ifNoneMatch = null,
        extraAllowedHost = extraAllowedHost,
        mirrorHost = mirrorHost,
        mirrorAuthToken = mirrorAuthToken,
        isCancelled = isCancelled,
    ).body

    private fun downloadFileWithSha256(
        urlStr: String,
        outFile: File,
        fallbackTotalBytes: Long,
        maxBytes: Long,
        extraAllowedHost: String? = null,
        mirrorHost: String? = null,
        mirrorAuthToken: String? = null,
        isCancelled: () -> Boolean,
        onProgress: (downloadedBytes: Long, totalBytes: Long, stage: String) -> Unit,
    ): String {
        val conn = openValidatedConnection(
            initialUrlStr = urlStr,
            accept = "application/octet-stream,*/*",
            readTimeoutMs = 30_000,
            extraAllowedHost = extraAllowedHost,
            mirrorHost = mirrorHost,
            mirrorAuthToken = mirrorAuthToken,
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
