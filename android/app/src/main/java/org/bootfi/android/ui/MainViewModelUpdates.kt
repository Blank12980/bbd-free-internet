package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.InstallLaunchResult
import org.bootfi.android.data.SemVer
import org.bootfi.android.data.UpdateCheckResult
import org.bootfi.android.data.UpdateDownloadResult
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.ui.components.ToastTone
import java.io.File

internal fun MainViewModel.restoreCachedUpdateState(ctx: Context) {
    val cached = profileRepo.getCachedUpdateInfo() ?: return
    val curVer = SemVer.parseForUpdateComparison(BuildConfig.VERSION_NAME)
    val cachedVer = SemVer.parseForUpdateComparison(cached.latestTag)
    if (curVer == null || cachedVer == null || cachedVer <= curVer) {
        profileRepo.saveCachedUpdateInfo(null)
        GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
        cachedVerifiedApkFile = null
        _updateCachedApkReady.value = false
        _updateCachedSha256.value = null
        return
    }
    val activeInfo = cached.copy(isUpdateAvailable = true)
    _updateInfo.value = activeInfo
    val hit = GitHubUpdater.findReadyCachedApk(ctx, activeInfo)
    if (hit != null) {
        cachedVerifiedApkFile = hit.first
        _updateCachedApkReady.value = true
        _updateCachedSha256.value = hit.second
        _updateStatus.value = UpdateStatus.READY_TO_INSTALL
    } else {
        cachedVerifiedApkFile = null
        _updateCachedApkReady.value = false
        _updateCachedSha256.value = null
        _updateStatus.value = UpdateStatus.AVAILABLE
    }
    val lastPrompted = profileRepo.getLastPromptedUpdateTag()
    if (UpdateNotificationPolicy.shouldAutoShowModal(
            info = activeInfo,
            lastPromptedTag = lastPrompted,
            onboardingDone = _onboardingDone.value,
            needsRecovery = _profileLoadResult.value !is ProfileLoadResult.Ready,
        )
    ) {
        profileRepo.setLastPromptedUpdateTag(activeInfo.latestTag)
        _showUpdateModal.value = true
    }
}

internal fun MainViewModel.openUpdateModalImpl() {
    val info = _updateInfo.value ?: return
    if (info.isUpdateAvailable) {
        _showUpdateModal.value = true
    }
}

internal fun MainViewModel.dismissUpdateModalImpl() {
    _showUpdateModal.value = false
    _updateInfo.value?.let { info ->
        if (info.isUpdateAvailable) {
            profileRepo.setLastPromptedUpdateTag(info.latestTag)
        }
    }
}

internal fun MainViewModel.onAppResumedForPendingUpdateImpl() {
    if (!pendingInstallAfterPermission) return
    val ctx = getApplication<Application>()
    if (!GitHubUpdater.canInstallPackages(ctx)) return
    pendingInstallAfterPermission = false
    _updateWaitingInstallPermission.value = false
    viewModelScope.launch(Dispatchers.IO) {
        val info = _updateInfo.value
        val cachedFile = cachedVerifiedApkFile?.takeIf { it.isFile && it.length() > 0L }
            ?: info?.let { GitHubUpdater.findReadyCachedApk(ctx, it)?.also { h ->
                cachedVerifiedApkFile = h.first
                _updateCachedApkReady.value = true
                _updateCachedSha256.value = h.second
            }?.first }
            ?: return@launch
        val sha = _updateCachedSha256.value ?: ""
        launchCachedApkInstall(ctx, cachedFile, sha)
    }
}

internal fun MainViewModel.cancelUpdateOperationImpl() {
    updateCheckCancelled.set(true)
    updateDownloadCancelled.set(true)
    updateCheckJob?.cancel()
    updateDownloadJob?.cancel()
    updateCheckJob = null
    updateDownloadJob = null
    _updateChecking.value = false
    _updateDownloading.value = false
    _updateProgress.value = null
    if (cachedVerifiedApkFile?.isFile == true && _updateCachedApkReady.value) {
        _updateStatus.value = UpdateStatus.READY_TO_INSTALL
        _updateStatusMsg.value = null
    } else {
        _updateStatus.value = UpdateStatus.CANCELLED
        _updateStatusMsg.value = "CANCELLED"
    }
}

internal fun MainViewModel.checkForUpdatesImpl(quiet: Boolean) {
    if (_updateChecking.value) return
    updateCheckCancelled.set(false)
    _updateChecking.value = true
    val prevInfo = _updateInfo.value
    val prevStatus = _updateStatus.value
    if (!quiet || prevInfo == null || !prevInfo.isUpdateAvailable) {
        _updateStatus.value = UpdateStatus.CHECKING
    }
    if (!quiet) _updateStatusMsg.value = null
    updateCheckJob = viewModelScope.launch(Dispatchers.IO) {
        val ctx = getApplication<Application>()
        val delayMs = _dev.value.artificialDelayMs
        if (!quiet && delayMs > 0L) delay(delayMs)
        val nowMs = System.currentTimeMillis()
        val cached = profileRepo.getCachedUpdateInfo()
        val mirror = personalWorkerMirrorCredentials()
        when (
            val res = GitHubUpdater.fetchLatestRelease(
                cachedEtag = cached?.etag,
                cachedInfo = cached,
                mirrorBaseUrl = mirror?.first,
                mirrorAuthToken = mirror?.second,
                isCancelled = { updateCheckCancelled.get() },
            )
        ) {
            is UpdateCheckResult.Success -> {
                refreshRecentReleases()
                val updatedConsent = profileRepo.updatePrivacyConsents {
                    it.copy(lastAutoUpdateCheckMs = nowMs)
                }
                _privacyConsents.value = updatedConsent
                _updateInfo.value = res.info
                if (updateCheckCancelled.get()) {
                    _updateStatus.value = UpdateStatus.CANCELLED
                } else if (!res.info.isUpdateAvailable) {
                    profileRepo.saveCachedUpdateInfo(null)
                    GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
                    cachedVerifiedApkFile = null
                    _updateCachedApkReady.value = false
                    _updateCachedSha256.value = null
                    _showUpdateModal.value = false
                    _updateStatus.value = UpdateStatus.UP_TO_DATE
                    _updateStatusMsg.value = if (!quiet) "UP_TO_DATE" else null
                } else {
                    profileRepo.saveCachedUpdateInfo(res.info)
                    val hit = GitHubUpdater.findReadyCachedApk(ctx, res.info)
                    if (hit != null) {
                        cachedVerifiedApkFile = hit.first
                        _updateCachedApkReady.value = true
                        _updateCachedSha256.value = hit.second
                        _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                    } else {
                        cachedVerifiedApkFile = null
                        _updateCachedApkReady.value = false
                        _updateCachedSha256.value = null
                        _updateStatus.value = UpdateStatus.AVAILABLE
                    }
                    val lastPrompted = profileRepo.getLastPromptedUpdateTag()
                    val autoShow = UpdateNotificationPolicy.shouldAutoShowModal(
                        info = res.info,
                        lastPromptedTag = lastPrompted,
                        onboardingDone = _onboardingDone.value,
                        needsRecovery = _profileLoadResult.value !is ProfileLoadResult.Ready,
                    )
                    if (!quiet || autoShow) {
                        profileRepo.setLastPromptedUpdateTag(res.info.latestTag)
                        _showUpdateModal.value = true
                    }
                }
            }
            is UpdateCheckResult.Failure -> {
                if (updateCheckCancelled.get()) {
                    _updateStatus.value = UpdateStatus.CANCELLED
                    if (!quiet) _updateStatusMsg.value = "CANCELLED"
                } else if (quiet && prevInfo != null && prevInfo.isUpdateAvailable) {
                    _updateStatus.value = if (_updateCachedApkReady.value) {
                        UpdateStatus.READY_TO_INSTALL
                    } else if (prevStatus != UpdateStatus.CHECKING) {
                        prevStatus
                    } else {
                        UpdateStatus.AVAILABLE
                    }
                } else {
                    _updateStatus.value = UpdateStatus.FAILED
                    if (!quiet) {
                        val tr = BootfiErrorTranslator.translateError(res.message, isRussianUi())
                        _updateStatusMsg.value = tr
                        pushToast(appStr(R.string.adv_updates_title), tr, ToastTone.ERR)
                    }
                }
            }
        }
        _updateChecking.value = false
    }
}

internal suspend fun MainViewModel.launchCachedApkInstall(ctx: Context, file: File, sha256Hex: String) {
    val launchResult = withContext(Dispatchers.Main) {
        try {
            GitHubUpdater.launchApkInstallOrPermissionWithResult(ctx, file)
        } catch (ce: kotlinx.coroutines.CancellationException) {
            throw ce
        } catch (_: Throwable) {
            InstallLaunchResult.LAUNCH_FAILED
        }
    }
    when (launchResult) {
        InstallLaunchResult.LAUNCHED_INSTALLER -> {
            pendingInstallAfterPermission = false
            _updateWaitingInstallPermission.value = false
            _updateStatus.value = UpdateStatus.READY_TO_INSTALL
            _updateStatusMsg.value = "INSTALL_LAUNCHED"
        }
        InstallLaunchResult.OPENED_UNKNOWN_SOURCES_SETTINGS -> {
            pendingInstallAfterPermission = true
            _updateWaitingInstallPermission.value = true
            _updateStatus.value = UpdateStatus.READY_TO_INSTALL
            _updateStatusMsg.value = "INSTALL_PERM_NEEDED"
            withContext(Dispatchers.Main) {
                pushToast(
                    title = appStr(R.string.adv_update_verified),
                    detail = appStr(R.string.upd_perm_resume_hint),
                    tone = ToastTone.WARN,
                )
            }
        }
        InstallLaunchResult.LAUNCH_FAILED -> {
            _updateStatus.value = UpdateStatus.FAILED
            _updateStatusMsg.value = "INSTALL_LAUNCH_FAILED"
            withContext(Dispatchers.Main) {
                pushToast(
                    title = appStr(R.string.upd_status_failed),
                    detail = "INSTALL_LAUNCH_FAILED",
                    tone = ToastTone.ERR,
                )
            }
        }
        InstallLaunchResult.INCOMPATIBLE_APK -> {
            file.delete()
            GitHubUpdater.clearObsoleteCachedApks(ctx, keepFileName = null)
            cachedVerifiedApkFile = null
            _updateCachedApkReady.value = false
            _updateCachedSha256.value = null
            _updateStatus.value = UpdateStatus.FAILED
            _updateStatusMsg.value = appStr(R.string.upd_status_failed)
        }
    }
    if (launchResult == InstallLaunchResult.LAUNCHED_INSTALLER && sha256Hex.isNotBlank()) {
        withContext(Dispatchers.Main) {
            pushToast(
                title = appStr(R.string.adv_update_verified),
                detail = "SHA-256: ${sha256Hex.take(12)}…",
                tone = ToastTone.OK,
            )
        }
    }
}

internal fun MainViewModel.downloadAndInstallUpdateImpl() {
    val info = _updateInfo.value ?: return
    if (_updateDownloading.value) return
    val ctx = getApplication<Application>()
    val cachedHit = cachedVerifiedApkFile?.takeIf { it.isFile && it.length() > 0L }?.let {
        it to (_updateCachedSha256.value ?: "")
    }
    if (cachedHit != null) {
        viewModelScope.launch(Dispatchers.IO) {
            val validated = GitHubUpdater.findReadyCachedApk(ctx, info)
            if (validated != null) {
                cachedVerifiedApkFile = validated.first
                _updateCachedApkReady.value = true
                _updateCachedSha256.value = validated.second
                launchCachedApkInstall(ctx, validated.first, validated.second)
            } else {
                cachedVerifiedApkFile = null
                _updateCachedApkReady.value = false
                startNetworkApkDownload(ctx, info)
            }
        }
        return
    }
    startNetworkApkDownload(ctx, info)
}

internal fun MainViewModel.startNetworkApkDownload(ctx: Context, info: AppUpdateInfo) {
    updateDownloadCancelled.set(false)
    _updateDownloading.value = true
    _updateStatus.value = UpdateStatus.DOWNLOADING
    _updateProgress.value = UpdateDownloadProgress("download", 0f, 0L, info.apkAsset?.size ?: 0L)
    _updateStatusMsg.value = null
    updateDownloadJob = viewModelScope.launch(Dispatchers.IO) {
        val mirror = personalWorkerMirrorCredentials()
        val dl = GitHubUpdater.downloadAndVerifyApk(
            context = ctx,
            info = info,
            mirrorBaseUrl = mirror?.first,
            mirrorAuthToken = mirror?.second,
            isCancelled = { updateDownloadCancelled.get() },
        ) { bytes, total, stage ->
            if (stage == "verify") {
                _updateStatus.value = UpdateStatus.VERIFYING
            }
            val frac = if (total > 0L) (bytes.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f
            _updateProgress.value = UpdateDownloadProgress(stage, frac, bytes, total)
        }
        when (dl) {
            is UpdateDownloadResult.VerifiedApk -> {
                cachedVerifiedApkFile = dl.file
                _updateCachedApkReady.value = true
                _updateCachedSha256.value = dl.sha256Hex
                _updateStatus.value = UpdateStatus.READY_TO_INSTALL
                _updateProgress.value = null
                _updateDownloading.value = false
                launchCachedApkInstall(ctx, dl.file, dl.sha256Hex)
                return@launch
            }
            UpdateDownloadResult.Cancelled -> {
                _updateStatus.value = UpdateStatus.CANCELLED
                _updateStatusMsg.value = "CANCELLED"
            }
            is UpdateDownloadResult.Failure -> {
                _updateStatus.value = UpdateStatus.FAILED
                val tr = BootfiErrorTranslator.translateError(dl.message, isRussianUi())
                _updateStatusMsg.value = tr
                withContext(Dispatchers.Main) {
                    pushToast(appStr(R.string.adv_updates_title), tr, ToastTone.ERR)
                }
            }
        }
        _updateProgress.value = null
        _updateDownloading.value = false
    }
}
