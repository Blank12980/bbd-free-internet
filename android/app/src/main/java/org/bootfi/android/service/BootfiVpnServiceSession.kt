package org.bootfi.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.CanonicalTunSignature
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.QualityHistoryStore
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.TunReconfigAction
import org.bootfi.android.data.TunRebuildClassifier
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.data.requiresInTunLanEnforcement
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.EffectiveFieldDiff
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.StartSessionResponseDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.UpdatePolicyResponseDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.ui.MainActivity
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal fun BootfiVpnService.handleStartCommand(cmd: VpnCommand.Start) {
    if (activeSessionId != null) {
        refreshDiagnostics()
        return
    }
    val hasConsent = VpnService.prepare(this) == null
    lifecycleState = VpnLifecycleStateMachine.onStartRequested(lifecycleState, cmd.commandId, hasConsent)
    if (!hasConsent) {
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.AWAITING_PERMISSION,
                stopReason = VpnStopReason.REVOKED_BY_SYSTEM,
                lastError = getString(R.string.error_vpn_revoked),
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
            )
        }
        requestTileRefresh()
        stopSelfSafely(cmd.startId)
        return
    }

    val profile = loadReadyProfileForVpn().getOrElse { err ->
        val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.RECOVERY_REQUIRED
        applyTracker.onRecoveryRequired()
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, reason)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = reason,
                lastError = err.message,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(cmd.startId)
        return
    }

    val secJson = exportSecretsForProfileChecked(profile).getOrElse { err ->
        val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.ERROR
        if (reason == VpnStopReason.KEYSTORE_LOCKED && !isUserUnlockedSafe() && !cancelPendingStart.get()) {
            waitingForUserUnlock = true
            BootfiVpnService.updateGlobalState {
                it.copy(
                    runState = VpnRunState.RECONFIGURING,
                    stopReason = reason,
                    lastError = err.message,
                )
            }
            return
        }
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, reason)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = reason,
                lastError = err.message,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(cmd.startId)
        return
    }

    startSessionInternal(
        commandId = cmd.commandId,
        profile = profile,
        secJson = secJson,
        isReconfigure = false,
        startId = cmd.startId,
        isRecovery = cmd.isRecovery,
    )
}

internal fun BootfiVpnService.handlePauseCommand(cmd: VpnCommand.Pause) {
    if (cancelPendingStart.get() || !profileRepo.isVpnDesiredRunning()) return
    pauseResumeJob?.cancel()
    userPausedRef.set(true)
    pauseReason = cmd.reason
    pauseUntilEpochMs = cmd.durationMs?.takeIf { it > 0L }?.let { System.currentTimeMillis() + it }
    reconnectJob?.cancel()
    profileRepo.recordLifecycleBreadcrumb("pause:${cmd.reason}")
    stopSessionInternal(
        revokedBySystem = false,
        stopServiceAfter = false,
        isReconfigure = true,
        stopStartId = latestStartId.get(),
    )
    val notifText = if (cmd.reason.startsWith("bank_app:")) {
        getString(R.string.notif_paused_bank)
    } else {
        getString(R.string.notif_paused_5m)
    }
    promoteToForegroundSafely(
        contentText = notifText,
        publicSummaryText = getString(R.string.notif_public_paused),
        lockdown = isLockdownEnabled,
    )
    BootfiVpnService.updateGlobalState {
        it.copy(
            runState = VpnRunState.STOPPED,
            sessionId = null,
            isPaused = true,
            pauseUntilEpochMs = pauseUntilEpochMs,
            pauseReason = cmd.reason,
            lastError = null,
            diagnostics = DiagnosticSnapshotDto(active = false),
        )
    }
    requestTileRefresh()
    val dur = cmd.durationMs
    if (dur != null && dur > 0L) {
        pauseResumeJob = serviceScope.launch {
            delay(dur)
            if (isActive && isUserPaused() && !cancelPendingStart.get() && profileRepo.isVpnDesiredRunning()) {
                commandChannel.trySend(VpnCommand.Resume(commandSeq.incrementAndGet(), "pause_timer_expired"))
            }
        }
    }
}

internal fun BootfiVpnService.handleResumeCommand(cmd: VpnCommand.Resume) {
    pauseResumeJob?.cancel()
    pauseResumeJob = null
    if (!isUserPaused() && activeSessionId != null) return
    userPausedRef.set(false)
    pauseUntilEpochMs = null
    pauseReason = null
    profileRepo.recordLifecycleBreadcrumb("resume:${cmd.reason}")
    BootfiVpnService.updateGlobalState {
        it.copy(
            isPaused = false,
            pauseUntilEpochMs = null,
            pauseReason = null,
        )
    }
    if (!cancelPendingStart.get() && profileRepo.isVpnDesiredRunning()) {
        handleStartCommand(
            VpnCommand.Start(
                commandId = cmd.commandId,
                startId = latestStartId.get(),
                isRecovery = true,
            ),
        )
    }
}

internal fun BootfiVpnService.startSessionInternal(
    commandId: Long,
    profile: ProfileConfig,
    secJson: String,
    isReconfigure: Boolean,
    canonicalProfileForRollback: ProfileConfig = profile,
    startId: Int = latestStartId.get(),
    isRecovery: Boolean = false,
): Boolean {
    // Ensure initial NetworkMonitor snapshot completed before reading MTU/IPv6/transport on cold start.
    networkMonitor?.refreshNow()
    val netGen = networkMonitor?.state?.value?.generation ?: 1L
    val attempt = applyTracker.beginApply(
        sessionId = 0L,
        profile = canonicalProfileForRollback,
        networkGeneration = netGen,
    )

    BootfiVpnService.updateGlobalState {
        it.copy(
            runState = if (isReconfigure) VpnRunState.RECONFIGURING else VpnRunState.STARTING,
            stopReason = VpnStopReason.NONE,
            isAlwaysOn = isAlwaysOn,
            isLockdownEnabled = isLockdownEnabled,
            lastError = null,
            applyStatus = applyTracker.snapshot(),
        )
    }
    requestTileRefresh()

    if (cancelPendingStart.get()) {
        applyTracker.onSessionStopped()
        lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = lifecycleState.stopReason,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(startId)
        return false
    }

    updateRulePackageCache(profile)
    val pfd = establishTun(profile)
    if (pfd == null) {
        applyTracker.onApplyFailed(attempt, "tun_establish_failed", previousInterfaceStillAlive = false)
        if ((isReconfigure || isRecovery) && !cancelPendingStart.get() && !isUserPaused() && profileRepo.isVpnDesiredRunning()) {
            scheduleResilientReconnect("tun_establish_failed")
            return false
        }
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.ERROR,
                stopReason = VpnStopReason.ERROR,
                lastError = getString(R.string.error_tun_establish),
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(startId)
        return false
    }

    val tunTracker = OwnedTunFd(
        originalPfd = pfd,
        closeOriginal = { handle -> handle.close() },
        closeRawFd = { fd -> runCatching { ParcelFileDescriptor.adoptFd(fd).close() } },
    )
    synchronized(tunCloseLock) {
        ownedTun = tunTracker
    }

    val effMtu = computeEffectiveTunMtu(profile)
    val effV6 = computeEffectiveIpv6(profile)
    val tunSig = TunSignatureHash.buildCanonicalSignature(
        profile = profile,
        effectiveTunMtu = effMtu,
        effectiveIpv6 = effV6,
        apiLevel = Build.VERSION.SDK_INT,
    )

    val dupFd = runCatching { pfd.dup().detachFd() }.getOrElse { -1 }
    if (dupFd < 0) {
        closeOwnedTunSafely()
        applyTracker.onApplyFailed(attempt, "tun_dup_failed", previousInterfaceStillAlive = false)
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.ERROR,
                stopReason = VpnStopReason.ERROR,
                lastError = getString(R.string.error_tun_dup),
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(startId)
        return false
    }
    tunTracker.attachDupBeforeNative(dupFd)

    if (cancelPendingStart.get()) {
        closeOwnedTunSafely()
        applyTracker.onSessionStopped()
        lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = lifecycleState.stopReason,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(startId)
        return false
    }

    val consents = profileRepo.getPrivacyConsents()
    val overlaySnapshot = synchronized(overlayLock) { currentAutoOverlay }
    val effective = EffectiveConfigurationResolver.resolve(
        userProfile = profile,
        consents = consents,
        overlay = overlaySnapshot,
        strategyControlMode = profileRepo.getStrategyControlMode(),
        currentNetworkGeneration = netGen,
    )
    val activeOverlayNow = synchronized(overlayLock) {
        if (currentAutoOverlay == overlaySnapshot) {
            currentAutoOverlay = effective.activeOverlay
        }
        currentAutoOverlay
    }
    val runtimeProfile = effective.runtimeProfile
    val cfgJson = BootfiJson.encodeToString(runtimeProfile)
    val callbacks = object : NativeCallbacks {
        override fun protectSocket(fd: Int): Boolean = protect(fd)

        override fun getConnectionOwnerUid(
            protocol: Int,
            srcIp: String,
            srcPort: Int,
            dstIp: String,
            dstPort: Int,
        ): Int = resolveOwnerUid(protocol, srcIp, srcPort, dstIp, dstPort)

        override fun getPackageForUid(uid: Int): String = resolvePackageForUid(uid)

        override fun onEngineEvent(eventJson: String) {
            handleNativeEvent(eventJson)
        }
    }

    // Rust takes ownership of dupFd and closes it on both success and failure inside nativeStartSessionWithPlugins.
    val pluginsJson = BootfiSharedStores.pluginRepository(applicationContext).buildRuntimeSpecJson(consents)
    tunTracker.markDupTransferredToRust()
    val respRaw = NativeEngine.nativeStartSessionWithPlugins(
        dupFd,
        cfgJson,
        secJson,
        pluginsJson,
        packageName,
        callbacks,
    )
    val resp = runCatching { BootfiJson.decodeFromString<StartSessionResponseDto>(respRaw) }
        .getOrNull()

    if (resp?.ok == true && resp.sessionId != null) {
        if (cancelPendingStart.get() || (!isReconfigure && lifecycleState.stopRequestedDuringStart)) {
            runCatching { NativeEngine.nativeStopSession(resp.sessionId) }
            synchronized(tunCloseLock) {
                tunTracker.closeOriginalOnce()
                if (ownedTun === tunTracker) ownedTun = null
            }
            activeSessionId = null
            activeSessionProfile = null
            appliedOverlayActiveInRust = false
            activeTunSignature = null
            applyTracker.onSessionStopped()
            lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
            BootfiVpnService.updateGlobalState {
                it.copy(
                    runState = lifecycleState.runState,
                    stopReason = lifecycleState.stopReason,
                    sessionId = null,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelfSafely(startId)
            return false
        }

        activeSessionId = resp.sessionId
        reconnectAttempts.set(0)
        reconnectJob?.cancel()
        activeSessionProfile = runtimeProfile
        cachedUserProfileForHealth = canonicalProfileForRollback ?: runtimeProfile
        appliedOverlayActiveInRust = (activeOverlayNow != null)
        activeTunSignature = tunSig
        synchronized(schedulerLock) {
            schedulerState = SchedulerState()
        }
        pushPowerStateToNative()
        BootfiSiteAccessibilityService.trackingEnabled =
            consents.allowDeviceActivityTracking && consents.allowBrowserAccessibilityTracking
        if (consents.allowDeviceActivityTracking) {
            runCatching { NativeEngine.nativeSetSiteTrackingEnabled(resp.sessionId, true) }
        }
        applyTracker.onApplySucceeded(attempt, policyVersion = 1L)
        historyStore.record(
            category = QualityEventCategory.LIFECYCLE,
            outcome = "started",
            reasonCode = "policy_applied",
            retention = consents.historyRetention,
            nowMs = System.currentTimeMillis(),
        )
        lifecycleState = if (isReconfigure) {
            lifecycleState.copy(runState = VpnRunState.RUNNING, sessionId = resp.sessionId, stopReason = VpnStopReason.NONE)
        } else {
            VpnLifecycleStateMachine.onStartSucceeded(lifecycleState, commandId, resp.sessionId)
        }

        networkMonitor?.state?.value?.let { net ->
            notifyNativeNetworkChangeIfNewer(resp.sessionId, net, "start")
        }
        promoteToForeground(
            contentText = getString(R.string.notif_running),
            publicSummaryText = getString(R.string.notif_public_active),
            lockdown = isLockdownEnabled,
        )
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.RUNNING,
                stopReason = VpnStopReason.NONE,
                sessionId = resp.sessionId,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                hasOtherActiveVpn = false,
                lastError = null,
                applyStatus = applyTracker.snapshot(),
                activeAutoOverride = currentAutoOverlay,
                effectiveDiffs = effective.diffs,
                historySyncSeq = it.historySyncSeq + 1L,
            )
        }
        requestTileRefresh()
        refreshDiagnostics()
        startDiagnosticsPolling()
        startPeriodicHealthMonitor()
        scheduleAutonomousTune(forceProbe = false)
        return true
    } else {
        synchronized(tunCloseLock) {
            tunTracker.closeOriginalOnce()
            if (ownedTun === tunTracker) ownedTun = null
        }
        activeSessionId = null
        activeSessionProfile = null
        appliedOverlayActiveInRust = false
        activeTunSignature = null
        val errMsg = BootfiErrorTranslator.translateError(
            resp?.error ?: "Native startup failed",
            isRussianUi(),
        )
        applyTracker.onApplyFailed(attempt, resp?.error ?: "native_startup_failed", previousInterfaceStillAlive = false)
        if ((isReconfigure || isRecovery) && !cancelPendingStart.get() && !isUserPaused() && profileRepo.isVpnDesiredRunning()) {
            scheduleResilientReconnect("native_startup_failed")
            return false
        }
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.ERROR,
                stopReason = VpnStopReason.ERROR,
                sessionId = null,
                lastError = errMsg,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        stopSelfSafely(startId)
        return false
    }
}

internal fun BootfiVpnService.handleStopCommand(cmd: VpnCommand.Stop) {
    stopSessionInternal(
        revokedBySystem = cmd.revokedBySystem,
        stopServiceAfter = true,
        stopStartId = cmd.startId,
    )
}

internal fun BootfiVpnService.stopSessionInternal(
    revokedBySystem: Boolean,
    stopServiceAfter: Boolean,
    isReconfigure: Boolean = false,
    stopStartId: Int = latestStartId.get(),
) {
    diagPollJob?.cancel()
    diagPollJob = null
    periodicHealthJob?.cancel()
    periodicHealthJob = null
    autoTuneSeq.incrementAndGet()
    runCatching { diagnosticsSession.cancel() }
    autoTuneJob?.cancel()
    autoTuneJob = null
    retryTuneJob?.cancel()
    retryTuneJob = null
    networkSettleJob?.cancel()
    synchronized(schedulerLock) {
        recoveryJob?.cancel()
        recovery.align(null)
        pausedContext = null
        routeTrials.clear()
        heldForSession = false
        synchronized(overlayLock) { currentAutoOverlay = null }
        beforeProbe = null
        schedulerState = AutoTuneScheduler.reduce(
            state = schedulerState,
            event = SchedulerEvent.Invalidate("session_stopped"),
            monotonicNowMs = SystemClock.elapsedRealtime(),
            budget = currentSchedulerBudget(),
        ).first
    }
    lastNotifiedRunState = null
    lastNotifContentText = null
    lastNotifLockdown = null
    lastNotifUpdateMs = 0L

    val sid = activeSessionIdRef.getAndSet(null)
    activeSessionProfile = null
    cachedUserProfileForHealth = null
    appliedOverlayActiveInRust = false
    activeTunSignature = null
    synchronized(networkGenNotifyLock) {
        lastNotifiedNetworkGen = 0L
    }
    if (sid != null) {
        if (profileRepo.getPrivacyConsents().allowDeviceActivityTracking) {
            val drainedJson = runCatching { NativeEngine.nativeDrainSiteVisits(sid) }.getOrNull()
            if (!drainedJson.isNullOrBlank() && drainedJson != "[]") {
                val records = runCatching {
                    BootfiJson.decodeFromString<List<org.bootfi.android.model.VpnSiteVisitDto>>(drainedJson)
                }.getOrDefault(emptyList())
                if (records.isNotEmpty()) {
                    BootfiSharedStores.wellbeingStore(applicationContext)
                        .ingestVpnSiteVisits(records, System.currentTimeMillis())
                }
            }
        }
        runCatching { NativeEngine.nativeStopSession(sid) }
    }
    closeOwnedTunSafely()
    applyTracker.onSessionStopped()
    if (!isReconfigure) {
        lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = revokedBySystem)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = lifecycleState.stopReason,
                sessionId = null,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                lastError = if (revokedBySystem) getString(R.string.error_vpn_revoked) else null,
                diagnostics = DiagnosticSnapshotDto(active = false),
                applyStatus = applyTracker.snapshot(),
            )
        }
        syncAutoTuneSnapshotIdle()
        requestTileRefresh()
    } else {
        BootfiVpnService.updateGlobalState {
            it.copy(
                sessionId = null,
                diagnostics = DiagnosticSnapshotDto(active = false),
            )
        }
    }
    if (stopServiceAfter) {
        synchronized(foregroundLock) {
            if (cancelPendingStart.get()) {
                stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE)
                stopSelfSafely(latestStartId.get())
            }
        }
    }
}

internal fun BootfiVpnService.handleReloadCommand(automatic: Boolean = false): Boolean {
    val sid = activeSessionId
    val readyProfileRaw = loadReadyProfileForVpn().getOrElse { err ->
        val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.RECOVERY_REQUIRED
        applyTracker.onRecoveryRequired()
        BootfiVpnService.updateGlobalState {
            it.copy(
                lastError = err.message,
                stopReason = reason,
                applyStatus = applyTracker.snapshot(),
            )
        }
        return false
    }
    val consents = profileRepo.getPrivacyConsents()
    val netGenNow = networkMonitor?.state?.value?.generation ?: 1L
    val overlaySnapshot = synchronized(overlayLock) { currentAutoOverlay }
    val effective = EffectiveConfigurationResolver.resolve(
        userProfile = readyProfileRaw,
        consents = consents,
        overlay = overlaySnapshot,
        strategyControlMode = profileRepo.getStrategyControlMode(),
        currentNetworkGeneration = netGenNow,
    )
    val activeOverlayNow = synchronized(overlayLock) {
        if (currentAutoOverlay == overlaySnapshot) {
            currentAutoOverlay = effective.activeOverlay
        }
        currentAutoOverlay
    }
    val readyProfile = effective.runtimeProfile

    if (sid == null) {
        applyTracker.onDesiredProfileChanged(readyProfileRaw, serviceRunning = false)
        BootfiVpnService.updateGlobalState {
            it.copy(
                applyStatus = applyTracker.snapshot(),
                activeAutoOverride = activeOverlayNow,
                effectiveDiffs = effective.diffs,
            )
        }
        return false
    }

    applyTracker.onDesiredProfileChanged(readyProfileRaw, serviceRunning = true)
    val secJson = exportSecretsForProfileChecked(readyProfile).getOrElse { err ->
        val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.ERROR
        applyTracker.onApplyFailed(null, err.message ?: "secret_unavailable", previousInterfaceStillAlive = true)
        BootfiVpnService.updateGlobalState {
            it.copy(
                lastError = err.message,
                stopReason = reason,
                applyStatus = applyTracker.snapshot(),
            )
        }
        return false
    }

    val action = TunRebuildClassifier.classify(
        activeTunSignature = activeTunSignature,
        activeProfile = activeSessionProfile,
        candidateProfile = readyProfile,
        candidateEffectiveMtu = computeEffectiveTunMtu(readyProfile),
        candidateEffectiveIpv6 = computeEffectiveIpv6(readyProfile),
        apiLevel = Build.VERSION.SDK_INT,
    )

    fun reconcileAutoTune() {
        val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
        val context = buildAutoTuneContext(readyProfileRaw, consents, net)
        val previous = synchronized(schedulerLock) { schedulerState.activeContext }
        if ((previous != null && previous != context) ||
            (previous == null && BootfiVpnService.globalState.value.autoTune.phase == AutoTunePhase.EXTERNAL_PROXY)
        ) {
            scheduleAutonomousTune(forceProbe = false)
        }
    }

    when (action) {
        TunReconfigAction.NO_OP -> {
            BootfiVpnService.updateGlobalState {
                it.copy(
                    applyStatus = applyTracker.snapshot(),
                    activeAutoOverride = activeOverlayNow,
                    effectiveDiffs = effective.diffs,
                )
            }
            reconcileAutoTune()
            refreshDiagnostics()
        }
        TunReconfigAction.ENGINE_POLICY_ONLY -> {
            updateRulePackageCache(readyProfile)
            val netGen = networkMonitor?.state?.value?.generation ?: 1L
            val attempt = applyTracker.beginApply(sid, readyProfileRaw, netGen)
            BootfiVpnService.updateGlobalState { it.copy(applyStatus = applyTracker.snapshot()) }

            val cfgJson = BootfiJson.encodeToString(readyProfile)
            val pluginsJson = BootfiSharedStores.pluginRepository(applicationContext).buildRuntimeSpecJson(consents)
            val raw = NativeEngine.nativeUpdatePolicyWithPlugins(sid, cfgJson, secJson, pluginsJson, packageName)
            val parsed = runCatching { BootfiJson.decodeFromString<UpdatePolicyResponseDto>(raw) }
                .getOrNull()
            if (parsed?.ok == true) {
                activeSessionProfile = readyProfile
                cachedUserProfileForHealth = readyProfileRaw
                appliedOverlayActiveInRust = (activeOverlayNow != null)
                val diagSnap = BootfiVpnService.globalState.value.diagnostics
                applyTracker.onApplySucceeded(
                    attempt = attempt,
                    policyVersion = parsed.policyVersion ?: (diagSnap.policyVersion + 1L),
                    initialUsefulBytes = diagSnap.totalUpBytes + diagSnap.totalDownBytes,
                    initialCriticalFailures = diagSnap.nodes.values.sumOf { it.failureCount }
                        .coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                )
                historyStore.record(
                    category = QualityEventCategory.POLICY,
                    outcome = "applied",
                    reasonCode = "engine_policy_only",
                    retention = consents.historyRetention,
                    nowMs = System.currentTimeMillis(),
                )
                BootfiVpnService.updateGlobalState {
                    it.copy(
                        lastError = null,
                        applyStatus = applyTracker.snapshot(),
                        activeAutoOverride = activeOverlayNow,
                        effectiveDiffs = effective.diffs,
                        historySyncSeq = it.historySyncSeq + 1L,
                    )
                }
                reconcileAutoTune()
                refreshDiagnostics()
            } else {
                val errMsg = parsed?.error?.let { BootfiErrorTranslator.translateError(it, isRussianUi()) }
                    ?: getString(R.string.apply_phase_failed)
                applyTracker.onApplyFailed(
                    attempt = attempt,
                    errorCode = parsed?.error ?: "policy_update_failed",
                    previousInterfaceStillAlive = true,
                )
                BootfiVpnService.updateGlobalState {
                    it.copy(
                        lastError = errMsg,
                        applyStatus = applyTracker.snapshot(),
                    )
                }
                return false
            }
        }
        TunReconfigAction.REBUILD_TUN -> {
            // A background measurement must never tear down a live TUN.
            if (automatic) return false
            if (VpnService.prepare(this) != null) {
                synchronized(foregroundLock) {
                    cancelPendingStart.set(true)
                }
                stopSessionInternal(revokedBySystem = true, stopServiceAfter = true)
                return false
            }
            lifecycleState = lifecycleState.copy(runState = VpnRunState.RECONFIGURING)
            updateForegroundNotificationIfChanged(
                contentText = getString(R.string.notif_reconfiguring),
                publicSummaryText = getString(R.string.notif_public_transition),
                lockdown = isLockdownEnabled,
            )
            stopSessionInternal(revokedBySystem = false, stopServiceAfter = false, isReconfigure = true)
            return startSessionInternal(
                commandSeq.incrementAndGet(),
                readyProfileRaw,
                secJson,
                isReconfigure = true,
                canonicalProfileForRollback = readyProfileRaw,
            )
        }
    }
    return true
}
