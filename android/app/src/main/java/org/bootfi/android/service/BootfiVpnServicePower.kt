package org.bootfi.android.service

import android.app.ForegroundServiceStartNotAllowedException
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.UserManager
import android.util.Log
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.bootfi.android.R
import org.bootfi.android.model.AppPowerPolicy
import org.bootfi.android.model.PowerSaveMode
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.nativebridge.NativeEngine

internal object VpnPowerPolicy {
    private val RECONNECT_BACKOFF_MS = longArrayOf(5_000L, 15_000L, 45_000L, 120_000L, 300_000L)
    const val LOW_MEMORY_PROBE_COOLDOWN_MS = 10L * 60L * 1000L

    fun reconnectDelayMs(attemptIndex: Int): Long {
        val idx = attemptIndex.coerceIn(0, RECONNECT_BACKOFF_MS.lastIndex)
        return RECONNECT_BACKOFF_MS[idx]
    }

    fun shouldDeferAutoTuneProbes(
        isDeviceIdle: Boolean,
        isScreenOff: Boolean,
        pauseProbesOnScreenOff: Boolean,
    ): Boolean = isDeviceIdle || (isScreenOff && pauseProbesOnScreenOff)

    fun shouldSuspendDiagPolling(
        uiVisible: Boolean,
        isDeviceIdle: Boolean,
        isScreenOff: Boolean,
        adaptiveSleepEnabled: Boolean,
    ): Boolean = !uiVisible && adaptiveSleepEnabled && (isDeviceIdle || isScreenOff)

    fun diagPollIntervalMs(
        uiVisible: Boolean,
        mode: PowerSaveMode,
    ): Long = when {
        uiVisible -> 2_500L
        mode == PowerSaveMode.ECO -> 60_000L
        mode == PowerSaveMode.PERFORMANCE -> 15_000L
        else -> 30_000L
    }

    fun shouldThrottleRoutineNotification(
        stateChanged: Boolean,
        isDeviceIdle: Boolean,
        isScreenOff: Boolean,
        uiVisible: Boolean,
        elapsedSinceLastMs: Long,
    ): Boolean {
        if (stateChanged) return false
        if (isDeviceIdle || isScreenOff) return true
        val minIntervalMs = if (uiVisible) 2_000L else 15_000L
        return elapsedSinceLastMs < minIntervalMs
    }

    fun ecoExcludedPackages(profile: ProfileConfig, ownPackage: String): Set<String> {
        if (!profile.powerSettings.excludeEcoAppsFromVpn) return emptySet()
        return profile.powerSettings.appPolicies
            .filterValues { it == AppPowerPolicy.ECO }
            .keys
            .filterTo(mutableSetOf()) { it != ownPackage && it.isNotBlank() }
    }
}

internal fun BootfiVpnService.refreshSystemPowerFlags(): Boolean {
    val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
    val saver = pm?.isPowerSaveMode == true
    val idle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
        pm?.isDeviceIdleMode == true
    } else {
        false
    }
    val interactive = pm?.isInteractive ?: true
    val screenOff = !interactive
    val changed = powerSave != saver || isDeviceIdle != idle || isScreenOff != screenOff
    powerSave = saver
    isDeviceIdle = idle
    isScreenOff = screenOff
    return changed
}

internal fun BootfiVpnService.isUserUnlockedSafe(): Boolean {
    val um = getSystemService(Context.USER_SERVICE) as? UserManager ?: return true
    return runCatching { um.isUserUnlocked }.getOrDefault(true)
}

internal fun BootfiVpnService.pushPowerStateToNative() {
    val sid = activeSessionId ?: return
    val ok = runCatching {
        NativeEngine.nativeNotifyPowerState(sid, isScreenOff, isDeviceIdle, powerSave)
    }.getOrDefault(false)
    if (!ok) {
        Log.d("BootfiVpnService", "nativeNotifyPowerState skipped or returned false (sid=$sid)")
    }
}

internal fun BootfiVpnService.onPowerOrScreenStateChanged(wasSleeping: Boolean) {
    pushPowerStateToNative()
    val nowSleeping = isDeviceIdle || isScreenOff
    if (!nowSleeping) {
        diagWakeChannel.trySend(Unit)
        if (pendingTunReconcileOnWake && activeSessionId != null) {
            pendingTunReconcileOnWake = false
            commandChannel.trySend(VpnCommand.NetworkTunReconcile(commandSeq.incrementAndGet()))
        }
        if (reconnectAttempts.get() > 0 && reconnectJob?.isActive == true && activeSessionId == null) {
            scheduleResilientReconnect("wake_from_sleep", immediate = true)
        }
        if ((wasSleeping || pendingAutoTuneOnWake) && activeSessionId != null) {
            pendingAutoTuneOnWake = false
            serviceScope.launch {
                scheduleAutonomousTune(forceProbe = false)
            }
        }
    }
}

internal fun BootfiVpnService.scheduleResilientReconnect(reason: String, immediate: Boolean = false) {
    if (cancelPendingStart.get() || isUserPaused() || !profileRepo.isVpnDesiredRunning()) return
    if (VpnService.prepare(this) != null) {
        Log.w("BootfiVpnService", "Skipping reconnect ($reason): VPN consent revoked")
        lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.REVOKED_BY_SYSTEM)
        BootfiVpnService.updateGlobalState {
            it.copy(
                runState = VpnRunState.AWAITING_PERMISSION,
                stopReason = VpnStopReason.REVOKED_BY_SYSTEM,
                lastError = getString(R.string.error_vpn_revoked),
            )
        }
        requestTileRefresh()
        stopSelfSafely(latestStartId.get())
        return
    }
    val attempt = reconnectAttempts.getAndIncrement()
    val delayMs = if (immediate) 250L else VpnPowerPolicy.reconnectDelayMs(attempt)
    profileRepo.recordLifecycleBreadcrumb("reconnect_scheduled:$reason#$attempt")
    reconnectJob?.cancel()
    lifecycleState = lifecycleState.copy(runState = VpnRunState.RECONFIGURING)
    BootfiVpnService.updateGlobalState {
        it.copy(runState = VpnRunState.RECONFIGURING, lastError = null)
    }
    updateForegroundNotificationIfChanged(
        contentText = getString(R.string.notif_reconfiguring),
        publicSummaryText = getString(R.string.notif_public_transition),
        lockdown = isLockdownEnabled,
    )
    requestTileRefresh()
    reconnectJob = serviceScope.launch {
        delay(delayMs)
        if (!isActive || cancelPendingStart.get() || isUserPaused() || activeSessionId != null) return@launch
        if (!profileRepo.isVpnDesiredRunning()) return@launch
        if (VpnService.prepare(this@scheduleResilientReconnect) != null) {
            Log.w("BootfiVpnService", "Aborting scheduled reconnect: VPN consent revoked")
            return@launch
        }
        Log.i("BootfiVpnService", "Attempting resilient reconnect #$attempt ($reason)")
        commandChannel.trySend(
            VpnCommand.Start(
                commandSeq.incrementAndGet(),
                startId = latestStartId.get(),
                isRecovery = true,
            ),
        )
    }
}

internal fun BootfiVpnService.handleDeadNativeSession(deadSid: Long, reason: String) {
    if (!activeSessionIdRef.compareAndSet(deadSid, null)) return
    Log.w("BootfiVpnService", "Detected dead native session $deadSid ($reason); scheduling recovery")
    diagPollJob?.cancel()
    diagPollJob = null
    periodicHealthJob?.cancel()
    periodicHealthJob = null
    activeSessionProfile = null
    appliedOverlayActiveInRust = false
    activeTunSignature = null
    synchronized(networkGenNotifyLock) { lastNotifiedNetworkGen = 0L }
    runCatching { NativeEngine.nativeStopSession(deadSid) }
    closeOwnedTunSafely()
    applyTracker.onSessionStopped()
    BootfiVpnService.updateGlobalState {
        it.copy(
            sessionId = null,
            diagnostics = it.diagnostics.copy(active = false),
            applyStatus = applyTracker.snapshot(),
        )
    }
    if (!cancelPendingStart.get() && profileRepo.isVpnDesiredRunning()) {
        scheduleResilientReconnect(reason)
    }
}

internal fun BootfiVpnService.promoteToForegroundSafely(
    contentText: String,
    publicSummaryText: String,
    lockdown: Boolean,
): Boolean {
    return try {
        promoteToForeground(contentText, publicSummaryText, lockdown)
        true
    } catch (e: Exception) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && e is ForegroundServiceStartNotAllowedException) {
            Log.w("BootfiVpnService", "Foreground promotion denied by OS during restart", e)
            false
        } else if (e is SecurityException || e is IllegalStateException) {
            Log.w("BootfiVpnService", "Foreground promotion failed", e)
            false
        } else {
            throw e
        }
    }
}
