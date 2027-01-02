package org.bootfi.android.service

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.bootfi.android.data.BankingAppsCatalog
import org.bootfi.android.data.UsageStatsCollector

/**
 * Pure JVM-testable debounce state machine for foreground banking-app auto-pause.
 * Pauses immediately when a banking package enters foreground; waits `EXIT_DEBOUNCE_MS`
 * (default 4 s) before resuming so quick switches to SMS OTP dialogs do not flap `tun0`.
 */
internal class BankingAutoPauseStateMachine(
    private val exitDebounceMs: Long = EXIT_DEBOUNCE_MS,
) {
    sealed class Action {
        data object None : Action()
        data class Pause(val packageName: String) : Action()
        data object Resume : Action()
    }

    private var pausedByBank: Boolean = false
    private var lastBankSeenAtMs: Long = 0L

    fun onForegroundPackage(
        pkg: String?,
        customBankPackages: Set<String>,
        ownPackage: String,
        nowMs: Long,
    ): Action {
        val clean = pkg?.trim().orEmpty()
        if (clean.isEmpty() || clean == ownPackage) return Action.None
        if (BankingAppsCatalog.isBankingPackage(clean, customBankPackages)) {
            lastBankSeenAtMs = nowMs
            if (!pausedByBank) {
                pausedByBank = true
                return Action.Pause(clean)
            }
            return Action.None
        }
        if (pausedByBank && (nowMs - lastBankSeenAtMs) >= exitDebounceMs) {
            pausedByBank = false
            return Action.Resume
        }
        return Action.None
    }

    fun reset() {
        pausedByBank = false
        lastBankSeenAtMs = 0L
    }

    companion object {
        const val EXIT_DEBOUNCE_MS = 4_000L
    }
}

/**
 * Opt-in foreground banking app detector owned by `BootfiVpnService`.
 * Prefers zero-overhead `BootfiSiteAccessibilityService.foregroundPackageFlow` when connected,
 * falling back to lightweight `UsageStatsManager` polling (every 2 s) ONLY while screen is ON.
 */
internal class BankingAutoPauseMonitor(
    private val context: Context,
    private val scope: CoroutineScope,
    private val isEnabled: () -> Boolean,
    private val isScreenOff: () -> Boolean,
    private val customBankPackages: () -> Set<String>,
    private val onPauseRequested: (String) -> Unit,
    private val onResumeRequested: () -> Unit,
) {
    private val fsm = BankingAutoPauseStateMachine()
    @Volatile
    private var monitorJob: Job? = null
    @Volatile
    private var lastPolledPackage: String? = null

    fun start() {
        if (monitorJob?.isActive == true) return
        monitorJob = scope.launch {
            while (isActive) {
                if (!isEnabled() || isScreenOff()) {
                    delay(2_000L)
                    continue
                }
                val fgPkg = if (BootfiSiteAccessibilityService.serviceConnected) {
                    BootfiSiteAccessibilityService.foregroundPackageFlow.value
                } else if (UsageStatsCollector.hasUsageAccess(context)) {
                    queryForegroundViaUsageStats() ?: lastPolledPackage
                } else {
                    null
                }
                if (fgPkg != null) lastPolledPackage = fgPkg
                when (
                    val action = fsm.onForegroundPackage(
                        pkg = fgPkg,
                        customBankPackages = customBankPackages(),
                        ownPackage = context.packageName,
                        nowMs = System.currentTimeMillis(),
                    )
                ) {
                    is BankingAutoPauseStateMachine.Action.Pause -> onPauseRequested(action.packageName)
                    BankingAutoPauseStateMachine.Action.Resume -> onResumeRequested()
                    BankingAutoPauseStateMachine.Action.None -> Unit
                }
                delay(1_000L)
            }
        }
    }

    fun stop() {
        monitorJob?.cancel()
        monitorJob = null
        fsm.reset()
        lastPolledPackage = null
    }

    private fun queryForegroundViaUsageStats(): String? {
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return null
        val end = System.currentTimeMillis()
        val start = end - 15_000L
        return runCatching {
            val events = usm.queryEvents(start, end) ?: return@runCatching null
            val ev = UsageEvents.Event()
            var latestPkg: String? = null
            var latestTs = 0L
            while (events.hasNextEvent()) {
                events.getNextEvent(ev)
                val isResume = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ev.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                } else {
                    @Suppress("DEPRECATION")
                    ev.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
                }
                if (isResume && ev.timeStamp >= latestTs && !ev.packageName.isNullOrBlank()) {
                    latestTs = ev.timeStamp
                    latestPkg = ev.packageName
                }
            }
            latestPkg
        }.getOrNull()
    }
}
