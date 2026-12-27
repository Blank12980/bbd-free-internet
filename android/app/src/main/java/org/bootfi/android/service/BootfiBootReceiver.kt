package org.bootfi.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.model.ProfileLoadResult

/**
 * Pure boot autostart policy guard testable on JVM.
 */
object BootAutostartPolicy {
    const val MAX_BOOT_DELAY_MS = 5 * 60_000L

    fun shouldAutoStart(
        action: String?,
        optInEnabled: Boolean,
        hasVpnConsent: Boolean,
        elapsedRealtimeMs: Long,
        profileReady: Boolean = true,
        alreadyActive: Boolean = false,
        vpnDesiredRunning: Boolean = false,
    ): Boolean {
        if (!hasVpnConsent || !profileReady || alreadyActive) return false
        return when (action) {
            Intent.ACTION_BOOT_COMPLETED -> optInEnabled && elapsedRealtimeMs <= MAX_BOOT_DELAY_MS
            Intent.ACTION_MY_PACKAGE_REPLACED -> optInEnabled || vpnDesiredRunning
            Intent.ACTION_USER_UNLOCKED -> optInEnabled || vpnDesiredRunning
            else -> false
        }
    }
}

class BootfiBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val repo = BootfiSharedStores.profileRepository(context)
        val profileReady = repo.loadState() is ProfileLoadResult.Ready
        val alreadyActive = VpnLifecycleStateMachine.isRunningOrTransitioning(
            BootfiVpnService.globalState.value.runState,
        )
        val ok = BootAutostartPolicy.shouldAutoStart(
            action = intent?.action,
            optInEnabled = repo.isStartOnBootEnabled(),
            hasVpnConsent = VpnService.prepare(context) == null,
            elapsedRealtimeMs = SystemClock.elapsedRealtime(),
            profileReady = profileReady,
            alreadyActive = alreadyActive,
            vpnDesiredRunning = repo.isVpnDesiredRunning(),
        )
        if (ok) {
            runCatching {
                context.startForegroundService(
                    Intent(context, BootfiVpnService::class.java)
                        .setAction(BootfiVpnService.ACTION_START),
                )
            }
        }
    }
}
