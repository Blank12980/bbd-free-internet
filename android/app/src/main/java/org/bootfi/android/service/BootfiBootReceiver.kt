package org.bootfi.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import org.bootfi.android.data.ProfileRepository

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
    ): Boolean {
        if (!optInEnabled || !hasVpnConsent) return false
        return when (action) {
            Intent.ACTION_BOOT_COMPLETED -> elapsedRealtimeMs <= MAX_BOOT_DELAY_MS
            Intent.ACTION_MY_PACKAGE_REPLACED -> true
            else -> false
        }
    }
}

class BootfiBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val repo = ProfileRepository(context)
        val ok = BootAutostartPolicy.shouldAutoStart(
            action = intent?.action,
            optInEnabled = repo.isStartOnBootEnabled(),
            hasVpnConsent = VpnService.prepare(context) == null,
            elapsedRealtimeMs = SystemClock.elapsedRealtime(),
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
