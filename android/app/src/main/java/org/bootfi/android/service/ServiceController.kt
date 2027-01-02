package org.bootfi.android.service

import android.content.Context
import android.content.Intent
import android.net.VpnService

class ServiceController(private val context: Context) {
    fun prepareVpnIntent(): Intent? = VpnService.prepare(context)

    fun startVpn() {
        context.startForegroundService(
            Intent(context, BootfiVpnService::class.java)
                .setAction(BootfiVpnService.ACTION_START),
        )
    }

    fun stopVpn() {
        context.startService(
            Intent(context, BootfiVpnService::class.java)
                .setAction(BootfiVpnService.ACTION_STOP),
        )
    }

    fun pauseVpn(
        durationMs: Long = BootfiVpnService.DEFAULT_QUICK_PAUSE_MS,
        reason: String = "user_quick_pause",
    ) {
        context.startService(
            Intent(context, BootfiVpnService::class.java)
                .setAction(BootfiVpnService.ACTION_PAUSE_VPN)
                .putExtra(BootfiVpnService.EXTRA_PAUSE_DURATION_MS, durationMs)
                .putExtra(BootfiVpnService.EXTRA_PAUSE_REASON, reason),
        )
    }

    fun resumeVpn(reason: String = "user_resume") {
        context.startService(
            Intent(context, BootfiVpnService::class.java)
                .setAction(BootfiVpnService.ACTION_RESUME_VPN)
                .putExtra(BootfiVpnService.EXTRA_PAUSE_REASON, reason),
        )
    }

    fun reloadPolicy() {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            context.startService(
                Intent(context, BootfiVpnService::class.java)
                    .setAction(BootfiVpnService.ACTION_RELOAD_POLICY),
            )
        }
    }

    fun triggerAutoTuneNow(role: String? = null, pack: String? = null) {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            context.startService(
                Intent(context, BootfiVpnService::class.java)
                    .setAction(BootfiVpnService.ACTION_AUTOTUNE_NOW)
                    .putExtra(BootfiVpnService.EXTRA_ROLE, role)
                    .putExtra(BootfiVpnService.EXTRA_PACK, pack),
            )
        }
    }

    fun cancelAutoTuneNow() {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            context.startService(
                Intent(context, BootfiVpnService::class.java)
                    .setAction(BootfiVpnService.ACTION_CANCEL_AUTOTUNE),
            )
        }
    }

    fun syncStrategyControlMode() {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            context.startService(
                Intent(context, BootfiVpnService::class.java)
                    .setAction(BootfiVpnService.ACTION_SYNC_STRATEGY_MODE),
            )
        }
    }

    fun revertAutoTuneOverride() {
        if (BootfiVpnService.globalState.value.sessionId != null) {
            context.startService(
                Intent(context, BootfiVpnService::class.java)
                    .setAction(BootfiVpnService.ACTION_REVERT_AUTOTUNE_OVERRIDE),
            )
        }
    }
}
