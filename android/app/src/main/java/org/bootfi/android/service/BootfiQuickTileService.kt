package org.bootfi.android.service

import android.annotation.SuppressLint
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.bootfi.android.R
import org.bootfi.android.ui.MainActivity

/**
 * Pure policy check for tile start/stop actions testable on JVM.
 */
object QuickTilePolicy {
    enum class TileDecision {
        START_VPN,
        STOP_VPN,
        OPEN_APP_FOR_CONSENT,
        OPEN_APP_LOCKDOWN_WARNING,
    }

    fun decide(
        isRunning: Boolean,
        hasVpnConsent: Boolean,
        isLockdownEnabled: Boolean,
    ): TileDecision = when {
        isRunning && isLockdownEnabled -> TileDecision.OPEN_APP_LOCKDOWN_WARNING
        isRunning -> TileDecision.STOP_VPN
        !hasVpnConsent -> TileDecision.OPEN_APP_FOR_CONSENT
        else -> TileDecision.START_VPN
    }
}

class BootfiQuickTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val action = {
            handleTileClick()
        }
        if (isLocked) {
            unlockAndRun(action)
        } else {
            action()
        }
    }

    private fun handleTileClick() {
        val snap = BootfiVpnService.globalState.value
        val active = snap.runState == VpnRunState.RUNNING ||
            snap.runState == VpnRunState.DEGRADED_BLOCKING
        val consentOk = VpnService.prepare(applicationContext) == null

        when (QuickTilePolicy.decide(active, consentOk, snap.isLockdownEnabled)) {
            QuickTilePolicy.TileDecision.START_VPN -> {
                runCatching {
                    startForegroundService(
                        Intent(applicationContext, BootfiVpnService::class.java)
                            .setAction(BootfiVpnService.ACTION_START),
                    )
                }
            }
            QuickTilePolicy.TileDecision.STOP_VPN -> {
                startService(
                    Intent(applicationContext, BootfiVpnService::class.java)
                        .setAction(BootfiVpnService.ACTION_STOP),
                )
            }
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_CONSENT -> {
                openApp(Intent(applicationContext, MainActivity::class.java))
            }
            QuickTilePolicy.TileDecision.OPEN_APP_LOCKDOWN_WARNING -> {
                openApp(
                    Intent(applicationContext, MainActivity::class.java)
                        .putExtra(MainActivity.EXTRA_REQUEST_LOCKDOWN_STOP, true),
                )
            }
        }
        syncTile()
    }

    private fun openApp(intent: Intent) {
        val launch = intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                android.app.PendingIntent.getActivity(
                    this,
                    0,
                    launch,
                    android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        } else {
            startActivityAndCollapseLegacy(launch)
        }
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val snap = BootfiVpnService.globalState.value
        val active = snap.runState == VpnRunState.RUNNING ||
            snap.runState == VpnRunState.DEGRADED_BLOCKING
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_label)
        tile.subtitle = when (snap.runState) {
            VpnRunState.RUNNING -> getString(R.string.status_running)
            VpnRunState.DEGRADED_BLOCKING -> getString(R.string.status_degraded)
            VpnRunState.STARTING -> getString(R.string.status_starting)
            VpnRunState.ERROR -> getString(R.string.status_error)
            VpnRunState.STOPPED -> getString(R.string.status_stopped)
        }
        tile.updateTile()
    }

    // PendingIntent overload of startActivityAndCollapse was added in API 34; API 29-33 require Intent.
    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun startActivityAndCollapseLegacy(intent: Intent) {
        startActivityAndCollapse(intent)
    }
}
