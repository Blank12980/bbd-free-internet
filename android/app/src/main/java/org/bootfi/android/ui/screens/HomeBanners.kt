package org.bootfi.android.ui.screens

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
internal fun CaptivePortalCountdownBanner(
    bypassPolicy: CaptivePortalPolicy.TemporaryBypass?,
    onRestoreCaptiveBlock: () -> Unit,
    onGrantCaptiveBypass: () -> Unit,
    reducedMotion: Boolean,
) {
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(bypassPolicy?.expiresAtMs) {
        while (bypassPolicy != null && System.currentTimeMillis() < bypassPolicy.expiresAtMs) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
        nowMs = System.currentTimeMillis()
    }
    val remainingSecs = bypassPolicy?.let { ((it.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L) } ?: 0L
    val isBypassActive = remainingSecs > 0L
    QuietAlertStrip(
        title = stringResource(R.string.captive_title),
        body = if (isBypassActive) {
            stringResource(R.string.captive_bypass_active, remainingSecs)
        } else {
            stringResource(R.string.captive_body)
        },
        tone = SemanticTone.DEGRADED,
        actionLabel = if (isBypassActive) {
            stringResource(R.string.captive_restore_block)
        } else {
            stringResource(R.string.captive_temp_allow)
        },
        onAction = if (isBypassActive) onRestoreCaptiveBlock else onGrantCaptiveBypass,
        progress = if (isBypassActive) (remainingSecs.toFloat() / 300f) else null,
        reducedMotion = reducedMotion,
    )
}

@Composable
internal fun AutoTuneRetryCountdownText(
    deadlineMonoMs: Long,
    retryAttempt: Int,
    retryLimit: Int,
    retryName: String?,
    retryHttpCode: Int?,
) {
    val colors = LocalBootfiColors.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var now by remember(deadlineMonoMs) { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    LaunchedEffect(deadlineMonoMs, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            do {
                now = android.os.SystemClock.elapsedRealtime()
                if (now < deadlineMonoMs) delay(minOf(1_000L, deadlineMonoMs - now))
            } while (now < deadlineMonoMs)
        }
    }
    val seconds = (deadlineMonoMs - now + 999L).coerceAtLeast(0L) / 1_000L
    val remaining = if (seconds >= 60) {
        android.text.format.DateUtils.formatElapsedTime(seconds)
    } else {
        stringResource(R.string.tune_probe_seconds, seconds)
    }
    val caption = when {
        seconds <= 0 -> stringResource(R.string.tune_pending)
        retryAttempt > 0 -> stringResource(R.string.tune_attempt, retryAttempt, retryLimit, remaining)
        else -> stringResource(R.string.tune_retry, remaining)
    }
    Text(
        text = listOfNotNull(retryName?.takeIf { retryHttpCode != null }, caption).joinToString(" · "),
        color = colors.fgMuted,
        style = MaterialTheme.typography.bodySmall,
    )
}

internal data class TrafficLaneUi(
    val id: Int,
    val label: String,
    val pct: Int,
    val tone: SemanticTone,
    val color: Color,
    val appsDesc: String,
    val viaDesc: String,
    val encLabel: String,
    val ctaLabel: String,
    val flowCount: Long,
    val onCta: () -> Unit,
)
