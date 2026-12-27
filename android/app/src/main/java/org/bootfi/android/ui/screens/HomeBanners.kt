package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.ui.components.AdaptiveHeadRow
import org.bootfi.android.ui.components.InlineStatusTag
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun HolidayBanner(
    themeId: SeasonalThemeId,
    holidayFact: String,
    isRussian: Boolean,
    onOpenCalendar: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(16.dp)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = shape,
        color = colors.accentSoft,
        border = BorderStroke(
            width = if (colors.isHighContrast) colors.borderWidth else 1.dp,
            color = if (colors.isHighContrast) colors.borderStrong else colors.accent.copy(alpha = 0.45f),
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = themeId.emoji,
                    fontSize = 24.sp,
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = themeId.displayName(isRussian),
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.fg,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        InlineStatusTag(
                            text = if (isRussian) {
                                "Авто · ${themeId.windowLabel(true)}"
                            } else {
                                "Auto · ${themeId.windowLabel(false)}"
                            },
                            tone = SemanticTone.DIRECT,
                        )
                    }
                    Text(
                        text = themeId.greeting(isRussian),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                }
                TextButton(
                    onClick = onOpenCalendar,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(
                        text = if (isRussian) "Календарь" else "Calendar",
                        color = colors.accentFg,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                }
            }
            if (holidayFact.isNotBlank()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer.copy(alpha = if (colors.isDark) 0.72f else 0.88f),
                    border = BorderStroke(colors.borderWidth, colors.border),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "${stringResource(R.string.v2_cal_fact_of_day)}:",
                            style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.fg,
                        )
                        Text(
                            text = holidayFact,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun ItHistoryBanner(
    year: Int,
    category: String,
    title: String,
    fact: String,
    isRussian: Boolean,
    onOpenCalendar: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(14.dp)
    val tagTone = when {
        category.equals("Open Source", ignoreCase = true) -> SemanticTone.PROTECTED
        category.equals("Интернет", ignoreCase = true) || category.equals("Internet", ignoreCase = true) -> SemanticTone.DIRECT
        else -> SemanticTone.WARNING
    }
    @OptIn(ExperimentalLayoutApi::class)
    @Composable
    fun ItHistoryBannerBody() {
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                InlineStatusTag(
                    text = "$year · $category",
                    tone = tagTone,
                    mono = true,
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = colors.fg,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = fact,
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(colors.surfaceContainer)
            .border(colors.borderWidth, if (colors.isHighContrast) colors.cyanFg else colors.border, shape)
            .drawBehind {
                drawRect(
                    color = colors.cyanFg,
                    topLeft = Offset.Zero,
                    size = size.copy(width = 4.dp.toPx()),
                )
            }
            .clickable(onClick = onOpenCalendar)
            .padding(start = 16.dp, end = 12.dp, top = 11.dp, bottom = 11.dp),
    ) {
        AdaptiveHeadRow(
            gap = 10.dp,
            titleContent = { ItHistoryBannerBody() },
            trailingContent = {
                Text(
                    text = if (isRussian) "Хроника IT →" else "IT History →",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.accentFg,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            },
        )
    }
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
