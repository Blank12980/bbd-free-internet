package org.bootfi.android.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.TechHistoryEvent
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * One-time transient popup displayed over the top of the app for either:
 * - HolidayGreeting: shown once strictly on the holiday peak day itself, auto-collapses.
 * - InfoCalendarDate: shown once per matching significant date when info calendar is ON;
 *   auto-collapses after a brief window, dismisses on swipe, and opens detail sheet on tap.
 */
sealed class EphemeralDatePopup {
    abstract val key: String
    abstract val durationMs: Long

    data class HolidayGreeting(
        override val key: String,
        val themeId: SeasonalThemeId,
        val title: String,
        val message: String,
        val detailFact: String,
        override val durationMs: Long = 6_500L,
    ) : EphemeralDatePopup()

    data class InfoCalendarDate(
        override val key: String,
        val dateLabel: String,
        val events: List<TechHistoryEvent>,
        override val durationMs: Long = 7_500L,
    ) : EphemeralDatePopup()
}

private val PopupEaseOut = CubicBezierEasing(0.2f, 0f, 0f, 1f)

@Composable
fun EphemeralDatePopupOverlay(
    popup: EphemeralDatePopup?,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    onTapInfoDate: (EphemeralDatePopup.InfoCalendarDate) -> Unit,
    onDismiss: (EphemeralDatePopup) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (popup == null) return
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val density = LocalDensity.current
    val dismissThresholdPx = with(density) { 84.dp.toPx() }
    val effDuration = popup.durationMs * (if (slowMotion) 2L else 1L)

    var visible by remember(popup.key) { mutableStateOf(false) }
    var dragX by remember(popup.key) { mutableFloatStateOf(0f) }
    var dragY by remember(popup.key) { mutableFloatStateOf(0f) }
    var dismissed by remember(popup.key) { mutableStateOf(false) }

    LaunchedEffect(popup.key, effDuration) {
        visible = true
        delay(effDuration)
        if (!dismissed) {
            dismissed = true
            visible = false
            if (!reducedMotion) delay(180L)
            onDismiss(popup)
        }
    }

    val swipeAlpha = (1f - (abs(dragX) + abs(dragY.coerceAtMost(0f))) / (dismissThresholdPx * 2.2f))
        .coerceIn(0.25f, 1f)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 8.dp),
        contentAlignment = Alignment.TopCenter,
    ) {
        AnimatedVisibility(
            visible = visible,
            enter = if (reducedMotion) {
                fadeIn(tween(1))
            } else {
                fadeIn(tween(220, easing = PopupEaseOut)) +
                    slideInVertically(tween(240, easing = PopupEaseOut)) { -it }
            },
            exit = if (reducedMotion) {
                fadeOut(tween(1))
            } else {
                fadeOut(tween(180)) +
                    slideOutVertically(tween(180)) { -it / 2 }
            },
        ) {
            val stripeColor = when (popup) {
                is EphemeralDatePopup.HolidayGreeting -> colors.accentFg
                is EphemeralDatePopup.InfoCalendarDate -> colors.cyanFg
            }
            val countdown by animateFloatAsState(
                targetValue = if (visible) 0f else 1f,
                animationSpec = tween(
                    durationMillis = if (reducedMotion) 1 else effDuration.toInt().coerceAtLeast(300),
                    easing = LinearEasing,
                ),
                label = "ephemeral_date_countdown",
            )
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 420.dp)
                    .offset { IntOffset(dragX.roundToInt(), dragY.coerceAtMost(0f).roundToInt()) }
                    .alpha(swipeAlpha)
                    .pointerInput(popup.key) {
                        detectHorizontalDragGestures(
                            onDragEnd = {
                                if (!dismissed && abs(dragX) >= dismissThresholdPx) {
                                    dismissed = true
                                    visible = false
                                    onDismiss(popup)
                                } else {
                                    dragX = 0f
                                }
                            },
                            onDragCancel = { dragX = 0f },
                            onHorizontalDrag = { _, delta -> dragX += delta },
                        )
                    }
                    .pointerInput(popup.key) {
                        detectVerticalDragGestures(
                            onDragEnd = {
                                if (!dismissed && dragY <= -dismissThresholdPx * 0.55f) {
                                    dismissed = true
                                    visible = false
                                    onDismiss(popup)
                                } else {
                                    dragY = 0f
                                }
                            },
                            onDragCancel = { dragY = 0f },
                            onVerticalDrag = { _, delta -> dragY = (dragY + delta).coerceAtMost(0f) },
                        )
                    }
                    .clickable {
                        if (!dismissed) {
                            dismissed = true
                            visible = false
                            when (popup) {
                                is EphemeralDatePopup.InfoCalendarDate -> onTapInfoDate(popup)
                                is EphemeralDatePopup.HolidayGreeting -> onDismiss(popup)
                            }
                        }
                    },
                shape = RoundedCornerShape(16.dp),
                color = colors.surfaceHighest,
                border = BorderStroke(
                    width = colors.borderWidth,
                    color = if (colors.isHighContrast) stripeColor else stripeColor.copy(alpha = 0.45f),
                ),
                shadowElevation = colors.elev3,
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .drawBehind {
                                drawRect(
                                    color = stripeColor,
                                    topLeft = Offset.Zero,
                                    size = size.copy(width = 4.dp.toPx()),
                                )
                            }
                            .padding(start = 14.dp, end = 4.dp, top = 10.dp, bottom = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        when (popup) {
                            is EphemeralDatePopup.HolidayGreeting -> {
                                Text(text = popup.themeId.emoji, fontSize = 22.sp)
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Text(
                                        text = popup.title,
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = colors.fg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = popup.message,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.fgMuted,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            is EphemeralDatePopup.InfoCalendarDate -> {
                                val first = popup.events.firstOrNull()
                                Icon(
                                    imageVector = Icons.Outlined.Info,
                                    contentDescription = null,
                                    tint = stripeColor,
                                    modifier = Modifier.size(20.dp),
                                )
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Text(
                                        text = "${popup.dateLabel} · ${first?.year ?: ""}".trimEnd(' ', '·'),
                                        style = BootfiMonoStyle.copy(fontWeight = FontWeight.SemiBold),
                                        color = stripeColor,
                                        maxLines = 1,
                                    )
                                    Text(
                                        text = first?.title(isRussian).orEmpty(),
                                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = colors.fg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = stringResource(R.string.info_date_tap_more),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.fgMuted,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                        IconButton(
                            onClick = {
                                if (!dismissed) {
                                    dismissed = true
                                    visible = false
                                    onDismiss(popup)
                                }
                            },
                            modifier = Modifier.size(40.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = stringResource(R.string.action_dismiss),
                                tint = colors.fgMuted,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(2.dp)
                            .background(stripeColor.copy(alpha = 0.16f)),
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxHeight()
                                .fillMaxWidth(countdown.coerceIn(0f, 1f))
                                .background(stripeColor),
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DateEventDetailSheet(
    dateLabel: String,
    events: List<TechHistoryEvent>,
    onDisableInfoCalendar: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
        scrimColor = colors.scrim,
    ) {
        BootfiSheetHeader(
            title = dateLabel,
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            events.forEach { ev ->
                BootfiCompactCard(contentPadding = 14.dp) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        InlineStatusTag(
                            text = "${ev.year}",
                            tone = SemanticTone.DIRECT,
                            mono = true,
                        )
                        InlineStatusTag(
                            text = ev.category.label(isRussian),
                            tone = SemanticTone.CYAN,
                        )
                    }
                    Text(
                        text = ev.title(isRussian),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = colors.fg,
                    )
                    Text(
                        text = ev.detail(isRussian),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(
                    onClick = {
                        onDisableInfoCalendar()
                        onDismiss()
                    },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(
                        text = stringResource(R.string.info_date_disable_btn),
                        color = colors.fgMuted,
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}
