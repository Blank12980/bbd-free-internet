package org.bootfi.android.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class ToastTone {
    NEUTRAL,
    OK,
    WARN,
    ERR,
}

data class BootfiToast(
    val id: Long,
    val title: String,
    val detail: String? = null,
    val tone: ToastTone = ToastTone.NEUTRAL,
    val actionLabel: String? = null,
    val onAction: (() -> Unit)? = null,
    val durationMs: Long = 3500L,
)

private val QuietEaseOut = CubicBezierEasing(0.2f, 0f, 0f, 1f)

fun Modifier.devTouchTargetBorder(enabled: Boolean): Modifier {
    if (!enabled) return this
    return composed {
        val colors = LocalBootfiColors.current
        val density = LocalDensity.current
        var measuredMinPx by remember { mutableIntStateOf(0) }
        val minPx = with(density) { 44.dp.toPx() }
        this
            .onSizeChanged { measuredMinPx = minOf(it.width, it.height) }
            .drawBehind {
                val warnSmall = measuredMinPx in 1 until minPx.toInt()
                val strokeColor = if (warnSmall) colors.errFg else colors.accentFg
                val strokeWidth = if (warnSmall) 2.dp.toPx() else 1.dp.toPx()
                drawRect(
                    color = strokeColor,
                    style = Stroke(
                        width = strokeWidth,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(8f, 6f), 0f),
                    ),
                )
            }
    }
}

@Composable
fun BootfiToastHost(
    toasts: List<BootfiToast>,
    onDismiss: (Long) -> Unit,
    slowMotion: Boolean,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val visible = toasts.takeLast(3)
    val enterDur = if (reducedMotion) 1 else if (slowMotion) 800 else 200

    Column(
        modifier = modifier
            .fillMaxWidth()
            .widthIn(max = 400.dp)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        visible.forEach { toast ->
            key(toast.id) {
                val effDurationMs = toast.durationMs * (if (slowMotion) 2L else 1L)
                var entered by remember(toast.id) { mutableStateOf(false) }
                LaunchedEffect(toast.id, effDurationMs) {
                    entered = true
                    delay(effDurationMs)
                    entered = false
                    if (!reducedMotion) delay(160L)
                    onDismiss(toast.id)
                }

                val stripeColor = when (toast.tone) {
                    ToastTone.OK -> colors.okFg
                    ToastTone.WARN -> colors.warnFg
                    ToastTone.ERR -> colors.errFg
                    ToastTone.NEUTRAL -> colors.accent
                }
                val iconVec = when (toast.tone) {
                    ToastTone.OK -> Icons.Outlined.CheckCircle
                    ToastTone.WARN -> Icons.Outlined.WarningAmber
                    ToastTone.ERR -> Icons.Outlined.ErrorOutline
                    ToastTone.NEUTRAL -> Icons.Outlined.Info
                }

                AnimatedVisibility(
                    visible = entered,
                    enter = if (reducedMotion) {
                        fadeIn(tween(1))
                    } else {
                        fadeIn(tween(enterDur, easing = QuietEaseOut)) +
                            slideInVertically(tween(enterDur, easing = QuietEaseOut)) { -it / 2 } +
                            scaleIn(tween(enterDur, easing = QuietEaseOut), initialScale = 0.96f)
                    },
                    exit = fadeOut(tween(if (reducedMotion) 1 else 150)),
                ) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = colors.surfaceHighest,
                        border = BorderStroke(colors.borderWidth, if (colors.isHighContrast) stripeColor else colors.border),
                        shadowElevation = colors.elev2,
                    ) {
                        val countdownFraction by animateFloatAsState(
                            targetValue = if (entered) 0f else 1f,
                            animationSpec = tween(
                                durationMillis = if (reducedMotion) 1 else effDurationMs.toInt().coerceAtLeast(300),
                                easing = LinearEasing,
                            ),
                            label = "toast_countdown",
                        )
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
                                    .padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = iconVec,
                                    contentDescription = null,
                                    tint = stripeColor,
                                    modifier = Modifier.size(16.dp),
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = toast.title,
                                        color = colors.fg,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    if (!toast.detail.isNullOrBlank()) {
                                        Text(
                                            text = toast.detail,
                                            color = colors.fgMuted,
                                            style = MaterialTheme.typography.labelMedium,
                                        )
                                    }
                                }
                                if (!toast.actionLabel.isNullOrBlank() && toast.onAction != null) {
                                    TextButton(
                                        onClick = {
                                            onDismiss(toast.id)
                                            toast.onAction.invoke()
                                        },
                                        modifier = Modifier.heightIn(min = 44.dp),
                                    ) {
                                        Text(
                                            text = toast.actionLabel,
                                            color = colors.accentFg,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = { onDismiss(toast.id) },
                                    modifier = Modifier.sizeIn(minWidth = 44.dp, minHeight = 44.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Close,
                                        contentDescription = stringResource(R.string.action_dismiss),
                                        tint = colors.fgMuted,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                            if (!reducedMotion) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth(fraction = countdownFraction.coerceIn(0f, 1f))
                                        .height(2.dp)
                                        .background(stripeColor.copy(alpha = 0.70f)),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun TopProgressHairline(
    active: Boolean,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    Box(modifier = modifier.fillMaxWidth().height(3.dp)) {
        if (active) {
            if (reducedMotion) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(3.dp)
                        .alpha(0.75f)
                        .background(colors.accent),
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(3.dp),
                    color = colors.accent,
                    trackColor = colors.accentSoft,
                )
            }
        }
    }
}

@Composable
fun QuietSpinner(
    color: Color,
    size: Dp = 16.dp,
    reducedMotion: Boolean = false,
    slowMotion: Boolean = false,
) {
    if (reducedMotion) {
        Box(
            modifier = Modifier
                .size(size)
                .alpha(0.75f)
                .border(2.dp, color, CircleShape),
        )
    } else if (slowMotion) {
        val transition = rememberInfiniteTransition(label = "slow_spinner")
        val sweep by transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(tween(2960, easing = LinearEasing)),
            label = "slow_spinner_sweep",
        )
        CircularProgressIndicator(
            progress = { 0.25f + 0.5f * kotlin.math.abs(kotlin.math.sin(sweep * Math.PI).toFloat()) },
            modifier = Modifier.size(size),
            color = color,
            strokeWidth = 2.dp,
        )
    } else {
        CircularProgressIndicator(
            modifier = Modifier.size(size),
            color = color,
            strokeWidth = 2.dp,
        )
    }
}

@Composable
fun QuietProgressBar(
    progress: Float,
    tone: SemanticTone,
    reducedMotion: Boolean = false,
    slowMotion: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val target = progress.coerceIn(0f, 1f)
    val animated by animateFloatAsState(
        targetValue = target,
        animationSpec = tween(
            durationMillis = if (reducedMotion) 1 else if (slowMotion) 720 else 180,
            easing = QuietEaseOut,
        ),
        label = "quiet_progress",
    )
    val fill = when (tone) {
        SemanticTone.PROTECTED -> colors.okFg
        SemanticTone.WARNING, SemanticTone.DEGRADED -> colors.warnFg
        SemanticTone.BLOCKED -> colors.errFg
        SemanticTone.DIRECT, SemanticTone.NEUTRAL -> colors.accent
        SemanticTone.CYAN -> colors.cyanFg
        SemanticTone.VIOLET -> colors.violetFg
    }
    val trackModifier = modifier
        .fillMaxWidth()
        .height(6.dp)
        .clip(RoundedCornerShape(99.dp))
        .background(if (colors.isHighContrast) colors.bg else colors.surfaceHighest)
        .let { m ->
            if (colors.isHighContrast) m.border(1.dp, colors.borderStrong, RoundedCornerShape(99.dp)) else m
        }

    Box(modifier = trackModifier) {
        Box(
            modifier = Modifier
                .fillMaxHeight()
                .fillMaxWidth(animated)
                .background(fill),
        )
    }
}

@Composable
fun rememberSkeletonAlpha(
    reducedMotion: Boolean,
    slowMotion: Boolean,
): Float {
    if (reducedMotion) return 0.5f
    val transition = rememberInfiniteTransition(label = "skel_shimmer")
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = if (slowMotion) 5600 else 1400,
                easing = LinearEasing,
            ),
            repeatMode = RepeatMode.Restart,
        ),
        label = "skel_phase",
    )
    return phase
}

@Composable
fun SkeletonBlock(
    modifier: Modifier = Modifier,
    shape: RoundedCornerShape = RoundedCornerShape(12.dp),
    alpha: Float = 0.65f,
) {
    val colors = LocalBootfiColors.current
    if (colors.isHighContrast) {
        Box(modifier = modifier.clip(shape).border(colors.borderWidth, colors.borderStrong, shape))
    } else {
        val base = colors.surfaceHighest
        val peak = colors.surfaceContainer
        val shift = (alpha * 1000f) - 350f
        Box(
            modifier = modifier
                .clip(shape)
                .background(
                    Brush.linearGradient(
                        colors = listOf(base, peak, base),
                        start = Offset(shift - 220f, 0f),
                        end = Offset(shift + 220f, 120f),
                    ),
                ),
        )
    }
}

@Composable
fun HomeSkeleton(
    reducedMotion: Boolean,
    slowMotion: Boolean,
) {
    val shimmer = rememberSkeletonAlpha(reducedMotion, slowMotion)
    Column(
        modifier = Modifier.fillMaxWidth().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        BootfiCard(contentPadding = 18.dp) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                SkeletonBlock(Modifier.size(150.dp), shape = CircleShape, alpha = shimmer)
                SkeletonBlock(Modifier.fillMaxWidth(0.54f).height(20.dp), alpha = shimmer)
                SkeletonBlock(Modifier.fillMaxWidth(0.76f).height(14.dp), alpha = shimmer)
                SkeletonBlock(Modifier.fillMaxWidth(0.68f).height(48.dp), shape = RoundedCornerShape(99.dp), alpha = shimmer)
            }
        }
        BootfiCard(contentPadding = 16.dp) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SkeletonBlock(Modifier.fillMaxWidth(0.45f).height(14.dp), alpha = shimmer)
                SkeletonBlock(Modifier.fillMaxWidth().height(92.dp), alpha = shimmer)
            }
        }
    }
}

@Composable
fun AppsSkeleton(
    reducedMotion: Boolean,
    slowMotion: Boolean,
) {
    val colors = LocalBootfiColors.current
    val alpha = rememberSkeletonAlpha(reducedMotion, slowMotion)
    Column(modifier = Modifier.fillMaxWidth()) {
        repeat(6) { idx ->
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp).padding(vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SkeletonBlock(Modifier.fillMaxWidth(0.45f).height(12.dp), alpha = alpha)
                    SkeletonBlock(Modifier.fillMaxWidth(0.68f).height(10.dp), alpha = alpha)
                }
                Spacer(Modifier.size(12.dp))
                SkeletonBlock(Modifier.size(width = 74.dp, height = 14.dp), shape = RoundedCornerShape(99.dp), alpha = alpha)
            }
            if (idx < 5) HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
        }
    }
}

@Composable
fun NodesSkeleton(
    reducedMotion: Boolean,
    slowMotion: Boolean,
) {
    val colors = LocalBootfiColors.current
    val alpha = rememberSkeletonAlpha(reducedMotion, slowMotion)
    Column(modifier = Modifier.fillMaxWidth()) {
        repeat(4) { idx ->
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = 58.dp).padding(vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SkeletonBlock(Modifier.fillMaxWidth(0.52f).height(12.dp), alpha = alpha)
                    SkeletonBlock(Modifier.fillMaxWidth(0.66f).height(10.dp), alpha = alpha)
                    SkeletonBlock(Modifier.fillMaxWidth(0.32f).height(10.dp), alpha = alpha)
                }
                Spacer(Modifier.size(12.dp))
                SkeletonBlock(Modifier.size(width = 44.dp, height = 24.dp), shape = RoundedCornerShape(99.dp), alpha = alpha)
            }
            if (idx < 3) HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
        }
    }
}

@Composable
fun DiagnosticsSkeleton(
    reducedMotion: Boolean,
    slowMotion: Boolean,
) {
    val colors = LocalBootfiColors.current
    val alpha = rememberSkeletonAlpha(reducedMotion, slowMotion)
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Column {
            repeat(3) { idx ->
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).padding(vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SkeletonBlock(Modifier.size(width = 120.dp, height = 10.dp), alpha = alpha)
                    SkeletonBlock(Modifier.size(width = 92.dp, height = 10.dp), alpha = alpha)
                }
                if (idx < 2) HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
            }
        }
        SkeletonBlock(Modifier.fillMaxWidth().height(96.dp), shape = RoundedCornerShape(8.dp), alpha = alpha)
        Column {
            repeat(4) { idx ->
                Column(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    SkeletonBlock(Modifier.fillMaxWidth(0.58f).height(10.dp), alpha = alpha)
                    SkeletonBlock(Modifier.fillMaxWidth(0.82f).height(12.dp), alpha = alpha)
                }
                if (idx < 3) HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
            }
        }
    }
}
