package org.bootfi.android.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.bootfi.android.R
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class SemanticTone {
    PROTECTED,
    DIRECT,
    WARNING,
    BLOCKED,
    NEUTRAL,
    DEGRADED,
}

@Composable
fun BootfiLogo(
    size: Dp = 24.dp,
    tint: Color = LocalBootfiColors.current.fg,
    modifier: Modifier = Modifier,
) {
    Icon(
        painter = painterResource(R.drawable.ic_bootfi_logo),
        contentDescription = stringResource(R.string.app_name),
        tint = tint,
        modifier = modifier.size(size),
    )
}

@Composable
fun toneForeground(tone: SemanticTone): Color {
    val c = LocalBootfiColors.current
    return when (tone) {
        SemanticTone.PROTECTED -> c.okFg
        SemanticTone.DIRECT -> c.accentFg
        SemanticTone.WARNING, SemanticTone.DEGRADED -> c.warnFg
        SemanticTone.BLOCKED -> c.errFg
        SemanticTone.NEUTRAL -> c.fgMuted
    }
}

@Composable
fun toneBackground(tone: SemanticTone): Color {
    val c = LocalBootfiColors.current
    return when (tone) {
        SemanticTone.PROTECTED -> c.okBg
        SemanticTone.DIRECT -> c.accentSoft
        SemanticTone.WARNING, SemanticTone.DEGRADED -> c.warnBg
        SemanticTone.BLOCKED -> c.errBg
        SemanticTone.NEUTRAL -> c.neutralBg
    }
}

@Composable
fun StatusDot(
    tone: SemanticTone,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .size(7.dp)
            .clip(CircleShape)
            .background(toneForeground(tone)),
    )
}

@Composable
fun InlineStatusTag(
    text: String,
    tone: SemanticTone,
    mono: Boolean = false,
    showDot: Boolean = true,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(7.dp),
    ) {
        if (showDot) StatusDot(tone = tone)
        Text(
            text = text,
            color = toneForeground(tone),
            style = if (mono) BootfiMonoStyle else MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
fun QuietSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    showTopDivider: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        if (showTopDivider) {
            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
            Spacer(modifier = Modifier.height(16.dp))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = colors.fgMuted,
            )
            trailing?.invoke()
        }
    }
}

@Composable
fun QuietRow(
    title: String,
    subtitle: String? = null,
    monoSubtitle: Boolean = false,
    showDivider: Boolean = true,
    onClick: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    val baseMod = Modifier
        .fillMaxWidth()
        .heightIn(min = 54.dp)
        .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m }
        .padding(vertical = 11.dp, horizontal = 2.dp)

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = baseMod,
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f).padding(end = if (trailing != null) 12.dp else 0.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    color = colors.fg,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
                if (!subtitle.isNullOrBlank()) {
                    Text(
                        text = subtitle,
                        color = colors.fgMuted,
                        style = if (monoSubtitle) BootfiMonoStyle else MaterialTheme.typography.labelMedium,
                    )
                }
            }
            trailing?.invoke()
        }
        if (showDivider) {
            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
        }
    }
}

@Composable
fun QuietSwitchRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    showDivider: Boolean = true,
) {
    val colors = LocalBootfiColors.current
    QuietRow(
        title = title,
        subtitle = subtitle,
        showDivider = showDivider,
        onClick = { onCheckedChange(!checked) },
        trailing = {
            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = colors.onAccent,
                    checkedTrackColor = colors.accent,
                    checkedBorderColor = colors.accentBorder,
                    uncheckedThumbColor = colors.fgMuted,
                    uncheckedTrackColor = colors.surface,
                    uncheckedBorderColor = colors.borderStrong,
                ),
            )
        },
    )
}

@Composable
fun QuietAlertStrip(
    title: String,
    body: String,
    tone: SemanticTone = SemanticTone.WARNING,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    progress: Float? = null,
    reducedMotion: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val fg = toneForeground(tone)
    val bg = toneBackground(tone)
    val stripeWidth = if (colors.isHighContrast) 4.dp else 3.dp
    val shape = if (colors.isHighContrast) {
        RoundedCornerShape(8.dp)
    } else {
        RoundedCornerShape(topStart = 0.dp, bottomStart = 0.dp, topEnd = 10.dp, bottomEnd = 10.dp)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .let { m ->
                if (colors.isHighContrast) m.border(colors.borderWidth, colors.border, shape) else m
            }
            .drawBehind {
                drawRect(
                    color = fg,
                    topLeft = Offset.Zero,
                    size = size.copy(width = stripeWidth.toPx()),
                )
            }
            .padding(start = 14.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = title,
            color = fg,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
        )
        Text(
            text = body,
            color = colors.fg,
            style = MaterialTheme.typography.bodyMedium,
        )
        if (progress != null) {
            QuietProgressBar(
                progress = progress,
                tone = tone,
                reducedMotion = reducedMotion,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
        if (actionLabel != null && onAction != null) {
            TextButton(
                onClick = onAction,
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(
                    text = "$actionLabel →",
                    color = colors.accentFg,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Composable
fun WarningBanner(
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    tone: SemanticTone = SemanticTone.WARNING,
) {
    QuietAlertStrip(
        title = title,
        body = body,
        tone = tone,
        actionLabel = actionLabel,
        onAction = onAction,
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun <T> QuietSegmentedRow(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        FlowRow(
            modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            items.forEach { (value, label) ->
                val isSelected = value == selected
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = if (isSelected) colors.accentSoft else Color.Transparent,
                    border = if (isSelected && colors.isHighContrast) {
                        BorderStroke(colors.borderWidth, colors.accentBorder)
                    } else {
                        null
                    },
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(role = Role.Tab) { onSelect(value) },
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = label,
                            color = if (isSelected) colors.accentFg else colors.fgMuted,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                        )
                    }
                }
            }
        }
        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
    }
}

@Composable
fun QuietChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = if (selected) colors.accentSoft else Color.Transparent,
        border = BorderStroke(
            width = colors.borderWidth,
            color = if (selected) colors.accentBorder else colors.border,
        ),
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(999.dp))
            .clickable(role = Role.Checkbox, onClick = onClick),
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                color = if (selected) colors.accentFg else colors.fgMuted,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            )
        }
    }
}

@Composable
fun QuietEmptyState(
    icon: ImageVector,
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp, horizontal = 4.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        horizontalAlignment = Alignment.Start,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = colors.fgMuted,
            modifier = Modifier.size(24.dp),
        )
        Text(
            text = title,
            color = colors.fg,
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            text = body,
            color = colors.fgMuted,
            style = MaterialTheme.typography.bodyMedium,
        )
        if (actionLabel != null && onAction != null) {
            OutlinedButton(
                onClick = onAction,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text(actionLabel, color = colors.fg)
            }
        }
    }
}

@Composable
fun LockdownStopDialog(
    onConfirmStop: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val scope = rememberCoroutineScope()
    val progress = remember { Animatable(0f) }
    var holding by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceElev,
        title = {
            Text(
                text = stringResource(R.string.lockdown_stop_title),
                color = colors.errFg,
                style = MaterialTheme.typography.titleMedium,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = stringResource(R.string.lockdown_stop_body),
                    color = colors.fg,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .border(colors.borderWidth, colors.errFg, RoundedCornerShape(999.dp))
                        .pointerInput(Unit) {
                            detectTapGestures(
                                onPress = {
                                    holding = true
                                    val job = scope.launch {
                                        progress.animateTo(
                                            targetValue = 1f,
                                            animationSpec = tween(durationMillis = 1500, easing = LinearEasing),
                                        )
                                        if (progress.value >= 0.99f) {
                                            onConfirmStop()
                                        }
                                    }
                                    tryAwaitRelease()
                                    holding = false
                                    job.cancel()
                                    scope.launch {
                                        progress.animateTo(0f, animationSpec = tween(durationMillis = 200))
                                    }
                                },
                            )
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.CenterStart)
                            .fillMaxHeight()
                            .fillMaxWidth(progress.value)
                            .background(colors.errBg),
                    )
                    Text(
                        text = stringResource(R.string.lockdown_hold_label),
                        color = colors.errFg,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onConfirmStop,
                colors = ButtonDefaults.textButtonColors(contentColor = colors.errFg),
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.action_stop_anyway), fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
            }
        },
    )
}
