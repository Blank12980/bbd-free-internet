package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.R
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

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
            Spacer(modifier = Modifier.height(14.dp))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = colors.accentFg,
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
        .heightIn(min = 56.dp)
        .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m }
        .padding(vertical = 10.dp, horizontal = 4.dp)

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
    QuietRow(
        title = title,
        subtitle = subtitle,
        showDivider = showDivider,
        onClick = { onCheckedChange(!checked) },
        trailing = {
            BootfiSwitch(
                checked = checked,
                onCheckedChange = onCheckedChange,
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
    val shape = RoundedCornerShape(16.dp)
    val titleColor = if (tone == SemanticTone.DIRECT) colors.accentFg else colors.fg
    val bodyColor = if (tone == SemanticTone.DIRECT) colors.accentFg.copy(alpha = 0.88f) else colors.fgMuted

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .border(colors.borderWidth, if (colors.isHighContrast) fg else colors.border, shape)
            .drawBehind {
                drawRect(
                    color = fg,
                    topLeft = Offset.Zero,
                    size = size.copy(width = 4.dp.toPx()),
                )
            }
            .padding(start = 16.dp, end = 14.dp, top = 12.dp, bottom = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val textBlock: @Composable () -> Unit = {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = title,
                    color = titleColor,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = body,
                    color = bodyColor,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (actionLabel != null && onAction != null) {
            AdaptiveHeadRow(
                gap = 10.dp,
                titleContent = textBlock,
                trailingContent = {
                    OutlinedButton(
                        onClick = onAction,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, if (colors.isHighContrast) fg else fg.copy(alpha = 0.45f)),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(
                            text = "$actionLabel →",
                            color = fg,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                        )
                    }
                },
            )
        } else {
            textBlock()
        }
        if (progress != null) {
            QuietProgressBar(
                progress = progress,
                tone = tone,
                reducedMotion = reducedMotion,
                modifier = Modifier.padding(top = 2.dp),
            )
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

/** M3 Expressive joined pill SegmentedButton (gracefully wraps on >4 items or >=150% font scale). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun <T> QuietSegmentedRow(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val fontScale = LocalDensity.current.fontScale
    val useWrap = items.size > 4 || fontScale >= 1.5f
    if (useWrap) {
        FlowRow(
            modifier = modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items.forEach { (value, label) ->
                QuietChip(label = label, selected = value == selected) { onSelect(value) }
            }
        }
        return
    }
    val shape = RoundedCornerShape(999.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .clip(shape)
            .border(colors.borderWidth, colors.borderStrong, shape),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        items.forEachIndexed { idx, (value, label) ->
            val isSelected = value == selected
            val segBg = when {
                isSelected && colors.isHighContrast -> colors.accent
                isSelected -> colors.secondaryContainer
                else -> Color.Transparent
            }
            val segFg = when {
                isSelected && colors.isHighContrast -> colors.onAccent
                isSelected -> colors.onSecondaryContainer
                else -> colors.fgMuted
            }
            Row(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .heightIn(min = 44.dp)
                    .background(segBg)
                    .clickable(role = Role.Tab) { onSelect(value) }
                    .padding(horizontal = 6.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isSelected && items.size <= 3) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        tint = segFg,
                        modifier = Modifier.size(13.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                }
                Text(
                    text = label,
                    color = segFg,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontSize = 12.sp,
                        lineHeight = 14.sp,
                    ),
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (idx < items.lastIndex) {
                Box(
                    modifier = Modifier
                        .width(colors.borderWidth)
                        .fillMaxHeight()
                        .background(colors.borderStrong),
                )
            }
        }
    }
}

/** M3 Expressive FilterChip (`8.dp` radius, transparent unselected, `secondaryContainer` selected). */
@Composable
fun QuietChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    leadingIcon: ImageVector? = null,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(8.dp)
    val bg = when {
        selected -> colors.secondaryContainer
        else -> Color.Transparent
    }
    val fg = when {
        !enabled -> colors.fgMuted.copy(alpha = 0.45f)
        selected -> colors.onSecondaryContainer
        else -> colors.fgMuted
    }
    val border = if (colors.isHighContrast || !selected) {
        BorderStroke(colors.borderWidth, if (selected) colors.borderStrong else colors.border)
    } else {
        null
    }
    Surface(
        shape = shape,
        color = bg,
        border = border,
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(shape)
            .clickable(enabled = enabled, role = Role.Checkbox, onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            when {
                selected -> Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(14.dp),
                )
                leadingIcon != null -> Icon(
                    imageVector = leadingIcon,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(14.dp),
                )
            }
            Text(
                text = label,
                color = fg,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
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
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(28.dp),
        containerColor = colors.surfaceHigh,
        modifier = if (colors.isHighContrast) {
            Modifier.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(28.dp))
        } else {
            Modifier
        },
        title = {
            Text(
                text = stringResource(R.string.lockdown_stop_title),
                color = colors.errFg,
                style = MaterialTheme.typography.titleLarge,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = stringResource(R.string.lockdown_stop_body),
                    color = colors.fg,
                    style = MaterialTheme.typography.bodyMedium,
                )
                HoldToStopButton(
                    label = stringResource(R.string.lockdown_hold_label),
                    onConfirmed = onConfirmStop,
                )
            }
        },
        confirmButton = {},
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

/**
 * Minimalist standalone hero logo with NO enclosing circle/ring/background.
 * Draws a thin Lockdown hold-to-stop progress arc only while `holdProgress > 0.01f`.
 */
@Composable
fun MinimalHeroLogo(
    tint: Color,
    holdProgress: Float = 0f,
    accessibilityLabel: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    Box(
        modifier = modifier
            .size(136.dp)
            .semantics {
                role = Role.Button
                contentDescription = accessibilityLabel
            }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        BootfiLogo(
            size = 112.dp,
            tint = if (holdProgress > 0.05f) colors.errFg else tint,
        )
        if (holdProgress > 0.01f) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val strokePx = 4.dp.toPx()
                val pad = strokePx * 0.5f + 2.dp.toPx()
                val diameter = (size.minDimension - pad * 2f).coerceAtLeast(0f)
                drawArc(
                    color = colors.errFg,
                    startAngle = -90f,
                    sweepAngle = 360f * holdProgress.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = Offset(pad, pad),
                    size = Size(diameter, diameter),
                    style = Stroke(width = strokePx, cap = StrokeCap.Round),
                )
            }
        }
    }
}

/**
 * Static horizontal pill segments replacing ECG wave animation on service cards.
 */
@Composable
fun ServiceStatusSegmentsBar(
    percent: Int,
    toneColor: Color,
    isProbing: Boolean,
    hostStatuses: List<ServiceCheckStatus> = emptyList(),
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val segCount = if (hostStatuses.isNotEmpty()) hostStatuses.size.coerceAtMost(8) else 6
    val litCount = ((percent / 100f) * segCount).toInt().coerceIn(0, segCount)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(6.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        for (i in 0 until segCount) {
            val segColor = when {
                isProbing && hostStatuses.isEmpty() -> colors.borderStrong.copy(alpha = 0.45f)
                hostStatuses.isNotEmpty() -> when (hostStatuses[i]) {
                    ServiceCheckStatus.OK_DIRECT,
                    ServiceCheckStatus.OK_WITH_DESYNC,
                    ServiceCheckStatus.OK_VIA_SMART_DNS,
                    ServiceCheckStatus.OK_VIA_PROXY,
                    -> colors.okFg
                    ServiceCheckStatus.OK_VIA_RELAY -> colors.cyanFg
                    ServiceCheckStatus.DPI_THROTTLE_16K,
                    ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    -> colors.warnFg
                    else -> colors.errFg
                }
                i < litCount -> toneColor
                else -> colors.border
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(999.dp))
                    .background(segColor),
            )
        }
    }
}

/**
 * Static proportional horizontal distribution bar replacing the Sankey river canvas.
 */
@Composable
fun TrafficDistributionBar(
    segments: List<Pair<Int, Color>>,
    selectedIndex: Int?,
    modifier: Modifier = Modifier,
    onSegmentClick: ((Int) -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(999.dp)
    val positiveSum = segments.sumOf { it.first.coerceAtLeast(0) }
    val trackModifier = modifier
        .fillMaxWidth()
        .height(8.dp)
        .clip(shape)
        .background(colors.surfaceHighest)
        .let { m ->
            if (colors.isHighContrast) m.border(colors.borderWidth, colors.borderStrong, shape) else m
        }
    if (positiveSum <= 0) {
        Box(modifier = trackModifier)
        return
    }
    Row(
        modifier = trackModifier,
        horizontalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        segments.forEachIndexed { idx, (pct, col) ->
            if (pct > 0) {
                val dimmed = selectedIndex != null && selectedIndex != idx
                Box(
                    modifier = Modifier
                        .weight(pct.toFloat())
                        .fillMaxHeight()
                        .clip(shape)
                        .background(if (dimmed) col.copy(alpha = 0.30f) else col)
                        .let { m -> if (onSegmentClick != null) m.clickable { onSegmentClick(idx) } else m },
                )
            }
        }
    }
}

/**
 * Compact static 3-wave status pill row replacing `AutoTuneRadarCanvas`.
 */
@Composable
fun AutoTuneWaveRow(
    isRunning: Boolean,
    activeWave: Int,
    isRussian: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val waves = listOf(
        1 to "1 · DNS / TLS",
        2 to "2 · DPI",
        3 to if (isRussian) "3 · Релей" else "3 · Relay",
    )
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        waves.forEach { (waveNum, label) ->
            val isActiveWave = isRunning && activeWave == waveNum
            val isDoneWave = waveNum <= activeWave && (!isRunning || waveNum < activeWave)
            val tint = when {
                isActiveWave -> colors.cyanFg
                isDoneWave -> colors.okFg
                else -> colors.fgMuted
            }
            val bg = when {
                isActiveWave -> colors.cyanFg.copy(alpha = if (colors.isHighContrast) 0.0f else 0.14f)
                isDoneWave -> colors.okFg.copy(alpha = if (colors.isHighContrast) 0.0f else 0.11f)
                else -> colors.surfaceContainer
            }
            val borderColor = when {
                isActiveWave -> colors.cyanFg
                isDoneWave -> colors.okFg.copy(alpha = 0.55f)
                else -> colors.border
            }
            val shape = RoundedCornerShape(10.dp)
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(shape)
                    .background(bg)
                    .border(if (isActiveWave || colors.isHighContrast) colors.borderWidth else 1.dp, borderColor, shape)
                    .padding(horizontal = 8.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(tint),
                )
                Text(
                    text = label,
                    style = BootfiMonoStyle.copy(
                        fontSize = 11.sp,
                        fontWeight = if (isActiveWave || isDoneWave) FontWeight.SemiBold else FontWeight.Normal,
                    ),
                    color = if (isActiveWave || isDoneWave) colors.fg else colors.fgMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
