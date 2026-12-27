package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.model.AppCategory
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.ColorBlindMode
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.atan2
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min

fun formatDurationCompact(ms: Long, isRussian: Boolean): String {
    val totalMins = (ms / 60_000L).coerceAtLeast(0L)
    val hrs = totalMins / 60L
    val mins = totalMins % 60L
    return if (isRussian) {
        when {
            hrs > 0 && mins > 0 -> "${hrs}ч ${mins}м"
            hrs > 0 -> "${hrs}ч"
            totalMins > 0 -> "${mins}м"
            ms > 0L -> "<1м"
            else -> "0м"
        }
    } else {
        when {
            hrs > 0 && mins > 0 -> "${hrs}h ${mins}m"
            hrs > 0 -> "${hrs}h"
            totalMins > 0 -> "${mins}m"
            ms > 0L -> "<1m"
            else -> "0m"
        }
    }
}

private fun DrawScope.drawAchromaHatch(
    topLeft: Offset,
    rectSize: Size,
    patternIndex: Int,
    strokeColor: Color,
) {
    val step = 6.dp.toPx()
    val sw = 1.dp.toPx()
    when (patternIndex % 4) {
        0 -> Unit
        1 -> {
            var x = topLeft.x
            while (x < topLeft.x + rectSize.width) {
                drawLine(
                    color = strokeColor,
                    start = Offset(x, topLeft.y),
                    end = Offset((x + rectSize.height).coerceAtMost(topLeft.x + rectSize.width), topLeft.y + rectSize.height),
                    strokeWidth = sw,
                )
                x += step
            }
        }
        2 -> {
            var y = topLeft.y + step / 2f
            while (y < topLeft.y + rectSize.height) {
                drawLine(strokeColor, Offset(topLeft.x, y), Offset(topLeft.x + rectSize.width, y), sw)
                y += step
            }
        }
        else -> {
            var x = topLeft.x + step / 2f
            while (x < topLeft.x + rectSize.width) {
                drawLine(strokeColor, Offset(x, topLeft.y), Offset(x, topLeft.y + rectSize.height), sw)
                x += step
            }
        }
    }
}

@Composable
fun WellbeingDailyBarsCanvas(
    dailySeries: List<Pair<String, Long>>,
    dailyGoalMs: Long,
    isRussian: Boolean,
    valueFormatter: (Long) -> String = { formatDurationCompact(it, isRussian) },
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val palette = remember(colors) { BootfiContrastSolver.chartPalette(colors) }
    val measurer = rememberTextMeasurer()
    var selectedIdx by remember(dailySeries) { mutableIntStateOf(dailySeries.lastIndex.coerceAtLeast(0)) }
    val maxVal = remember(dailySeries, dailyGoalMs) {
        max(dailySeries.maxOfOrNull { it.second } ?: 1L, dailyGoalMs.coerceAtLeast(1L))
    }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (dailySeries.isNotEmpty()) {
            val sel = dailySeries.getOrNull(selectedIdx)
            if (sel != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = sel.first.takeLast(5),
                        style = BootfiMonoStyle.copy(fontSize = 11.sp),
                        color = colors.fgMuted,
                    )
                    Text(
                        text = valueFormatter(sel.second),
                        style = BootfiMonoStyle.copy(fontSize = 12.sp, fontWeight = FontWeight.SemiBold),
                        color = colors.fg,
                    )
                }
            }
        }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(152.dp)
                .pointerInput(dailySeries) {
                    detectTapGestures { pos ->
                        if (dailySeries.isEmpty()) return@detectTapGestures
                        val idx = ((pos.x / size.width.coerceAtLeast(1)) * dailySeries.size)
                            .toInt()
                            .coerceIn(0, dailySeries.lastIndex)
                        selectedIdx = idx
                    }
                },
        ) {
            if (dailySeries.isEmpty()) return@Canvas
            val w = size.width
            val h = size.height
            val labelSpace = 20.dp.toPx()
            val chartH = (h - labelSpace - 6.dp.toPx()).coerceAtLeast(24f)
            val gap = if (dailySeries.size > 14) 2.dp.toPx() else 5.dp.toPx()
            val barW = ((w - gap * (dailySeries.size - 1)) / dailySeries.size).coerceAtLeast(3f)

            // Dashed daily goal line
            if (dailyGoalMs > 0L) {
                val goalY = chartH * (1f - (dailyGoalMs.toFloat() / maxVal).coerceIn(0f, 1f))
                drawLine(
                    color = colors.fgMuted.copy(alpha = 0.55f),
                    start = Offset(0f, goalY),
                    end = Offset(w, goalY),
                    strokeWidth = 1.dp.toPx(),
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(8f, 6f), 0f),
                )
            }

            val barBase = palette.getOrElse(0) { colors.accentFg }
            val selectedColor = palette.getOrElse(1) { colors.okFg }
            val labelStride = max(1, dailySeries.size / 6)

            dailySeries.forEachIndexed { i, (dayKey, valueMs) ->
                val frac = (valueMs.toFloat() / maxVal).coerceIn(0f, 1f)
                val barH = max(if (valueMs > 0L) 4.dp.toPx() else 2.dp.toPx(), chartH * frac)
                val x = i * (barW + gap)
                val y = chartH - barH
                val barColor = when {
                    i == selectedIdx -> selectedColor
                    valueMs <= 0L -> colors.surfaceHigh
                    else -> barBase.copy(alpha = if (colors.isHighContrast) 1f else 0.78f)
                }
                drawRoundRect(
                    color = barColor,
                    topLeft = Offset(x, y),
                    size = Size(barW, barH),
                    cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx()),
                )
                if (colors.colorBlindMode == ColorBlindMode.ACHROMATOPSIA && valueMs > 0L) {
                    drawAchromaHatch(Offset(x, y), Size(barW, barH), if (i == selectedIdx) 1 else 0, colors.bg)
                }
                if (i % labelStride == 0 || i == dailySeries.lastIndex) {
                    val lbl = measurer.measure(
                        text = dayKey.takeLast(2),
                        style = TextStyle(fontSize = 10.sp, color = colors.fgMuted),
                    )
                    drawText(
                        textLayoutResult = lbl,
                        topLeft = Offset((x + barW / 2f - lbl.size.width / 2f).coerceIn(0f, w - lbl.size.width), chartH + 4.dp.toPx()),
                    )
                }
            }
        }
    }
}

@Composable
fun WellbeingHourlyHeatmapCanvas(
    hourlyValues: List<Long>,
    isRussian: Boolean,
    valueFormatter: (Long) -> String = { formatDurationCompact(it, isRussian) },
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val palette = remember(colors) { BootfiContrastSolver.chartPalette(colors) }
    val measurer = rememberTextMeasurer()
    val safeHours = remember(hourlyValues) { List(24) { i -> hourlyValues.getOrElse(i) { 0L } } }
    val maxVal = remember(safeHours) { safeHours.maxOrNull()?.coerceAtLeast(1L) ?: 1L }
    var selectedHour by remember(safeHours) {
        mutableIntStateOf(safeHours.indices.maxByOrNull { safeHours[it] } ?: 12)
    }

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = String.format(java.util.Locale.US, "%02d:00–%02d:00", selectedHour, (selectedHour + 1) % 24),
                style = BootfiMonoStyle.copy(fontSize = 11.sp),
                color = colors.fgMuted,
            )
            Text(
                text = valueFormatter(safeHours[selectedHour]),
                style = BootfiMonoStyle.copy(fontSize = 12.sp, fontWeight = FontWeight.SemiBold),
                color = colors.fg,
            )
        }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(82.dp)
                .pointerInput(safeHours) {
                    detectTapGestures { pos ->
                        val col = ((pos.x / size.width.coerceAtLeast(1)) * 12).toInt().coerceIn(0, 11)
                        val row = if (pos.y < size.height * 0.44f) 0 else 1
                        selectedHour = (row * 12 + col).coerceIn(0, 23)
                    }
                },
        ) {
            val cols = 12
            val gap = 3.dp.toPx()
            val cellW = (size.width - gap * (cols - 1)) / cols
            val cellH = 26.dp.toPx()
            val baseColor = palette.getOrElse(0) { colors.accentFg }

            for (hour in 0 until 24) {
                val r = hour / cols
                val c = hour % cols
                val x = c * (cellW + gap)
                val y = r * (cellH + gap)
                val ratio = (safeHours[hour].toFloat() / maxVal).coerceIn(0f, 1f)
                val cellColor = when {
                    safeHours[hour] <= 0L -> colors.surfaceHigh
                    colors.colorBlindMode == ColorBlindMode.ACHROMATOPSIA ->
                        baseColor.copy(alpha = 0.22f + 0.78f * ratio)
                    else -> baseColor.copy(alpha = 0.18f + 0.82f * ratio)
                }
                drawRoundRect(
                    color = cellColor,
                    topLeft = Offset(x, y),
                    size = Size(cellW, cellH),
                    cornerRadius = CornerRadius(5.dp.toPx(), 5.dp.toPx()),
                )
                if (colors.colorBlindMode == ColorBlindMode.ACHROMATOPSIA && ratio > 0.5f) {
                    drawAchromaHatch(Offset(x, y), Size(cellW, cellH), 1, colors.bg)
                }
                if (hour == selectedHour) {
                    drawRoundRect(
                        color = colors.fg,
                        topLeft = Offset(x, y),
                        size = Size(cellW, cellH),
                        cornerRadius = CornerRadius(5.dp.toPx(), 5.dp.toPx()),
                        style = Stroke(width = 1.5.dp.toPx()),
                    )
                }
            }
            val marks = listOf(0, 6, 12, 18, 23)
            marks.forEach { hr ->
                val c = hr % 12
                val x = c * (cellW + gap) + cellW / 2f
                val lbl = measurer.measure(
                    text = String.format(java.util.Locale.US, "%02d", hr),
                    style = TextStyle(fontSize = 9.5.sp, color = colors.fgMuted),
                )
                drawText(
                    textLayoutResult = lbl,
                    topLeft = Offset((x - lbl.size.width / 2f).coerceIn(0f, size.width - lbl.size.width), 2 * (cellH + gap) + 3.dp.toPx()),
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WellbeingCategoryDonutCanvas(
    categoryTotals: List<Pair<AppCategory, Long>>,
    isRussian: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val palette = remember(colors) { BootfiContrastSolver.chartPalette(colors) }
    val positive = remember(categoryTotals) { categoryTotals.filter { it.second > 0L } }
    val total = remember(positive) { positive.sumOf { it.second }.coerceAtLeast(1L) }
    var selectedIdx by remember(positive) { mutableIntStateOf(-1) }

    Column(
        modifier = modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Canvas(
            modifier = Modifier
                .size(164.dp)
                .pointerInput(positive) {
                    detectTapGestures { pos ->
                        if (positive.isEmpty()) return@detectTapGestures
                        val cx = size.width / 2f
                        val cy = size.height / 2f
                        val dist = hypot(pos.x - cx, pos.y - cy)
                        if (dist < min(cx, cy) * 0.4f || dist > min(cx, cy)) {
                            selectedIdx = -1
                            return@detectTapGestures
                        }
                        var angle = Math.toDegrees(atan2((pos.y - cy).toDouble(), (pos.x - cx).toDouble())).toFloat() + 90f
                        if (angle < 0f) angle += 360f
                        var acc = 0f
                        selectedIdx = positive.indexOfFirst { (_, v) ->
                            acc += (v.toFloat() / total) * 360f
                            angle <= acc
                        }
                    }
                },
        ) {
            val strokeW = 20.dp.toPx()
            val inset = strokeW / 2f + 4.dp.toPx()
            val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)
            val arcTopLeft = Offset(inset, inset)
            if (positive.isEmpty()) {
                drawArc(
                    color = colors.surfaceHigh,
                    startAngle = 0f,
                    sweepAngle = 360f,
                    useCenter = false,
                    topLeft = arcTopLeft,
                    size = arcSize,
                    style = Stroke(width = strokeW, cap = StrokeCap.Butt),
                )
                return@Canvas
            }
            var start = -90f
            positive.forEachIndexed { idx, (_, value) ->
                val sweep = (value.toFloat() / total) * 360f
                val gap = if (positive.size > 1) 2f else 0f
                val col = palette[idx % palette.size]
                val sw = if (idx == selectedIdx) strokeW + 5.dp.toPx() else strokeW
                drawArc(
                    color = col,
                    startAngle = start + gap / 2f,
                    sweepAngle = (sweep - gap).coerceAtLeast(1f),
                    useCenter = false,
                    topLeft = arcTopLeft,
                    size = arcSize,
                    style = Stroke(width = sw, cap = StrokeCap.Butt),
                )
                start += sweep
            }
        }
        val activeEntry = positive.getOrNull(selectedIdx)
        Text(
            text = if (activeEntry != null) {
                "${activeEntry.first.label(isRussian)} · ${formatDurationCompact(activeEntry.second, isRussian)}"
            } else {
                formatDurationCompact(positive.sumOf { it.second }, isRussian)
            },
            style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
            color = colors.fg,
        )
        if (positive.isNotEmpty()) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                positive.forEachIndexed { idx, (cat, v) ->
                    val swatchColor = palette[idx % palette.size]
                    val pct = ((v * 100L) / total).toInt()
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Canvas(modifier = Modifier.size(10.dp)) {
                            drawRoundRect(
                                color = swatchColor,
                                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
                            )
                            if (colors.colorBlindMode == ColorBlindMode.ACHROMATOPSIA) {
                                drawAchromaHatch(Offset.Zero, size, idx, colors.bg)
                            }
                        }
                        Text(
                            text = "${cat.label(isRussian)} $pct%",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.fgMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun WellbeingTopHorizontalBarsCanvas(
    items: List<Pair<String, Long>>,
    valueFormatter: (Long) -> String,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val palette = remember(colors) { BootfiContrastSolver.chartPalette(colors) }
    val shown = remember(items) { items.take(6) }
    val maxVal = remember(shown) { shown.maxOfOrNull { it.second }?.coerceAtLeast(1L) ?: 1L }
    if (shown.isEmpty()) return

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        shown.forEachIndexed { idx, (label, value) ->
            val frac = (value.toFloat() / maxVal).coerceIn(0f, 1f)
            val barColor = palette[idx % palette.size]
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fg,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.size(8.dp))
                    Text(
                        text = valueFormatter(value),
                        style = BootfiMonoStyle.copy(fontSize = 11.sp),
                        color = colors.fgMuted,
                        maxLines = 1,
                    )
                }
                Canvas(modifier = Modifier.fillMaxWidth().height(8.dp)) {
                    drawRoundRect(
                        color = colors.surfaceHigh,
                        size = size,
                        cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx()),
                    )
                    val fillW = max(if (value > 0L) 6.dp.toPx() else 0f, size.width * frac)
                    if (fillW > 0f) {
                        drawRoundRect(
                            color = barColor,
                            size = Size(fillW, size.height),
                            cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx()),
                        )
                        if (colors.colorBlindMode == ColorBlindMode.ACHROMATOPSIA) {
                            drawAchromaHatch(Offset.Zero, Size(fillW, size.height), idx, colors.bg)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun WellbeingHomeSparkCanvas(
    hourlyTotalsMs: List<Long>,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val palette = remember(colors) { BootfiContrastSolver.chartPalette(colors) }
    val safeHours = remember(hourlyTotalsMs) { List(24) { i -> hourlyTotalsMs.getOrElse(i) { 0L } } }
    val maxVal = remember(safeHours) { safeHours.maxOrNull()?.coerceAtLeast(1L) ?: 1L }
    val peak = remember(safeHours) { safeHours.indices.maxByOrNull { safeHours[it] } ?: -1 }

    Canvas(modifier = modifier.fillMaxWidth().height(28.dp)) {
        val gap = 2.dp.toPx()
        val barW = ((size.width - gap * 23) / 24f).coerceAtLeast(1.5f)
        val mainColor = palette.getOrElse(0) { colors.accentFg }
        val peakColor = palette.getOrElse(1) { colors.okFg }
        safeHours.forEachIndexed { h, v ->
            val frac = (v.toFloat() / maxVal).coerceIn(0f, 1f)
            val bh = max(2.dp.toPx(), size.height * frac)
            drawRoundRect(
                color = when {
                    v <= 0L -> colors.surfaceHigh
                    h == peak -> peakColor
                    else -> mainColor.copy(alpha = 0.7f)
                },
                topLeft = Offset(h * (barW + gap), size.height - bh),
                size = Size(barW, bh),
                cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
            )
        }
    }
}
