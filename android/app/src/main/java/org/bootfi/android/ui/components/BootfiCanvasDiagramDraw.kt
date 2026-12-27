package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.PointMode
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.ui.theme.BootfiExtendedColors
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

data class CubicCurve(
    val x0: Float,
    val y0: Float,
    val cx1: Float,
    val cy1: Float,
    val cx2: Float,
    val cy2: Float,
    val x1: Float,
    val y1: Float,
)

object BootfiDiagramDraw {
    val DASH_4_4: PathEffect = PathEffect.dashPathEffect(floatArrayOf(4f, 4f), 0f)
    val DASH_5_4: PathEffect = PathEffect.dashPathEffect(floatArrayOf(5f, 4f), 0f)
    val DASH_6_4: PathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 4f), 0f)
    val DASH_3_3: PathEffect = PathEffect.dashPathEffect(floatArrayOf(3f, 3f), 0f)

    // Pre-allocated scratch paths (Canvas drawing is single-threaded on the UI/render thread).
    private val scratchPathA = Path()
    private val scratchPathB = Path()

    // Bounded 16-entry LRU cache for dot-grid point lists so multi-canvas screens never thrash.
    private val dotGridCache = object : LinkedHashMap<Long, List<Offset>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, List<Offset>>?): Boolean = size > 16
    }

    fun DrawScope.drawDotGrid(colors: BootfiExtendedColors, stepPx: Float = 18.dp.toPx()) {
        if (colors.isHighContrast || stepPx < 6f || size.width < 4f || size.height < 4f) return
        val key = (size.width.toInt().toLong() shl 40) xor
            (size.height.toInt().toLong() shl 16) xor
            stepPx.toInt().toLong()
        val points = dotGridCache[key] ?: run {
            val list = ArrayList<Offset>(160)
            var x = stepPx * 0.5f
            while (x < size.width) {
                var y = stepPx * 0.5f
                while (y < size.height) {
                    list.add(Offset(x, y))
                    y += stepPx
                }
                x += stepPx
            }
            dotGridCache[key] = list
            list
        }
        val dotColor = colors.fgMuted.copy(alpha = if (colors.isDark) 0.14f else 0.18f)
        drawPoints(
            points = points,
            pointMode = PointMode.Points,
            color = dotColor,
            strokeWidth = 2.dp.toPx(),
            cap = StrokeCap.Round,
        )
    }

    fun cubicPoint(u: Float, c: CubicCurve): Offset {
        val mt = 1f - u
        val x = mt * mt * mt * c.x0 + 3 * mt * mt * u * c.cx1 + 3 * mt * u * u * c.cx2 + u * u * u * c.x1
        val y = mt * mt * mt * c.y0 + 3 * mt * mt * u * c.cy1 + 3 * mt * u * u * c.cy2 + u * u * u * c.y1
        return Offset(x, y)
    }

    fun cubicAngleDeg(u: Float, c: CubicCurve): Float {
        val mt = 1f - u
        val dx = 3 * mt * mt * (c.cx1 - c.x0) + 6 * mt * u * (c.cx2 - c.cx1) + 3 * u * u * (c.x1 - c.cx2)
        val dy = 3 * mt * mt * (c.cy1 - c.y0) + 6 * mt * u * (c.cy2 - c.cy1) + 3 * u * u * (c.y1 - c.cy2)
        return (atan2(dy.toDouble(), dx.toDouble()) * 180.0 / PI).toFloat()
    }

    fun DrawScope.drawZoneBox(
        x: Float,
        y: Float,
        w: Float,
        h: Float,
        label: String?,
        color: Color,
        colors: BootfiExtendedColors,
        measurer: TextMeasurer,
        filled: Boolean = true,
        dashed: Boolean = true,
    ) {
        if (w < 4f || h < 4f) return
        val r = CornerRadius(10.dp.toPx(), 10.dp.toPx())
        if (filled) {
            drawRoundRect(
                color = color.copy(alpha = if (colors.isHighContrast) 0.04f else if (colors.isDark) 0.07f else 0.05f),
                topLeft = Offset(x, y),
                size = Size(w, h),
                cornerRadius = r,
            )
        }
        drawRoundRect(
            color = color.copy(alpha = if (colors.isHighContrast) 0.72f else 0.36f),
            topLeft = Offset(x, y),
            size = Size(w, h),
            cornerRadius = r,
            style = Stroke(
                width = if (colors.isHighContrast) 1.5.dp.toPx() else 1.2.dp.toPx(),
                pathEffect = if (dashed) DASH_4_4 else null,
            ),
        )
        if (!label.isNullOrBlank()) {
            val measured = measurer.measure(
                text = label.uppercase(),
                style = TextStyle(
                    color = color,
                    fontSize = 8.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    letterSpacing = 0.4.sp,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = max(12f, w - 12.dp.toPx()).toInt()),
            )
            val pillW = measured.size.width + 10.dp.toPx()
            val pillH = max(14.dp.toPx(), measured.size.height + 4.dp.toPx())
            val lx = x + (w - pillW) * 0.5f
            val ly = y - pillH * 0.5f
            drawRoundRect(
                color = colors.surfaceHigh,
                topLeft = Offset(lx, ly),
                size = Size(pillW, pillH),
                cornerRadius = CornerRadius(pillH * 0.5f, pillH * 0.5f),
            )
            drawRoundRect(
                color = color.copy(alpha = 0.55f),
                topLeft = Offset(lx, ly),
                size = Size(pillW, pillH),
                cornerRadius = CornerRadius(pillH * 0.5f, pillH * 0.5f),
                style = Stroke(width = 1.dp.toPx()),
            )
            drawText(measured, topLeft = Offset(lx + (pillW - measured.size.width) * 0.5f, ly + (pillH - measured.size.height) * 0.5f))
        }
    }

    fun DrawScope.drawSankeyRibbon(
        c: CubicCurve,
        thicknessStart: Float,
        thicknessEnd: Float,
        colorStart: Color,
        colorEnd: Color = colorStart,
        alpha: Float = 0.24f,
        selected: Boolean = false,
        dimmed: Boolean = false,
        dashed: Boolean = false,
        isHighContrast: Boolean = false,
    ) {
        val effAlpha = if (dimmed) 0.08f else if (selected) min(0.85f, alpha + 0.28f) else alpha
        val ts = max(1.5f, thicknessStart * 0.5f)
        val te = max(1.5f, thicknessEnd * 0.5f)

        scratchPathA.reset()
        scratchPathA.moveTo(c.x0, c.y0 - ts)
        scratchPathA.cubicTo(c.cx1, c.cy1 - ts, c.cx2, c.cy2 - te, c.x1, c.y1 - te)
        scratchPathA.lineTo(c.x1, c.y1 + te)
        scratchPathA.cubicTo(c.cx2, c.cy2 + te, c.cx1, c.cy1 + ts, c.x0, c.y0 + ts)
        scratchPathA.close()
        if (isHighContrast) {
            drawPath(path = scratchPathA, color = colorStart.copy(alpha = effAlpha * 0.55f))
        } else {
            drawPath(
                path = scratchPathA,
                brush = Brush.linearGradient(
                    colors = listOf(colorStart.copy(alpha = effAlpha * 0.58f), colorEnd.copy(alpha = effAlpha)),
                    start = Offset(c.x0, c.y0),
                    end = Offset(c.x1, c.y1),
                ),
            )
        }

        // Luminous upper/lower edge hairlines
        val edgeAlpha = (effAlpha * 0.65f).coerceIn(0.06f, 0.90f)
        scratchPathB.reset()
        scratchPathB.moveTo(c.x0, c.y0 - ts)
        scratchPathB.cubicTo(c.cx1, c.cy1 - ts, c.cx2, c.cy2 - te, c.x1, c.y1 - te)
        drawPath(scratchPathB, colorStart.copy(alpha = edgeAlpha), style = Stroke(if (selected) 1.4.dp.toPx() else 0.9.dp.toPx()))
        scratchPathB.reset()
        scratchPathB.moveTo(c.x0, c.y0 + ts)
        scratchPathB.cubicTo(c.cx1, c.cy1 + ts, c.cx2, c.cy2 + te, c.x1, c.y1 + te)
        drawPath(scratchPathB, colorEnd.copy(alpha = edgeAlpha), style = Stroke(if (selected) 1.4.dp.toPx() else 0.9.dp.toPx()))

        scratchPathB.reset()
        scratchPathB.moveTo(c.x0, c.y0)
        scratchPathB.cubicTo(c.cx1, c.cy1, c.cx2, c.cy2, c.x1, c.y1)
        drawPath(
            path = scratchPathB,
            color = if (selected) colorStart else colorEnd.copy(alpha = (effAlpha * 0.95f).coerceIn(0.1f, 0.85f)),
            style = Stroke(
                width = if (selected) 2.dp.toPx() else 1.15.dp.toPx(),
                pathEffect = if (dashed) DASH_4_4 else null,
                cap = StrokeCap.Round,
            ),
        )
    }

    fun DrawScope.drawFlowChevrons(
        c: CubicCurve,
        t: Float,
        count: Int,
        color: Color,
        speed: Float = 0.28f,
        reverse: Boolean = false,
        sizePx: Float = 4.dp.toPx(),
    ) {
        val dir = if (reverse) -1f else 1f
        val safeCount = count.coerceAtLeast(1)
        for (i in 0 until safeCount) {
            var u = ((t * speed * dir) + i.toFloat() / safeCount) % 1f
            if (u < 0f) u += 1f
            val p = cubicPoint(u, c)
            val ang = cubicAngleDeg(u, c) + if (reverse) 180f else 0f
            val edgeFade = sin(u * PI).toFloat().coerceIn(0f, 1f)
            rotate(degrees = ang, pivot = p) {
                scratchPathA.reset()
                scratchPathA.moveTo(p.x - sizePx, p.y - sizePx * 0.72f)
                scratchPathA.lineTo(p.x + sizePx * 0.6f, p.y)
                scratchPathA.lineTo(p.x - sizePx, p.y + sizePx * 0.72f)
                drawPath(
                    path = scratchPathA,
                    color = color.copy(alpha = edgeFade * 0.92f),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
                )
            }
        }
    }

    fun DrawScope.drawFlowDot(
        c: CubicCurve,
        u: Float,
        color: Color,
        radiusPx: Float = 3.2.dp.toPx(),
    ) {
        val wrapped = ((u % 1f) + 1f) % 1f
        val p = cubicPoint(wrapped, c)
        val alpha = sin(wrapped * PI).toFloat().coerceIn(0f, 1f)
        drawCircle(color = color.copy(alpha = alpha * 0.28f), radius = radiusPx * 2f, center = p)
        drawCircle(color = color.copy(alpha = alpha), radius = radiusPx, center = p)
    }

    fun DrawScope.drawDiagramNodeCard(
        x: Float,
        y: Float,
        w: Float,
        h: Float,
        title: String,
        subtitle: String?,
        badge: String?,
        accentColor: Color,
        colors: BootfiExtendedColors,
        measurer: TextMeasurer,
        selected: Boolean = false,
        dimmed: Boolean = false,
        dashed: Boolean = false,
        alignCenter: Boolean = false,
        showDot: Boolean = false,
        leftBar: Boolean = !alignCenter,
    ) {
        if (w < 8f || h < 8f) return
        val r = CornerRadius(10.dp.toPx(), 10.dp.toPx())
        val alpha = if (dimmed) 0.36f else 1f
        val fill = when {
            colors.isHighContrast -> colors.bg.copy(alpha = alpha)
            selected -> colors.surfaceHigh.copy(alpha = alpha)
            else -> colors.surfaceHigh.copy(alpha = alpha)
        }
        val strokeColor = if (selected) accentColor else accentColor.copy(alpha = 0.52f * alpha)
        drawRoundRect(color = fill, topLeft = Offset(x, y), size = Size(w, h), cornerRadius = r)
        if (selected && !colors.isHighContrast) {
            drawRoundRect(
                color = accentColor.copy(alpha = if (colors.isDark) 0.12f else 0.08f),
                topLeft = Offset(x, y),
                size = Size(w, h),
                cornerRadius = r,
            )
        }
        drawRoundRect(
            color = strokeColor,
            topLeft = Offset(x, y),
            size = Size(w, h),
            cornerRadius = r,
            style = Stroke(
                width = if (selected) 2.dp.toPx() else if (colors.isHighContrast) 1.5.dp.toPx() else 1.25.dp.toPx(),
                pathEffect = if (dashed) DASH_4_4 else null,
            ),
        )
        if (leftBar) {
            drawRoundRect(
                color = accentColor.copy(alpha = alpha),
                topLeft = Offset(x + 1.5.dp.toPx(), y + 4.dp.toPx()),
                size = Size(3.dp.toPx(), max(4f, h - 8.dp.toPx())),
                cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
            )
        }

        clipRect(left = x + 1f, top = y + 1f, right = x + w - 1f, bottom = y + h - 1f) {
            val endPad = 6.dp.toPx()
            var rightReserve = endPad
            val badgeRes = if (!badge.isNullOrBlank()) {
                val maxBadgeW = max(14f, w * 0.42f).toInt()
                measurer.measure(
                    text = badge,
                    style = TextStyle(
                        color = accentColor.copy(alpha = alpha),
                        fontSize = 7.8.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = maxBadgeW),
                )
            } else {
                null
            }
            if (badgeRes != null) {
                val bx = x + w - badgeRes.size.width - endPad
                val by = y + (h - badgeRes.size.height) * 0.5f
                if (bx > x + 12.dp.toPx()) {
                    drawText(badgeRes, topLeft = Offset(bx, by))
                    rightReserve = badgeRes.size.width + endPad + 4.dp.toPx()
                }
            }

            val startPad = when {
                showDot -> 16.dp.toPx()
                leftBar -> 9.dp.toPx()
                else -> 6.dp.toPx()
            }
            if (showDot) {
                val dotCy = if (!subtitle.isNullOrBlank()) y + h * 0.36f else y + h * 0.5f
                drawCircle(
                    color = accentColor.copy(alpha = alpha),
                    radius = 2.8.dp.toPx(),
                    center = Offset(x + 9.5.dp.toPx(), dotCy),
                )
            }

            val titleMaxW = max(12f, w - startPad - rightReserve).toInt()
            val subMaxW = max(12f, w - startPad - rightReserve).toInt()
            val compact = h <= 34.dp.toPx()
            val titleSize = if (compact) 8.4.sp else 9.2.sp
            val subSize = if (compact) 6.9.sp else 7.6.sp

            val titleRes = measurer.measure(
                text = title,
                style = TextStyle(
                    color = colors.fg.copy(alpha = alpha),
                    fontSize = titleSize,
                    fontWeight = FontWeight.Bold,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = titleMaxW),
            )
            val subRes = if (!subtitle.isNullOrBlank() && h >= 24.dp.toPx()) {
                measurer.measure(
                    text = subtitle,
                    style = TextStyle(
                        color = colors.fgMuted.copy(alpha = alpha),
                        fontSize = subSize,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = subMaxW),
                )
            } else {
                null
            }

            val availLeft = x + startPad
            val availW = max(12f, w - startPad - rightReserve)
            if (subRes != null) {
                val ty = y + h * 0.42f - titleRes.size.height * 0.72f
                val sy = y + h * 0.74f - subRes.size.height * 0.62f
                val tx = if (alignCenter && badgeRes == null && !showDot) {
                    availLeft + (availW - titleRes.size.width) * 0.5f
                } else {
                    availLeft
                }
                val sx = if (alignCenter && badgeRes == null && !showDot) {
                    availLeft + (availW - subRes.size.width) * 0.5f
                } else {
                    availLeft
                }
                drawText(titleRes, topLeft = Offset(tx, max(y + 2.dp.toPx(), ty)))
                drawText(subRes, topLeft = Offset(sx, min(y + h - subRes.size.height - 2.dp.toPx(), sy)))
            } else {
                val ty = y + (h - titleRes.size.height) * 0.5f
                val tx = if (alignCenter && badgeRes == null && !showDot) {
                    availLeft + (availW - titleRes.size.width) * 0.5f
                } else {
                    availLeft
                }
                drawText(titleRes, topLeft = Offset(tx, ty))
            }
        }
    }
}
