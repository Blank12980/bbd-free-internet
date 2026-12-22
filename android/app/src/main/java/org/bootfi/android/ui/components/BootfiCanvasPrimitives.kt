package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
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
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.ui.theme.BootfiExtendedColors
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

enum class MotionDensity(val factor: Float, val id: String) {
    MAX(1f, "max"),
    BALANCED(0.65f, "balanced"),
    ECO(0.35f, "eco"),
    REDUCED(0f, "reduced"),
}

enum class LoaderVisualMode {
    CONNECTING,
    PROBING,
    VERIFYING,
    RECOVERING,
}

/**
 * Shared Compose frame clock that strictly halts `withFrameNanos` scheduling when
 * [reducedMotion] is true, [density] is [MotionDensity.REDUCED], or [active] is false.
 */
@Composable
fun rememberCanvasClock(
    reducedMotion: Boolean,
    slowMotion: Boolean = false,
    density: MotionDensity = MotionDensity.MAX,
    active: Boolean = true,
): State<Float> {
    val state = remember { mutableFloatStateOf(0f) }
    val shouldAnimate = active && !reducedMotion && density != MotionDensity.REDUCED
    LaunchedEffect(shouldAnimate, slowMotion) {
        if (!shouldAnimate) return@LaunchedEffect
        val speed = if (slowMotion) 0.25f else 1f
        var lastNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                    state.floatValue += dt * speed
                }
                lastNs = ns
            }
        }
    }
    return state
}

fun Modifier.bootfiCanvasStage(): Modifier = this
    .clip(RoundedCornerShape(16.dp))
    .background(Color.Transparent)

@Composable
fun Modifier.bootfiStageContainer(): Modifier {
    val colors = LocalBootfiColors.current
    return this
        .clip(RoundedCornerShape(16.dp))
        .background(colors.surfaceContainer)
        .border(colors.borderWidth, colors.border, RoundedCornerShape(16.dp))
}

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
    fun DrawScope.drawDotGrid(colors: BootfiExtendedColors, stepPx: Float = 18.dp.toPx()) {
        if (colors.isHighContrast || stepPx < 6f) return
        val dotColor = colors.fgMuted.copy(alpha = if (colors.isDark) 0.14f else 0.18f)
        var x = stepPx * 0.5f
        while (x < size.width) {
            var y = stepPx * 0.5f
            while (y < size.height) {
                drawCircle(color = dotColor, radius = 1.1.dp.toPx(), center = Offset(x, y))
                y += stepPx
            }
            x += stepPx
        }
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
        measurer: TextMeasurer? = null,
    ) {
        drawRoundRect(
            color = color.copy(alpha = if (colors.isHighContrast) 0.04f else 0.06f),
            topLeft = Offset(x, y),
            size = Size(w, h),
            cornerRadius = CornerRadius(10.dp.toPx()),
        )
        drawRoundRect(
            color = color.copy(alpha = if (colors.isHighContrast) 0.65f else 0.34f),
            topLeft = Offset(x, y),
            size = Size(w, h),
            cornerRadius = CornerRadius(10.dp.toPx()),
            style = Stroke(
                width = 1.2.dp.toPx(),
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 4.dp.toPx())),
            ),
        )
        if (!label.isNullOrBlank() && measurer != null) {
            val res = measurer.measure(
                text = label,
                style = TextStyle(
                    color = color,
                    fontSize = 8.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = max(12, (w - 16.dp.toPx()).toInt())),
            )
            val pillW = res.size.width + 10.dp.toPx()
            val pillH = res.size.height + 4.dp.toPx()
            val lx = x + (w - pillW) * 0.5f
            val ly = y - pillH * 0.5f
            drawRoundRect(
                color = colors.surfaceElev,
                topLeft = Offset(lx, ly),
                size = Size(pillW, pillH),
                cornerRadius = CornerRadius(7.dp.toPx()),
            )
            drawRoundRect(
                color = color.copy(alpha = 0.5f),
                topLeft = Offset(lx, ly),
                size = Size(pillW, pillH),
                cornerRadius = CornerRadius(7.dp.toPx()),
                style = Stroke(1.dp.toPx()),
            )
            drawText(res, topLeft = Offset(lx + 5.dp.toPx(), ly + 2.dp.toPx()))
        }
    }

    fun DrawScope.drawSankeyRibbon(
        x0: Float,
        y0: Float,
        x1: Float,
        y1: Float,
        thickStart: Float,
        thickEnd: Float,
        color: Color,
        colors: BootfiExtendedColors,
        alpha: Float = 0.24f,
        strokeAlpha: Float = 0.55f,
        active: Boolean = false,
        dashed: Boolean = false,
    ): CubicCurve {
        val span = x1 - x0
        val cx1 = x0 + span * 0.44f
        val cx2 = x0 + span * 0.58f
        val h0 = max(1.5.dp.toPx(), thickStart * 0.5f)
        val h1 = max(1.5.dp.toPx(), thickEnd * 0.5f)
        val fillPath = Path().apply {
            moveTo(x0, y0 - h0)
            cubicTo(cx1, y0 - h0, cx2, y1 - h1, x1, y1 - h1)
            lineTo(x1, y1 + h1)
            cubicTo(cx2, y1 + h1, cx1, y0 + h0, x0, y0 + h0)
            close()
        }
        if (colors.isHighContrast) {
            drawPath(fillPath, color = color.copy(alpha = alpha * 0.7f))
        } else {
            drawPath(
                fillPath,
                brush = Brush.linearGradient(
                    colors = listOf(color.copy(alpha = alpha * 0.58f), color.copy(alpha = alpha), color.copy(alpha = alpha * 0.85f)),
                    start = Offset(x0, y0),
                    end = Offset(x1, y1),
                ),
            )
        }
        val centerPath = Path().apply {
            moveTo(x0, y0)
            cubicTo(cx1, y0, cx2, y1, x1, y1)
        }
        drawPath(
            path = centerPath,
            color = color.copy(alpha = strokeAlpha),
            style = Stroke(
                width = (if (active) 1.8f else 1.05f).dp.toPx(),
                pathEffect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 4.dp.toPx())) else null,
            ),
        )
        return CubicCurve(x0, y0, cx1, y0, cx2, y1, x1, y1)
    }

    fun DrawScope.drawFlowChevrons(
        curve: CubicCurve,
        count: Int,
        phase: Float,
        color: Color,
        alpha: Float = 0.8f,
        sizePx: Float = 4.dp.toPx(),
        reverse: Boolean = false,
    ) {
        for (i in 0 until count) {
            var u = ((i + 0.5f) / max(1, count) + (if (reverse) -phase else phase)) % 1f
            if (u < 0f) u += 1f
            if (u < 0.08f || u > 0.92f) continue
            val pt = cubicPoint(u, curve)
            val ang = cubicAngleDeg(u, curve) + (if (reverse) 180f else 0f)
            rotate(degrees = ang, pivot = pt) {
                val p = Path().apply {
                    moveTo(pt.x - sizePx * 0.65f, pt.y - sizePx * 0.72f)
                    lineTo(pt.x + sizePx * 0.45f, pt.y)
                    lineTo(pt.x - sizePx * 0.65f, pt.y + sizePx * 0.72f)
                }
                drawPath(
                    path = p,
                    color = color.copy(alpha = alpha),
                    style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
                )
            }
        }
    }

    fun DrawScope.drawDiagramNodeCard(
        x: Float,
        y: Float,
        w: Float,
        h: Float,
        title: String,
        sub: String? = null,
        color: Color,
        colors: BootfiExtendedColors,
        measurer: TextMeasurer,
        active: Boolean = false,
        dashed: Boolean = false,
        leftBar: Boolean = false,
        badge: String? = null,
        badgeColor: Color = color,
        centerText: Boolean = false,
        bgColor: Color = colors.surfaceElev,
        titleSp: Float = 9.5f,
        subSp: Float = 7.8f,
    ) {
        val rad = CornerRadius(10.dp.toPx())
        drawRoundRect(color = bgColor, topLeft = Offset(x, y), size = Size(w, h), cornerRadius = rad)
        drawRoundRect(
            color = if (active) color else color.copy(alpha = 0.52f),
            topLeft = Offset(x, y),
            size = Size(w, h),
            cornerRadius = rad,
            style = Stroke(
                width = (if (active) 2f else 1.2f).dp.toPx(),
                pathEffect = if (dashed) PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx())) else null,
            ),
        )
        if (leftBar) {
            drawRoundRect(
                color = color,
                topLeft = Offset(x + 1.dp.toPx(), y + 4.dp.toPx()),
                size = Size(3.dp.toPx(), max(4.dp.toPx(), h - 8.dp.toPx())),
                cornerRadius = CornerRadius(2.dp.toPx()),
            )
        }
        val padL = if (leftBar) 9.dp.toPx() else 7.dp.toPx()
        var rightW = 0f
        if (!badge.isNullOrBlank()) {
            val br = measurer.measure(
                text = badge,
                style = TextStyle(color = badgeColor, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                maxLines = 1,
            )
            rightW = br.size.width + 6.dp.toPx()
            drawText(br, topLeft = Offset(x + w - br.size.width - 7.dp.toPx(), y + (h - br.size.height) * 0.5f))
        }
        val availW = max(12, (w - padL - rightW - 7.dp.toPx()).toInt())
        val tr = measurer.measure(
            text = title,
            style = TextStyle(color = colors.fg, fontSize = titleSp.sp, fontWeight = FontWeight.Bold),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = availW),
        )
        val sr = if (!sub.isNullOrBlank()) {
            measurer.measure(
                text = sub,
                style = TextStyle(color = colors.fgMuted, fontSize = subSp.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = availW),
            )
        } else {
            null
        }
        val totalTextH = tr.size.height + (sr?.size?.height?.plus(1.dp.toPx()) ?: 0f)
        val startY = y + (h - totalTextH) * 0.5f
        val tx = if (centerText) x + (w - tr.size.width) * 0.5f else x + padL
        drawText(tr, topLeft = Offset(tx, startY))
        if (sr != null) {
            val sx = if (centerText) x + (w - sr.size.width) * 0.5f else x + padL
            drawText(sr, topLeft = Offset(sx, startY + tr.size.height + 1.dp.toPx()))
        }
    }
}

/** 1. Global Ambient Monet Mesh (strictly behind foreground UI, empty in HC mode). */
@Composable
fun AmbientMeshCanvas(
    reducedMotion: Boolean,
    slowMotion: Boolean,
    density: MotionDensity,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (colors.isHighContrast || density == MotionDensity.REDUCED) return
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, density = density)
    Canvas(modifier = modifier.fillMaxSize()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val w = size.width
        val h = size.height
        val alpha = if (colors.isDark) 0.14f else 0.08f
        val orbs = listOf(
            Triple(colors.accent, Offset(w * (0.2f + 0.08f * sin(t * 0.25f)), h * (0.18f + 0.06f * cos(t * 0.21f))), min(w, h) * 0.52f),
            Triple(colors.tertiary, Offset(w * (0.82f + 0.07f * cos(t * 0.19f)), h * (0.36f + 0.07f * sin(t * 0.28f))), min(w, h) * 0.44f),
            Triple(colors.cyanFg, Offset(w * (0.5f + 0.1f * sin(t * 0.15f)), h * (0.82f + 0.05f * cos(t * 0.22f))), min(w, h) * 0.48f),
        )
        orbs.forEach { (col, center, radius) ->
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(col.copy(alpha = alpha), Color.Transparent),
                    center = center,
                    radius = radius,
                ),
                radius = radius,
                center = center,
            )
        }
    }
}

/** 23. Automatic Seasonal Holiday FX Layer (strictly at zIndex 0 under cards, cleared in HC). */
@Composable
fun HolidayFxCanvas(
    themeId: SeasonalThemeId,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    density: MotionDensity,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (themeId == SeasonalThemeId.NONE || colors.isHighContrast || density == MotionDensity.REDUCED) return
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, density = density)
    val count = (36 * density.factor).toInt().coerceAtLeast(10)
    Canvas(modifier = modifier.fillMaxSize()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val w = size.width
        val h = size.height
        for (i in 0 until count) {
            val seed = (i * 197 + 31) % 1000 / 1000f
            val speed = 0.04f + (i % 5) * 0.015f
            val x = ((seed * w) + sin(t * (0.5f + seed) + i) * 18.dp.toPx() + w) % w
            val y = ((seed * h) + t * speed * h) % h
            when (themeId) {
                SeasonalThemeId.NEW_YEAR -> {
                    drawCircle(
                        color = if (i % 5 == 0) Color(0xFFBAE6FD).copy(alpha = 0.7f) else Color.White.copy(alpha = 0.45f),
                        radius = (1.8f + (i % 4) * 0.8f).dp.toPx(),
                        center = Offset(x, y),
                    )
                }
                SeasonalThemeId.HALLOWEEN -> {
                    val wing = sin(t * 6f + i).toFloat() * 4.dp.toPx()
                    if (i % 3 == 0) {
                        val bat = Path().apply {
                            moveTo(x - 8.dp.toPx(), y + wing)
                            quadraticTo(x - 4.dp.toPx(), y - 5.dp.toPx(), x, y)
                            quadraticTo(x + 4.dp.toPx(), y - 5.dp.toPx(), x + 8.dp.toPx(), y + wing)
                        }
                        drawPath(bat, color = Color(0xFFF97316).copy(alpha = 0.42f), style = Stroke(1.4.dp.toPx(), cap = StrokeCap.Round))
                    } else {
                        drawCircle(color = Color(0xFFFB923C).copy(alpha = 0.35f), radius = 2.dp.toPx(), center = Offset(x, h - y))
                    }
                }
                SeasonalThemeId.SPRING -> {
                    rotate(degrees = (t * 25f + i * 33f) % 360f, pivot = Offset(x, y)) {
                        drawOval(
                            color = Color(0xFFF472B6).copy(alpha = 0.45f),
                            topLeft = Offset(x - 4.dp.toPx(), y - 2.dp.toPx()),
                            size = Size(8.dp.toPx(), 4.dp.toPx()),
                        )
                    }
                }
                SeasonalThemeId.CODER_DAY -> {
                    drawLine(
                        color = Color(0xFF10B981).copy(alpha = 0.28f),
                        start = Offset(x, y),
                        end = Offset(x, y + 10.dp.toPx()),
                        strokeWidth = 1.6.dp.toPx(),
                        cap = StrokeCap.Round,
                    )
                }
                SeasonalThemeId.APRIL_FOOLS -> {
                    val confettiCols = listOf(Color(0xFFF59E0B), Color(0xFF38BDF8), Color(0xFFEC4899), Color(0xFF10B981))
                    rotate(degrees = (t * 70f + i * 47f) % 360f, pivot = Offset(x, y)) {
                        drawRect(
                            color = confettiCols[i % confettiCols.size].copy(alpha = 0.5f),
                            topLeft = Offset(x - 3.dp.toPx(), y - 1.8.dp.toPx()),
                            size = Size(6.dp.toPx(), 3.6.dp.toPx()),
                        )
                    }
                }
                SeasonalThemeId.NONE -> Unit
            }
        }
    }
}

/** 22. Expressive M3 Scalloped Morphing Orbital Loader (4 modes). */
@Composable
fun BootfiExpressiveLoader(
    mode: LoaderVisualMode,
    progressPct: Int = 68,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    measurer: TextMeasurer,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    val accent = when (mode) {
        LoaderVisualMode.CONNECTING -> colors.accentFg
        LoaderVisualMode.PROBING -> colors.cyanFg
        LoaderVisualMode.VERIFYING -> colors.okFg
        LoaderVisualMode.RECOVERING -> colors.warnFg
    }
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.value
        val cx = size.width * 0.34f
        val cy = size.height * 0.5f
        val rBase = min(size.width * 0.24f, size.height * 0.36f)
        val lobes = if (mode == LoaderVisualMode.VERIFYING) 12 else 8
        val path = Path()
        val steps = 72
        for (i in 0..steps) {
            val a = (i.toFloat() / steps) * (PI.toFloat() * 2f)
            val wave = sin(a * lobes + t * 2.2f) * (rBase * 0.08f)
            val r = rBase + wave
            val px = cx + cos(a) * r
            val py = cy + sin(a) * r
            if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
        }
        path.close()
        drawPath(path, color = accent.copy(alpha = 0.14f))
        drawPath(path, color = accent, style = Stroke(width = 2.4.dp.toPx()))
        drawArc(
            color = accent,
            startAngle = -90f + (t * 90f) % 360f,
            sweepAngle = (progressPct.coerceIn(8, 100) / 100f) * 320f,
            useCenter = false,
            topLeft = Offset(cx - rBase * 0.68f, cy - rBase * 0.68f),
            size = Size(rBase * 1.36f, rBase * 1.36f),
            style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round),
        )
        val pctTxt = measurer.measure(
            text = "${progressPct.coerceIn(0, 100)}%",
            style = TextStyle(color = colors.fg, fontSize = 13.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(pctTxt, topLeft = Offset(cx - pctTxt.size.width * 0.5f, cy - pctTxt.size.height * 0.5f))

        val infoX = cx + rBase + 20.dp.toPx()
        val avail = max(24, (size.width - infoX - 14.dp.toPx()).toInt())
        val label = when (mode) {
            LoaderVisualMode.CONNECTING -> "TUN INIT"
            LoaderVisualMode.PROBING -> "AUTOTUNE"
            LoaderVisualMode.VERIFYING -> "SHA-256"
            LoaderVisualMode.RECOVERING -> "RECOVERY"
        }
        val titleRes = measurer.measure(
            text = label,
            style = TextStyle(color = accent, fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            maxLines = 1,
            constraints = Constraints(maxWidth = avail),
        )
        drawText(titleRes, topLeft = Offset(infoX, cy - 22.dp.toPx()))
        val sub = when (mode) {
            LoaderVisualMode.CONNECTING -> "Creating protected tunnel…"
            LoaderVisualMode.PROBING -> "Scanning L1 / L2 / L3…"
            LoaderVisualMode.VERIFYING -> "Verifying integrity…"
            LoaderVisualMode.RECOVERING -> "Restoring safe snapshot…"
        }
        val subRes = measurer.measure(
            text = sub,
            style = TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.SemiBold),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = avail),
        )
        drawText(subRes, topLeft = Offset(infoX, cy - 6.dp.toPx()))
        val barW = min(avail.toFloat(), 160.dp.toPx())
        drawRoundRect(color = colors.surfaceHighest, topLeft = Offset(infoX, cy + 16.dp.toPx()), size = Size(barW, 5.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))
        drawRoundRect(color = accent, topLeft = Offset(infoX, cy + 16.dp.toPx()), size = Size(barW * (progressPct.coerceIn(5, 100) / 100f), 5.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))
    }
}
