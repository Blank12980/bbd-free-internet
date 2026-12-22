package org.bootfi.android.ui.components

import android.provider.Settings
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.FloatState
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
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
import androidx.compose.ui.graphics.PointMode
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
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

@Immutable
data class BootfiMotionConfig(
    val density: MotionDensity = MotionDensity.MAX,
    val reducedMotion: Boolean = false,
    val slowMotion: Boolean = false,
    val overlayPaused: Boolean = false,
)

class ParticleBurstController {
    internal data class Burst(
        val id: Long,
        val xFrac: Float,
        val yFrac: Float,
        val color: Color,
        val ageSec: Float,
        val count: Int,
    )

    private var nextId = 1L
    internal var bursts by mutableStateOf<List<Burst>>(emptyList())
        private set

    internal val hasActive: Boolean get() = bursts.isNotEmpty()

    fun emit(
        color: Color,
        xFrac: Float = 0.5f,
        yFrac: Float = 0.36f,
        count: Int = 22,
    ) {
        val id = nextId++
        val created = Burst(id, xFrac, yFrac, color, 0f, count.coerceIn(8, 36))
        val cur = bursts
        bursts = (if (cur.size >= 4) cur.drop(cur.size - 3) else cur) + created
    }

    internal fun advance(dt: Float) {
        val cur = bursts
        if (cur.isEmpty()) return
        val next = ArrayList<Burst>(cur.size)
        for (b in cur) {
            val nextAge = b.ageSec + dt
            if (nextAge < 0.95f) next.add(b.copy(ageSec = nextAge))
        }
        bursts = next
    }

    internal fun clear() {
        if (bursts.isNotEmpty()) bursts = emptyList()
    }
}

val LocalBootfiMotionConfig = staticCompositionLocalOf { BootfiMotionConfig() }
val LocalBootfiCanvasClock = staticCompositionLocalOf<FloatState?> { null }
val LocalBootfiTextMeasurer = staticCompositionLocalOf<TextMeasurer?> { null }
val LocalBootfiBurstController = staticCompositionLocalOf<ParticleBurstController?> { null }

private val StaticZeroClock: FloatState = mutableFloatStateOf(0f)

@Composable
fun rememberSharedTextMeasurer(): TextMeasurer =
    LocalBootfiTextMeasurer.current ?: rememberTextMeasurer(cacheSize = 128)

/**
 * Single root-level lifecycle-aware canvas clock provider.
 * Halts `withFrameNanos` automatically when backgrounded, reduced-motion is enabled
 * (app setting or system `ANIMATOR_DURATION_SCALE == 0`), or `MotionDensity.REDUCED`.
 */
@Composable
fun BootfiCanvasClockProvider(
    density: MotionDensity,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    overlayPaused: Boolean = false,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val systemReduced = remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        }.getOrDefault(false)
    }
    val effectiveReduced = reducedMotion || systemReduced || density == MotionDensity.REDUCED

    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var isStarted by remember(lifecycle) {
        mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
    }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> isStarted = true
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> isStarted = false
                else -> Unit
            }
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    val clockState = remember { mutableFloatStateOf(0f) }
    val sharedMeasurer = rememberTextMeasurer(cacheSize = 128)
    val burstController = remember { ParticleBurstController() }

    val frameIntervalNs = when (density) {
        MotionDensity.MAX -> 16_000_000L
        MotionDensity.BALANCED -> 22_000_000L
        MotionDensity.ECO -> 33_000_000L
        MotionDensity.REDUCED -> Long.MAX_VALUE
    }

    LaunchedEffect(effectiveReduced, slowMotion, isStarted, frameIntervalNs) {
        if (effectiveReduced || !isStarted) return@LaunchedEffect
        val speed = if (slowMotion) 0.25f else 1f
        var lastNs = 0L
        var accumNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val deltaNs = (ns - lastNs).coerceIn(0L, 50_000_000L)
                    accumNs += deltaNs
                    if (accumNs >= frameIntervalNs) {
                        val dt = (accumNs / 1_000_000_000f).coerceIn(0.001f, 0.08f) * speed
                        accumNs = 0L
                        clockState.floatValue += dt
                    }
                }
                lastNs = ns
            }
        }
    }

    val motionCfg = remember(density, effectiveReduced, slowMotion, overlayPaused) {
        BootfiMotionConfig(
            density = density,
            reducedMotion = effectiveReduced,
            slowMotion = slowMotion,
            overlayPaused = overlayPaused,
        )
    }

    CompositionLocalProvider(
        LocalBootfiMotionConfig provides motionCfg,
        LocalBootfiCanvasClock provides clockState,
        LocalBootfiTextMeasurer provides sharedMeasurer,
        LocalBootfiBurstController provides burstController,
        content = content,
    )
}

private class PausableClockState(
    private val source: FloatState,
    initialActive: Boolean,
) : FloatState {
    private var active by mutableStateOf(initialActive)
    private var lastSource = Float.NaN
    private var accumulated = 0f

    override val floatValue: Float
        get() {
            if (!active) return accumulated
            val cur = source.floatValue
            if (!lastSource.isNaN()) {
                accumulated += (cur - lastSource).coerceIn(0f, 0.1f)
            }
            lastSource = cur
            return accumulated
        }

    fun setRunning(running: Boolean) {
        if (running && !active) {
            lastSource = Float.NaN
        }
        active = running
    }
}

/**
 * Zero-boxing shared frame clock reader that freezes smoothly at its last rendered time
 * whenever paused (`active = false`, `overlayPaused`, or `reducedMotion`).
 * Uses [PausableClockState] so the root clock is only read inside DrawScope, never
 * during composition (avoiding 60fps recompositions of enclosing composables).
 */
@Composable
fun rememberCanvasClock(
    reducedMotion: Boolean,
    slowMotion: Boolean = false,
    density: MotionDensity = MotionDensity.MAX,
    active: Boolean = true,
    isOverlayCanvas: Boolean = false,
): FloatState {
    val rootCfg = LocalBootfiMotionConfig.current
    val rootClock = LocalBootfiCanvasClock.current
    val effectiveReduced = reducedMotion || rootCfg.reducedMotion ||
        density == MotionDensity.REDUCED || rootCfg.density == MotionDensity.REDUCED
    val pausedByOverlay = rootCfg.overlayPaused && !isOverlayCanvas
    val shouldAnimate = active && !effectiveReduced && !pausedByOverlay

    if (rootClock != null) {
        val pausable = remember(rootClock) { PausableClockState(rootClock, shouldAnimate) }
        SideEffect { pausable.setRunning(shouldAnimate) }
        return pausable
    }

    val fallback = remember { mutableFloatStateOf(0f) }
    LaunchedEffect(shouldAnimate, slowMotion) {
        if (!shouldAnimate) return@LaunchedEffect
        val speed = if (slowMotion) 0.25f else 1f
        var lastNs = 0L
        while (true) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                    fallback.floatValue += dt * speed
                }
                lastNs = ns
            }
        }
    }
    return fallback
}

fun Modifier.bootfiCanvasStage(): Modifier = this
    .clip(RoundedCornerShape(16.dp))
    .background(Color.Transparent)

@Composable
fun Modifier.bootfiStageContainer(): Modifier {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(16.dp)
    return this
        .clip(shape)
        .background(colors.surfaceContainer)
        .border(colors.borderWidth, colors.border, shape)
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

/**
 * Global ambient silk-mesh background (`zIndex = 0`) with radial Monet washes,
 * drifting 20-node constellation bokeh mesh, and 3 silk ribbons reacting to VPN state.
 */
@Composable
fun AmbientMeshCanvas(
    density: MotionDensity,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    isVpnActive: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (colors.isHighContrast) return
    val tState = rememberCanvasClock(
        reducedMotion = reducedMotion,
        slowMotion = slowMotion,
        density = density,
        active = isVpnActive,
    )
    val ribPath = remember { Path() }
    val alphaBase = if (colors.isDark) 0.16f else 0.10f
    val meshCount = remember(density) {
        when (density) {
            MotionDensity.MAX -> 20
            MotionDensity.BALANCED -> 14
            MotionDensity.ECO -> 8
            MotionDensity.REDUCED -> 0
        }
    }
    Canvas(modifier = modifier.fillMaxSize()) {
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        if (w < 10f || h < 10f) return@Canvas
        val primary = if (isVpnActive) colors.okFg else colors.accent
        val secondary = colors.tertiary
        val accent = colors.accentFg

        // Smooth radial gradient washes (no hard circles)
        val r0 = max(w, h) * 0.42f
        val c0 = Offset(w * (0.20f + 0.05f * sin(t * 0.25f)), h * (0.18f + 0.04f * cos(t * 0.2f)))
        drawCircle(
            brush = Brush.radialGradient(listOf(primary.copy(alpha = alphaBase), Color.Transparent), center = c0, radius = r0),
            radius = r0,
            center = c0,
        )
        val r1 = max(w, h) * 0.38f
        val c1 = Offset(w * (0.82f + 0.04f * cos(t * 0.22f)), h * (0.42f + 0.05f * sin(t * 0.18f)))
        drawCircle(
            brush = Brush.radialGradient(listOf(secondary.copy(alpha = alphaBase * 0.78f), Color.Transparent), center = c1, radius = r1),
            radius = r1,
            center = c1,
        )
        val r2 = max(w, h) * 0.34f
        val c2 = Offset(w * (0.48f + 0.05f * sin(t * 0.15f)), h * (0.84f + 0.03f * cos(t * 0.24f)))
        drawCircle(
            brush = Brush.radialGradient(listOf(accent.copy(alpha = alphaBase * 0.65f), Color.Transparent), center = c2, radius = r2),
            radius = r2,
            center = c2,
        )

        // Silk sine ribbons matching design_v2 ambient-mesh
        val ribbonCount = if (density == MotionDensity.ECO) 2 else if (density == MotionDensity.REDUCED) 1 else 3
        for (r in 0 until ribbonCount) {
            ribPath.reset()
            val yBase = h * (0.22f + r * 0.26f)
            val amp = 18.dp.toPx() + r * 6.dp.toPx()
            val phase = t * (0.35f + r * 0.12f) + r * 1.6f
            val steps = 16
            for (i in 0..steps) {
                val u = i / steps.toFloat()
                val x = u * w
                val y = yBase + sin(u * 4.5f + phase) * amp
                if (i == 0) ribPath.moveTo(x, y) else ribPath.lineTo(x, y)
            }
            val ribColor = when (r) {
                0 -> primary
                1 -> secondary
                else -> accent
            }
            drawPath(
                path = ribPath,
                color = ribColor.copy(alpha = if (colors.isDark) 0.12f else 0.07f),
                style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
            )
        }

        // Drifting constellation bokeh nodes with proximity links
        if (meshCount > 0) {
            val linkDist = min(w, h) * 0.26f
            val linkDistSq = linkDist * linkDist
            val nodeX = FloatArray(meshCount)
            val nodeY = FloatArray(meshCount)
            for (i in 0 until meshCount) {
                val seed = (i * 0.618034f) % 1f
                val seed2 = (i * 0.381966f + 0.17f) % 1f
                nodeX[i] = ((seed + sin(t * 0.18f + i * 1.3f) * 0.045f) * w).coerceIn(0f, w)
                nodeY[i] = ((seed2 + cos(t * 0.15f + i * 0.9f) * 0.045f) * h).coerceIn(0f, h)
            }
            val dotCol = primary.copy(alpha = if (colors.isDark) 0.24f else 0.16f)
            for (i in 0 until meshCount) {
                drawCircle(dotCol, radius = (1.6f + (i % 3) * 0.6f).dp.toPx(), center = Offset(nodeX[i], nodeY[i]))
                for (j in i + 1 until meshCount) {
                    val dx = nodeX[i] - nodeX[j]
                    val dy = nodeY[i] - nodeY[j]
                    val dSq = dx * dx + dy * dy
                    if (dSq < linkDistSq) {
                        val fade = 1f - dSq / linkDistSq
                        drawLine(
                            color = primary.copy(alpha = fade * (if (colors.isDark) 0.09f else 0.06f)),
                            start = Offset(nodeX[i], nodeY[i]),
                            end = Offset(nodeX[j], nodeY[j]),
                            strokeWidth = 0.8.dp.toPx(),
                        )
                    }
                }
            }
        }
    }
}

private val CODER_GLYPHS = arrayOf("0x16", "0x03", "SNI", "0x100", "TLS", "UDP", "FF", "OK")
private val CONFETTI_HEX = intArrayOf(0xFF6366F1.toInt(), 0xFF22C55E.toInt(), 0xFFF59E0B.toInt(), 0xFF06B6D4.toInt(), 0xFFEC4899.toInt())

/**
 * Automatic seasonal overlay canvas (`zIndex = 0`) driven solely by `SeasonalCalendarResolver`.
 * Renders snow + crystal crosses (visible on light & dark themes), horizontal flying bats,
 * spring petals, hex glyphs for Coder Day, and confetti for April Fools.
 */
@Composable
fun HolidayFxCanvas(
    themeId: SeasonalThemeId,
    density: MotionDensity,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (themeId == SeasonalThemeId.NONE || colors.isHighContrast) return
    val tState = rememberCanvasClock(
        reducedMotion = reducedMotion,
        slowMotion = slowMotion,
        density = density,
        active = true,
    )
    val measurer = rememberSharedTextMeasurer()
    val batPath = remember { Path() }
    val count = remember(density, themeId) {
        val base = when (themeId) {
            SeasonalThemeId.NEW_YEAR -> 34
            SeasonalThemeId.HALLOWEEN -> 14
            SeasonalThemeId.SPRING -> 22
            SeasonalThemeId.CODER_DAY -> 24
            SeasonalThemeId.APRIL_FOOLS -> 28
            SeasonalThemeId.NONE -> 0
        }
        if (density == MotionDensity.REDUCED) min(base, 12) else (base * density.factor).toInt().coerceAtLeast(8)
    }
    val confettiColors = remember { CONFETTI_HEX.map { Color(it) } }
    val snowColor = if (colors.isDark) Color(0xFFE2F2FF).copy(alpha = 0.65f) else Color(0xFF38BDF8).copy(alpha = 0.45f)
    val batColor = if (colors.isDark) Color(0xFFFF8A3D).copy(alpha = 0.52f) else Color(0xFF7C2D12).copy(alpha = 0.36f)
    val emberColor = Color(0xFFF97316).copy(alpha = 0.48f)
    val petalColor = Color(0xFFF472B6).copy(alpha = if (colors.isDark) 0.42f else 0.34f)
    val coderColor = if (colors.isDark) Color(0xFF4ADE80).copy(alpha = 0.38f) else Color(0xFF15803D).copy(alpha = 0.30f)
    val coderStyle = remember(coderColor) {
        TextStyle(color = coderColor, fontSize = 9.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
    }

    Canvas(modifier = modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        if (w < 10f || h < 10f) return@Canvas
        val t = tState.floatValue
        for (i in 0 until count) {
            val seed = (i * 1.618034f) % 1f
            when (themeId) {
                SeasonalThemeId.NEW_YEAR -> {
                    val speed = 0.032f + (i % 5) * 0.008f
                    val y = (((t * speed) + seed * 1.3f) % 1f) * h
                    val x = (((seed * 1.15f + (i * 0.13f)) % 1f) * w + sin(t * 0.9f + i) * 14.dp.toPx()).coerceIn(0f, w)
                    val rad = (1.9f + (i % 4) * 0.8f).dp.toPx()
                    drawCircle(color = snowColor, radius = rad, center = Offset(x, y))
                    if (i % 5 == 0) {
                        val sp = rad * 1.9f
                        drawLine(snowColor, Offset(x - sp, y), Offset(x + sp, y), 1.1.dp.toPx(), StrokeCap.Round)
                        drawLine(snowColor, Offset(x, y - sp), Offset(x, y + sp), 1.1.dp.toPx(), StrokeCap.Round)
                    }
                }
                SeasonalThemeId.HALLOWEEN -> {
                    if (i < 8) {
                        val speed = 0.055f + (i % 4) * 0.015f
                        val x = (((t * speed) + seed * 1.4f) % 1.2f - 0.1f) * w
                        val y = h * (0.08f + ((i * 0.17f) % 0.42f)) + sin(t * 2.2f + i) * 12.dp.toPx()
                        val span = (8f + (i % 3) * 3f).dp.toPx()
                        val flap = sin(t * 7f + i) * span * 0.38f
                        batPath.reset()
                        batPath.moveTo(x - span, y - flap)
                        batPath.quadraticTo(x - span * 0.45f, y - span * 0.5f, x, y - span * 0.15f)
                        batPath.quadraticTo(x + span * 0.45f, y - span * 0.5f, x + span, y - flap)
                        batPath.quadraticTo(x + span * 0.42f, y + span * 0.18f, x, y + span * 0.25f)
                        batPath.quadraticTo(x - span * 0.42f, y + span * 0.18f, x - span, y - flap)
                        batPath.close()
                        drawPath(batPath, color = batColor)
                    } else {
                        // Rising glowing orange embers matching design_v2 Halloween FX
                        val speed = 0.042f + (i % 4) * 0.012f
                        val y = (1f - (((t * speed) + seed * 1.2f) % 1f)) * h
                        val x = (((seed * 1.15f + (i * 0.17f)) % 1f) * w + sin(t * 1.3f + i) * 12.dp.toPx()).coerceIn(0f, w)
                        drawCircle(color = emberColor, radius = (2.0f + (i % 3) * 0.6f).dp.toPx(), center = Offset(x, y))
                    }
                }
                SeasonalThemeId.SPRING -> {
                    val speed = 0.042f + (i % 4) * 0.011f
                    val y = (((t * speed) + seed * 1.3f) % 1f) * h
                    val x = (((seed * 1.15f + (i * 0.13f)) % 1f) * w + sin(t * 1.1f + i) * 18.dp.toPx()).coerceIn(0f, w)
                    val pw = (6f + (i % 4) * 1.8f).dp.toPx()
                    val ph = pw * 0.52f
                    rotate(degrees = t * 38f + i * 24f, pivot = Offset(x, y)) {
                        drawOval(
                            color = petalColor,
                            topLeft = Offset(x - pw * 0.5f, y - ph * 0.5f),
                            size = Size(pw, ph),
                        )
                    }
                }
                SeasonalThemeId.CODER_DAY -> {
                    val speed = 0.075f + (i % 5) * 0.018f
                    val y = (((t * speed) + seed * 1.5f) % 1f) * h
                    val x = ((seed * 1.1f + (i * 0.09f)) % 0.92f) * w
                    val glyph = CODER_GLYPHS[i % CODER_GLYPHS.size]
                    val res = measurer.measure(text = glyph, style = coderStyle)
                    drawText(res, topLeft = Offset(x, y))
                }
                SeasonalThemeId.APRIL_FOOLS -> {
                    val speed = 0.065f + (i % 4) * 0.016f
                    val y = (((t * speed) + seed * 1.3f) % 1f) * h
                    val x = (((seed * 1.15f + (i * 0.13f)) % 1f) * w + sin(t * 1.4f + i) * 15.dp.toPx()).coerceIn(0f, w)
                    val c = confettiColors[i % confettiColors.size].copy(alpha = 0.56f)
                    rotate(degrees = t * 110f + i * 35f, pivot = Offset(x, y)) {
                        drawRect(color = c, topLeft = Offset(x - 3.dp.toPx(), y - 1.5.dp.toPx()), size = Size(6.dp.toPx(), 3.dp.toPx()))
                    }
                }
                SeasonalThemeId.NONE -> Unit
            }
        }
    }
}

/**
 * #18 `particle-burst` global shockwave + spark celebration overlay.
 * Auto-halts `withFrameNanos` immediately once active bursts finish (~0.95s).
 * Disabled in High Contrast and reduced-motion modes.
 */
@Composable
fun ParticleBurstCanvas(
    controller: ParticleBurstController,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val motionCfg = LocalBootfiMotionConfig.current
    val disabled = reducedMotion || motionCfg.reducedMotion || colors.isHighContrast

    LaunchedEffect(disabled) {
        if (disabled) controller.clear()
    }

    val hasActive = controller.hasActive
    LaunchedEffect(controller, hasActive, disabled) {
        if (disabled || !hasActive) return@LaunchedEffect
        var lastNs = 0L
        while (controller.hasActive) {
            withFrameNanos { ns ->
                if (lastNs != 0L) {
                    val dt = ((ns - lastNs) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                    controller.advance(dt)
                }
                lastNs = ns
            }
        }
    }
    val snapshot = controller.bursts
    if (disabled || snapshot.isEmpty()) return
    Canvas(modifier = modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        if (w < 2f || h < 2f) return@Canvas
        val maxR = min(w, h) * 0.28f
        for (b in snapshot) {
            val u = (b.ageSec / 0.95f).coerceIn(0f, 1f)
            val ease = 1f - (1f - u) * (1f - u)
            val cx = w * b.xFrac
            val cy = h * b.yFrac
            val ringA = (1f - u) * 0.6f
            drawCircle(
                color = b.color.copy(alpha = ringA),
                radius = maxR * ease,
                center = Offset(cx, cy),
                style = Stroke(width = (3f - 2f * u).dp.toPx()),
            )
            for (i in 0 until b.count) {
                val ang = (i.toFloat() / b.count) * (2f * PI.toFloat()) + (i % 3) * 0.14f
                val dist = maxR * (0.2f + 0.95f * ease) * (0.7f + (i % 4) * 0.12f)
                val px = cx + cos(ang) * dist
                val py = cy + sin(ang) * dist + u * u * 36.dp.toPx()
                drawCircle(
                    color = b.color.copy(alpha = (1f - u) * 0.92f),
                    radius = (3.2f * (1f - u * 0.6f)).dp.toPx(),
                    center = Offset(px, py),
                )
            }
        }
    }
}

/**
 * #22 `bootfi-loader` expressive morphing polygon + rotating outer scallop + orbiting sparks.
 * When `progressPct <= 0`, renders an indeterminate rotating arc & sliding shimmer bar.
 */
@Composable
fun BootfiExpressiveLoader(
    mode: LoaderVisualMode,
    progressPct: Int,
    label: String,
    subtitle: String? = null,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val motionCfg = LocalBootfiMotionConfig.current
    val effectiveReduced = reducedMotion || motionCfg.reducedMotion
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = effectiveReduced, slowMotion = slowMotion, isOverlayCanvas = true)
    val blobPath = remember { Path() }
    val scallopPath = remember { Path() }
    val isIndeterminate = progressPct <= 0
    val accent = when (mode) {
        LoaderVisualMode.CONNECTING -> colors.accentFg
        LoaderVisualMode.PROBING -> colors.okFg
        LoaderVisualMode.VERIFYING -> colors.cyanFg
        LoaderVisualMode.RECOVERING -> colors.warnFg
    }
    Canvas(modifier = modifier.bootfiStageContainer()) {
        val w = size.width
        val h = size.height
        if (w < 2f || h < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        val pad = 14.dp.toPx()
        val rBase = min(44.dp.toPx(), h * 0.32f)
        val cx = min(82.dp.toPx(), w * 0.28f)
        val cy = h * 0.5f

        val lobes = if (mode == LoaderVisualMode.VERIFYING) 12 else 8
        val amp = if (mode == LoaderVisualMode.RECOVERING) 3.dp.toPx() else 5.dp.toPx()
        val rotSpeed = if (mode == LoaderVisualMode.RECOVERING) 0.8f else 1.5f

        scallopPath.reset()
        val steps = 64
        for (i in 0..steps) {
            val ang = (i.toFloat() / steps) * (2f * PI.toFloat())
            val rr = rBase + sin(ang * lobes + t * 3.5f) * amp
            val px = cx + cos(ang + t * rotSpeed) * rr
            val py = cy + sin(ang + t * rotSpeed) * rr
            if (i == 0) scallopPath.moveTo(px, py) else scallopPath.lineTo(px, py)
        }
        scallopPath.close()
        drawPath(scallopPath, color = accent.copy(alpha = if (colors.isDark) 0.14f else 0.12f))
        drawPath(scallopPath, color = accent, style = Stroke(width = 2.2.dp.toPx()))

        // Inner sweeping progress arc at R * 0.64
        val innerR = rBase * 0.64f
        drawCircle(color = colors.fgMuted.copy(alpha = 0.20f), radius = innerR, center = Offset(cx, cy), style = Stroke(5.dp.toPx()))
        val startDeg = if (isIndeterminate) (t * 185f) % 360f else (t * 180f) % 360f
        val sweepDeg = if (isIndeterminate) 140f else (360f * 0.65f * max(0.35f, progressPct.coerceIn(0, 100) / 100f))
        drawArc(
            color = accent,
            startAngle = startDeg,
            sweepAngle = sweepDeg,
            useCenter = false,
            topLeft = Offset(cx - innerR, cy - innerR),
            size = Size(innerR * 2f, innerR * 2f),
            style = Stroke(5.dp.toPx(), cap = StrokeCap.Round),
        )

        // 3 orbiting sparks
        for (s in 0 until 3) {
            val ang = t * 2.6f + s * (2f * PI.toFloat() / 3f)
            val p = Offset(cx + cos(ang) * (rBase + 10.dp.toPx()), cy + sin(ang) * (rBase + 10.dp.toPx()))
            drawCircle(accent, radius = 2.4.dp.toPx(), center = p)
        }

        val centerLabel = if (isIndeterminate) "…" else "${progressPct.coerceIn(0, 100)}%"
        val pctText = measurer.measure(
            text = centerLabel,
            style = TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(pctText, topLeft = Offset(cx - pctText.size.width * 0.5f, cy - pctText.size.height * 0.5f))

        val textX = cx + rBase + 22.dp.toPx()
        val textW = max(24f, w - textX - pad).toInt()
        val titleRes = measurer.measure(
            text = label.uppercase(),
            style = TextStyle(color = accent, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = textW),
        )
        val subRes = if (!subtitle.isNullOrBlank()) {
            measurer.measure(
                text = subtitle,
                style = TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.SemiBold),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = textW),
            )
        } else null
        val barH = 6.dp.toPx()
        val totalRightH = titleRes.size.height + (if (subRes != null) subRes.size.height + 4.dp.toPx() else 0f) + barH + 10.dp.toPx()
        var cursorY = max(pad * 0.5f, cy - totalRightH * 0.5f)
        drawText(titleRes, topLeft = Offset(textX, cursorY))
        cursorY += titleRes.size.height + 4.dp.toPx()
        if (subRes != null) {
            drawText(subRes, topLeft = Offset(textX, cursorY))
            cursorY += subRes.size.height + 8.dp.toPx()
        } else {
            cursorY += 6.dp.toPx()
        }

        val barW = max(24f, w - textX - pad)
        if (cursorY + barH < h - 4.dp.toPx()) {
            drawRoundRect(
                color = colors.fgMuted.copy(alpha = 0.16f),
                topLeft = Offset(textX, cursorY),
                size = Size(barW, barH),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
            )
            if (isIndeterminate) {
                val segW = min(barW * 0.4f, 36.dp.toPx())
                val sx = if (effectiveReduced) textX + (barW - segW) * 0.5f else textX + ((t * 0.75f) % 1f) * (barW - segW)
                drawRoundRect(
                    color = accent,
                    topLeft = Offset(sx, cursorY),
                    size = Size(segW, barH),
                    cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
                )
            } else {
                val fillW = max(12.dp.toPx(), barW * (progressPct.coerceIn(0, 100) / 100f))
                drawRoundRect(
                    color = accent,
                    topLeft = Offset(textX, cursorY),
                    size = Size(fillW, barH),
                    cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
                )
                if (!effectiveReduced && fillW > 18.dp.toPx()) {
                    val segW = min(fillW * 0.45f, 32.dp.toPx())
                    val shimmerX = textX + ((t * 0.75f) % 1f) * (fillW - segW)
                    drawRoundRect(
                        color = Color.White.copy(alpha = 0.42f),
                        topLeft = Offset(shimmerX, cursorY),
                        size = Size(segW, barH),
                        cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
                    )
                }
            }
        }
    }
}
