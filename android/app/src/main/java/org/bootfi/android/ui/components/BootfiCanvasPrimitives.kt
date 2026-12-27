package org.bootfi.android.ui.components

import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.max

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

internal class CanvasClockGate {
    var activeCount by mutableIntStateOf(0)
        private set

    fun acquire() {
        activeCount++
    }

    fun release() {
        if (activeCount > 0) activeCount--
    }
}

val LocalBootfiMotionConfig = staticCompositionLocalOf { BootfiMotionConfig() }
val LocalBootfiCanvasClock = staticCompositionLocalOf<FloatState?> { null }
internal val LocalBootfiClockGate = staticCompositionLocalOf<CanvasClockGate?> { null }
val LocalBootfiTextMeasurer = staticCompositionLocalOf<TextMeasurer?> { null }
val LocalBootfiBurstController = staticCompositionLocalOf<ParticleBurstController?> { null }

internal val StaticZeroClock: FloatState = mutableFloatStateOf(0f)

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
    val clockGate = remember { CanvasClockGate() }
    val sharedMeasurer = rememberTextMeasurer(cacheSize = 128)
    val burstController = remember { ParticleBurstController() }

    val frameIntervalNs = when (density) {
        MotionDensity.MAX -> 16_000_000L
        MotionDensity.BALANCED -> 22_000_000L
        MotionDensity.ECO -> 33_000_000L
        MotionDensity.REDUCED -> Long.MAX_VALUE
    }

    LaunchedEffect(effectiveReduced, slowMotion, isStarted, frameIntervalNs, clockGate.activeCount > 0) {
        if (effectiveReduced || !isStarted || clockGate.activeCount <= 0) return@LaunchedEffect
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
        LocalBootfiClockGate provides clockGate,
        LocalBootfiTextMeasurer provides sharedMeasurer,
        LocalBootfiBurstController provides burstController,
        content = content,
    )
}

internal class PausableClockState(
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
        val clockGate = LocalBootfiClockGate.current
        DisposableEffect(clockGate, shouldAnimate) {
            if (clockGate != null && shouldAnimate) {
                clockGate.acquire()
                onDispose { clockGate.release() }
            } else {
                onDispose { }
            }
        }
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
