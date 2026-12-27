package org.bootfi.android.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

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
 * Preserved seasonal fairy-lights top-bar garland (detached from active UI in minimalist mode).
 */
@Composable
fun FairyLightsBar(
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    if (colors.isHighContrast) return
    val bulbs = remember {
        listOf(Color(0xFFF87171), Color(0xFF38BDF8), Color(0xFFFDE047))
    }
    val phase = if (reducedMotion) {
        0f
    } else {
        val inf = rememberInfiniteTransition(label = "fairy_lights")
        val p by inf.animateFloat(
            initialValue = 0f,
            targetValue = (2f * PI).toFloat(),
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "fairy_phase",
        )
        p
    }
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(12.dp),
    ) {
        val count = 9
        val step = size.width / (count + 1)
        val cy = size.height * 0.62f
        for (i in 0 until count) {
            val c = bulbs[i % bulbs.size]
            val wave = (sin(phase + i * 0.85f) + 1f) * 0.5f
            val scale = 0.85f + wave * 0.30f
            val glow = 0.62f + wave * 0.38f
            val cx = step * (i + 1)
            drawCircle(c.copy(alpha = glow * 0.36f), radius = 4.6.dp.toPx() * scale, center = Offset(cx, cy))
            drawCircle(c.copy(alpha = glow), radius = 3.2.dp.toPx() * scale, center = Offset(cx, cy))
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
