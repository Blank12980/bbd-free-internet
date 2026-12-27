package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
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
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * #14 `onboarding-scene`: 3 bespoke animated onboarding illustrations.
 * Step 0 features parting DPI bars + 3 sine waves + standalone [BootfiLogo] (NO circle!).
 */
@Composable
fun OnboardingSceneCanvas(
    step: Int,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    servicePcts: Map<String, Int> = emptyMap(),
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = true)
    val wavePath = remember { Path() }

    Box(modifier = modifier.bootfiStageContainer(), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (size.width < 2f || size.height < 2f) return@Canvas
            val t = tState.floatValue
            val w = size.width
            val h = size.height
            val cx = w * 0.5f
            val cy = h * 0.5f
            when (step) {
                0 -> {
                    for (i in 0 until 8) {
                        val bx = (w / 9f) * (i + 1)
                        val gap = if (abs(bx - cx) < 58.dp.toPx()) 52.dp.toPx() else (16f + (sin(t * 1.8f + i * 0.65f) * 0.5f + 0.5f) * 24f).dp.toPx()
                        val topH = max(10.dp.toPx(), cy - gap - 14.dp.toPx())
                        val botH = max(10.dp.toPx(), h - cy - gap - 14.dp.toPx())
                        val barW = 8.dp.toPx()
                        val cr = CornerRadius(4.dp.toPx(), 4.dp.toPx())
                        drawRoundRect(colors.accentFg.copy(alpha = 0.22f), Offset(bx - barW * 0.5f, 14.dp.toPx()), Size(barW, topH), cr)
                        drawRoundRect(colors.accentFg.copy(alpha = 0.22f), Offset(bx - barW * 0.5f, cy + gap), Size(barW, botH), cr)
                    }
                    for (k in 0 until 3) {
                        wavePath.reset()
                        for (i in 0..32) {
                            val x = (i / 32f) * w
                            val y = cy + sin(x * 0.02f + t * 3f + k) * (10f + k * 6f).dp.toPx()
                            if (i == 0) wavePath.moveTo(x, y) else wavePath.lineTo(x, y)
                        }
                        val col = when (k) { 0 -> colors.okFg; 1 -> colors.cyanFg; else -> colors.accentFg }
                        drawPath(wavePath, col.copy(alpha = 0.62f), style = Stroke(2.dp.toPx()))
                    }
                }
                1 -> {
                    for (l in 0 until 3) {
                        val rx = (46f + l * 28f).dp.toPx().coerceAtMost(w * 0.44f)
                        val ry = (34f + l * 20f).dp.toPx().coerceAtMost(h * 0.40f)
                        val col = when (l) { 0 -> colors.okFg; 1 -> colors.accentFg; else -> colors.violetFg }
                        rotate(degrees = t * (if (l % 2 == 0) 28f else -22f) + l * 24f, pivot = Offset(cx, cy)) {
                            drawOval(
                                color = col.copy(alpha = 0.58f),
                                topLeft = Offset(cx - rx, cy - ry),
                                size = Size(rx * 2f, ry * 2f),
                                style = Stroke(2.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_6_4),
                            )
                        }
                    }
                    val lbl = measurer.measure("AES-256-GCM", TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
                    drawText(lbl, topLeft = Offset(cx - lbl.size.width * 0.5f, cy - lbl.size.height * 0.5f))
                    val orbX = cx + cos(t * 1.4f) * min(74.dp.toPx(), w * 0.36f)
                    val orbY = cy + sin(t * 1.4f) * min(54.dp.toPx(), h * 0.34f)
                    drawCircle(colors.accentFg, 5.dp.toPx(), Offset(orbX, orbY))
                }
                else -> {
                    val r = min(w, h) * 0.40f
                    for (rr in 1..3) {
                        drawCircle(colors.cyanFg.copy(alpha = 0.30f), r * (rr / 3f), Offset(cx, cy), style = Stroke(1.3.dp.toPx()))
                    }
                    val ang = t * 2.4f
                    drawLine(colors.cyanFg, Offset(cx, cy), Offset(cx + cos(ang) * r, cy + sin(ang) * r), 2.2.dp.toPx(), StrokeCap.Round)
                    val ids = listOf("youtube" to "YT", "telegram" to "TG", "discord" to "DC", "whatsapp" to "WA")
                    ids.forEachIndexed { idx, (id, lab) ->
                        val ta = idx * (PI.toFloat() * 0.5f) + 0.4f
                        val bx = cx + cos(ta) * r * 0.72f
                        val by = cy + sin(ta) * r * 0.72f
                        val pct = servicePcts[id] ?: servicePcts[lab.lowercase(Locale.ROOT)] ?: 100
                        val dotCol = if (pct >= 80) colors.okFg else if (pct >= 40) colors.warnFg else colors.errFg
                        drawCircle(dotCol, 5.dp.toPx(), Offset(bx, by))
                        val lr = measurer.measure("$lab $pct%", TextStyle(color = colors.fg, fontSize = 9.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
                        drawText(lr, topLeft = Offset(bx - lr.size.width * 0.5f, by - 16.dp.toPx()))
                    }
                }
            }
        }

        if (step == 0) {
            BootfiLogo(size = 76.dp, tint = colors.accentFg)
        }
    }
}

/**
 * #15 `theme-preview`: 4 filled translucent Monet wave ribbons + stroked wave curve + bordered WCAG pill.
 */
@Composable
fun ThemePreviewCanvas(
    wcagRatio: Double,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, isOverlayCanvas = true)
    val bandPath = remember { Path() }
    val fillPath = remember { Path() }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val bandCols = listOf(colors.accent, colors.accentFg, colors.tertiary, colors.okFg)
        bandCols.forEachIndexed { idx, col ->
            bandPath.reset()
            fillPath.reset()
            val yBase = h * (0.48f + idx * 0.10f)
            val amp = (12f - idx * 1.4f).dp.toPx()
            for (i in 0..28) {
                val u = i / 28f
                val x = u * w
                val y = yBase + sin(x * 0.018f + t * (1.2f + idx * 0.28f) + idx) * amp
                if (i == 0) {
                    bandPath.moveTo(x, y)
                    fillPath.moveTo(x, y)
                } else {
                    bandPath.lineTo(x, y)
                    fillPath.lineTo(x, y)
                }
            }
            fillPath.lineTo(w, h)
            fillPath.lineTo(0f, h)
            fillPath.close()
            val alpha = if (colors.isHighContrast) 0.14f else (0.24f - idx * 0.03f).coerceAtLeast(0.10f)
            drawPath(fillPath, col.copy(alpha = alpha))
            drawPath(bandPath, col, style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round))
        }
        val safeRatio = if (wcagRatio.isFinite() && wcagRatio > 0.0) wcagRatio else 1.0
        val tier = when {
            safeRatio >= 7.0 -> "AAA"
            safeRatio >= 4.5 -> "AA"
            else -> "LOW"
        }
        val text = String.format(Locale.US, "WCAG %s · %.1f:1", tier, safeRatio)
        val lbl = measurer.measure(text, TextStyle(color = colors.fg, fontSize = 11.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        val pw = min(w - 28.dp.toPx(), lbl.size.width + 24.dp.toPx())
        val ph = 38.dp.toPx()
        val cr = CornerRadius(12.dp.toPx(), 12.dp.toPx())
        drawRoundRect(colors.surfaceHigh, Offset(12.dp.toPx(), 12.dp.toPx()), Size(pw, ph), cr)
        drawRoundRect(colors.accentFg, Offset(12.dp.toPx(), 12.dp.toPx()), Size(pw, ph), cr, style = Stroke(1.8.dp.toPx()))
        drawText(lbl, topLeft = Offset(24.dp.toPx(), 12.dp.toPx() + (ph - lbl.size.height) * 0.5f))
    }
}

private const val DEFAULT_SHA_HEX = "9f4a0e7c1b3d8a2f5e6c0d9b4a7f2e1c"

/**
 * #16 `update-ring`: Circular progress ring with `verifying` cyan phase, 2–6 orbiting dots,
 * constrained header, and 8×4 SHA-256 hex verification matrix.
 */
@Composable
fun UpdateShaMatrixCanvas(
    progress: Float,
    verified: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    verifying: Boolean = false,
    versionLabel: String = "",
    shaHex: String? = null,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val safeProgress = progress.takeIf { it.isFinite() }?.coerceIn(0f, 1f) ?: 0f
    val isActive = !verified && (verifying || safeProgress > 0f)
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = isActive, isOverlayCanvas = true)
    val cleanHex = remember(shaHex) {
        val hex = shaHex?.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }?.lowercase(Locale.ROOT).orEmpty()
        if (hex.length >= 32) hex.take(32) else (hex + DEFAULT_SHA_HEX).take(32)
    }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val col = when {
            verified -> colors.okFg
            verifying -> colors.cyanFg
            else -> colors.accentFg
        }
        val radius = min(46.dp.toPx(), h * 0.34f)
        val cx = min(82.dp.toPx(), w * 0.27f)
        val cy = h * 0.5f
        val ringProg = when {
            verified || verifying -> 1f
            else -> safeProgress
        }

        drawCircle(colors.fgMuted.copy(alpha = 0.20f), radius, Offset(cx, cy), style = Stroke(7.dp.toPx()))
        if (ringProg > 0f) {
            drawArc(
                color = col,
                startAngle = -90f,
                sweepAngle = 360f * ringProg,
                useCenter = false,
                topLeft = Offset(cx - radius, cy - radius),
                size = Size(radius * 2f, radius * 2f),
                style = Stroke(7.dp.toPx(), cap = StrokeCap.Round),
            )
        }
        val orbN = if (verifying || safeProgress > 0f && !verified) 6 else 2
        val orbSpeed = if (isActive) 3.0f else 0f
        for (i in 0 until orbN) {
            val a = t * orbSpeed + (i.toFloat() / orbN) * (PI.toFloat() * 2f)
            drawCircle(col, 2.6.dp.toPx(), Offset(cx + cos(a) * (radius + 10.dp.toPx()), cy + sin(a) * (radius + 10.dp.toPx())))
        }
        val centerTxt = when {
            verified -> "SHA ✓"
            verifying -> "HASH…"
            else -> "${(safeProgress * 100f).roundToInt()}%"
        }
        val ctr = measurer.measure(centerTxt, TextStyle(color = colors.fg, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(ctr, topLeft = Offset(cx - ctr.size.width * 0.5f, cy - ctr.size.height * 0.5f - (if (versionLabel.isNotBlank()) 6.dp.toPx() else 0f)))
        if (versionLabel.isNotBlank()) {
            val vr = measurer.measure(versionLabel, TextStyle(color = colors.fgMuted, fontSize = 8.5.sp, fontWeight = FontWeight.SemiBold), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(20f, radius * 1.8f).toInt()))
            drawText(vr, topLeft = Offset(cx - vr.size.width * 0.5f, cy + 7.dp.toPx()))
        }

        // Right-hand 8x4 SHA-256 hex matrix
        val mx = cx + radius + 20.dp.toPx()
        val mw = w - mx - 12.dp.toPx()
        if (mw > 76.dp.toPx()) {
            val hdr = measurer.measure("SHA-256 · SHA256SUMS.txt", TextStyle(color = colors.fgMuted, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(20f, mw).toInt()))
            drawText(hdr, topLeft = Offset(mx, 14.dp.toPx()))
            val cols = 8
            val rows = 4
            val gap = 4.dp.toPx()
            val cw = (mw - gap * (cols - 1)) / cols
            val ch = max(12.dp.toPx(), min(24.dp.toPx(), (h - 46.dp.toPx() - gap * (rows - 1)) / rows))
            val gy0 = 32.dp.toPx()
            for (r in 0 until rows) {
                for (c in 0 until cols) {
                    val idx = r * cols + c
                    val locked = verified || (verifying && idx < ((t * 28f) % 36f)) || (safeProgress > 0f && idx < safeProgress * 32f)
                    val cellCol = if (verified) colors.okFg else if (locked) col else colors.fgMuted
                    val bx = mx + c * (cw + gap)
                    val by = gy0 + r * (ch + gap)
                    drawRoundRect(cellCol.copy(alpha = if (locked) 0.24f else 0.08f), Offset(bx, by), Size(cw, ch), CornerRadius(5.dp.toPx(), 5.dp.toPx()))
                    if (cw >= 12.dp.toPx() && ch >= 12.dp.toPx()) {
                        val glyph = measurer.measure(cleanHex[idx].toString(), TextStyle(color = cellCol, fontSize = 8.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
                        drawText(glyph, topLeft = Offset(bx + (cw - glyph.size.width) * 0.5f, by + (ch - glyph.size.height) * 0.5f))
                    }
                }
            }
        }
    }
}

/**
 * #17 `log-activity`: 40-column × 5-lane discrete rounded vertical-bar spectrogram.
 */
@Composable
fun LogWaterfallCanvas(
    eventCount: Int,
    blockedCount: Int,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val active = eventCount > 0 || blockedCount > 0
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = active)

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val padX = 10.dp.toPx()
        val padY = 7.dp.toPx()
        val laneCols = listOf(colors.okFg, colors.accentFg, colors.tertiary, colors.cyanFg, colors.errFg)
        val cols = 40
        val step = (w - padX * 2f) / cols
        val bw = max(2.dp.toPx(), step - 2.dp.toPx())
        val laneH = max(6.dp.toPx(), (h - padY * 2f) / laneCols.size)
        val scrollShift = if (active && !reducedMotion) (t / 0.14f).toInt() else 0

        for (i in 0 until cols) {
            val x = padX + i * step
            val seedCol = i + scrollShift
            for (l in laneCols.indices) {
                val baseAmp = when {
                    l == 4 && blockedCount > 0 -> (blockedCount / 10f).coerceIn(0.22f, 0.96f)
                    eventCount <= 0 -> 0.12f
                    else -> (0.28f + 0.15f * ((eventCount + l) % 4)).coerceIn(0.22f, 0.92f)
                }
                val hash = abs(sin((seedCol * 1.13f + l * 2.71f)))
                val v = (hash * baseAmp).coerceIn(0.06f, 1f)
                val maxBarH = max(2.dp.toPx(), laneH - 4.dp.toPx())
                val bh = max(2.dp.toPx(), v * maxBarH)
                val by = padY + l * laneH + (maxBarH - bh)
                drawRoundRect(
                    color = laneCols[l].copy(alpha = if (active) (0.30f + v * 0.65f) else 0.16f),
                    topLeft = Offset(x, by),
                    size = Size(bw, bh),
                    cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
                )
            }
        }
    }
}
