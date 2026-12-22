package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/** 8. Byte-Level DPI Packet Simulator (ClientHello ruler, pos=, TTL=, TSPU). */
@Composable
fun DpiPacketCanvas(
    strategyLabel: String,
    splitPos: Int,
    fakeTtl: Int,
    isBlockedDirect: Boolean,
    paused: Boolean,
    speedFactor: Float,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = !paused)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.value * speedFactor
        val w = size.width
        val h = size.height
        val pad = 12.dp.toPx()
        val laneY = h * 0.48f
        val xStart = pad + 44.dp.toPx()
        val xMid = w * 0.52f
        val xEnd = w - pad - 44.dp.toPx()

        drawLine(color = colors.borderStrong, start = Offset(xStart, laneY), end = Offset(xEnd, laneY), strokeWidth = 2.dp.toPx())
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(pad, laneY - 22.dp.toPx(), 64.dp.toPx(), 44.dp.toPx(), "Device", "pos=$splitPos", colors.accentFg, colors, measurer, centerText = true, titleSp = 8f, subSp = 7f)
            drawZoneBox(xMid - 34.dp.toPx(), 20.dp.toPx(), 68.dp.toPx(), h - 66.dp.toPx(), "TSPU / DPI", if (isBlockedDirect) colors.errFg else colors.warnFg, colors, measurer)
            drawDiagramNodeCard(w - pad - 64.dp.toPx(), laneY - 22.dp.toPx(), 64.dp.toPx(), 44.dp.toPx(), "Origin", "TTL=$fakeTtl", if (isBlockedDirect) colors.errFg else colors.okFg, colors, measurer, centerText = true, titleSp = 8f, subSp = 7f)
        }

        // Animated ClientHello fragments
        val u1 = (t * 0.48f) % 1f
        val u2 = ((t * 0.48f) + 0.16f) % 1f
        val p1x = xStart + (xEnd - xStart) * u1
        val p2x = xStart + (xEnd - xStart) * (if (isBlockedDirect && u2 > 0.5f) 0.5f else u2)
        drawRoundRect(color = if (isBlockedDirect) colors.errFg else colors.accentFg, topLeft = Offset(p1x - 9.dp.toPx(), laneY - 11.dp.toPx()), size = Size(18.dp.toPx(), 10.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))
        drawRoundRect(color = if (isBlockedDirect) colors.errFg else colors.okFg, topLeft = Offset(p2x - 9.dp.toPx(), laneY + 2.dp.toPx()), size = Size(18.dp.toPx(), 10.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))

        // Bottom byte ruler
        val ry = h - 22.dp.toPx()
        val rulerW = w - pad * 2
        drawRoundRect(color = colors.surfaceHigh, topLeft = Offset(pad, ry), size = Size(rulerW, 12.dp.toPx()), cornerRadius = CornerRadius(4.dp.toPx()))
        val cutX = pad + rulerW * (splitPos.coerceIn(1, 32) / 36f)
        drawLine(color = colors.warnFg, start = Offset(cutX, ry - 4.dp.toPx()), end = Offset(cutX, ry + 16.dp.toPx()), strokeWidth = 2.dp.toPx())
        val lbl = measurer.measure(
            text = "$strategyLabel · pos=${splitPos}B · TTL=$fakeTtl · ${if (isBlockedDirect) "TCP RST ✕" else "ServerHello ✓"}",
            style = TextStyle(color = if (isBlockedDirect) colors.errFg else colors.okFg, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            constraints = Constraints(maxWidth = (w - 20.dp.toPx()).toInt()),
        )
        drawText(lbl, topLeft = Offset(pad, h - 42.dp.toPx()))
    }
}

/** 9. Decision Tree Route Sorting Pipeline (with Dry-Run tracer). */
@Composable
fun RoutePipelineCanvas(
    appsFirst: Boolean,
    dryRunStage: Int,
    dryRunDest: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val w = size.width
        val h = size.height
        val pad = 12.dp.toPx()
        val gw = (w - pad * 2 - 24.dp.toPx()) / 3f
        val gh = 42.dp.toPx()
        val topY = 22.dp.toPx()
        val step1 = if (appsFirst) "1. App Rules" else "1. Domain Packs"
        val step2 = if (appsFirst) "2. Domain Packs" else "2. App Rules"
        val gates = listOf(step1 to colors.violetFg, step2 to colors.accentFg, "3. Base / KS" to colors.cyanFg)
        gates.forEachIndexed { idx, (lbl, col) ->
            val gx = pad + idx * (gw + 12.dp.toPx())
            val active = dryRunStage == idx + 1
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(gx, topY, gw, gh, lbl, if (active) "MATCH ✓" else "Check", col, colors, measurer, active = active, centerText = true, titleSp = 8.2f, subSp = 6.8f)
            }
            if (idx < 2) {
                val u = (tState.value * 0.6f + idx * 0.3f) % 1f
                val ax0 = gx + gw
                val ax1 = gx + gw + 12.dp.toPx()
                drawLine(colors.borderStrong, Offset(ax0, topY + gh * 0.5f), Offset(ax1, topY + gh * 0.5f), 1.6.dp.toPx())
                drawCircle(colors.accentFg, 2.5.dp.toPx(), Offset(ax0 + (ax1 - ax0) * u, topY + gh * 0.5f))
            }
        }
        val exits = listOf("tunnel" to colors.okFg, "bypass" to colors.accentFg, "direct" to colors.cyanFg, "blocked" to colors.errFg)
        val labels = listOf("Tunnel", "DPI Bypass", "Direct", "Block")
        val ew = (w - pad * 2 - 18.dp.toPx()) / 4f
        val ey = h - 54.dp.toPx()
        exits.forEachIndexed { idx, (key, col) ->
            val ex = pad + idx * (ew + 6.dp.toPx())
            val isHit = dryRunDest == key
            val srcX = pad + min(2, max(0, dryRunStage - 1)) * (gw + 12.dp.toPx()) + gw * 0.5f
            val curve = with(BootfiDiagramDraw) {
                drawSankeyRibbon(srcX, topY + gh, ex + ew * 0.5f, ey, 4.dp.toPx(), 4.dp.toPx(), col, colors, alpha = if (isHit) 0.42f else 0.1f, strokeAlpha = if (isHit) 0.85f else 0.25f, active = isHit)
            }
            if (isHit) {
                with(BootfiDiagramDraw) { drawFlowChevrons(curve, 1, (tState.value * 0.7f) % 1f, col, 0.9f) }
            }
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(ex, ey, ew, 40.dp.toPx(), labels[idx], null, col, colors, measurer, active = isHit, centerText = true, titleSp = 7.8f)
            }
        }
    }
}

/** 10. 3-Tier Interactive Node Topology (Packs -> Routing Nodes -> Internet). */
@Composable
fun NodeTopologyCanvas(
    nodes: List<NodeConfig>,
    selectedNodeId: String?,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    onSelectNode: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    val visibleNodes = nodes.take(4)
    Canvas(
        modifier = modifier
            .bootfiStageContainer()
            .pointerInput(visibleNodes) {
                detectTapGestures { pos ->
                    if (visibleNodes.isNotEmpty() && pos.x in size.width * 0.28f..size.width * 0.72f) {
                        val idx = ((pos.y / size.height) * visibleNodes.size).toInt().coerceIn(0, visibleNodes.lastIndex)
                        onSelectNode(visibleNodes[idx].id)
                    }
                }
            },
    ) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val w = size.width
        val h = size.height
        val pad = 10.dp.toPx()
        val sideW = min(76.dp.toPx(), w * 0.22f)
        val midW = min(132.dp.toPx(), w * 0.39f)
        val midX = (w - midW) * 0.5f
        val dstX = w - pad - sideW

        val packs = listOf("Base Pack" to colors.accentFg, "AI / Social" to colors.okFg, "Direct" to colors.cyanFg)
        val ph = (h - 36.dp.toPx()) / 3f
        packs.forEachIndexed { idx, (lbl, col) ->
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(pad, 12.dp.toPx() + idx * (ph + 6.dp.toPx()), sideW, ph, lbl, null, col, colors, measurer, leftBar = true, titleSp = 7.8f)
            }
        }
        val cnt = max(1, visibleNodes.size)
        val nh = min(48.dp.toPx(), (h - 24.dp.toPx() - (cnt - 1) * 8.dp.toPx()) / cnt)
        val startNY = (h - (cnt * nh + (cnt - 1) * 8.dp.toPx())) * 0.5f
        visibleNodes.forEachIndexed { idx, node ->
            val ny = startNY + idx * (nh + 8.dp.toPx())
            val isSel = node.id == selectedNodeId
            val col = when {
                !node.enabled -> colors.fgMuted
                node.kind is NodeKind.Direct -> colors.cyanFg
                node.kind is NodeKind.LocalCompat -> colors.accentFg
                else -> colors.okFg
            }
            val c1 = with(BootfiDiagramDraw) {
                drawSankeyRibbon(pad + sideW, h * 0.5f, midX, ny + nh * 0.5f, 4.dp.toPx(), 4.dp.toPx(), col, colors, alpha = if (isSel) 0.36f else 0.14f, strokeAlpha = if (node.enabled) 0.65f else 0.2f, dashed = !node.enabled, active = isSel)
            }
            val c2 = with(BootfiDiagramDraw) {
                drawSankeyRibbon(midX + midW, ny + nh * 0.5f, dstX, h * 0.5f, 4.dp.toPx(), 4.dp.toPx(), col, colors, alpha = if (isSel) 0.36f else 0.14f, strokeAlpha = if (node.enabled) 0.65f else 0.2f, dashed = !node.enabled, active = isSel)
            }
            if (node.enabled) {
                with(BootfiDiagramDraw) {
                    drawFlowChevrons(c1, 1, (tState.value * 0.45f + idx * 0.2f) % 1f, col, 0.78f, 3.dp.toPx())
                    drawFlowChevrons(c2, 1, (tState.value * 0.45f + idx * 0.2f) % 1f, col, 0.78f, 3.dp.toPx())
                }
            }
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(midX, ny, midW, nh, node.name, node.kind::class.simpleName, col, colors, measurer, active = isSel, dashed = !node.enabled, leftBar = true, titleSp = 8.4f, subSp = 7f)
            }
        }
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(dstX, h * 0.5f - 26.dp.toPx(), sideW, 52.dp.toPx(), "Internet", "Egress", colors.okFg, colors, measurer, centerText = true, titleSp = 8.2f, subSp = 7f)
        }
    }
}

/** 11. Node RTT Sparkline. */
@Composable
fun NodeRttSparkCanvas(
    history: List<Int>,
    color: Color,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    Canvas(modifier = modifier) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val pts = if (history.size >= 2) history else listOf(42, 40, 44, 41)
        val maxV = max(1, pts.maxOrNull() ?: 60).toFloat()
        val path = Path()
        pts.forEachIndexed { i, v ->
            val x = (i.toFloat() / (pts.size - 1)) * size.width
            val y = size.height - 3.dp.toPx() - (v / maxV) * (size.height - 6.dp.toPx())
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(path, color = if (pts.isNotEmpty()) color else colors.fgMuted, style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round))
    }
}

/** 12. 3D Rotating Geodesic Kill Switch Shield Dome. */
@Composable
fun ShieldBarrierCanvas(
    isStrict: Boolean,
    isLockdown: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    val accent = if (isLockdown) colors.warnFg else if (isStrict) colors.okFg else colors.accentFg
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.value
        val cx = size.width * 0.5f
        val cy = size.height * 0.5f
        val r = min(size.width, size.height) * 0.36f
        val rotY = t * 0.5f
        drawCircle(color = accent.copy(alpha = 0.08f), radius = r, center = Offset(cx, cy))
        drawCircle(color = accent.copy(alpha = 0.58f), radius = r, center = Offset(cx, cy), style = Stroke(1.6.dp.toPx()))
        for (lat in -2..2) {
            val ry = r * (lat / 3f)
            val rx = kotlin.math.sqrt(max(0f, r * r - ry * ry))
            drawOval(
                color = accent.copy(alpha = 0.32f),
                topLeft = Offset(cx - rx, cy + ry - rx * 0.22f),
                size = Size(rx * 2f, max(2f, rx * 0.44f)),
                style = Stroke(1.dp.toPx()),
            )
        }
        for (m in 0 until 6) {
            val a = rotY + m * (PI.toFloat() / 6f)
            val rx = max(2f, kotlin.math.abs(cos(a)) * r)
            drawOval(
                color = accent.copy(alpha = 0.35f),
                topLeft = Offset(cx - rx, cy - r),
                size = Size(rx * 2f, r * 2f),
                style = Stroke(1.dp.toPx()),
            )
        }
    }
}

/** 13. 3-Lane DNS Capsule Shield (TUN :53 -> Primary / Fallback / Block Plain). */
@Composable
fun DnsShieldCanvas(
    dnsModeLabel: String,
    fallbackLabel: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val w = size.width
        val h = size.height
        val pad = 12.dp.toPx()
        val cardW = min(104.dp.toPx(), w * 0.31f)
        val lanes = listOf(
            Triple("Primary", dnsModeLabel, colors.okFg),
            Triple("Fallback", fallbackLabel, colors.cyanFg),
            Triple("Plain :53", "Blocked", colors.errFg),
        )
        val lh = (h - 32.dp.toPx()) / 3f
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(pad, h * 0.5f - 24.dp.toPx(), cardW * 0.85f, 48.dp.toPx(), "TUN :53", "Intercept", colors.accentFg, colors, measurer, active = true, centerText = true, titleSp = 8.4f, subSp = 7f)
        }
        lanes.forEachIndexed { idx, (title, sub, col) ->
            val y = 10.dp.toPx() + idx * (lh + 6.dp.toPx())
            val c = with(BootfiDiagramDraw) {
                drawSankeyRibbon(pad + cardW * 0.85f, h * 0.5f, w - pad - cardW, y + lh * 0.5f, 5.dp.toPx(), 5.dp.toPx(), col, colors, alpha = 0.22f, strokeAlpha = 0.65f, dashed = idx == 2)
            }
            if (idx < 2) with(BootfiDiagramDraw) { drawFlowChevrons(c, 1, (tState.value * 0.5f + idx * 0.3f) % 1f, col, 0.85f) }
            with(BootfiDiagramDraw) { drawDiagramNodeCard(w - pad - cardW, y, cardW, lh, title, sub, col, colors, measurer, leftBar = true, titleSp = 8.2f, subSp = 7f) }
        }
    }
}

/** 14. Onboarding Animated Step Scenes (0..2). */
@Composable
fun OnboardingSceneCanvas(
    step: Int,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.value
        val cx = size.width * 0.5f
        val cy = size.height * 0.5f
        when (step) {
            0 -> {
                for (i in 0..2) {
                    val r = 24.dp.toPx() + i * 20.dp.toPx() + sin(t * 2f + i) * 3.dp.toPx()
                    drawCircle(color = colors.accentFg.copy(alpha = 0.45f - i * 0.1f), radius = r, center = Offset(cx, cy), style = Stroke(2.dp.toPx()))
                }
                val lbl = measurer.measure("Base Pack", TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.Bold))
                drawText(lbl, topLeft = Offset(cx - lbl.size.width * 0.5f, cy - lbl.size.height * 0.5f))
            }
            1 -> {
                with(BootfiDiagramDraw) {
                    drawDiagramNodeCard(cx - 108.dp.toPx(), cy - 22.dp.toPx(), 94.dp.toPx(), 44.dp.toPx(), "Keystore", "AES-GCM", colors.okFg, colors, measurer, centerText = true)
                    drawDiagramNodeCard(cx + 14.dp.toPx(), cy - 22.dp.toPx(), 94.dp.toPx(), 44.dp.toPx(), "Apps > Dom", "Local", colors.cyanFg, colors, measurer, centerText = true)
                }
            }
            else -> {
                val r = min(cx, cy) * 0.72f
                drawCircle(color = colors.border, radius = r, center = Offset(cx, cy), style = Stroke(1.2.dp.toPx()))
                drawCircle(color = colors.border, radius = r * 0.6f, center = Offset(cx, cy), style = Stroke(1.2.dp.toPx()))
                val ang = (t * 140f) % 360f
                drawArc(color = colors.okFg.copy(alpha = 0.35f), startAngle = ang - 45f, sweepAngle = 45f, useCenter = true, topLeft = Offset(cx - r, cy - r), size = Size(r * 2f, r * 2f))
            }
        }
    }
}

/** 15. Monet Fluid Waves & WCAG Contrast Gauge (for AppearanceSheet). */
@Composable
fun ThemePreviewCanvas(
    wcagRatio: Double,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val w = size.width
        val h = size.height
        val waveCols = listOf(colors.accentFg, colors.tertiary, colors.okFg)
        waveCols.forEachIndexed { idx, col ->
            val p = Path()
            val baseY = h * (0.48f + idx * 0.14f)
            for (i in 0..32) {
                val u = i / 32f
                val x = u * w
                val y = baseY + sin(u * 6f + t * (1.4f + idx * 0.3f) + idx) * 9.dp.toPx()
                if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
            }
            drawPath(p, color = col.copy(alpha = 0.78f), style = Stroke(2.2.dp.toPx(), cap = StrokeCap.Round))
        }
        val tier = if (wcagRatio >= 7.0) "AAA" else "AA"
        val badge = measurer.measure(
            text = "WCAG $tier · %.1f:1".format(wcagRatio),
            style = TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawRoundRect(color = colors.bg.copy(alpha = 0.85f), topLeft = Offset(12.dp.toPx(), 10.dp.toPx()), size = Size(badge.size.width + 16.dp.toPx(), badge.size.height + 10.dp.toPx()), cornerRadius = CornerRadius(10.dp.toPx()))
        drawRoundRect(color = colors.accentBorder, topLeft = Offset(12.dp.toPx(), 10.dp.toPx()), size = Size(badge.size.width + 16.dp.toPx(), badge.size.height + 10.dp.toPx()), cornerRadius = CornerRadius(10.dp.toPx()), style = Stroke(1.2.dp.toPx()))
        drawText(badge, topLeft = Offset(20.dp.toPx(), 15.dp.toPx()))
    }
}

/** 16. SHA-256 Verification Matrix (8x4 blocks) + Update Progress Ring. */
@Composable
fun UpdateShaMatrixCanvas(
    progress: Float,
    verified: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val r = min(size.height * 0.34f, 44.dp.toPx())
        val cx = r + 24.dp.toPx()
        val cy = size.height * 0.5f
        val ringCol = if (verified) colors.okFg else colors.accentFg
        drawCircle(color = colors.surfaceHighest, radius = r, center = Offset(cx, cy), style = Stroke(6.dp.toPx()))
        drawArc(color = ringCol, startAngle = -90f, sweepAngle = (if (verified) 1f else progress.coerceIn(0.08f, 1f)) * 360f, useCenter = false, topLeft = Offset(cx - r, cy - r), size = Size(r * 2f, r * 2f), style = Stroke(6.dp.toPx(), cap = StrokeCap.Round))

        val gx = cx + r + 22.dp.toPx()
        val cols = 8
        val rows = 4
        val gap = 4.dp.toPx()
        val cell = min((size.width - gx - 16.dp.toPx() - gap * (cols - 1)) / cols, (size.height - 28.dp.toPx() - gap * (rows - 1)) / rows).coerceAtLeast(6f)
        val gy = (size.height - (rows * cell + (rows - 1) * gap)) * 0.5f
        for (row in 0 until rows) {
            for (col in 0 until cols) {
                val idx = row * cols + col
                val lit = verified || idx < (progress * 32).toInt()
                val shimmer = if (!verified && !reducedMotion) ((sin(t * 4f + idx * 0.5f) + 1f) * 0.15f) else 0f
                drawRoundRect(
                    color = if (lit) ringCol.copy(alpha = (0.85f - shimmer).coerceIn(0.4f, 1f)) else colors.surfaceHighest,
                    topLeft = Offset(gx + col * (cell + gap), gy + row * (cell + gap)),
                    size = Size(cell, cell),
                    cornerRadius = CornerRadius(3.dp.toPx()),
                )
            }
        }
    }
}

/** 17. 5-Lane Event Log Waterfall. */
@Composable
fun LogWaterfallCanvas(
    eventCount: Int,
    blockedCount: Int,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val lanes = listOf(colors.okFg, colors.accentFg, colors.cyanFg, colors.warnFg, colors.errFg)
        val lh = size.height / lanes.size
        lanes.forEachIndexed { lane, col ->
            val y = lane * lh + lh * 0.5f
            drawLine(colors.border, Offset(8.dp.toPx(), y), Offset(size.width - 8.dp.toPx(), y), 1.dp.toPx())
            val count = if (lane == 4 && blockedCount > 0) 4 else if (eventCount > 0) 3 else 1
            for (i in 0 until count) {
                val u = ((i.toFloat() / count) + t * (0.14f + lane * 0.03f)) % 1f
                val bx = 8.dp.toPx() + u * (size.width - 36.dp.toPx())
                drawRoundRect(col.copy(alpha = 0.85f), Offset(bx, y - 4.dp.toPx()), Size(18.dp.toPx(), 8.dp.toPx()), CornerRadius(4.dp.toPx()))
            }
        }
    }
}

/** 19. 4-Zone Worker & Proxy Handshake Flow (Device -> TSPU -> Edge -> Origin). */
@Composable
fun WorkerFlowCanvas(
    kindLabel: String,
    activeStage: Int,
    isError: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val pad = 10.dp.toPx()
        val gap = 10.dp.toPx()
        val nw = (size.width - pad * 2 - gap * 3) / 4f
        val cy = size.height * 0.5f
        val ch = 46.dp.toPx()
        val stages = listOf("Device" to colors.accentFg, "TSPU/ISP" to colors.warnFg, kindLabel to colors.cyanFg, "Origin" to colors.okFg)
        stages.forEachIndexed { idx, (lbl, col) ->
            val x = pad + idx * (nw + gap)
            val tint = if (isError && idx == activeStage) colors.errFg else col
            with(BootfiDiagramDraw) { drawDiagramNodeCard(x, cy - ch * 0.5f, nw, ch, lbl, null, tint, colors, measurer, active = idx <= activeStage, centerText = true, titleSp = 7.8f) }
            if (idx < 3) {
                val u = (tState.value * 0.65f + idx * 0.25f) % 1f
                drawLine(tint.copy(alpha = 0.5f), Offset(x + nw, cy), Offset(x + nw + gap, cy), 2.dp.toPx())
                drawCircle(tint, 2.5.dp.toPx(), Offset(x + nw + gap * u, cy))
            }
        }
    }
}

/** 20. QR & Smart Batch Analyzer Viewfinder. */
@Composable
fun ImportScannerCanvas(
    itemCount: Int,
    scanning: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val boxS = min(size.height * 0.72f, 96.dp.toPx())
        val bx = (size.width - boxS) * 0.5f
        val by = (size.height - boxS) * 0.5f
        drawRoundRect(color = colors.accentFg.copy(alpha = 0.5f), topLeft = Offset(bx, by), size = Size(boxS, boxS), cornerRadius = CornerRadius(12.dp.toPx()), style = Stroke(2.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(10.dp.toPx(), 6.dp.toPx()))))
        val laserY = by + boxS * ((sin(tState.value * (if (scanning) 4f else 1.5f)) + 1f) * 0.5f)
        drawLine(colors.cyanFg, Offset(bx + 6.dp.toPx(), laserY), Offset(bx + boxS - 6.dp.toPx(), laserY), 2.dp.toPx())
        val txt = measurer.measure(
            text = if (itemCount > 0) "Parsed: $itemCount" else "URI · Base64 · .conf",
            style = TextStyle(color = colors.fg, fontSize = 9.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(txt, topLeft = Offset(bx + (boxS - txt.size.width) * 0.5f, by + boxS + 4.dp.toPx()))
    }
}

/** 21. WARP Anycast Latency Race (6 endpoints). */
@Composable
fun WarpScanCanvas(
    endpoints: List<Pair<String, Int>>,
    scanning: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val pad = 12.dp.toPx()
        val rows = endpoints.take(6).ifEmpty { listOf("engage.cf:2408" to 38, "162.159.192.1" to 42, "162.159.193.5" to 51) }
        val rowH = (size.height - pad * 2) / rows.size
        val bestRtt = rows.minOfOrNull { it.second } ?: 40
        rows.forEachIndexed { idx, (label, rtt) ->
            val y = pad + idx * rowH
            val isBest = rtt == bestRtt
            val barCol = if (isBest) colors.okFg else colors.accentFg
            val lr = measurer.measure(label, TextStyle(color = colors.fg, fontSize = 8.sp, fontFamily = FontFamily.Monospace), maxLines = 1, constraints = Constraints(maxWidth = (size.width * 0.48f).toInt()))
            drawText(lr, topLeft = Offset(pad, y + 2.dp.toPx()))
            val bx = size.width * 0.52f
            val maxW = size.width - bx - pad - 38.dp.toPx()
            val anim = if (scanning && !reducedMotion) ((sin(tState.value * 4f + idx) + 1f) * 0.12f) else 0f
            val frac = (1f - (rtt / 160f)).coerceIn(0.2f, 1f) - anim
            drawRoundRect(colors.surfaceHighest, Offset(bx, y + 5.dp.toPx()), Size(maxW, 6.dp.toPx()), CornerRadius(3.dp.toPx()))
            drawRoundRect(barCol, Offset(bx, y + 5.dp.toPx()), Size(maxW * frac.coerceIn(0.15f, 1f), 6.dp.toPx()), CornerRadius(3.dp.toPx()))
            val rr = measurer.measure("${rtt}ms", TextStyle(color = barCol, fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
            drawText(rr, topLeft = Offset(size.width - pad - rr.size.width, y + 2.dp.toPx()))
        }
    }
}

/** 24. DPI_LAB Shannon Entropy H & ML ROC-AUC Curve. */
@Composable
fun DpiStealthCanvas(
    entropy: Double,
    auc: Double,
    histogram: List<Float>,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val w = size.width
        val h = size.height
        val midX = w * 0.5f
        val tone = if (auc <= 0.62) colors.okFg else if (auc <= 0.78) colors.warnFg else colors.errFg
        drawLine(colors.border, Offset(midX, 12.dp.toPx()), Offset(midX, h - 28.dp.toPx()), 1.dp.toPx())

        val hTitle = measurer.measure("H=%.2f".format(entropy), TextStyle(color = tone, fontSize = 8.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(hTitle, topLeft = Offset(midX - hTitle.size.width - 8.dp.toPx(), 8.dp.toPx()))
        val aTitle = measurer.measure("ROC-AUC %.2f".format(auc), TextStyle(color = tone, fontSize = 8.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(aTitle, topLeft = Offset(midX + 8.dp.toPx(), 8.dp.toPx()))

        // Left: Shannon entropy bars
        val bars = histogram.ifEmpty { List(10) { 0.7f } }
        val gap = 3.dp.toPx()
        val bw = (midX - 24.dp.toPx() - gap * (bars.size - 1)) / bars.size
        val baseY = h - 30.dp.toPx()
        val maxH = h - 62.dp.toPx()
        bars.forEachIndexed { i, v ->
            val bob = if (reducedMotion) 0f else sin(tState.value * 2.5f + i * 0.7f) * 0.04f
            val bh = maxH * (v + bob).coerceIn(0.12f, 0.98f)
            drawRoundRect(tone.copy(alpha = 0.8f), Offset(12.dp.toPx() + i * (bw + gap), baseY - bh), Size(bw, bh), CornerRadius(3.dp.toPx()))
        }

        // Right: ROC curve
        val rx0 = midX + 12.dp.toPx()
        val rw = w - rx0 - 12.dp.toPx()
        val ry0 = 28.dp.toPx()
        val rh = baseY - ry0
        drawLine(colors.borderStrong, Offset(rx0, ry0 + rh), Offset(rx0 + rw, ry0), 1.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 4.dp.toPx())))
        val curve = Path().apply {
            moveTo(rx0, ry0 + rh)
            val pull = ((auc - 0.5) * 1.95).toFloat().coerceIn(0f, 0.98f)
            quadraticTo(rx0 + rw * (0.5f - pull * 0.44f), ry0 + rh * (0.5f - pull * 0.46f), rx0 + rw, ry0)
        }
        drawPath(curve, color = tone, style = Stroke(2.2.dp.toPx(), cap = StrokeCap.Round))
    }
}

/** 25. DPI_LAB Anonymous Telemetry Pipeline (Public Manifest TBD -> CF Worker -> R2). */
@Composable
fun TelemetryPipeCanvas(
    enabled: Boolean,
    isManifestMode: Boolean,
    manifestStatusLabel: String,
    queuedEvents: Int,
    sentBatches: Int,
    sending: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val w = size.width
        val h = size.height
        val pad = 10.dp.toPx()
        val gap = 10.dp.toPx()
        val nw = (w - pad * 2 - gap * 3) / 4f
        val rowY = h * 0.62f
        val ch = 48.dp.toPx()
        val cfgW = min(184.dp.toPx(), w - 28.dp.toPx())
        val workerCenterX = pad + (nw + gap) * 2 + nw * 0.5f
        val cfgX = (workerCenterX - cfgW * 0.5f).coerceIn(8.dp.toPx(), w - cfgW - 8.dp.toPx())
        val cfgCol = if (isManifestMode) colors.cyanFg else colors.violetFg
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(cfgX, 12.dp.toPx(), cfgW, 34.dp.toPx(), if (isManifestMode) "Manifest (TBD)" else "Custom Worker", manifestStatusLabel, if (enabled) cfgCol else colors.fgMuted, colors, measurer, dashed = isManifestMode, centerText = true, titleSp = 7.8f, subSp = 6.6f)
        }
        drawLine(
            color = (if (enabled) cfgCol else colors.fgMuted).copy(alpha = if (enabled) 0.7f else 0.25f),
            start = Offset(workerCenterX, 46.dp.toPx()),
            end = Offset(workerCenterX, rowY - ch * 0.5f),
            strokeWidth = 1.4.dp.toPx(),
            pathEffect = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 3.dp.toPx())),
        )

        val lineCol = when {
            !enabled -> colors.fgMuted
            sending -> colors.okFg
            else -> colors.accentFg
        }
        for (idx in 0 until 3) {
            val sx = pad + idx * (nw + gap) + nw
            val ex = sx + gap
            drawLine(lineCol.copy(alpha = if (enabled) 0.7f else 0.2f), Offset(sx, rowY), Offset(ex, rowY), (if (sending) 3f else 2f).dp.toPx())
            if (enabled && !reducedMotion) {
                val pu = (tState.value * (if (sending) 1.6f else 0.5f) + idx * 0.28f) % 1f
                drawCircle(if (idx == 2) colors.okFg else lineCol, 2.5.dp.toPx(), Offset(sx + (ex - sx) * pu, rowY))
            }
        }
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(pad, rowY - ch * 0.5f, nw, ch, "DPI_LAB", "RAM: $queuedEvents", if (enabled) colors.accentFg else colors.fgMuted, colors, measurer, active = enabled && queuedEvents > 0, centerText = true, titleSp = 7.6f, subSp = 6.6f)
            drawDiagramNodeCard(pad + (nw + gap), rowY - ch * 0.5f, nw, ch, "PII Strip", "No SNI/IP", if (enabled) colors.warnFg else colors.fgMuted, colors, measurer, centerText = true, titleSp = 7.6f, subSp = 6.4f)
            drawDiagramNodeCard(pad + (nw + gap) * 2, rowY - ch * 0.5f, nw, ch, "CF Worker", if (sending) "POST…" else "/ingest", if (enabled) colors.cyanFg else colors.fgMuted, colors, measurer, active = enabled && sending, centerText = true, titleSp = 7.6f, subSp = 6.6f)
            drawDiagramNodeCard(pad + (nw + gap) * 3, rowY - ch * 0.5f, nw, ch, "CF R2", "$sentBatches batch", if (enabled) colors.okFg else colors.fgMuted, colors, measurer, centerText = true, titleSp = 7.6f, subSp = 6.6f)
        }
    }
}
