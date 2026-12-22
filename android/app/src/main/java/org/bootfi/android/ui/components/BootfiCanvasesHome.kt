package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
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
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.Role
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
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.ServiceAvailabilitySummary
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/**
 * 2. Hero Core Orb with standalone BootFI emblem (STRICTLY NO enclosing circle/disc/ring!).
 * Torch radio waves and orbiting comet particles float outside the emblem.
 */
@Composable
fun HeroOrbCanvas(
    tint: Color,
    isActive: Boolean,
    isProbing: Boolean,
    holiday: SeasonalThemeId,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    density: MotionDensity,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, density = density)
    Box(
        modifier = modifier
            .size(216.dp)
            .clickable(role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (size.width < 2f || size.height < 2f) return@Canvas
            val t = tState.value
            val cx = size.width * 0.5f
            val cy = size.height * 0.5f
            val maxR = min(cx, cy) * 0.94f

            // Subtle outer orbital hairlines (well outside the standalone logo)
            val rings = listOf(maxR * 0.64f, maxR * 0.8f, maxR * 0.94f)
            rings.forEachIndexed { idx, r ->
                drawCircle(
                    color = tint.copy(alpha = if (isActive) (0.20f - idx * 0.04f) else 0.09f),
                    radius = r,
                    center = Offset(cx, cy),
                    style = Stroke(width = 1.dp.toPx()),
                )
            }

            // Torch radio wave ripples emitted upward from the statue's torch region
            if (isActive && density != MotionDensity.REDUCED) {
                for (i in 0 until 3) {
                    val phase = ((t * 0.6f + i * 0.33f) % 1f)
                    val rr = maxR * (0.28f + phase * 0.55f)
                    drawArc(
                        color = tint.copy(alpha = (1f - phase) * 0.42f),
                        startAngle = -128f,
                        sweepAngle = 76f,
                        useCenter = false,
                        topLeft = Offset(cx - rr, cy - maxR * 0.16f - rr),
                        size = Size(rr * 2f, rr * 2f),
                        style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round),
                    )
                }
            }

            // Orbiting comets outside the logo
            val cometCount = (if (isProbing) 14 else 9) * density.factor
            for (i in 0 until cometCount.toInt().coerceAtLeast(3)) {
                val r = maxR * (0.64f + (i % 3) * 0.15f)
                val spd = (if (isProbing) 1.3f else 0.42f) * (if (i % 2 == 0) 1f else -0.7f)
                val ang = t * spd + i * (2f * PI.toFloat() / max(3f, cometCount))
                val px = cx + cos(ang) * r
                val py = cy + sin(ang) * r
                val dotCol = when {
                    i % 3 == 0 -> colors.okFg
                    i % 3 == 1 -> colors.cyanFg
                    else -> tint
                }
                drawCircle(
                    color = dotCol.copy(alpha = if (isActive) 0.72f else 0.32f),
                    radius = (2.1f + (i % 2) * 1.1f).dp.toPx(),
                    center = Offset(px, py),
                )
            }

            // Optional New Year festive hat perched playfully above the standalone logo
            if (holiday == SeasonalThemeId.NEW_YEAR) {
                val hatBaseY = cy - 42.dp.toPx()
                val hat = Path().apply {
                    moveTo(cx - 18.dp.toPx(), hatBaseY)
                    lineTo(cx + 16.dp.toPx(), hatBaseY + 2.dp.toPx())
                    quadraticTo(cx + 4.dp.toPx(), hatBaseY - 28.dp.toPx(), cx + 22.dp.toPx(), hatBaseY - 14.dp.toPx())
                    close()
                }
                drawPath(hat, color = Color(0xFFEF4444))
                drawRoundRect(
                    color = Color.White,
                    topLeft = Offset(cx - 20.dp.toPx(), hatBaseY - 4.dp.toPx()),
                    size = Size(38.dp.toPx(), 7.dp.toPx()),
                    cornerRadius = CornerRadius(4.dp.toPx()),
                )
                drawCircle(color = Color.White, radius = 4.5.dp.toPx(), center = Offset(cx + 22.dp.toPx(), hatBaseY - 14.dp.toPx()))
            }
        }
        // Standalone BootFI logo — ZERO enclosing circle/border!
        BootfiLogo(size = 96.dp, tint = tint)
    }
}

/** 3. Mini Service Availability % Segmented Bar + ECG Sparkline. */
@Composable
fun ServiceAvailabilityCanvas(
    percent: Int,
    toneColor: Color,
    isProbing: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val w = size.width
        val h = size.height
        val barY = h - 7.dp.toPx()
        val segments = 8
        val gap = 2.dp.toPx()
        val segW = (w - gap * (segments - 1)) / segments
        val lit = (percent / 100f * segments).toInt().coerceIn(0, segments)
        for (i in 0 until segments) {
            drawRoundRect(
                color = if (i < lit) toneColor else colors.surfaceHighest,
                topLeft = Offset(i * (segW + gap), barY),
                size = Size(segW, 4.dp.toPx()),
                cornerRadius = CornerRadius(2.dp.toPx()),
            )
        }
        val midY = (barY - 4.dp.toPx()) * 0.52f
        val path = Path()
        val steps = 28
        for (i in 0..steps) {
            val u = i.toFloat() / steps
            val x = u * w
            val amp = when {
                isProbing -> sin(u * 16f - t * 6f) * 5.dp.toPx()
                percent >= 80 -> sin(u * 12f - t * 3.2f) * 3.5.dp.toPx()
                percent > 0 -> sin(u * 8f - t * 2f) * 2.dp.toPx()
                else -> 0f
            }
            val spike = if (percent >= 50 && i in 12..15) sin((i - 12) * 1.05f) * 6.dp.toPx() else 0f
            val y = midY + amp - spike
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(path, color = toneColor.copy(alpha = 0.85f), style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round))
    }
}

/** 4. Service Breakdown Donut % Ring + Host Layer Bars (for ServiceDetailSheet). */
@Composable
fun ServiceBreakdownCanvas(
    summary: ServiceAvailabilitySummary,
    toneColor: Color,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    measurer: TextMeasurer,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val r = min(size.height * 0.34f, size.width * 0.19f)
        val cx = r + 24.dp.toPx()
        val cy = size.height * 0.5f
        val stroke = 9.dp.toPx()
        drawCircle(color = colors.surfaceHighest, radius = r, center = Offset(cx, cy), style = Stroke(width = stroke))
        val pulse = if (reducedMotion) 0f else sin(tState.value * 2f) * 1.5f
        drawArc(
            color = toneColor,
            startAngle = -90f,
            sweepAngle = (summary.percent / 100f * 360f + pulse).coerceIn(0f, 360f),
            useCenter = false,
            topLeft = Offset(cx - r, cy - r),
            size = Size(r * 2f, r * 2f),
            style = Stroke(width = stroke, cap = StrokeCap.Round),
        )
        val pctTxt = measurer.measure(
            text = "${summary.percent}%",
            style = TextStyle(color = toneColor, fontSize = 16.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(pctTxt, topLeft = Offset(cx - pctTxt.size.width * 0.5f, cy - pctTxt.size.height * 0.5f))

        val listX = cx + r + 20.dp.toPx()
        val availW = max(24f, size.width - listX - 16.dp.toPx())
        val hosts = summary.hostChecks.take(4)
        val rowCount = max(1, hosts.size)
        val startY = 20.dp.toPx()
        val stepY = (size.height - 40.dp.toPx()) / rowCount
        if (hosts.isEmpty()) {
            val emptyRes = measurer.measure(
                text = "${summary.passedChecks}/${summary.totalChecks} OK",
                style = TextStyle(color = colors.fgMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                constraints = Constraints(maxWidth = availW.toInt()),
            )
            drawText(emptyRes, topLeft = Offset(listX, cy - emptyRes.size.height * 0.5f))
        } else {
            hosts.forEachIndexed { idx, target ->
                val y = startY + idx * stepY
                val ok = target.status == ServiceCheckStatus.OK_DIRECT ||
                    target.status == ServiceCheckStatus.OK_WITH_DESYNC ||
                    target.status == ServiceCheckStatus.OK_VIA_SMART_DNS ||
                    target.status == ServiceCheckStatus.OK_VIA_PROXY
                val barCol = when {
                    ok -> colors.okFg
                    target.status == ServiceCheckStatus.OK_VIA_RELAY -> colors.cyanFg
                    target.status == ServiceCheckStatus.SERVICE_UNAVAILABLE -> colors.warnFg
                    else -> colors.errFg
                }
                val lbl = measurer.measure(
                    text = target.label,
                    style = TextStyle(color = colors.fg, fontSize = 9.sp, fontWeight = FontWeight.SemiBold),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = availW.toInt()),
                )
                drawText(lbl, topLeft = Offset(listX, y))
                val barY = y + lbl.size.height + 3.dp.toPx()
                drawRoundRect(color = colors.surfaceHighest, topLeft = Offset(listX, barY), size = Size(availW, 5.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))
                val frac = when {
                    ok -> 1f
                    target.status == ServiceCheckStatus.OK_VIA_RELAY -> 0.9f
                    target.status == ServiceCheckStatus.SERVICE_UNAVAILABLE -> 0.35f
                    else -> 0.14f
                }
                drawRoundRect(color = barCol, topLeft = Offset(listX, barY), size = Size(availW * frac, 5.dp.toPx()), cornerRadius = CornerRadius(3.dp.toPx()))
            }
        }
    }
}

/** 5. 3-Column Interactive Sankey Traffic River (Sources -> BootFI TUN -> 4 Exits). */
@Composable
fun TrafficRiverCanvas(
    tunnelPct: Int,
    bypassPct: Int,
    directPct: Int,
    blockedPct: Int,
    selectedLane: Int?,
    downMbpsLabel: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    onSelectLane: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    Canvas(
        modifier = modifier
            .bootfiStageContainer()
            .pointerInput(Unit) {
                detectTapGestures { pos ->
                    if (pos.x > size.width * 0.56f) {
                        val lane = ((pos.y / size.height) * 4f).toInt().coerceIn(0, 3)
                        onSelectLane(lane)
                    }
                }
            },
    ) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.value
        val w = size.width
        val h = size.height
        val pad = 10.dp.toPx()
        val colW = min(92.dp.toPx(), w * 0.25f)
        val hubW = min(84.dp.toPx(), w * 0.23f)
        val xSrc = pad
        val xHub = (w - hubW) * 0.5f
        val xDst = w - pad - colW
        val topY = 24.dp.toPx()
        val availH = h - topY - 10.dp.toPx()

        val srcLabels = listOf("AI / Social" to colors.okFg, "Base Pack" to colors.accentFg, "Banks / LAN" to colors.cyanFg)
        val srcH = (availH - 14.dp.toPx()) / 3f
        srcLabels.forEachIndexed { idx, (lbl, col) ->
            val sy = topY + idx * (srcH + 7.dp.toPx())
            val cy = sy + srcH * 0.5f
            val curve = with(BootfiDiagramDraw) {
                drawSankeyRibbon(
                    x0 = xSrc + colW,
                    y0 = cy,
                    x1 = xHub,
                    y1 = topY + availH * 0.5f + (idx - 1) * 14.dp.toPx(),
                    thickStart = 12.dp.toPx(),
                    thickEnd = 10.dp.toPx(),
                    color = col,
                    colors = colors,
                    alpha = if (selectedLane == null) 0.22f else 0.12f,
                    strokeAlpha = 0.5f,
                )
            }
            with(BootfiDiagramDraw) { drawFlowChevrons(curve, 1, (t * 0.45f + idx * 0.25f) % 1f, col, 0.8f) }
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(xSrc, sy, colW, srcH, lbl, null, col, colors, measurer, leftBar = true, titleSp = 8.4f)
            }
        }

        val lanes = listOf(
            Triple("Tunnel", tunnelPct, colors.okFg),
            Triple("DPI Bypass", bypassPct, colors.accentFg),
            Triple("Direct", directPct, colors.cyanFg),
            Triple("Blocked", blockedPct, colors.errFg),
        )
        val dstH = (availH - 18.dp.toPx()) / 4f
        lanes.forEachIndexed { idx, (lbl, pct, col) ->
            val dy = topY + idx * (dstH + 6.dp.toPx())
            val cy = dy + dstH * 0.5f
            val isSel = selectedLane == idx
            val dimmed = selectedLane != null && !isSel
            val curve = with(BootfiDiagramDraw) {
                drawSankeyRibbon(
                    x0 = xHub + hubW,
                    y0 = topY + availH * 0.5f + (idx - 1.5f) * 11.dp.toPx(),
                    x1 = xDst,
                    y1 = cy,
                    thickStart = max(4.dp.toPx(), pct / 100f * 20.dp.toPx()),
                    thickEnd = max(4.dp.toPx(), pct / 100f * 20.dp.toPx()),
                    color = col,
                    colors = colors,
                    alpha = if (dimmed) 0.08f else if (isSel) 0.42f else 0.24f,
                    strokeAlpha = if (dimmed) 0.2f else 0.72f,
                    active = isSel,
                    dashed = idx == 3,
                )
            }
            if (!dimmed && pct > 0) {
                with(BootfiDiagramDraw) { drawFlowChevrons(curve, 2, (t * 0.52f + idx * 0.2f) % 1f, col, if (isSel) 0.95f else 0.72f) }
            }
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(xDst, dy, colW, dstH, lbl, null, col, colors, measurer, active = isSel, leftBar = true, badge = "$pct%", titleSp = 8.4f)
            }
        }

        val hubH = min(88.dp.toPx(), availH * 0.62f)
        val hubY = topY + (availH - hubH) * 0.5f
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(xHub, hubY, hubW, hubH, "BootFI TUN", downMbpsLabel, colors.accentFg, colors, measurer, active = true, centerText = true, titleSp = 8.8f, subSp = 7.4f)
        }
    }
}

/** 6. Live Bandwidth Spectrum Oscilloscope. */
@Composable
fun BandwidthScopeCanvas(
    downMbps: Float,
    upMbps: Float,
    isActive: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion)
    val measurer = rememberTextMeasurer()
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.value
        val w = size.width
        val h = size.height
        val padTop = 22.dp.toPx()
        val downPath = Path()
        val upPath = Path()
        val steps = 36
        for (i in 0..steps) {
            val u = i.toFloat() / steps
            val x = u * w
            val waveD = if (isActive) 0.42f + 0.28f * sin(u * 9f - t * 2.4f) + 0.14f * cos(u * 17f - t * 3.1f) else 0.05f
            val waveU = if (isActive) 0.18f + 0.12f * sin(u * 7f - t * 1.9f + 1.2f) else 0.02f
            val yd = h - 8.dp.toPx() - waveD.coerceIn(0.02f, 0.92f) * (h - padTop - 12.dp.toPx())
            val yu = h - 8.dp.toPx() - waveU.coerceIn(0.02f, 0.7f) * (h - padTop - 12.dp.toPx())
            if (i == 0) {
                downPath.moveTo(x, yd)
                upPath.moveTo(x, yu)
            } else {
                downPath.lineTo(x, yd)
                upPath.lineTo(x, yu)
            }
        }
        drawPath(downPath, color = colors.accentFg, style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round))
        drawPath(upPath, color = colors.okFg, style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round))
        val hdr = measurer.measure(
            text = "↓ %.1f Mbps   ↑ %.1f Mbps".format(downMbps, upMbps),
            style = TextStyle(color = colors.fgMuted, fontSize = 9.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace),
        )
        drawText(hdr, topLeft = Offset(10.dp.toPx(), 6.dp.toPx()))
    }
}

/** 7. 3-Wave Sonar AutoTune Radar (L1 / L2 / L3 rings + live service blips). */
@Composable
fun AutoTuneRadarCanvas(
    services: List<AutoTuneServiceBadge>,
    isRunning: Boolean,
    waveLabel: String,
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
        val rMax = min(size.height * 0.41f, size.width * 0.28f)
        val cx = rMax + 26.dp.toPx()
        val cy = size.height * 0.5f

        listOf("L1" to 0.34f, "L2" to 0.67f, "L3" to 1f).forEach { (lbl, frac) ->
            val r = rMax * frac
            drawCircle(color = colors.border, radius = r, center = Offset(cx, cy), style = Stroke(1.dp.toPx()))
            val lr = measurer.measure(lbl, TextStyle(color = colors.fgSubtle, fontSize = 7.sp, fontFamily = FontFamily.Monospace))
            drawText(lr, topLeft = Offset(cx - lr.size.width * 0.5f, cy - r - lr.size.height * 0.5f))
        }
        val sweepAng = (t * (if (isRunning) 150f else 38f)) % 360f
        drawArc(
            brush = Brush.sweepGradient(
                colors = listOf(Color.Transparent, colors.accentFg.copy(alpha = if (isRunning) 0.42f else 0.16f)),
                center = Offset(cx, cy),
            ),
            startAngle = sweepAng - 55f,
            sweepAngle = 55f,
            useCenter = true,
            topLeft = Offset(cx - rMax, cy - rMax),
            size = Size(rMax * 2f, rMax * 2f),
        )
        services.take(6).forEachIndexed { idx, svc ->
            val ang = idx * (2f * PI.toFloat() / max(1, min(6, services.size))) - 0.6f
            val dist = rMax * (if (svc.confirmed) 0.55f else if (svc.usingReserve) 0.72f else 0.85f)
            val px = cx + cos(ang) * dist
            val py = cy + sin(ang) * dist
            val dotCol = when {
                svc.isProbing -> colors.cyanFg
                svc.runtimeDegraded -> colors.warnFg
                svc.confirmed -> colors.okFg
                svc.usingReserve -> colors.cyanFg
                else -> colors.fgMuted
            }
            drawCircle(color = dotCol, radius = 4.dp.toPx(), center = Offset(px, py))
            val tag = measurer.measure(
                text = svc.label.take(2).uppercase(),
                style = TextStyle(color = colors.fg, fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            )
            drawText(tag, topLeft = Offset(px - tag.size.width * 0.5f, py - tag.size.height - 4.dp.toPx()))
        }

        val rx = cx + rMax + 22.dp.toPx()
        val rw = max(48f, size.width - rx - 14.dp.toPx())
        val waves = listOf("L1 DNS / TLS" to colors.okFg, "L2 DPI Bypass" to colors.accentFg, "L3 Relay / QUIC" to colors.cyanFg)
        val cardH = 30.dp.toPx()
        val gap = 7.dp.toPx()
        val topY = (size.height - (cardH * 3 + gap * 2)) * 0.5f
        waves.forEachIndexed { idx, (lbl, col) ->
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(rx, topY + idx * (cardH + gap), rw, cardH, lbl, null, col, colors, measurer, leftBar = true, titleSp = 8.4f)
            }
        }
        val wl = measurer.measure(waveLabel, TextStyle(color = colors.accentFg, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(wl, topLeft = Offset(10.dp.toPx(), 6.dp.toPx()))
    }
}
