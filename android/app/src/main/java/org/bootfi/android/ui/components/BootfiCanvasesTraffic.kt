package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * #5 `traffic-river`: 3-column interactive Sankey with localized headers, `.dp.toPx()` ribbon thicknesses,
 * semantic colors matching lane chips (`ok / accent / cyan / err`), active tunnel/DPI labels,
 * bidirectional packets, Fail-Closed wall flash + sparks, and exact right-card hit-testing.
 */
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
    precedenceLabel: String = "Apps > Dom",
    isActive: Boolean = true,
    upMbpsLabel: String? = null,
    activeTunnelName: String = "E2E",
    activeDpiName: String = "AUTO",
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale(LocalConfiguration.current)
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = isActive)

    val hdrLeft = if (isRussian) "ИСТОЧНИКИ" else "SOURCES"
    val hdrMid = if (isRussian) "МАРШРУТИЗАТОР" else "BOOTFI CORE"
    val hdrRight = if (isRussian) "НАПРАВЛЕНИЕ" else "CHANNELS"
    val src0Title = if (isRussian) "ИИ · Соц." else "AI · Social"
    val src1Title = "Base Pack"
    val src2Title = if (isRussian) "Банки · LAN" else "Banks · LAN"
    val lane0Title = if (isRussian) "Туннель" else "Tunnel"
    val lane1Title = if (isRussian) "Обход DPI" else "DPI Bypass"
    val lane2Title = if (isRussian) "Прямой" else "Direct"
    val lane3Title = if (isRussian) "Блок" else "Blocked"

    Canvas(
        modifier = modifier
            .bootfiStageContainer()
            .pointerInput(onSelectLane) {
                detectTapGestures { pos ->
                    val pad = 10.dp.toPx()
                    val topY = 26.dp.toPx()
                    val innerH = (size.height - topY - pad).coerceAtLeast(1f)
                    val narrow = size.width < 380.dp.toPx()
                    val dstW = if (narrow) 94.dp.toPx() else 114.dp.toPx()
                    val rightX = size.width - dstW - 8.dp.toPx()
                    if (pos.x < rightX || pos.y < topY || pos.y > size.height - pad) return@detectTapGestures
                    val laneH = min(42.dp.toPx(), (innerH - 21.dp.toPx()) / 4f)
                    val laneGap = max(5.dp.toPx(), (innerH - laneH * 4f) / 3f)
                    for (i in 0 until 4) {
                        val ly = topY + i * (laneH + laneGap)
                        if (pos.y in ly..(ly + laneH)) {
                            onSelectLane(i)
                            return@detectTapGestures
                        }
                    }
                }
            },
    ) {
        if (size.width < 4f || size.height < 4f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val pad = 10.dp.toPx()
        val topY = 26.dp.toPx()
        val innerH = max(40f, h - topY - pad)
        // Asymmetric 3-column layout matching design_v2 canvases-home.js
        val narrow = w < 380.dp.toPx()
        val srcW = if (narrow) 64.dp.toPx() else 80.dp.toPx()
        val hubW = if (narrow) 68.dp.toPx() else 84.dp.toPx()
        val dstW = if (narrow) 94.dp.toPx() else 114.dp.toPx()
        val leftX = 8.dp.toPx()
        val rightX = w - dstW - 8.dp.toPx()
        val hubX = (w * 0.34f - hubW * 0.32f).coerceIn(leftX + srcW + 14.dp.toPx(), max(leftX + srcW + 14.dp.toPx(), rightX - hubW - 14.dp.toPx()))

        val hdrStyle = TextStyle(color = colors.fgMuted, fontSize = 7.2.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        val srcHdr = measurer.measure(hdrLeft, hdrStyle)
        drawText(srcHdr, topLeft = Offset(leftX + (srcW - srcHdr.size.width) * 0.5f, 8.dp.toPx()))
        val hubHdr = measurer.measure(hdrMid, hdrStyle)
        drawText(hubHdr, topLeft = Offset(hubX + (hubW - hubHdr.size.width) * 0.5f, 8.dp.toPx()))
        val outHdr = measurer.measure(hdrRight, hdrStyle)
        drawText(outHdr, topLeft = Offset(rightX + (dstW - outHdr.size.width) * 0.5f, 8.dp.toPx()))

        val srcH = min(46.dp.toPx(), (innerH - 16.dp.toPx()) / 3f)
        val srcGap = max(6.dp.toPx(), (innerH - srcH * 3f) / 2f)
        val src0Y = topY
        val src1Y = topY + srcH + srcGap
        val src2Y = topY + 2 * (srcH + srcGap)

        val hubH = min(76.dp.toPx(), innerH * 0.56f)
        val hubY = topY + (innerH - hubH) * 0.5f
        val compactDown = downMbpsLabel.replace(" Mbps", "", ignoreCase = true).trim()
        val hubSpeedText = when {
            !isActive -> if (isRussian) "выкл" else "off"
            upMbpsLabel != null -> "↓$compactDown ↑$upMbpsLabel"
            else -> "↓ $downMbpsLabel"
        }

        val laneH = min(42.dp.toPx(), (innerH - 21.dp.toPx()) / 4f)
        val laneGap = max(5.dp.toPx(), (innerH - laneH * 4f) / 3f)
        val lane0Y = topY
        val lane1Y = topY + (laneH + laneGap)
        val lane2Y = topY + 2 * (laneH + laneGap)
        val lane3Y = topY + 3 * (laneH + laneGap)

        val hCtrl = (rightX - (hubX + hubW)) * 0.45f
        val sCtrl = (hubX - (leftX + srcW)) * 0.45f
        val l0c = CubicCurve(hubX + hubW, hubY + hubH * 0.20f, hubX + hubW + hCtrl, hubY + hubH * 0.20f, rightX - hCtrl, lane0Y + laneH * 0.5f, rightX, lane0Y + laneH * 0.5f)
        val l1c = CubicCurve(hubX + hubW, hubY + hubH * 0.42f, hubX + hubW + hCtrl, hubY + hubH * 0.42f, rightX - hCtrl, lane1Y + laneH * 0.5f, rightX, lane1Y + laneH * 0.5f)
        val l2c = CubicCurve(hubX + hubW, hubY + hubH * 0.64f, hubX + hubW + hCtrl, hubY + hubH * 0.64f, rightX - hCtrl, lane2Y + laneH * 0.5f, rightX, lane2Y + laneH * 0.5f)
        val l3c = CubicCurve(hubX + hubW, hubY + hubH * 0.85f, hubX + hubW + hCtrl, hubY + hubH * 0.85f, rightX - hCtrl, lane3Y + laneH * 0.5f, rightX - 6.dp.toPx(), lane3Y + laneH * 0.5f)

        with(BootfiDiagramDraw) {
            for (s in 0 until 3) {
                val sy = when (s) {
                    0 -> src0Y + srcH * 0.5f
                    1 -> src1Y + srcH * 0.5f
                    else -> src2Y + srcH * 0.5f
                }
                val hy = hubY + hubH * (0.24f + s * 0.26f)
                val sc = CubicCurve(leftX + srcW, sy, leftX + srcW + sCtrl, sy, hubX - sCtrl, hy, hubX, hy)
                val col = when (s) {
                    0 -> colors.okFg
                    1 -> colors.accentFg
                    else -> colors.cyanFg
                }
                val sDim = selectedLane != null && !((selectedLane == 0 && s == 0) || (selectedLane == 1 && s == 1) || (selectedLane == 2 && s == 2))
                drawSankeyRibbon(sc, 8.dp.toPx(), 7.dp.toPx(), col, alpha = 0.24f, dimmed = sDim, isHighContrast = colors.isHighContrast)
                if (isActive && !sDim) {
                    drawFlowChevrons(sc, t, 1, col, 0.30f, sizePx = 2.8.dp.toPx())
                    drawFlowDot(sc, t * 0.44f + s * 0.33f, col, 2.2.dp.toPx())
                }
            }

            fun thick(pct: Int): Float = if (pct <= 0) 2.dp.toPx() else (3f + pct * 0.16f).dp.toPx()
            drawSankeyRibbon(l0c, thick(tunnelPct), thick(tunnelPct), colors.okFg, alpha = if (tunnelPct > 0) 0.26f else 0.06f, selected = selectedLane == 0, dimmed = selectedLane != null && selectedLane != 0, isHighContrast = colors.isHighContrast)
            drawSankeyRibbon(l1c, thick(bypassPct), thick(bypassPct), colors.accentFg, alpha = if (bypassPct > 0) 0.26f else 0.06f, selected = selectedLane == 1, dimmed = selectedLane != null && selectedLane != 1, isHighContrast = colors.isHighContrast)
            drawSankeyRibbon(l2c, thick(directPct), thick(directPct), colors.cyanFg, alpha = if (directPct > 0) 0.24f else 0.06f, selected = selectedLane == 2, dimmed = selectedLane != null && selectedLane != 2, isHighContrast = colors.isHighContrast)
            drawSankeyRibbon(l3c, thick(blockedPct), thick(blockedPct), colors.errFg, alpha = if (blockedPct > 0) 0.24f else 0.06f, selected = selectedLane == 3, dimmed = selectedLane != null && selectedLane != 3, dashed = true, isHighContrast = colors.isHighContrast)

            if (isActive) {
                if (tunnelPct > 0) {
                    drawFlowChevrons(l0c, t, 2, colors.okFg, 0.34f, sizePx = 3.2.dp.toPx())
                    drawFlowDot(l0c, -t * 0.42f, colors.fg.copy(alpha = 0.65f), 2.dp.toPx())
                }
                if (bypassPct > 0) {
                    drawFlowChevrons(l1c, t, 2, colors.accentFg, 0.30f, sizePx = 3.2.dp.toPx())
                    drawFlowDot(l1c, -t * 0.38f + 0.4f, colors.fg.copy(alpha = 0.65f), 1.9.dp.toPx())
                }
                if (directPct > 0) {
                    drawFlowChevrons(l2c, t, 1, colors.cyanFg, 0.32f, sizePx = 3.0.dp.toPx())
                    drawFlowDot(l2c, -t * 0.40f + 0.2f, colors.fg.copy(alpha = 0.6f), 1.8.dp.toPx())
                }
                if (blockedPct > 0) {
                    val impactU = (t * 0.62f) % 1f
                    drawFlowDot(l3c, impactU, colors.errFg, 2.3.dp.toPx())
                    if (impactU > 0.85f) {
                        val spAlpha = 1f - (impactU - 0.85f) / 0.15f
                        val wallX = rightX - 5.dp.toPx()
                        val wallY = lane3Y + laneH * 0.5f
                        drawCircle(colors.errFg.copy(alpha = spAlpha * 0.65f), radius = 6.dp.toPx() * (1f - spAlpha * 0.4f), center = Offset(wallX, wallY), style = Stroke(1.4.dp.toPx()))
                    }
                }
            }

            // Fail-Closed wall bar in front of Blocked lane
            drawLine(
                color = colors.errFg,
                start = Offset(rightX - 4.dp.toPx(), lane3Y + 4.dp.toPx()),
                end = Offset(rightX - 4.dp.toPx(), lane3Y + laneH - 4.dp.toPx()),
                strokeWidth = 2.8.dp.toPx(),
                cap = StrokeCap.Round,
            )

            drawDiagramNodeCard(leftX, src0Y, srcW, srcH, src0Title, if (narrow) null else "ChatGPT, IG", null, colors.okFg, colors, measurer, dimmed = selectedLane != null && selectedLane != 0)
            drawDiagramNodeCard(leftX, src1Y, srcW, srcH, src1Title, if (narrow) null else "YT·TG·WA", null, colors.accentFg, colors, measurer, dimmed = selectedLane != null && selectedLane != 1)
            drawDiagramNodeCard(leftX, src2Y, srcW, srcH, src2Title, if (narrow) null else "Direct/LAN", null, colors.cyanFg, colors, measurer, dimmed = selectedLane != null && selectedLane != 2)

            drawDiagramNodeCard(
                hubX, hubY, hubW, hubH,
                "BootFI TUN",
                if (isActive) precedenceLabel else "OFF",
                null,
                if (isActive) colors.accentFg else colors.fgMuted,
                colors,
                measurer,
                selected = isActive,
                alignCenter = true,
            )
            // Bottom speed pill strictly below subtitle inside hub (zero overlap)
            val spdRes = measurer.measure(
                text = hubSpeedText,
                style = TextStyle(color = if (isActive) colors.okFg else colors.fgMuted, fontSize = 6.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = max(20f, hubW - 8.dp.toPx()).toInt()),
            )
            drawText(spdRes, topLeft = Offset(hubX + (hubW - spdRes.size.width) * 0.5f, hubY + hubH - spdRes.size.height - 5.dp.toPx()))

            drawDiagramNodeCard(rightX, lane0Y, dstW, laneH, lane0Title, activeTunnelName, "$tunnelPct%", colors.okFg, colors, measurer, selected = selectedLane == 0, dimmed = selectedLane != null && selectedLane != 0)
            drawDiagramNodeCard(rightX, lane1Y, dstW, laneH, lane1Title, activeDpiName, "$bypassPct%", colors.accentFg, colors, measurer, selected = selectedLane == 1, dimmed = selectedLane != null && selectedLane != 1)
            drawDiagramNodeCard(rightX, lane2Y, dstW, laneH, lane2Title, "ISP Direct", "$directPct%", colors.cyanFg, colors, measurer, selected = selectedLane == 2, dimmed = selectedLane != null && selectedLane != 2)
            drawDiagramNodeCard(rightX, lane3Y, dstW, laneH, lane3Title, "Fail-Closed", "$blockedPct%", colors.errFg, colors, measurer, selected = selectedLane == 3, dimmed = selectedLane != null && selectedLane != 3, dashed = true)
        }
    }
}

/**
 * #6 `bandwidth-scope`: live rolling Mbps oscilloscope matching `design_v2` (`Down=accentFg`, `Up=okFg`),
 * dual vertical gradient fills (skipped in HC), every-sample spectrum bars, right peak readout,
 * tap-to-toggle crosshair scrub, and zero per-frame fallback `List` allocations.
 */
@Composable
fun BandwidthScopeCanvas(
    downMbps: Float,
    upMbps: Float,
    isActive: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    downSamples: List<Float> = emptyList(),
    upSamples: List<Float> = emptyList(),
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale(LocalConfiguration.current)
    val measurer = rememberSharedTextMeasurer()
    val downPath = remember { Path() }
    val downFill = remember { Path() }
    val upPath = remember { Path() }
    val upFill = remember { Path() }
    val fallbackDown = remember { FloatArray(24) }
    val fallbackUp = remember { FloatArray(24) }
    var scrubFrac by remember { mutableStateOf<Float?>(null) }

    val unitLbl = if (isRussian) "Мбит/с" else "Mbps"
    val peakPrefix = if (isRussian) "пик" else "peak"

    Canvas(
        modifier = modifier
            .bootfiStageContainer()
            .pointerInput(Unit) {
                detectHorizontalDragGestures(
                    onDragEnd = { scrubFrac = null },
                    onDragCancel = { scrubFrac = null },
                ) { change, _ ->
                    scrubFrac = (change.position.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                }
            }
            .pointerInput(Unit) {
                detectTapGestures { pos ->
                    val next = (pos.x / size.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                    scrubFrac = if (scrubFrac?.let { abs(it - next) < 0.08f } == true) null else next
                }
            },
    ) {
        if (size.width < 4f || size.height < 4f) return@Canvas
        val w = size.width
        val h = size.height
        val pad = 10.dp.toPx()
        val chartH = max(12f, h - pad * 2f - 16.dp.toPx())
        val baseY = h - pad
        val topY = baseY - chartH

        val useRealDown = downSamples.size >= 2
        val useRealUp = upSamples.size >= 2
        val n = if (useRealDown) downSamples.size else fallbackDown.size
        var maxDown = 0f
        var maxUp = 0f
        if (!useRealDown) {
            val flatDown = if (isActive) downMbps else 0f
            for (i in fallbackDown.indices) {
                fallbackDown[i] = flatDown
            }
            maxDown = flatDown
        } else {
            for (i in 0 until n) if (downSamples[i] > maxDown) maxDown = downSamples[i]
        }
        if (!useRealUp) {
            val flatUp = if (isActive) upMbps else 0f
            for (i in fallbackUp.indices) {
                fallbackUp[i] = flatUp
            }
            maxUp = flatUp
        } else {
            for (i in upSamples.indices) if (upSamples[i] > maxUp) maxUp = upSamples[i]
        }

        fun getDown(i: Int): Float = if (useRealDown) downSamples[i] else fallbackDown[i.coerceIn(0, fallbackDown.lastIndex)]
        fun getUp(i: Int): Float {
            return if (useRealUp) {
                val mapped = if (upSamples.size == n) i else ((i.toFloat() / max(1, n - 1)) * upSamples.lastIndex).roundToInt()
                upSamples[mapped.coerceIn(0, upSamples.lastIndex)]
            } else {
                fallbackUp[i.coerceIn(0, fallbackUp.lastIndex)]
            }
        }

        val peak = max(1f, max(maxDown, maxUp) * 1.18f)
        val peakY = baseY - (maxDown / peak).coerceIn(0f, 1f) * chartH
        drawLine(colors.border, Offset(pad, baseY), Offset(w - pad, baseY), 1.dp.toPx())
        if (maxDown > 0.05f) {
            drawLine(colors.accentFg.copy(alpha = 0.28f), Offset(pad, peakY), Offset(w - pad, peakY), 1.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4)
        }

        val innerW = max(12f, w - pad * 2f)
        downPath.reset()
        downFill.reset()
        upPath.reset()
        upFill.reset()

        for (i in 0 until n) {
            val u = if (n > 1) i.toFloat() / (n - 1) else 0f
            val x = pad + u * innerW
            val dv = getDown(i)
            val uv = getUp(i)
            val dy = baseY - (dv / peak).coerceIn(0f, 1f) * chartH
            val uy = baseY - (uv / peak).coerceIn(0f, 1f) * chartH
            if (i == 0) {
                downPath.moveTo(x, dy)
                downFill.moveTo(x, baseY)
                downFill.lineTo(x, dy)
                upPath.moveTo(x, uy)
                upFill.moveTo(x, baseY)
                upFill.lineTo(x, uy)
            } else {
                downPath.lineTo(x, dy)
                downFill.lineTo(x, dy)
                upPath.lineTo(x, uy)
                upFill.lineTo(x, uy)
            }
        }
        downFill.lineTo(pad + innerW, baseY)
        downFill.close()
        upFill.lineTo(pad + innerW, baseY)
        upFill.close()

        if (!colors.isHighContrast) {
            drawPath(
                downFill,
                brush = Brush.verticalGradient(
                    colors = listOf(colors.accentFg.copy(alpha = 0.24f), colors.accentFg.copy(alpha = 0f)),
                    startY = topY,
                    endY = baseY,
                ),
            )
            drawPath(
                upFill,
                brush = Brush.verticalGradient(
                    colors = listOf(colors.okFg.copy(alpha = 0.14f), colors.okFg.copy(alpha = 0f)),
                    startY = topY,
                    endY = baseY,
                ),
            )
        }
        drawPath(downPath, color = colors.accentFg, style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round))
        drawPath(upPath, color = colors.okFg, style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round))

        val lastDx = pad + innerW
        val lastDy = baseY - (getDown(n - 1) / peak).coerceIn(0f, 1f) * chartH
        val lastUy = baseY - (getUp(n - 1) / peak).coerceIn(0f, 1f) * chartH
        drawCircle(colors.accentFg, radius = 3.5.dp.toPx(), center = Offset(lastDx, lastDy))
        drawCircle(colors.okFg, radius = 3.dp.toPx(), center = Offset(lastDx, lastUy))

        val sf = scrubFrac
        val downVal = if (sf != null) getDown((sf * (n - 1)).roundToInt().coerceIn(0, n - 1)) else downMbps
        val upVal = if (sf != null) getUp((sf * (n - 1)).roundToInt().coerceIn(0, n - 1)) else upMbps
        if (sf != null) {
            val idx = (sf * (n - 1)).roundToInt().coerceIn(0, n - 1)
            val sx = pad + (idx.toFloat() / max(1, n - 1)) * innerW
            drawLine(colors.borderStrong, Offset(sx, topY), Offset(sx, baseY), 1.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_3_3)
        }

        val dLbl = measurer.measure(
            text = String.format(Locale.US, "↓ %.1f %s", downVal, unitLbl),
            style = TextStyle(color = colors.accentFg, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(dLbl, topLeft = Offset(pad, 6.dp.toPx()))
        val uLbl = measurer.measure(
            text = String.format(Locale.US, "↑ %.1f %s", upVal, unitLbl),
            style = TextStyle(color = colors.okFg, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
        )
        drawText(uLbl, topLeft = Offset(pad + dLbl.size.width + 10.dp.toPx(), 6.dp.toPx()))

        val peakLbl = measurer.measure(
            text = String.format(Locale.US, "%s %.0f %s", peakPrefix, maxDown, unitLbl),
            style = TextStyle(color = colors.fgMuted, fontSize = 9.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace),
        )
        if (pad + dLbl.size.width + uLbl.size.width + peakLbl.size.width + 20.dp.toPx() < w) {
            drawText(peakLbl, topLeft = Offset(w - pad - peakLbl.size.width, 6.dp.toPx()))
        }
    }
}

/**
 * #7 `autotune-radar`: 3-wave crosshair radar with `L1/L2/L3` ring labels, continuous idle sweep,
 * gradient sweep wedge, angular hit-glow decay, accurate `YT/TG/DC/WA/AI` blips,
 * localized wave cards, and `isOverlayCanvas` support so AutoTuneCenterSheet animates live!
 */
@Composable
fun AutoTuneRadarCanvas(
    services: List<AutoTuneServiceBadge>,
    isRunning: Boolean,
    waveLabel: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    activeWave: Int = if (isRunning) 1 else 0,
    isOverlayCanvas: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale(LocalConfiguration.current)
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(
        reducedMotion = reducedMotion,
        slowMotion = slowMotion,
        active = true,
        isOverlayCanvas = isOverlayCanvas,
    )
    val waveNames = remember(isRussian) {
        if (isRussian) arrayOf("Волна 1", "Волна 2", "Волна 3") else arrayOf("Wave 1", "Wave 2", "Wave 3")
    }
    val waveDescs = remember(isRussian) {
        if (isRussian) arrayOf("DNS / TLS", "Обход DPI", "Релей / QUIC") else arrayOf("DNS / TLS", "DPI Bypass", "Relay / QUIC")
    }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 4f || size.height < 4f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val pad = 12.dp.toPx()
        val r = min(h * 0.43f, w * 0.25f)
        val cx = pad + r + 8.dp.toPx()
        val cy = h * 0.52f

        for (i in 1..3) {
            val rr = r * (i / 3f)
            drawCircle(
                color = colors.borderStrong.copy(alpha = 0.28f),
                radius = rr,
                center = Offset(cx, cy),
                style = Stroke(width = 1.dp.toPx(), pathEffect = if (i < 3) BootfiDiagramDraw.DASH_3_3 else null),
            )
            val lLbl = measurer.measure(
                text = "L$i",
                style = TextStyle(color = colors.fgMuted.copy(alpha = 0.72f), fontSize = 6.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            )
            drawText(lLbl, topLeft = Offset(cx - lLbl.size.width * 0.5f, cy - rr + 2.dp.toPx()))
        }
        drawLine(colors.borderStrong.copy(alpha = 0.22f), Offset(cx - r, cy), Offset(cx + r, cy), 1.dp.toPx())
        drawLine(colors.borderStrong.copy(alpha = 0.22f), Offset(cx, cy - r), Offset(cx, cy + r), 1.dp.toPx())

        if (waveLabel.isNotBlank()) {
            val modeLbl = measurer.measure(
                text = waveLabel.uppercase(Locale.ROOT),
                style = TextStyle(color = colors.accentFg, fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                maxLines = 1,
            )
            drawText(modeLbl, topLeft = Offset(pad, 6.dp.toPx()))
        }

        val sweepRad = (t * if (isRunning) 2.5f else 0.65f) % (2f * PI.toFloat())
        val sweepDeg = sweepRad * (180f / PI.toFloat())
        val sweepCol = if (isRunning) colors.cyanFg else colors.accentFg

        if (!colors.isHighContrast) {
            rotate(degrees = sweepDeg, pivot = Offset(cx, cy)) {
                drawArc(
                    brush = Brush.radialGradient(
                        colors = listOf(sweepCol.copy(alpha = 0.04f), sweepCol.copy(alpha = if (isRunning) 0.36f else 0.16f)),
                        center = Offset(cx, cy),
                        radius = r,
                    ),
                    startAngle = -42f,
                    sweepAngle = 42f,
                    useCenter = true,
                    topLeft = Offset(cx - r, cy - r),
                    size = Size(r * 2f, r * 2f),
                )
            }
        }
        drawLine(
            color = sweepCol,
            start = Offset(cx, cy),
            end = Offset(cx + cos(sweepRad) * r, cy + sin(sweepRad) * r),
            strokeWidth = 2.dp.toPx(),
            cap = StrokeCap.Round,
        )

        val items = services.take(6)
        items.forEachIndexed { idx, s ->
            val ang = (idx.toFloat() / max(1, items.size)) * (2f * PI.toFloat()) - PI.toFloat() * 0.5f
            val dist = r * (0.48f + (idx % 2) * 0.30f)
            val bx = cx + cos(ang) * dist
            val by = cy + sin(ang) * dist
            val da = abs(atan2(sin(sweepRad - ang), cos(sweepRad - ang)))
            val hitBoost = if (da < 0.35f) 1f else max(0.35f, 1f - (da / 2.2f))
            val col = when {
                s.isProbing -> colors.cyanFg
                s.runtimeDegraded -> colors.warnFg
                s.confirmed || s.status == "working" || s.status == "ok" -> colors.okFg
                s.status.contains("block") || s.status.startsWith("dpi_") -> colors.errFg
                else -> colors.fgMuted
            }
            if (isRunning && hitBoost > 0.65f) {
                drawLine(col.copy(alpha = hitBoost * 0.45f), Offset(cx, cy), Offset(bx, by), 1.2.dp.toPx())
            }
            drawCircle(col.copy(alpha = hitBoost), radius = (3.6f + hitBoost * 1.4f).dp.toPx(), center = Offset(bx, by))
            val lbl = measurer.measure(
                text = shortServiceCode(s.category),
                style = TextStyle(color = colors.fg, fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            )
            drawText(lbl, topLeft = Offset(bx - lbl.size.width * 0.5f, by - lbl.size.height - 4.dp.toPx()))
        }

        // Right-hand 3 soft tonal wave pills (matching design_v2 canvases-home.js)
        val rightX = cx + r + 18.dp.toPx()
        val cardW = w - rightX - pad
        if (cardW >= 64.dp.toPx()) {
            val cardH = min(38.dp.toPx(), (h - pad * 2f - 16.dp.toPx()) / 3f)
            val gap = 8.dp.toPx()
            val startY = (h - (cardH * 3f + gap * 2f)) * 0.5f
            for (i in 0 until 3) {
                val wy = startY + i * (cardH + gap)
                val waveNum = i + 1
                val isActiveW = isRunning && activeWave == waveNum
                val isDoneW = waveNum <= activeWave && (!isRunning || waveNum < activeWave)
                val wCol = if (isActiveW) colors.cyanFg else if (isDoneW) colors.okFg else colors.fgMuted
                val cr = CornerRadius(12.dp.toPx(), 12.dp.toPx())
                drawRoundRect(
                    color = wCol.copy(alpha = if (isActiveW) 0.20f else 0.11f),
                    topLeft = Offset(rightX, wy),
                    size = Size(cardW, cardH),
                    cornerRadius = cr,
                )
                drawCircle(
                    color = wCol,
                    radius = 4.dp.toPx(),
                    center = Offset(rightX + 12.dp.toPx(), wy + cardH * 0.5f),
                )
                val tx = rightX + 23.dp.toPx()
                val tw = max(16f, cardW - 30.dp.toPx()).toInt()
                val nRes = measurer.measure(
                    text = waveNames[i],
                    style = TextStyle(color = colors.fg, fontSize = 10.5.sp, fontWeight = FontWeight.Bold),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = tw),
                )
                val dRes = measurer.measure(
                    text = waveDescs[i],
                    style = TextStyle(color = colors.fgMuted, fontSize = 9.sp, fontWeight = FontWeight.Medium),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = tw),
                )
                val totalH = nRes.size.height + dRes.size.height + 1.dp.toPx()
                val ty = wy + (cardH - totalH) * 0.5f
                drawText(nRes, topLeft = Offset(tx, ty))
                drawText(dRes, topLeft = Offset(tx, ty + nRes.size.height + 1.dp.toPx()))
            }
        }
    }
}
