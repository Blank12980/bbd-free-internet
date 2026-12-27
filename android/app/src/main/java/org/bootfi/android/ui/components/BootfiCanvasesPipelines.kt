package org.bootfi.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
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
import kotlin.math.pow
import kotlin.math.sin

/**
 * #19 `worker-flow`: 4-zone architectural handshake flow (`Phone → TSPU/ISP → CF Edge/Proxy/VPN → Target`),
 * encrypted tunnel sleeve, optional `backup_urls` failover branch, `isError` bounce-back,
 * and protocol-adaptive 5-stage pill bar.
 */
@Composable
fun WorkerFlowCanvas(
    kindLabel: String,
    activeStage: Int,
    isError: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    backupCount: Int = 0,
    isProxy: Boolean = false,
    isVpn: Boolean = false,
    isTelegram: Boolean = false,
    isTelemetry: Boolean = false,
    rttMs: Int? = null,
    stageLabels: List<String>? = null,
    subLabel: String? = null,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val isTesting = activeStage in 1..4 && !isError
    val isOk = activeStage >= 5 && !isError
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = !isError, isOverlayCanvas = true)

    val stages = stageLabels?.takeIf { it.isNotEmpty() } ?: when {
        isProxy -> listOf("DNS", "TCP", "AUTH", "UDP", "OK")
        isVpn -> listOf("DNS", "HSK", "KEY", "TUN", "OK")
        isTelemetry -> listOf("DNS", "TLS", "PII✕", "POST", "R2")
        else -> listOf("DNS", "TLS 1.3", "WS 101", "Auth", "TCP")
    }
    val dstTitle = when {
        isTelegram -> "TG DC"
        isTelemetry -> "R2"
        else -> if (ru) "Цель" else "Target"
    }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val narrow = w < 350.dp.toPx()
        val nodeY = if (backupCount > 0) h * 0.34f else h * 0.42f
        val phoneW = if (narrow) 56.dp.toPx() else 64.dp.toPx()
        val phoneX = 10.dp.toPx()
        val dstW = if (narrow) 48.dp.toPx() else 58.dp.toPx()
        val dstX = w - dstW - 10.dp.toPx()
        val midW = if (narrow) 80.dp.toPx() else 96.dp.toPx()
        val minMidX = phoneX + phoneW + 18.dp.toPx()
        val maxMidX = max(minMidX, dstX - midW - 14.dp.toPx())
        val midX = (w * 0.56f - midW * 0.5f).coerceIn(minMidX, maxMidX)

        val ispX = phoneX + phoneW + 8.dp.toPx()
        val ispW = midX - ispX - 8.dp.toPx()
        if (ispW >= 38.dp.toPx()) {
            with(BootfiDiagramDraw) {
                drawZoneBox(ispX, nodeY - 36.dp.toPx(), ispW, 72.dp.toPx(), if (ru) "ТСПУ / ISP" else "TSPU / ISP", colors.warnFg, colors, measurer, filled = true)
            }
        }

        val railCol = when {
            isError -> colors.errFg
            isOk -> colors.okFg
            isTesting -> colors.cyanFg
            else -> colors.accentFg
        }

        // Encrypted tunnel sleeve
        val sleeveStart = phoneX + phoneW
        val sleeveEnd = midX
        drawRoundRect(
            color = railCol.copy(alpha = if (colors.isDark) 0.14f else 0.11f),
            topLeft = Offset(sleeveStart - 2.dp.toPx(), nodeY - 12.dp.toPx()),
            size = Size(max(4f, sleeveEnd - sleeveStart + 4.dp.toPx()), 24.dp.toPx()),
            cornerRadius = CornerRadius(12.dp.toPx(), 12.dp.toPx()),
        )
        drawRoundRect(
            color = railCol.copy(alpha = 0.5f),
            topLeft = Offset(sleeveStart - 2.dp.toPx(), nodeY - 12.dp.toPx()),
            size = Size(max(4f, sleeveEnd - sleeveStart + 4.dp.toPx()), 24.dp.toPx()),
            cornerRadius = CornerRadius(12.dp.toPx(), 12.dp.toPx()),
            style = Stroke(1.2.dp.toPx()),
        )
        drawLine(if (isError) colors.fgMuted.copy(alpha = 0.35f) else railCol.copy(alpha = 0.35f), Offset(midX + midW, nodeY), Offset(dstX, nodeY), 4.dp.toPx(), StrokeCap.Round)

        val cLeft = CubicCurve(sleeveStart, nodeY, sleeveStart + 10.dp.toPx(), nodeY, sleeveEnd - 10.dp.toPx(), nodeY, sleeveEnd, nodeY)
        val cRight = CubicCurve(midX + midW, nodeY, midX + midW + 8.dp.toPx(), nodeY, dstX - 8.dp.toPx(), nodeY, dstX, nodeY)
        val cFull = CubicCurve(sleeveStart, nodeY, midX, nodeY, midX + midW, nodeY, dstX, nodeY)
        with(BootfiDiagramDraw) {
            drawFlowChevrons(cLeft, t, 2, railCol, speed = if (isTesting) 0.7f else 0.32f, sizePx = 3.dp.toPx())
            if (!isError) drawFlowChevrons(cRight, t, 2, railCol, speed = 0.35f, sizePx = 2.8.dp.toPx())
        }

        // Failover backup_urls branch
        if (backupCount > 0) {
            val fy = nodeY + 50.dp.toPx()
            val fIn = CubicCurve(sleeveStart, nodeY + 12.dp.toPx(), sleeveStart + 20.dp.toPx(), fy, midX - 16.dp.toPx(), fy, midX, fy)
            val fOut = CubicCurve(midX + midW, fy, midX + midW + 14.dp.toPx(), fy, dstX - 12.dp.toPx(), nodeY + 12.dp.toPx(), dstX, nodeY + 12.dp.toPx())
            val pth = Path()
            for (cv in listOf(fIn, fOut)) {
                pth.reset()
                pth.moveTo(cv.x0, cv.y0)
                pth.cubicTo(cv.cx1, cv.cy1, cv.cx2, cv.cy2, cv.x1, cv.y1)
                drawPath(pth, colors.cyanFg.copy(alpha = 0.55f), style = Stroke(1.4.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4))
            }
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(midX + 6.dp.toPx(), fy - 11.dp.toPx(), max(40.dp.toPx(), midW - 12.dp.toPx()), 22.dp.toPx(), (if (ru) "Резерв ×" else "Backup ×") + backupCount, null, null, colors.cyanFg, colors, measurer, dashed = true, alignCenter = true)
            }
        }

        // Outbound & return packets (with bounce-back on error)
        val pktCount = if (isTesting) 3 else 2
        for (k in 0 until pktCount) {
            val u = (t * (if (isTesting) 0.78f else 0.34f) + k.toFloat() / pktCount) % 1f
            if (isError && u > 0.56f) {
                val bx = lerp(sleeveStart, dstX, (0.56f - (u - 0.56f) * 1.1f).coerceIn(0f, 1f))
                drawCircle(colors.errFg, 3.6.dp.toPx(), Offset(bx, nodeY - 7.dp.toPx()))
            } else {
                val pt = BootfiDiagramDraw.cubicPoint(u, cFull)
                drawCircle(railCol, if (isTesting) 3.6.dp.toPx() else 2.6.dp.toPx(), Offset(pt.x, pt.y - 3.dp.toPx()))
                if (!isError) {
                    val rt = BootfiDiagramDraw.cubicPoint(1f - u, cFull)
                    drawCircle(colors.fg.copy(alpha = 0.58f), 1.9.dp.toPx(), Offset(rt.x, rt.y + 4.dp.toPx()))
                }
            }
        }

        if (isTesting && !reducedMotion) {
            val sr = (t * 1.5f) % 1f
            val padPulse = sr * 14.dp.toPx()
            drawRoundRect(colors.cyanFg.copy(alpha = 1f - sr), Offset(midX - padPulse * 0.5f, nodeY - 22.dp.toPx() - padPulse * 0.35f), Size(midW + padPulse, 44.dp.toPx() + padPulse * 0.7f), CornerRadius(15.dp.toPx(), 15.dp.toPx()), style = Stroke(2.dp.toPx()))
        }

        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(phoneX, nodeY - 20.dp.toPx(), phoneW, 40.dp.toPx(), if (ru) "Телефон" else "Phone", "Keystore", null, colors.accentFg, colors, measurer, selected = true, alignCenter = true)
            drawDiagramNodeCard(midX, nodeY - 22.dp.toPx(), midW, 44.dp.toPx(), kindLabel, subLabel ?: if (isVpn) "E2E" else "Auth", null, if (isError) colors.errFg else if (isOk) colors.okFg else colors.cyanFg, colors, measurer, selected = true, alignCenter = true)
            val dstSub = when {
                isOk && rttMs != null -> "$rttMs ms"
                isError -> "401/403"
                else -> "HTTPS"
            }
            drawDiagramNodeCard(dstX, nodeY - 20.dp.toPx(), dstW, 40.dp.toPx(), dstTitle, dstSub, null, if (isOk) colors.okFg else if (isError) colors.errFg else colors.violetFg, colors, measurer, selected = isOk, alignCenter = true)
        }

        val slCaption = measurer.measure(if (isVpn) "ENCRYPTED TUNNEL" else "TLS 1.3 + DESYNC", TextStyle(color = railCol, fontSize = 6.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        if (slCaption.size.width <= sleeveEnd - sleeveStart + 18.dp.toPx()) {
            drawText(slCaption, topLeft = Offset((sleeveStart + sleeveEnd - slCaption.size.width) * 0.5f, nodeY + 15.dp.toPx()))
        }

        // Bottom 5-stage pill bar
        val barY = h - 32.dp.toPx()
        val gap = 5.dp.toPx()
        val pw = (w - 20.dp.toPx() - gap * (stages.size - 1)) / stages.size
        stages.forEachIndexed { idx, st ->
            val bx = 10.dp.toPx() + idx * (pw + gap)
            val done = isOk || (isTesting && idx < activeStage)
            val act = isTesting && idx == activeStage
            val fail = isError && idx == activeStage.coerceIn(0, stages.lastIndex)
            val scol = if (fail) colors.errFg else if (done) colors.okFg else if (act) colors.cyanFg else colors.fgMuted
            drawRoundRect(scol.copy(alpha = if (done || act || fail) 0.20f else 0.08f), Offset(bx, barY), Size(pw, 23.dp.toPx()), CornerRadius(8.dp.toPx(), 8.dp.toPx()))
            drawRoundRect(scol.copy(alpha = if (done || act || fail) 0.85f else 0.22f), Offset(bx, barY), Size(pw, 23.dp.toPx()), CornerRadius(8.dp.toPx(), 8.dp.toPx()), style = Stroke(if (act) 1.8.dp.toPx() else 1.dp.toPx()))
            val txt = (if (fail) "✕ " else if (done) "✓ " else "") + st
            val sr = measurer.measure(txt, TextStyle(color = scol, fontSize = 7.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(10f, pw - 4.dp.toPx()).toInt()))
            drawText(sr, topLeft = Offset(bx + (pw - sr.size.width) * 0.5f, barY + (23.dp.toPx() - sr.size.height) * 0.5f))
        }
    }
}

/**
 * #20 `import-scanner`: Dual mode — QR viewfinder with L-brackets + laser trail + status panel,
 * or Smart Batch fan-out cards (with shimmering idle preview lanes when empty).
 */
@Composable
fun ImportScannerCanvas(
    itemCount: Int,
    scanning: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    qrMode: Boolean = false,
    qrDetectedLabel: String? = null,
    decodedBase64: Boolean = false,
    itemLabels: List<Pair<String, Boolean>> = emptyList(),
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = scanning || qrMode || itemCount > 0, isOverlayCanvas = true)

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.floatValue
        val w = size.width
        val h = size.height

        if (qrMode) {
            val box = min(h - 28.dp.toPx(), if (w < 360.dp.toPx()) 108.dp.toPx() else 120.dp.toPx())
            val cx = min(w * 0.28f, 88.dp.toPx())
            val cy = h * 0.5f
            val x0 = cx - box * 0.5f
            val y0 = cy - box * 0.5f
            val locked = !scanning && !qrDetectedLabel.isNullOrBlank()
            val col = if (locked) colors.okFg else colors.cyanFg

            val cells = 9
            val pad = 12.dp.toPx()
            val cs = (box - pad * 2f) / cells
            for (r in 0 until cells) {
                for (c in 0 until cells) {
                    val isCorner = (r < 3 && c < 3) || (r < 3 && c >= cells - 3) || (r >= cells - 3 && c < 3)
                    if (isCorner || ((r * 17 + c * 31 + 7) % 5 < 2)) {
                        drawRoundRect(
                            color = (if (locked) colors.okFg else colors.fg).copy(alpha = if (isCorner) 0.82f else 0.45f),
                            topLeft = Offset(x0 + pad + c * cs + 1f, y0 + pad + r * cs + 1f),
                            size = Size(max(1f, cs - 2f), max(1f, cs - 2f)),
                            cornerRadius = CornerRadius(1.5.dp.toPx(), 1.5.dp.toPx()),
                        )
                    }
                }
            }

            // Corner L-brackets
            val bl = 17.dp.toPx()
            val corners = listOf(
                floatArrayOf(x0, y0, 1f, 1f),
                floatArrayOf(x0 + box, y0, -1f, 1f),
                floatArrayOf(x0, y0 + box, 1f, -1f),
                floatArrayOf(x0 + box, y0 + box, -1f, -1f),
            )
            for (pt in corners) {
                drawLine(col, Offset(pt[0], pt[1]), Offset(pt[0], pt[1] + pt[3] * bl), 3.dp.toPx(), StrokeCap.Round)
                drawLine(col, Offset(pt[0], pt[1]), Offset(pt[0] + pt[2] * bl, pt[1]), 3.dp.toPx(), StrokeCap.Round)
            }

            // Laser beam + gradient trail
            if (!locked || scanning) {
                val ly = y0 + 8.dp.toPx() + (sin(t * 3.4f) * 0.5f + 0.5f) * (box - 16.dp.toPx())
                drawRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(Color.Transparent, colors.cyanFg.copy(alpha = 0.28f)),
                        startY = ly - 18.dp.toPx(),
                        endY = ly,
                    ),
                    topLeft = Offset(x0 + 6.dp.toPx(), ly - 18.dp.toPx()),
                    size = Size(box - 12.dp.toPx(), 18.dp.toPx()),
                )
                drawLine(colors.cyanFg, Offset(x0 + 6.dp.toPx(), ly), Offset(x0 + box - 6.dp.toPx(), ly), 2.4.dp.toPx())
            }

            // Right-hand status panel
            val tx = cx + box * 0.5f + 18.dp.toPx()
            val maxTw = w - tx - 10.dp.toPx()
            if (maxTw > 80.dp.toPx()) {
                val statusStr = when {
                    scanning -> if (ru) "СКАНИРОВАНИЕ…" else "SCANNING…"
                    locked -> if (ru) "QR РАСПОЗНАН ✓" else "QR DETECTED ✓"
                    else -> if (ru) "ГОТОВ К СКАНУ" else "READY TO SCAN"
                }
                drawText(measurer.measure(statusStr, TextStyle(color = col, fontSize = 9.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, constraints = Constraints(maxWidth = maxTw.toInt())), topLeft = Offset(tx, cy - 22.dp.toPx()))
                val mainTxt = qrDetectedLabel ?: if (ru) "Выберите демо QR ниже" else "Select or scan a QR code"
                drawText(measurer.measure(mainTxt, TextStyle(color = colors.fg, fontSize = 11.sp, fontWeight = FontWeight.SemiBold), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = maxTw.toInt())), topLeft = Offset(tx, cy - 4.dp.toPx()))
                drawText(measurer.measure("WG/AWG · VLESS · Hy2 · WSS", TextStyle(color = colors.fgMuted, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace), maxLines = 1, constraints = Constraints(maxWidth = maxTw.toInt())), topLeft = Offset(tx, cy + 16.dp.toPx()))
            }
            return@Canvas
        }

        // Batch / Text fan-out mode
        val srcX = 16.dp.toPx()
        val srcW = min(84.dp.toPx(), w * 0.28f)
        val srcH = 50.dp.toPx()
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(srcX, h * 0.5f - srcH * 0.5f, srcW, srcH, if (decodedBase64) "BASE64 ✓" else "SMART", "$itemCount " + (if (ru) "найдено" else "found"), null, colors.accentFg, colors, measurer, selected = true, alignCenter = true)
        }

        val shownCount = max(itemLabels.size, itemCount).coerceAtMost(4)
        val rx = w - min(116.dp.toPx(), w * 0.36f) - 12.dp.toPx()
        val rw = w - rx - 12.dp.toPx()
        val qPath = Path()
        if (shownCount == 0) {
            for (i in 0 until 3) {
                val iy = h * (0.28f + i * 0.22f)
                val c = CubicCurve(srcX + srcW, h * 0.5f, w * 0.5f, iy, w * 0.6f, iy, w - 24.dp.toPx(), iy)
                qPath.reset()
                qPath.moveTo(c.x0, c.y0)
                qPath.cubicTo(c.cx1, c.cy1, c.cx2, c.cy2, c.x1, c.y1)
                drawPath(qPath, colors.fgMuted.copy(alpha = 0.24f), style = Stroke(1.4.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4))
                with(BootfiDiagramDraw) { drawFlowDot(c, t * 0.35f + i * 0.33f, colors.accentFg.copy(alpha = 0.55f), 2.5.dp.toPx()) }
            }
            val hint = if (ru) "Вставьте ссылки, .conf, Base64 или ip:port:user:pass" else "Paste links, .conf, Base64 or ip:port:user:pass"
            val hr = measurer.measure(hint, TextStyle(color = colors.fgMuted, fontSize = 8.5.sp, fontWeight = FontWeight.SemiBold), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, w - srcX - srcW - 24.dp.toPx()).toInt()))
            drawText(hr, topLeft = Offset(srcX + srcW + 10.dp.toPx(), h - 20.dp.toPx()))
        } else {
            for (j in 0 until shownCount) {
                val ny = if (shownCount == 1) h * 0.5f else 24.dp.toPx() + (j.toFloat() / (shownCount - 1)) * (h - 48.dp.toPx())
                val lblPair = itemLabels.getOrNull(j)
                val isPriv = lblPair?.second == true
                val ncol = if (isPriv) colors.errFg else colors.okFg
                val c = CubicCurve(srcX + srcW, h * 0.5f, w * 0.48f, h * 0.5f, w * 0.55f, ny, rx, ny)
                with(BootfiDiagramDraw) {
                    drawSankeyRibbon(c, 3.dp.toPx(), 3.dp.toPx(), ncol, alpha = 0.42f)
                    if (scanning || shownCount > 0) drawFlowDot(c, t * (if (scanning) 1.0f else 0.45f) + j * 0.25f, ncol, 2.4.dp.toPx())
                    drawDiagramNodeCard(rx, ny - 12.dp.toPx(), rw, 24.dp.toPx(), lblPair?.first ?: "Node #${j + 1}", null, if (isPriv) "SSRF" else "OK", ncol, colors, measurer, leftBar = true)
                }
            }
        }
    }
}

/**
 * #21 `warp-scan`: Left 3-ring mini-radar with endpoint blips + right non-overlapping Anycast latency bars.
 */
@Composable
fun WarpScanCanvas(
    endpoints: List<Pair<String, Int>>,
    scanning: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = scanning, isOverlayCanvas = true)

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val rows = endpoints.take(6).ifEmpty { listOf("162.159.192.1:2408" to 0, "162.159.193.5:2408" to 0) }
        val bestRtt = rows.map { it.second }.filter { it > 0 }.minOrNull()
        val done = !scanning && bestRtt != null

        val rx = min(64.dp.toPx(), w * 0.20f)
        val ry = h * 0.5f - 6.dp.toPx()
        val rad = min(42.dp.toPx(), h * 0.34f)
        for (ring in 1..3) {
            drawCircle(colors.accentFg.copy(alpha = 0.26f), rad * (ring / 3f), Offset(rx, ry), style = Stroke(1.2.dp.toPx()))
        }
        val sweepA = if (scanning) t * 4.2f else 0.7f
        drawLine(if (done) colors.okFg else colors.cyanFg, Offset(rx, ry), Offset(rx + cos(sweepA) * rad, ry + sin(sweepA) * rad), 2.dp.toPx(), StrokeCap.Round)
        rows.forEachIndexed { idx, (_, rtt) ->
            val ba = idx * ((PI.toFloat() * 2f) / max(1, rows.size)) + 0.3f
            val br = rad * (0.35f + ((rtt.coerceIn(10, 90) / 90f) * 0.55f))
            val isWin = done && rtt == bestRtt
            drawCircle(if (isWin) colors.okFg else if (scanning) colors.cyanFg else colors.accentFg, if (isWin) 4.5.dp.toPx() else 2.8.dp.toPx(), Offset(rx + cos(ba) * br, ry + sin(ba) * br))
        }
        val statTxt = if (done) "LOCK ★" else if (scanning) "SCAN…" else "ANYCAST"
        val sr = measurer.measure(statTxt, TextStyle(color = if (done) colors.okFg else colors.fgMuted, fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(sr, topLeft = Offset(rx - sr.size.width * 0.5f, ry + rad + 6.dp.toPx()))

        // Right latency race bars (non-overlapping overlaid bars)
        val lx = rx + rad + 18.dp.toPx()
        val lw = w - lx - 12.dp.toPx()
        if (lw > 80.dp.toPx()) {
            val rowH = max(18.dp.toPx(), (h - 20.dp.toPx()) / rows.size)
            val startY = (h - rowH * rows.size) * 0.5f
            rows.forEachIndexed { idx, (ep, rtt) ->
                val y = startY + idx * rowH
                val barH = max(14.dp.toPx(), rowH - 6.dp.toPx())
                val isWin = done && rtt == bestRtt
                val col = if (isWin) colors.okFg else if (scanning) colors.cyanFg else colors.accentFg
                val frac = when {
                    scanning -> (0.28f + 0.52f * abs(sin(t * 3.5f + idx * 0.9f))).coerceIn(0.10f, 0.95f)
                    rtt > 0 -> (1f - ((rtt - 20f) / 140f)).coerceIn(0.22f, 1f)
                    else -> 0.16f
                }
                val cr = CornerRadius(6.dp.toPx(), 6.dp.toPx())
                drawRoundRect(colors.fgMuted.copy(alpha = 0.10f), Offset(lx, y + 3.dp.toPx()), Size(lw, barH), cr)
                drawRoundRect(col.copy(alpha = if (isWin) 0.24f else 0.18f), Offset(lx, y + 3.dp.toPx()), Size(max(10.dp.toPx(), lw * frac), barH), cr)
                if (isWin) drawRoundRect(colors.okFg, Offset(lx, y + 3.dp.toPx()), Size(lw, barH), cr, style = Stroke(1.5.dp.toPx()))

                val rttStr = if (rtt > 0) "$rtt ms" else if (scanning) "…" else "—"
                val rt = measurer.measure(rttStr, TextStyle(color = if (isWin) colors.okFg else col, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
                val maxAddrW = max(20f, lw - rt.size.width - 20.dp.toPx()).toInt()
                val lbl = measurer.measure((if (isWin) "★ " else "") + ep, TextStyle(color = if (isWin) colors.fg else colors.fgMuted, fontSize = 8.sp, fontWeight = if (isWin) FontWeight.Bold else FontWeight.SemiBold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = maxAddrW))
                drawText(lbl, topLeft = Offset(lx + 7.dp.toPx(), y + 3.dp.toPx() + (barH - lbl.size.height) * 0.5f))
                drawText(rt, topLeft = Offset(lx + lw - rt.size.width - 7.dp.toPx(), y + 3.dp.toPx() + (barH - rt.size.height) * 0.5f))
            }
        }
    }
}

/**
 * #24 `dpi-stealth`: 12-bin Shannon entropy histogram + numeric Popcount + vertical divider +
 * exact power-law ROC curve `u^(1/AUC-1)` with NaN guards + bottom verdict ribbon.
 */
@Composable
fun DpiStealthCanvas(
    entropy: Double,
    auc: Double,
    histogram: List<Float>,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    passChancePct: Int? = null,
    popcount: Double? = null,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val hasRealHist = histogram.isNotEmpty()
    val rocPath = remember { Path() }
    val rocFill = remember { Path() }

    val safeEntropy = if (entropy.isFinite()) entropy.coerceIn(0.0, 8.0) else 0.0
    val safeAuc = if (auc.isFinite()) auc.coerceIn(0.50, 0.99) else 0.50
    val safePopcount = popcount?.takeIf { it.isFinite() }?.coerceIn(0.0, 8.0) ?: (safeEntropy * 0.5)
    val col = when {
        safeAuc <= 0.62 -> colors.okFg
        safeAuc <= 0.78 -> colors.warnFg
        else -> colors.errFg
    }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        val w = size.width
        val h = size.height
        val mid = w * 0.5f
        val topY = 26.dp.toPx()
        val chartH = max(24.dp.toPx(), h - 64.dp.toPx())

        // Left: 12-bin Shannon entropy histogram
        val eHdr = measurer.measure(if (ru) "ЭНТРОПИЯ" else "ENTROPY", TextStyle(color = colors.fgMuted, fontSize = 7.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        val eVal = measurer.measure(String.format(Locale.US, "H=%.2f", safeEntropy), TextStyle(color = col, fontSize = 7.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(eHdr, topLeft = Offset(12.dp.toPx(), 10.dp.toPx()))
        drawText(eVal, topLeft = Offset(mid - 12.dp.toPx() - eVal.size.width, 10.dp.toPx()))

        val hx0 = 12.dp.toPx()
        val hw = max(24.dp.toPx(), mid - 24.dp.toPx())
        val bars = if (hasRealHist) histogram.take(12) else List(12) { 0.12f }
        val gap = 2.dp.toPx()
        val bw = max(2.dp.toPx(), (hw - gap * (bars.size - 1)) / bars.size)
        bars.forEachIndexed { idx, raw ->
            val v = if (raw.isFinite()) raw.coerceIn(0.08f, 1f) else 0.08f
            val bh = v * chartH
            drawRoundRect(
                color = col.copy(alpha = 0.25f + v * 0.45f),
                topLeft = Offset(hx0 + idx * (bw + gap), topY + chartH - bh),
                size = Size(bw, bh),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
            )
        }
        val popTxt = String.format(Locale.US, "Popcount: %.2f / 4.0", safePopcount)
        drawText(measurer.measure(popTxt, TextStyle(color = colors.fgMuted, fontSize = 7.4.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)), topLeft = Offset(12.dp.toPx(), h - 35.dp.toPx()))

        // Vertical divider
        drawLine(colors.border.copy(alpha = 0.75f), Offset(mid, 12.dp.toPx()), Offset(mid, h - 26.dp.toPx()), 1.dp.toPx())

        // Right: ML Surrogate ROC-AUC curve
        val rx = mid + 12.dp.toPx()
        val rw = max(24.dp.toPx(), w - mid - 24.dp.toPx())
        val rHdr = measurer.measure("ML ROC-AUC", TextStyle(color = colors.fgMuted, fontSize = 7.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        val rVal = measurer.measure(String.format(Locale.US, "%.2f", safeAuc), TextStyle(color = col, fontSize = 7.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(rHdr, topLeft = Offset(rx, 10.dp.toPx()))
        drawText(rVal, topLeft = Offset(w - 12.dp.toPx() - rVal.size.width, 10.dp.toPx()))

        drawRect(colors.fgMuted.copy(alpha = 0.28f), Offset(rx, topY), Size(rw, chartH), style = Stroke(1.dp.toPx()))
        drawLine(colors.fgMuted.copy(alpha = 0.35f), Offset(rx, topY + chartH), Offset(rx + rw, topY), 1.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_3_3)

        val kPow = ((1.0 / safeAuc.coerceAtLeast(0.501)) - 1.0).coerceIn(0.05, 1.0)
        rocPath.reset()
        rocFill.reset()
        rocPath.moveTo(rx, topY + chartH)
        rocFill.moveTo(rx, topY + chartH)
        for (s in 0..20) {
            val u = s / 20.0
            val yVal = u.pow(kPow).coerceIn(0.0, 1.0)
            val px = rx + (u * rw).toFloat()
            val py = topY + chartH - (yVal * chartH).toFloat()
            rocPath.lineTo(px, py)
            rocFill.lineTo(px, py)
        }
        rocFill.lineTo(rx + rw, topY + chartH)
        rocFill.close()
        drawPath(rocFill, col.copy(alpha = 0.18f))
        drawPath(rocPath, col, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))

        // Bottom verdict ribbon
        val ribY = h - 22.dp.toPx()
        val verdictBase = when {
            safeAuc <= 0.62 -> if (ru) "СТЕЛС OK" else "STEALTH OK"
            safeAuc <= 0.78 -> if (ru) "УМЕРЕННЫЙ РИСК" else "MODERATE RISK"
            else -> if (ru) "ДЕТЕКТИРУЕМЫЙ" else "DETECTABLE"
        }
        val verdict = buildString {
            append(verdictBase)
            if (passChancePct != null) {
                append(if (ru) " · Шанс обхода ~${passChancePct.coerceIn(0, 100)}%" else " · Pass chance ~${passChancePct.coerceIn(0, 100)}%")
            }
        }
        drawRoundRect(col.copy(alpha = 0.14f), Offset(10.dp.toPx(), ribY), Size(max(20f, w - 20.dp.toPx()), 17.dp.toPx()), CornerRadius(7.dp.toPx(), 7.dp.toPx()))
        val vr = measurer.measure(verdict, TextStyle(color = col, fontSize = 7.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, w - 28.dp.toPx()).toInt()))
        drawText(vr, topLeft = Offset((w - vr.size.width) * 0.5f, ribY + (17.dp.toPx() - vr.size.height) * 0.5f))
    }
}

/**
 * #25 `telemetry-pipe`: DPI_LAB → PII Strip (`SNI/IP ✕` drop indicator) → CF Worker → R2
 * with centered discovery card (`Public Manifest (TBD)` / `Custom CF Worker`) and bottom status ribbon.
 */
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
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = enabled || sending)

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val narrow = w < 350.dp.toPx()
        val rowY = h * 0.62f
        val gap = if (narrow) 9.dp.toPx() else 14.dp.toPx()
        val nw = max(36.dp.toPx(), (w - 20.dp.toPx() - gap * 3f) / 4f)
        val x0 = 10.dp.toPx()
        val x1 = x0 + nw + gap
        val x2 = x1 + nw + gap
        val x3 = x2 + nw + gap
        val cH = 44.dp.toPx()

        // Centered discovery card above CF Worker
        val cfgW = min(184.dp.toPx(), max(90.dp.toPx(), w - 28.dp.toPx()))
        val cfgX = (x2 + nw * 0.5f - cfgW * 0.5f).coerceIn(8.dp.toPx(), max(8.dp.toPx(), w - cfgW - 8.dp.toPx()))
        val cfgY = 12.dp.toPx()
        val cfgCol = if (!enabled) colors.fgMuted else if (isManifestMode) colors.cyanFg else colors.violetFg
        val cfgTitle = if (isManifestMode) {
            if (ru) "Публичный файл (TBD)" else "Public Manifest (TBD)"
        } else {
            if (ru) "Свой CF Worker URL" else "Custom CF Worker URL"
        }
        val cfgSub = if (isManifestMode) {
            (if (ru) "Манифест: " else "Manifest: ") + manifestStatusLabel
        } else {
            if (ru) "Введён пользователем" else "User configured"
        }
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(cfgX, cfgY, cfgW, 34.dp.toPx(), cfgTitle, cfgSub, null, cfgCol, colors, measurer, dashed = isManifestMode, dimmed = !enabled, alignCenter = true)
        }

        val midWkrX = x2 + nw * 0.5f
        drawLine(cfgCol.copy(alpha = if (enabled) 0.68f else 0.25f), Offset(midWkrX, cfgY + 34.dp.toPx()), Offset(midWkrX, rowY - cH * 0.5f), 1.4.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_3_3)
        if (enabled && !reducedMotion) {
            val du = (t * 0.55f) % 1f
            drawCircle(cfgCol, 2.5.dp.toPx(), Offset(midWkrX, lerp(cfgY + 36.dp.toPx(), rowY - cH * 0.5f - 2.dp.toPx(), du)))
        }

        // Main horizontal connectors
        val lineCol = when {
            !enabled -> colors.fgMuted
            sending -> colors.okFg
            else -> colors.accentFg
        }
        val segs = listOf((x0 + nw) to x1, (x1 + nw) to x2, (x2 + nw) to x3)
        segs.forEachIndexed { idx, (sx, ex) ->
            drawLine(lineCol.copy(alpha = if (enabled) (if (sending) 0.85f else 0.42f) else 0.16f), Offset(sx, rowY), Offset(ex, rowY), if (sending) 2.8.dp.toPx() else 1.8.dp.toPx(), pathEffect = if (!enabled) BootfiDiagramDraw.DASH_3_3 else null)
            if (enabled) {
                val c = CubicCurve(sx, rowY, (sx + ex) * 0.5f, rowY, (sx + ex) * 0.5f, rowY, ex, rowY)
                with(BootfiDiagramDraw) {
                    drawFlowChevrons(c, t + idx * 0.3f, 1, lineCol, speed = if (sending) 1.2f else 0.4f, sizePx = 2.8.dp.toPx())
                    if (sending || (queuedEvents > 0 && idx == 0)) {
                        drawFlowDot(c, t * (if (sending) 1.5f else 0.5f) + idx * 0.28f, if (idx == 2) colors.okFg else lineCol, if (sending) 3.2.dp.toPx() else 2.2.dp.toPx())
                    }
                }
            }
        }

        // Rejected PII indicator dropping down from PII Strip
        val stripMid = x1 + nw * 0.5f
        drawLine(colors.errFg.copy(alpha = 0.55f), Offset(stripMid, rowY + cH * 0.5f), Offset(stripMid, rowY + cH * 0.5f + 6.dp.toPx()), 1.4.dp.toPx())
        val piiLbl = measurer.measure("SNI/IP ✕", TextStyle(color = colors.errFg, fontSize = 6.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(piiLbl, topLeft = Offset(stripMid - piiLbl.size.width * 0.5f, rowY + cH * 0.5f + 7.dp.toPx()))

        // 4 stage cards
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(x0, rowY - cH * 0.5f, nw, cH, "DPI_LAB", "RAM: $queuedEvents", null, if (enabled) colors.accentFg else colors.fgMuted, colors, measurer, selected = enabled && queuedEvents > 0, dimmed = !enabled, alignCenter = true)
            drawDiagramNodeCard(x1, rowY - cH * 0.5f, nw, cH, "PII Strip", if (ru) "Без доменов" else "No domains", null, if (enabled) colors.warnFg else colors.fgMuted, colors, measurer, dimmed = !enabled, alignCenter = true)
            drawDiagramNodeCard(x2, rowY - cH * 0.5f, nw, cH, "CF Worker", if (sending) "POST…" else "/ingest", null, if (enabled) (if (sending) colors.okFg else colors.cyanFg) else colors.fgMuted, colors, measurer, selected = enabled && sending, dimmed = !enabled, alignCenter = true)
            drawDiagramNodeCard(x3, rowY - cH * 0.5f, nw, cH, "CF R2", "$sentBatches " + (if (ru) "батч." else "batch"), null, if (enabled) colors.okFg else colors.fgMuted, colors, measurer, dimmed = !enabled, alignCenter = true)
        }

        // Bottom status ribbon
        val statusTxt = when {
            !enabled -> if (ru) "ОСТАНОВЛЕНО · opt-in выключен (буфер RAM = 0)" else "STOPPED · opt-in off (RAM buffer = 0)"
            sending -> if (ru) "POST батча в CF Worker → запись JSON в R2…" else "POST batch to CF Worker → writing JSON to R2…"
            ru -> "Активен · ${if (isManifestMode) "URL из публичного файла (TBD)" else "Свой Worker"} · без PII"
            else -> "Active · ${if (isManifestMode) "Public Manifest URL (TBD)" else "Custom Worker"} · no PII"
        }
        val stCol = if (!enabled) colors.fgMuted else if (sending) colors.okFg else colors.cyanFg
        val ribY = h - 22.dp.toPx()
        drawRoundRect(stCol.copy(alpha = 0.14f), Offset(10.dp.toPx(), ribY), Size(max(20f, w - 20.dp.toPx()), 17.dp.toPx()), CornerRadius(7.dp.toPx(), 7.dp.toPx()))
        val sr = measurer.measure(statusTxt, TextStyle(color = stCol, fontSize = 7.4.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, w - 28.dp.toPx()).toInt()))
        drawText(sr, topLeft = Offset((w - sr.size.width) * 0.5f, ribY + (17.dp.toPx() - sr.size.height) * 0.5f))
    }
}
