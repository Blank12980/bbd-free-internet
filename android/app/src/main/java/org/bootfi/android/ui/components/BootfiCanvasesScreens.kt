package org.bootfi.android.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.offset
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin

private fun lerp(a: Float, b: Float, t: Float): Float = a + (b - a) * t

private fun nodeKindShortLabel(kind: NodeKind): String = when (kind) {
    is NodeKind.Direct -> "Direct"
    is NodeKind.LocalCompat -> "LocalDPI"
    is NodeKind.WireGuard -> if (kind.obfuscation != null) "AWG" else "WireGuard"
    is NodeKind.Socks5 -> "SOCKS5"
    is NodeKind.HttpProxy -> "HTTP"
    is NodeKind.HttpsProxy -> "HTTPS"
    is NodeKind.WssRelay -> "WSS"
    is NodeKind.Vless -> "VLESS"
    is NodeKind.Hysteria2 -> "Hy2"
    is NodeKind.Warp -> "WARP"
    is NodeKind.TrustTunnel -> "TrustTun"
    is NodeKind.AnyTls -> "AnyTLS"
    is NodeKind.XhttpRelay -> "XHTTP"
    is NodeKind.XdriveRelay -> "XDRIVE"
    is NodeKind.TurnRelay -> "TURN"
    is NodeKind.WebRtcSfu -> "WebRTC"
    is NodeKind.WasmTransport -> "WASM"
    is NodeKind.ProxyPool -> "Pool"
    is NodeKind.DnsTunnel -> "DNSTun"
}

private data class TopologyHitRect(val id: String, val rect: Rect)

private fun DrawScope.drawPacketPill(
    cx: Float,
    cy: Float,
    bw: Float,
    bh: Float,
    tag: String,
    color: Color,
    bgColor: Color,
    measurer: TextMeasurer,
    dashed: Boolean = false,
) {
    val tl = Offset(cx - bw * 0.5f, cy - bh * 0.5f)
    val cr = CornerRadius(6.dp.toPx(), 6.dp.toPx())
    drawRoundRect(bgColor, tl, Size(bw, bh), cr)
    drawRoundRect(
        color = color,
        topLeft = tl,
        size = Size(bw, bh),
        cornerRadius = cr,
        style = Stroke(
            width = 1.6.dp.toPx(),
            pathEffect = if (dashed) BootfiDiagramDraw.DASH_3_3 else null,
        ),
    )
    val tr = measurer.measure(
        text = tag,
        style = TextStyle(
            color = color,
            fontSize = 7.4.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
        ),
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        constraints = Constraints(maxWidth = max(12f, bw - 4.dp.toPx()).toInt()),
    )
    drawText(tr, topLeft = Offset(cx - tr.size.width * 0.5f, cy - tr.size.height * 0.5f))
}

/**
 * #8 `dpi-packet`: Byte-level ClientHello anatomy ruler, H1/H3 TTL hops,
 * TSPU/Whitelist laser zone, forward/return tracks, and smooth dt*speed accumulation.
 */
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
    censorProfileId: String? = null,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val tState = rememberCanvasClock(
        reducedMotion = reducedMotion,
        slowMotion = slowMotion,
        active = !paused,
        isOverlayCanvas = true,
    )
    val simTime = remember { mutableFloatStateOf(0f) }
    val lastClock = remember { mutableFloatStateOf(Float.NaN) }

    val norm = strategyLabel.trim().lowercase(Locale.ROOT)
    val isWhitelist = censorProfileId.equals("StrictWhitelist", ignoreCase = true)
    val isDirect = norm == "direct"
    val blocked = isBlockedDirect || isDirect || isWhitelist
    val isOob = norm.contains("oob") && !norm.contains("fake")
    val isDisorder = norm.contains("disorder") && !norm.contains("oob")
    val isFake = norm.contains("fake") || norm.contains("ttl")
    val isSplit = norm.contains("raw_split") || norm == "auto" || norm.contains("early_two") || norm == "split"
    val safeSpeed = speedFactor.coerceIn(0.1f, 4f)
    val safeSplit = splitPos.coerceIn(1, 32)
    val safeTtl = fakeTtl.coerceIn(1, 64)

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }

        val curClock = tState.floatValue
        if (!paused && !reducedMotion) {
            if (!lastClock.floatValue.isNaN()) {
                val dt = (curClock - lastClock.floatValue).coerceIn(0f, 0.1f)
                simTime.floatValue += dt * safeSpeed
            }
            lastClock.floatValue = curClock
        } else {
            lastClock.floatValue = Float.NaN
        }
        val t = simTime.floatValue
        val w = size.width
        val h = size.height
        val narrow = w < 340.dp.toPx()

        // Top Byte-Offset Ruler showing ClientHello anatomy
        val rulerY = 14.dp.toPx()
        val lblStyle = TextStyle(color = colors.fgMuted, fontSize = 7.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        val chLbl = measurer.measure("CLIENTHELLO:", lblStyle)
        drawText(chLbl, topLeft = Offset(10.dp.toPx(), rulerY - chLbl.size.height * 0.5f))
        val rx0 = 14.dp.toPx() + chLbl.size.width
        val rw = w - rx0 - 10.dp.toPx()
        if (rw > 70.dp.toPx()) {
            val segs = if (narrow) {
                listOf(
                    Triple("Hdr", 0.22f, colors.accentFg),
                    Triple("Rnd", 0.22f, colors.cyanFg),
                    Triple("SNI", 0.34f, if (blocked) colors.errFg else colors.okFg),
                    Triple("Ext", 0.22f, colors.violetFg),
                )
            } else {
                listOf(
                    Triple("TLS Hdr 0B", 0.24f, colors.accentFg),
                    Triple("Rand 5B", 0.24f, colors.cyanFg),
                    Triple("SNI: yt", 0.34f, if (blocked) colors.errFg else colors.okFg),
                    Triple("Ext", 0.18f, colors.violetFg),
                )
            }
            var sxR = rx0
            val segH = 14.dp.toPx()
            val gapPx = 2.dp.toPx()
            for ((lbl, frac, col) in segs) {
                val sw = max(6f, rw * frac - gapPx)
                drawRoundRect(col.copy(alpha = 0.18f), Offset(sxR, rulerY - segH * 0.5f), Size(sw, segH), CornerRadius(4.dp.toPx(), 4.dp.toPx()))
                drawRoundRect(col.copy(alpha = 0.55f), Offset(sxR, rulerY - segH * 0.5f), Size(sw, segH), CornerRadius(4.dp.toPx(), 4.dp.toPx()), style = Stroke(1.dp.toPx()))
                val sr = measurer.measure(
                    text = lbl,
                    style = TextStyle(color = col, fontSize = 6.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = max(4f, sw - 4.dp.toPx()).toInt()),
                )
                if (sr.size.width <= sw - 2.dp.toPx()) {
                    drawText(sr, topLeft = Offset(sxR + (sw - sr.size.width) * 0.5f, rulerY - sr.size.height * 0.5f))
                }
                sxR += sw + gapPx
            }
        }

        val endW = if (narrow) 44.dp.toPx() else 50.dp.toPx()
        val endH = 36.dp.toPx()
        val phoneX = 10.dp.toPx() + endW * 0.5f
        val serverX = w - 10.dp.toPx() - endW * 0.5f
        val dpiX = w * 0.5f
        val laneY = h * 0.54f
        val hop1X = lerp(phoneX + endW * 0.5f + 8.dp.toPx(), dpiX - 24.dp.toPx(), 0.45f)
        val hop3X = lerp(dpiX + 24.dp.toPx(), serverX - endW * 0.5f - 8.dp.toPx(), 0.55f)
        val zoneW = min(98.dp.toPx(), max(68.dp.toPx(), w * 0.27f))
        val zoneTop = 38.dp.toPx()
        val zoneH = max(0f, h - zoneTop - 36.dp.toPx())
        val gateCol = if (blocked) colors.errFg else colors.warnFg
        val zoneTitle = when {
            isWhitelist -> "WHITELIST L1"
            !censorProfileId.isNullOrBlank() -> censorProfileId.take(12).uppercase(Locale.ROOT)
            ru -> "ТСПУ / DPI"
            else -> "TSPU / DPI"
        }

        with(BootfiDiagramDraw) {
            drawZoneBox(dpiX - zoneW * 0.5f, zoneTop, zoneW, zoneH, zoneTitle, gateCol, colors, measurer, filled = true)
        }

        // Forward & return tracks
        val trackStart = phoneX + endW * 0.5f
        val trackEnd = serverX - endW * 0.5f
        val fwdY = laneY - 6.dp.toPx()
        val retY = laneY + 14.dp.toPx()
        drawLine(colors.fgMuted.copy(alpha = 0.28f), Offset(trackStart, fwdY), Offset(trackEnd, fwdY), 1.2.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4)
        drawLine(colors.fgMuted.copy(alpha = 0.28f), Offset(trackEnd, retY), Offset(if (blocked) dpiX + 18.dp.toPx() else trackStart, retY), 1.2.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4)
        val fwdCurve = CubicCurve(trackStart, fwdY, dpiX - 24.dp.toPx(), fwdY, dpiX + 24.dp.toPx(), fwdY, trackEnd, fwdY)
        with(BootfiDiagramDraw) {
            drawFlowChevrons(fwdCurve, t, 4, if (blocked) colors.errFg else colors.accentFg, speed = 0.24f, sizePx = 3.2.dp.toPx())
        }

        // Hop dots with TTL badges
        val hops = listOf(hop1X to "H1 · TTL-1", hop3X to "H3 · TTL=$safeTtl")
        for ((hx, hlbl) in hops) {
            drawCircle(colors.surfaceHigh, 4.5.dp.toPx(), Offset(hx, fwdY))
            drawCircle(colors.borderStrong, 4.5.dp.toPx(), Offset(hx, fwdY), style = Stroke(1.3.dp.toPx()))
            val hr = measurer.measure(hlbl, TextStyle(color = colors.fgMuted, fontSize = 6.8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
            drawText(hr, topLeft = Offset(hx - hr.size.width * 0.5f, laneY + 34.dp.toPx()))
        }

        // Scanning laser inside TSPU zone
        val scanSpan = max(16.dp.toPx(), zoneH - 22.dp.toPx())
        val laserY = zoneTop + 14.dp.toPx() + (sin(t * 4.5f) * 0.5f + 0.5f) * scanSpan
        drawLine(gateCol, Offset(dpiX - zoneW * 0.30f, laserY), Offset(dpiX + zoneW * 0.30f, laserY), 2.dp.toPx(), StrokeCap.Round)

        // Endpoint node cards
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(
                x = phoneX - endW * 0.5f, y = laneY - endH * 0.5f, w = endW, h = endH,
                title = "APP", subtitle = if (ru) "Клиент" else "Client", badge = null,
                accentColor = colors.accentFg, colors = colors, measurer = measurer,
                selected = true, alignCenter = true,
            )
            drawDiagramNodeCard(
                x = serverX - endW * 0.5f, y = laneY - endH * 0.5f, w = endW, h = endH,
                title = if (blocked) "✕" else "OK", subtitle = if (ru) "Сервер" else "Server", badge = null,
                accentColor = if (blocked) colors.errFg else colors.okFg, colors = colors, measurer = measurer,
                selected = !blocked, alignCenter = true,
            )
        }

        // Mode-specific packet animations
        val cyc = ((t * 0.36f) % 1f + 1f) % 1f
        val pStart = trackStart + 18.dp.toPx()
        val pEnd = trackEnd - 18.dp.toPx()
        val bgPill = colors.surfaceHigh
        val verdict: String = when {
            blocked -> {
                if (cyc < 0.52f) {
                    drawPacketPill(lerp(pStart, dpiX - 24.dp.toPx(), cyc / 0.52f), laneY - 8.dp.toPx(), 64.dp.toPx(), 19.dp.toPx(), "SNI:youtube", colors.errFg, bgPill, measurer)
                } else {
                    drawPacketPill(lerp(dpiX - 22.dp.toPx(), pStart, (cyc - 0.52f) / 0.48f), laneY + 14.dp.toPx(), 60.dp.toPx(), 18.dp.toPx(), "← TCP RST!", colors.errFg, bgPill, measurer)
                }
                if (isWhitelist && !isDirect) {
                    if (ru) "L1 Whitelist блокирует прямой TCP — нужен Relay!" else "L1 Whitelist blocks direct TCP — use a Relay!"
                } else {
                    if (ru) "SNI распознан → ТСПУ шлёт ← TCP RST (сброс)" else "SNI matched → TSPU sends ← TCP RST"
                }
            }
            isSplit -> {
                drawPacketPill(lerp(pStart, pEnd, (cyc * 1.15f).coerceIn(0f, 1f)), laneY - 22.dp.toPx(), 48.dp.toPx(), 17.dp.toPx(), "pos=$safeSplit", colors.accentFg, bgPill, measurer)
                drawPacketPill(lerp(pStart, pEnd, ((cyc - 0.14f) * 1.15f).coerceIn(0f, 1f)), laneY + 2.dp.toPx(), 52.dp.toPx(), 17.dp.toPx(), "[SNI:yt]", colors.okFg, bgPill, measurer)
                if (cyc > 0.6f) {
                    drawPacketPill(lerp(pEnd, pStart, (cyc - 0.6f) / 0.4f), laneY + 22.dp.toPx(), 62.dp.toPx(), 16.dp.toPx(), "← SrvHello", colors.okFg, bgPill, measurer)
                }
                if (ru) "Split pos=$safeSplit разделил SNI → ← ServerHello ✓" else "Split pos=$safeSplit fragmented SNI → ← ServerHello ✓"
            }
            isOob -> {
                val ox = lerp(pStart, pEnd, cyc)
                drawPacketPill(ox, laneY - 8.dp.toPx(), 56.dp.toPx(), 19.dp.toPx(), "TLS+OOB", colors.cyanFg, bgPill, measurer)
                drawCircle(colors.accentFg, 4.dp.toPx(), Offset(ox + 26.dp.toPx(), laneY - 16.dp.toPx()))
                if (cyc > 0.55f) {
                    drawPacketPill(lerp(pEnd, pStart, (cyc - 0.55f) / 0.45f), laneY + 16.dp.toPx(), 62.dp.toPx(), 16.dp.toPx(), "← SrvHello", colors.okFg, bgPill, measurer)
                }
                if (ru) "Байт OOB (pos=$safeSplit) сдвинул буфер ТСПУ → OK ✓" else "OOB byte (pos=$safeSplit) desynced TSPU buffer → OK ✓"
            }
            isDisorder -> {
                drawPacketPill(lerp(pStart, pEnd, (cyc * 1.15f).coerceIn(0f, 1f)), laneY + 2.dp.toPx(), 50.dp.toPx(), 17.dp.toPx(), "#2 SNI", colors.cyanFg, bgPill, measurer)
                drawPacketPill(lerp(pStart, pEnd, ((cyc - 0.2f) * 1.15f).coerceIn(0f, 1f)), laneY - 22.dp.toPx(), 46.dp.toPx(), 17.dp.toPx(), "#1 Hdr", colors.accentFg, bgPill, measurer)
                if (ru) "#2 идёт раньше #1 → сервер собрал, ТСПУ нет ✓" else "#2 arrives before #1 → server reassembled, TSPU missed ✓"
            }
            isFake -> {
                val fp = (cyc * 1.4f).coerceIn(0f, 1f)
                if (fp < 0.72f) {
                    drawPacketPill(lerp(pStart, hop3X, fp / 0.72f), laneY - 26.dp.toPx(), 62.dp.toPx(), 17.dp.toPx(), "FAKE TTL=$safeTtl", colors.warnFg, bgPill, measurer, dashed = true)
                } else {
                    val burst = (fp - 0.72f) / 0.28f
                    drawCircle(colors.warnFg.copy(alpha = 1f - burst), (2f + 9f * burst).dp.toPx(), Offset(hop3X, laneY - 26.dp.toPx()))
                }
                drawPacketPill(lerp(pStart, pEnd, ((cyc - 0.1f) * 1.1f).coerceIn(0f, 1f)), laneY + 2.dp.toPx(), 58.dp.toPx(), 18.dp.toPx(), "REAL+OOB", colors.okFg, bgPill, measurer)
                if (cyc > 0.62f) {
                    drawPacketPill(lerp(pEnd, pStart, (cyc - 0.62f) / 0.38f), laneY + 22.dp.toPx(), 62.dp.toPx(), 16.dp.toPx(), "← SrvHello", colors.okFg, bgPill, measurer)
                }
                if (ru) "Приманка TTL=$safeTtl сгорает на H3 · реальный поток OK ✓" else "Decoy TTL=$safeTtl expires at H3 · real stream OK ✓"
            }
            else -> {
                for (k in 0 until 4) {
                    val ku = (cyc * 1.25f - k * 0.12f).coerceIn(0f, 1f)
                    if (ku <= 0f || ku >= 1f) continue
                    drawPacketPill(lerp(pStart, pEnd, ku), laneY + (if (k % 2 == 0) -18f else 6f).dp.toPx(), 34.dp.toPx(), 15.dp.toPx(), "r${k + 1}", if (k % 2 == 0) colors.accentFg else colors.cyanFg, bgPill, measurer)
                }
                val modeTag = strategyLabel.uppercase(Locale.ROOT).take(14)
                if (ru) "Микрофрагментация ($modeTag) → доставлено ✓" else "Micro-fragmentation ($modeTag) → delivered ✓"
            }
        }

        // Bottom verdict strip
        val vCol = if (blocked) colors.errFg else colors.okFg
        val stripY = h - 25.dp.toPx()
        val stripText = if (paused) "$verdict ${if (ru) "[ПАУЗА]" else "[PAUSED]"}" else verdict
        drawRoundRect(vCol.copy(alpha = 0.13f), Offset(10.dp.toPx(), stripY), Size(max(20f, w - 20.dp.toPx()), 19.dp.toPx()), CornerRadius(8.dp.toPx(), 8.dp.toPx()))
        val vr = measurer.measure(
            text = stripText,
            style = TextStyle(color = vCol, fontSize = 8.4.sp, fontWeight = FontWeight.Bold),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = max(40f, w - 32.dp.toPx()).toInt()),
        )
        drawText(vr, topLeft = Offset((w - vr.size.width) * 0.5f, stripY + (19.dp.toPx() - vr.size.height) * 0.5f))
    }
}

/**
 * #9 `route-pipeline`: 2D decision tree (`Request` → animated swapping `Apps`/`Domains`
 * gates + `Base` → 4 destination cards with curved Bezier branches & moving domain tracer).
 */
@Composable
fun RoutePipelineCanvas(
    appsFirst: Boolean,
    dryRunStage: Int,
    dryRunDest: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    dryRunDomain: String = "",
    dryRunPulse: Int = 0,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val hasRun = dryRunStage >= 0
    val swapBlend by animateFloatAsState(
        targetValue = if (appsFirst) 0f else 1f,
        animationSpec = tween(durationMillis = if (reducedMotion) 0 else 280),
        label = "routeGateSwap",
    )
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = true)
    val tracerStart = remember { mutableFloatStateOf(0f) }
    val lastPulse = remember { mutableIntStateOf(-1) }
    val curvePath = remember { Path() }

    val destKey = when (dryRunDest.trim().lowercase(Locale.ROOT)) {
        "tunnel" -> "tunnel"
        "bypass", "desync", "local_compat", "compat" -> "bypass"
        "direct", "bypass_outside_vpn" -> "direct"
        "blocked", "block", "deny" -> "blocked"
        else -> if (hasRun) "tunnel" else ""
    }
    val activeStage = if (hasRun) dryRunStage.coerceIn(1, 3) else -1

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        if (dryRunPulse != lastPulse.intValue && hasRun) {
            lastPulse.intValue = dryRunPulse
            tracerStart.floatValue = t
        }
        val w = size.width
        val h = size.height
        val narrow = w < 350.dp.toPx()
        val trunkY = 50.dp.toPx()
        val reqX = 8.dp.toPx()
        val reqW = if (narrow) 44.dp.toPx() else 56.dp.toPx()
        val outW = if (narrow) 72.dp.toPx() else 88.dp.toPx()
        val outX = w - outW - 8.dp.toPx()
        val gateGap = 4.dp.toPx()
        val gateAreaX = reqX + reqW + 8.dp.toPx()
        val gateAreaW = max(84.dp.toPx(), outX - gateAreaX - 10.dp.toPx())
        val gw = min(72.dp.toPx(), max(42.dp.toPx(), (gateAreaW - gateGap * 2f) / 3f))
        val gh = 42.dp.toPx()

        val slot1 = gateAreaX
        val slot2 = gateAreaX + gw + gateGap
        val slot3 = gateAreaX + (gw + gateGap) * 2f
        val appsX = lerp(slot1, slot2, swapBlend)
        val domsX = lerp(slot2, slot1, swapBlend)
        val defX = slot3

        // Header legend
        val legStyle = TextStyle(color = colors.fgMuted, fontSize = 7.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        drawText(measurer.measure(if (ru) "ЦЕПОЧКА (MISS →)" else "PIPELINE (MISS →)", legStyle), topLeft = Offset(reqX, 8.dp.toPx()))
        val rLeg = measurer.measure(if (ru) "РЕШЕНИЕ (MATCH ✓)" else "DECISION (MATCH ✓)", legStyle)
        drawText(rLeg, topLeft = Offset(w - 8.dp.toPx() - rLeg.size.width, 8.dp.toPx()))

        // Trunk spine
        drawLine(colors.fgMuted.copy(alpha = 0.45f), Offset(reqX + reqW, trunkY), Offset(defX + gw * 0.5f, trunkY), 2.dp.toPx())

        // 4 destination cards
        val outs = listOf(
            Triple("tunnel", if (ru) "Туннель" else "Tunnel", colors.okFg),
            Triple("bypass", if (ru) "Обход DPI" else "DPI Bypass", colors.accentFg),
            Triple("direct", if (ru) "Прямой" else "Direct", colors.cyanFg),
            Triple("blocked", if (ru) "Блок" else "Blocked", colors.errFg),
        )
        val outSubs = listOf("AWG / VLESS", "Base / Desync", if (ru) "Банки / LAN" else "Banks / LAN", "PolicyDenied")
        val outTop = 92.dp.toPx()
        val outGap = 7.dp.toPx()
        val outH = max(24.dp.toPx(), min(34.dp.toPx(), (h - outTop - 30.dp.toPx() - outGap * 3f) / 4f))
        val destYMap = HashMap<String, Float>(4)
        val destColMap = HashMap<String, Color>(4)
        val destTitleMap = HashMap<String, String>(4)
        outs.forEachIndexed { idx, (id, title, col) ->
            destYMap[id] = outTop + idx * (outH + outGap) + outH * 0.5f
            destColMap[id] = col
            destTitleMap[id] = title
        }

        // Match curves
        val appStage = if (appsFirst) 1 else 2
        val domStage = if (appsFirst) 2 else 1
        data class Branch(val fromX: Float, val dest: String, val col: Color, val stage: Int)
        val branches = listOf(
            Branch(appsX + gw * 0.5f, "direct", colors.cyanFg, appStage),
            Branch(appsX + gw * 0.5f, "blocked", colors.errFg, appStage),
            Branch(domsX + gw * 0.5f, "tunnel", colors.okFg, domStage),
            Branch(defX + gw * 0.5f, "bypass", colors.accentFg, 3),
            Branch(defX + gw * 0.5f, "direct", colors.cyanFg, 3),
            Branch(defX + gw * 0.5f, "blocked", colors.errFg, 3),
        )
        branches.forEachIndexed { bi, br ->
            val dstY = destYMap[br.dest] ?: return@forEachIndexed
            val isWin = hasRun && destKey == br.dest && activeStage == br.stage
            val isDim = hasRun && !isWin
            val c = CubicCurve(br.fromX, trunkY + gh * 0.5f, br.fromX, dstY, outX - 24.dp.toPx(), dstY, outX, dstY)
            curvePath.reset()
            curvePath.moveTo(c.x0, c.y0)
            curvePath.cubicTo(c.cx1, c.cy1, c.cx2, c.cy2, c.x1, c.y1)
            drawPath(
                path = curvePath,
                color = br.col.copy(alpha = if (isWin) 0.96f else if (isDim) 0.14f else 0.36f),
                style = Stroke(
                    width = if (isWin) 2.6.dp.toPx() else 1.2.dp.toPx(),
                    pathEffect = if (!isWin && br.stage == 3 && br.dest != "bypass") BootfiDiagramDraw.DASH_3_3 else null,
                ),
            )
            if (isWin || (!hasRun && (bi == 0 || bi == 2 || bi == 3))) {
                with(BootfiDiagramDraw) {
                    drawFlowChevrons(c, t + bi * 0.2f, 2, br.col, speed = if (isWin) 0.5f else 0.22f, sizePx = if (isWin) 3.6.dp.toPx() else 2.8.dp.toPx())
                }
            }
        }

        // Source + Gates + Destinations
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(reqX, trunkY - 18.dp.toPx(), reqW, 36.dp.toPx(), if (ru) "Запрос" else "Request", "APP+SNI", null, colors.accentFg, colors, measurer, selected = true, alignCenter = true)
            drawDiagramNodeCard(
                appsX, trunkY - gh * 0.5f, gw, gh,
                if (appsFirst) (if (ru) "1. Прилож." else "1. Apps") else (if (ru) "2. Прилож." else "2. Apps"),
                if (ru) "Ручные" else "Manual",
                null,
                colors.accentFg, colors, measurer, selected = activeStage == appStage, alignCenter = true,
            )
            drawDiagramNodeCard(
                domsX, trunkY - gh * 0.5f, gw, gh,
                if (appsFirst) (if (ru) "2. Домены" else "2. Domains") else (if (ru) "1. Домены" else "1. Domains"),
                if (ru) "Пакеты" else "Packs",
                null,
                colors.violetFg, colors, measurer, selected = activeStage == domStage, alignCenter = true,
            )
            drawDiagramNodeCard(
                defX, trunkY - gh * 0.5f, gw, gh,
                if (ru) "3. База" else "3. Base",
                "Base / LAN",
                null,
                colors.warnFg, colors, measurer, selected = activeStage == 3, alignCenter = true,
            )
            outs.forEachIndexed { idx, (id, title, col) ->
                val oy = destYMap[id] ?: return@forEachIndexed
                drawDiagramNodeCard(
                    outX, oy - outH * 0.5f, outW, outH, title, outSubs[idx], null, col, colors, measurer,
                    selected = hasRun && destKey == id, dimmed = hasRun && destKey != id, leftBar = true,
                )
            }
        }

        // Animated dry-run domain tracer pill
        if (hasRun && destKey.isNotEmpty()) {
            val winY = destYMap[destKey] ?: trunkY
            val winCol = destColMap[destKey] ?: colors.accentFg
            val gateX = when (activeStage) {
                1 -> slot1 + gw * 0.5f
                2 -> slot2 + gw * 0.5f
                else -> defX + gw * 0.5f
            }
            val u = if (reducedMotion) 0.72f else (((t - tracerStart.floatValue) * 0.44f) % 1.4f).coerceIn(0f, 1f)
            val pos = if (u < 0.5f) {
                Offset(lerp(reqX + reqW, gateX, u / 0.5f), trunkY)
            } else {
                val c = CubicCurve(gateX, trunkY + gh * 0.5f, gateX, winY, outX - 24.dp.toPx(), winY, outX, winY)
                BootfiDiagramDraw.cubicPoint((u - 0.5f) / 0.5f, c)
            }
            val pillLabel = dryRunDomain.ifBlank { destKey.uppercase(Locale.ROOT) }
            drawPacketPill(pos.x, pos.y, 64.dp.toPx(), 18.dp.toPx(), pillLabel, winCol, colors.surfaceHigh, measurer)
        }

        // Bottom verdict ribbon
        val vCol = if (hasRun) (destColMap[destKey] ?: colors.accentFg) else colors.fgMuted
        val vText = if (hasRun) {
            val label = destTitleMap[destKey] ?: dryRunDest
            val dom = dryRunDomain.ifBlank { "domain" }
            "[$activeStage] $dom → $label"
        } else if (ru) {
            "Приоритет: ${if (appsFirst) "Приложения > Домены" else "Домены > Приложения"} · нажмите «Проверить»"
        } else {
            "Precedence: ${if (appsFirst) "Apps > Domains" else "Domains > Apps"} · tap Test"
        }
        val ribY = h - 24.dp.toPx()
        drawRoundRect(vCol.copy(alpha = if (hasRun) 0.14f else 0.08f), Offset(10.dp.toPx(), ribY), Size(max(20f, w - 20.dp.toPx()), 18.dp.toPx()), CornerRadius(8.dp.toPx(), 8.dp.toPx()))
        val rr = measurer.measure(vText, TextStyle(color = vCol, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, w - 32.dp.toPx()).toInt()))
        drawText(rr, topLeft = Offset((w - rr.size.width) * 0.5f, ribY + (18.dp.toPx() - rr.size.height) * 0.5f))
    }
}

/**
 * #10 `node-topology`: 3-tier layered node topology (`Packs → up to 6 Nodes → Internet/Direct`)
 * with exact bounding-box hit-testing, RTT/`needs_fix`/cooldown badges, sonar wave, and HUD strip.
 */
@Composable
fun NodeTopologyCanvas(
    nodes: List<NodeConfig>,
    selectedNodeId: String?,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    onSelectNode: (String) -> Unit,
    modifier: Modifier = Modifier,
    nodeHealthMap: Map<String, String> = emptyMap(),
    nodeRttMap: Map<String, Int> = emptyMap(),
    nodeEncryptedMap: Map<String, Boolean> = emptyMap(),
    nodeProbeWave: Int = 0,
    boundPackNodeIds: Set<String> = emptySet(),
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val visibleNodes = remember(nodes, selectedNodeId) {
        val sorted = nodes.sortedBy { it.priority }
        val base = sorted.take(6)
        if (selectedNodeId != null && base.none { it.id == selectedNodeId }) {
            val sel = sorted.firstOrNull { it.id == selectedNodeId }
            if (sel != null) base.dropLast(1) + sel else base
        } else {
            base
        }
    }
    val hitRects = remember { ArrayList<TopologyHitRect>(6) }
    val waveStart = remember { mutableFloatStateOf(-10f) }
    val lastWave = remember { mutableIntStateOf(nodeProbeWave) }
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = visibleNodes.any { it.enabled })
    val edgePath = remember { Path() }

    Canvas(
        modifier = modifier
            .bootfiStageContainer()
            .pointerInput(visibleNodes, onSelectNode) {
                detectTapGestures { pos ->
                    val hit = hitRects.firstOrNull { it.rect.contains(pos) }
                    if (hit != null) onSelectNode(hit.id)
                }
            },
    ) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        if (nodeProbeWave != lastWave.intValue) {
            lastWave.intValue = nodeProbeWave
            waveStart.floatValue = t
        }
        val w = size.width
        val h = size.height
        val narrow = w < 360.dp.toPx()
        val col1W = if (narrow) w * 0.21f else 78.dp.toPx()
        val col2W = if (narrow) w * 0.42f else 148.dp.toPx()
        val col3W = if (narrow) w * 0.20f else 74.dp.toPx()
        val col1X = 8.dp.toPx()
        val col2X = (w - col2W) * 0.5f
        val col3X = w - col3W - 8.dp.toPx()

        val hdrStyle = TextStyle(color = colors.fgMuted, fontSize = 7.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        listOf(
            (if (ru) "ПАКЕТЫ" else "PACKS") to (col1X + col1W * 0.5f),
            (if (ru) "УЗЛЫ (${nodes.size})" else "NODES (${nodes.size})") to (col2X + col2W * 0.5f),
            (if (ru) "ВЫХОД" else "EXIT") to (col3X + col3W * 0.5f),
        ).forEach { (txt, cx) ->
            val mr = measurer.measure(txt, hdrStyle)
            drawText(mr, topLeft = Offset(cx - mr.size.width * 0.5f, 7.dp.toPx()))
        }

        val topPad = 24.dp.toPx()
        val botPad = 30.dp.toPx()
        val innerH = max(40.dp.toPx(), h - topPad - botPad)
        val pH = min(44.dp.toPx(), (innerH - 20.dp.toPx()) / 3f)
        val pGap = min(14.dp.toPx(), max(6.dp.toPx(), (innerH - pH * 3f) * 0.5f))
        val pStart = topPad + (innerH - (pH * 3f + pGap * 2f)) * 0.5f
        val packCys = floatArrayOf(pStart + pH * 0.5f, pStart + pH + pGap + pH * 0.5f, pStart + (pH + pGap) * 2f + pH * 0.5f)
        val webY = pStart + pH * 0.5f - 24.dp.toPx()
        val ispY = pStart + (pH + pGap) * 2f + pH * 0.5f - 22.dp.toPx()

        val gap = 6.dp.toPx()
        val nodeCount = visibleNodes.size
        val nodeH = if (nodeCount == 0) 0f else min(38.dp.toPx(), max(22.dp.toPx(), (innerH - gap * (nodeCount - 1)) / nodeCount))
        val nodeStartY = topPad + (innerH - (nodeH * nodeCount + gap * max(0, nodeCount - 1))) * 0.5f
        val hasSel = visibleNodes.any { it.id == selectedNodeId }

        hitRects.clear()
        visibleNodes.forEachIndexed { idx, nd ->
            val ny = nodeStartY + idx * (nodeH + gap)
            val ncy = ny + nodeH * 0.5f
            hitRects.add(TopologyHitRect(nd.id, Rect(col2X, ny, col2X + col2W, ny + nodeH)))

            val health = nodeHealthMap[nd.id]?.lowercase(Locale.ROOT) ?: if (nd.enabled) "unknown" else "off"
            val rtt = nodeRttMap[nd.id]
            val isDirect = nd.kind is NodeKind.Direct
            val isLocal = nd.kind is NodeKind.LocalCompat
            val isSel = nd.id == selectedNodeId
            val nc = when {
                !nd.enabled -> colors.fgMuted
                health == "healthy" -> when {
                    isLocal -> colors.accentFg
                    isDirect -> colors.cyanFg
                    else -> colors.okFg
                }
                health == "cooldown" -> colors.warnFg
                health == "needs_fix" -> colors.errFg
                else -> colors.accentFg
            }
            val srcCy = when {
                isDirect -> packCys[2]
                isLocal || nd.kind is NodeKind.WssRelay -> packCys[1]
                else -> packCys[0]
            }
            val dstCy = if (isDirect) ispY + 22.dp.toPx() else webY + 26.dp.toPx()
            val isPrimary = isDirect || isLocal || nd.id in boundPackNodeIds || isSel
            val dim = hasSel && !isSel
            val dashed = !nd.enabled || (!isPrimary && health != "healthy") || health == "cooldown"
            val edgeAlpha = if (isSel) 0.92f else if (dim) 0.14f else if (isPrimary) 0.55f else 0.28f
            val strokeW = if (isSel) 2.2.dp.toPx() else if (isPrimary) 1.5.dp.toPx() else 1.dp.toPx()

            val cIn = CubicCurve(col1X + col1W, srcCy, (col1X + col1W + col2X) * 0.5f, srcCy, (col1X + col1W + col2X) * 0.5f, ncy, col2X, ncy)
            val cOut = CubicCurve(col2X + col2W, ncy, (col2X + col2W + col3X) * 0.5f, ncy, (col2X + col2W + col3X) * 0.5f, dstCy, col3X, dstCy)
            for (cv in listOf(cIn, cOut)) {
                edgePath.reset()
                edgePath.moveTo(cv.x0, cv.y0)
                edgePath.cubicTo(cv.cx1, cv.cy1, cv.cx2, cv.cy2, cv.x1, cv.y1)
                drawPath(edgePath, nc.copy(alpha = edgeAlpha), style = Stroke(strokeW, pathEffect = if (dashed) BootfiDiagramDraw.DASH_4_4 else null))
            }
            if (nd.enabled && health == "healthy" && !dim) {
                val spd = if (rtt != null && rtt > 0) (88f / rtt).coerceIn(0.28f, 0.85f) else 0.42f
                with(BootfiDiagramDraw) {
                    drawFlowDot(cIn, t * spd + idx * 0.23f, nc, if (isSel) 2.8.dp.toPx() else 2.dp.toPx())
                    drawFlowDot(cOut, t * spd + idx * 0.23f, nc, if (isSel) 2.8.dp.toPx() else 2.dp.toPx())
                    drawFlowDot(cOut, 1f - ((t * spd * 0.8f + idx * 0.37f) % 1f), colors.fg.copy(alpha = 0.65f), 1.6.dp.toPx())
                    if (isSel) {
                        drawFlowChevrons(cIn, t, 2, nc, speed = 0.45f, sizePx = 3.2.dp.toPx())
                        drawFlowChevrons(cOut, t, 2, nc, speed = 0.45f, sizePx = 3.2.dp.toPx())
                    }
                }
            }
        }

        // Sonar ping sweep wave
        val waveAge = t - waveStart.floatValue
        if (waveAge in 0f..1.2f && !reducedMotion) {
            val swX = (waveAge / 1.2f) * w
            drawRect(
                brush = Brush.horizontalGradient(
                    colors = listOf(Color.Transparent, colors.cyanFg.copy(alpha = 0.32f * (1f - waveAge / 1.2f))),
                    startX = swX - 28.dp.toPx(),
                    endX = swX + 6.dp.toPx(),
                ),
                topLeft = Offset(swX - 28.dp.toPx(), 18.dp.toPx()),
                size = Size(34.dp.toPx(), max(10f, h - 46.dp.toPx())),
            )
        }

        // Left pack cards
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(col1X, pStart, col1W, pH, if (ru) "ИИ · Соц." else "AI · Social", if (narrow) null else "ai / social", null, colors.okFg, colors, measurer, leftBar = true)
            drawDiagramNodeCard(col1X, pStart + pH + pGap, col1W, pH, "Base Pack", if (narrow) null else "YT·TG·WA", null, colors.accentFg, colors, measurer, leftBar = true)
            drawDiagramNodeCard(col1X, pStart + (pH + pGap) * 2f, col1W, pH, if (ru) "Банки" else "Banks", if (narrow) null else "Direct/LAN", null, colors.cyanFg, colors, measurer, leftBar = true)
        }

        // Center node cards
        visibleNodes.forEachIndexed { idx, nd ->
            val ny = nodeStartY + idx * (nodeH + gap)
            val health = nodeHealthMap[nd.id]?.lowercase(Locale.ROOT) ?: if (nd.enabled) "unknown" else "off"
            val rtt = nodeRttMap[nd.id]
            val enc = nodeEncryptedMap[nd.id] ?: (nd.kind !is NodeKind.Direct && nd.kind !is NodeKind.LocalCompat && nd.kind !is NodeKind.HttpProxy)
            val isDirect = nd.kind is NodeKind.Direct
            val isLocal = nd.kind is NodeKind.LocalCompat
            val isSel = nd.id == selectedNodeId
            val nc = when {
                !nd.enabled -> colors.fgMuted
                health == "healthy" -> when {
                    isLocal -> colors.accentFg
                    isDirect -> colors.cyanFg
                    else -> colors.okFg
                }
                health == "cooldown" -> colors.warnFg
                health == "needs_fix" -> colors.errFg
                else -> colors.accentFg
            }
            val badgeTxt = when {
                !nd.enabled -> "OFF"
                health == "healthy" && rtt != null -> "${rtt}ms"
                health == "cooldown" -> if (ru) "пауза" else "pause"
                health == "needs_fix" -> "fix!"
                else -> "…"
            }
            val proto = nodeKindShortLabel(nd.kind)
            with(BootfiDiagramDraw) {
                drawDiagramNodeCard(
                    col2X, ny, col2W, nodeH,
                    nd.name,
                    (if (enc) "🔒 " else "") + proto,
                    badgeTxt,
                    nc, colors, measurer,
                    selected = isSel,
                    dimmed = hasSel && !isSel,
                    dashed = !nd.enabled,
                    showDot = true,
                    leftBar = false,
                )
            }
            if (health == "needs_fix" && !reducedMotion) {
                val pulseA = (0.4f + sin(t * 6f) * 0.35f).coerceIn(0.08f, 0.8f)
                drawRoundRect(colors.errFg.copy(alpha = pulseA), Offset(col2X - 2.dp.toPx(), ny - 2.dp.toPx()), Size(col2W + 4.dp.toPx(), nodeH + 4.dp.toPx()), CornerRadius(12.dp.toPx(), 12.dp.toPx()), style = Stroke(1.5.dp.toPx()))
            }
        }

        // Right exit cards
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard(col3X, webY, col3W, 52.dp.toPx(), if (ru) "Интернет" else "Internet", "HTTPS/H3", null, colors.cyanFg, colors, measurer, selected = true, alignCenter = true)
            drawDiagramNodeCard(col3X, ispY, col3W, 44.dp.toPx(), if (ru) "Прямой" else "Direct", "ISP Direct", null, colors.fgMuted, colors, measurer, alignCenter = true)
        }

        // Bottom HUD route strip
        val selNode = visibleNodes.firstOrNull { it.id == selectedNodeId }
        val hudTxt = if (selNode != null) {
            val proto = nodeKindShortLabel(selNode.kind)
            val rttStr = nodeRttMap[selNode.id]?.let { " · $it ms" } ?: ""
            val encStr = if (nodeEncryptedMap[selNode.id] == true) " · E2E ✓" else ""
            (if (ru) "Путь: " else "Path: ") + "${selNode.name} ($proto)$rttStr$encStr"
        } else if (ru) {
            "Нажмите на карточку узла для подсветки маршрута"
        } else {
            "Tap a node card to highlight its route"
        }
        val hudY = h - 24.dp.toPx()
        drawRoundRect(colors.accentFg.copy(alpha = if (selNode != null) 0.14f else 0.08f), Offset(8.dp.toPx(), hudY), Size(max(20f, w - 16.dp.toPx()), 18.dp.toPx()), CornerRadius(8.dp.toPx(), 8.dp.toPx()))
        val hr = measurer.measure(hudTxt, TextStyle(color = if (selNode != null) colors.fg else colors.fgMuted, fontSize = 7.6.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, w - 28.dp.toPx()).toInt()))
        drawText(hr, topLeft = Offset((w - hr.size.width) * 0.5f, hudY + (18.dp.toPx() - hr.size.height) * 0.5f))
    }
}

/**
 * #11 `node-rtt-spark`: clean real RTT sparkline; skips fill in HC mode, inset endpoints.
 */
@Composable
fun NodeRttSparkCanvas(
    history: List<Int>,
    color: Color,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val path = remember { Path() }
    val fill = remember { Path() }
    Canvas(modifier = modifier) {
        if (history.isEmpty() || size.width < 8f || size.height < 4f) return@Canvas
        val w = size.width
        val h = size.height
        val inset = 4.dp.toPx()
        val usableW = max(1f, w - inset * 2f)
        val usableH = max(1f, h - 6.dp.toPx())
        if (history.size == 1) {
            val y = h * 0.5f
            drawLine(color.copy(alpha = 0.55f), Offset(inset, y), Offset(w - inset, y), 1.6.dp.toPx(), StrokeCap.Round)
            drawCircle(color, 2.5.dp.toPx(), Offset(w - inset, y))
            return@Canvas
        }
        val minV = (history.minOrNull() ?: 0).toFloat()
        val maxV = max(minV + 1f, (history.maxOrNull() ?: 1).toFloat())
        path.reset()
        fill.reset()
        for (i in history.indices) {
            val x = inset + (i.toFloat() / (history.size - 1)) * usableW
            val y = h - 3.dp.toPx() - ((history[i] - minV) / (maxV - minV)) * usableH
            if (i == 0) {
                path.moveTo(x, y)
                fill.moveTo(x, h)
                fill.lineTo(x, y)
            } else {
                path.lineTo(x, y)
                fill.lineTo(x, y)
            }
        }
        fill.lineTo(w - inset, h)
        fill.close()
        if (!colors.isHighContrast) {
            drawPath(fill, color.copy(alpha = 0.14f))
        }
        drawPath(path, color = color, style = Stroke(width = 1.7.dp.toPx(), cap = StrokeCap.Round))
        val lastY = h - 3.dp.toPx() - ((history.last() - minV) / (maxV - minV)) * usableH
        drawCircle(color, 2.3.dp.toPx(), Offset(w - inset, lastY))
    }
}

/**
 * #12 `shield-barrier`: True 3D projected geodesic dome (`5×12` vertices) with depth attenuation,
 * incoming threat/safe particles + impact ripples, standalone [BootfiLogo] (NO enclosing circle!),
 * and localized 3-mode Kill Switch pill.
 */
@Composable
fun ShieldBarrierCanvas(
    isStrict: Boolean,
    isLockdown: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    modeLabel: String? = null,
    killSwitchMode: KillSwitchMode? = null,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = true)

    val effectiveMode = killSwitchMode ?: when {
        isStrict -> KillSwitchMode.STRICT
        else -> KillSwitchMode.SELECTIVE
    }
    val accent = when {
        isLockdown -> colors.errFg
        effectiveMode == KillSwitchMode.STRICT -> colors.okFg
        effectiveMode == KillSwitchMode.SELECTIVE -> colors.accentFg
        else -> colors.cyanFg
    }
    val resolvedLabel = modeLabel ?: when {
        isLockdown -> if (ru) "3D LOCKDOWN · ТОЛЬКО VPN" else "3D LOCKDOWN · VPN ONLY"
        effectiveMode == KillSwitchMode.STRICT -> if (ru) "3D STRICT · FAIL-CLOSED" else "3D STRICT · FAIL-CLOSED"
        effectiveMode == KillSwitchMode.SELECTIVE -> if (ru) "3D SELECTIVE · ГИБРИД" else "3D SELECTIVE · HYBRID"
        else -> if (ru) "3D AUTO · АДАПТИВНЫЙ" else "3D AUTO · ADAPTIVE"
    }

    val mesh = remember {
        val rings = 5
        val segs = 12
        val verts = ArrayList<FloatArray>((rings + 1) * segs)
        val edges = ArrayList<IntArray>(rings * segs * 2)
        for (r in 0..rings) {
            val phi = (r.toFloat() / rings) * PI.toFloat()
            for (s in 0 until segs) {
                val th = (s.toFloat() / segs) * (PI.toFloat() * 2f)
                verts.add(floatArrayOf(sin(phi) * cos(th), cos(phi), sin(phi) * sin(th)))
            }
        }
        for (r in 0 until rings) {
            for (s in 0 until segs) {
                val a = r * segs + s
                val b = r * segs + ((s + 1) % segs)
                val c = (r + 1) * segs + s
                edges.add(intArrayOf(a, b))
                edges.add(intArrayOf(a, c))
            }
        }
        verts to edges
    }

    Box(modifier = modifier.bootfiStageContainer(), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (size.width < 2f || size.height < 2f) return@Canvas
            with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
            val t = tState.floatValue
            val w = size.width
            val h = size.height
            val cx = w * 0.5f
            val cy = h * 0.5f - 12.dp.toPx()
            val radius = min(w, h) * 0.33f

            val rotY = t * if (effectiveMode == KillSwitchMode.STRICT || isLockdown) 0.42f else 0.28f
            val rotX = 0.38f + sin(t * 0.5f) * 0.12f
            val cyR = cos(rotY)
            val syR = sin(rotY)
            val cxR = cos(rotX)
            val sxR = sin(rotX)

            val verts = mesh.first
            val edges = mesh.second
            val projX = FloatArray(verts.size)
            val projY = FloatArray(verts.size)
            val projZ = FloatArray(verts.size)
            for (i in verts.indices) {
                val v = verts[i]
                val x1 = v[0] * cyR - v[2] * syR
                val z1 = v[0] * syR + v[2] * cyR
                val y2 = v[1] * cxR - z1 * sxR
                val z2 = v[1] * sxR + z1 * cxR
                val persp = 2.6f / (2.6f + z2)
                projX[i] = cx + x1 * radius * persp
                projY[i] = cy + y2 * radius * persp
                projZ[i] = z2
            }
            for (e in edges) {
                val a = e[0]
                val b = e[1]
                val avgZ = (projZ[a] + projZ[b]) * 0.5f
                val alpha = if (effectiveMode == KillSwitchMode.STRICT || isLockdown) {
                    (0.42f - avgZ * 0.28f).coerceIn(0.10f, 0.65f)
                } else {
                    (0.32f - avgZ * 0.24f).coerceIn(0.06f, 0.48f)
                }
                drawLine(
                    color = accent.copy(alpha = alpha),
                    start = Offset(projX[a], projY[a]),
                    end = Offset(projX[b], projY[b]),
                    strokeWidth = if (avgZ < 0f) 1.25.dp.toPx() else 0.7.dp.toPx(),
                )
            }

            // Incoming threat / safe rays with impact ripples
            val rayCount = 12
            for (i in 0 until rayCount) {
                val ang = (i.toFloat() / rayCount) * (PI.toFloat() * 2f)
                val isThreat = i % 3 == 0
                val blocked = isThreat || effectiveMode == KillSwitchMode.STRICT || isLockdown
                val speed = 0.38f + (i % 4) * 0.06f
                val phase = (t * speed + i * 0.21f) % 1f
                val startDist = 1.62f
                val endDist = if (blocked) 1.02f else 0.52f
                val dist = lerp(startDist, endDist, phase)
                val rc = if (isThreat) colors.errFg else colors.okFg
                drawCircle(rc.copy(alpha = (1f - phase * 0.2f).coerceIn(0f, 1f)), 2.8.dp.toPx(), Offset(cx + cos(ang) * radius * dist, cy + sin(ang) * radius * dist))
                if (blocked && phase > 0.80f) {
                    val rp = (phase - 0.80f) / 0.20f
                    val imp = Offset(cx + cos(ang) * radius, cy + sin(ang) * radius)
                    val ripCol = if (isThreat) colors.errFg else colors.warnFg
                    drawCircle(ripCol.copy(alpha = (1f - rp) * 0.85f), (3f + rp * 11f).dp.toPx(), imp, style = Stroke(1.4.dp.toPx()))
                }
            }

            // Bottom mode pill
            val lbl = measurer.measure(
                text = resolvedLabel,
                style = TextStyle(color = accent, fontSize = 9.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                constraints = Constraints(maxWidth = max(40f, w - 32.dp.toPx()).toInt()),
            )
            val pw = lbl.size.width + 20.dp.toPx()
            val ph = 20.dp.toPx()
            val py = h - 26.dp.toPx()
            drawRoundRect(colors.surfaceHigh, Offset(cx - pw * 0.5f, py), Size(pw, ph), CornerRadius(ph * 0.5f, ph * 0.5f))
            drawRoundRect(colors.borderStrong.copy(alpha = 0.7f), Offset(cx - pw * 0.5f, py), Size(pw, ph), CornerRadius(ph * 0.5f, ph * 0.5f), style = Stroke(1.dp.toPx()))
            drawText(lbl, topLeft = Offset(cx - lbl.size.width * 0.5f, py + (ph - lbl.size.height) * 0.5f))
        }

        // Standalone BootfiLogo inside dome — zero enclosing circle/badge/box.
        BootfiLogo(
            size = 46.dp,
            tint = accent,
            modifier = Modifier.offset { IntOffset(0, (-12).dp.roundToPx()) },
        )
    }
}

/**
 * #13 `dns-shield`: 3-lane TUN :53 protection diagram (Primary encrypted capsule +
 * Bootstrap/Fallback + Leak :53 wall) with warning tint on PlainUdp.
 */
@Composable
fun DnsShieldCanvas(
    dnsModeLabel: String,
    fallbackLabel: String,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val measurer = rememberSharedTextMeasurer()
    val ru = isRussianLocale()
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = true)
    val norm = dnsModeLabel.lowercase(Locale.ROOT)
    val isPlain = norm.contains("udp") || norm.contains("plain")
    val isSystemTunnel = norm.contains("tunnel") || norm.contains("system")
    val isDot = norm.contains("dot") || norm.contains("853")
    val isDoh = norm.contains("doh") || norm.contains("https")
    val priCol = if (isPlain) colors.warnFg else colors.okFg
    val pillTxt = when {
        isPlain -> "PLAIN"
        isSystemTunnel -> "TUNNEL"
        isDot -> "DOT"
        isDoh -> "DOH"
        else -> dnsModeLabel.take(6).uppercase(Locale.ROOT)
    }
    val rightTitle = when {
        isPlain -> "UDP :53"
        isSystemTunnel -> if (ru) "Tunnel DNS" else "Tunnel DNS"
        isDot -> "DoT :853"
        else -> "Quad9 DoH"
    }

    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 2f || size.height < 2f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val narrow = w < 340.dp.toPx()
        val y1 = h * 0.25f
        val y2 = h * 0.57f
        val y3 = h * 0.84f
        val lW = if (narrow) 48.dp.toPx() else 58.dp.toPx()
        val rW = if (narrow) 68.dp.toPx() else 82.dp.toPx()
        val zX = lW + 14.dp.toPx()
        val zW = max(60.dp.toPx(), w - lW - rW - 28.dp.toPx())

        with(BootfiDiagramDraw) {
            drawZoneBox(zX, 12.dp.toPx(), zW, max(40.dp.toPx(), h - 22.dp.toPx()), if (ru) "ПЕРЕХВАТ :53 TUN" else ":53 TUN CAPTURE", priCol, colors, measurer, filled = true)
            drawDiagramNodeCard(8.dp.toPx(), y1 - 15.dp.toPx(), lW, 30.dp.toPx(), if (ru) "Запрос" else "Query", null, null, colors.accentFg, colors, measurer, selected = true, alignCenter = true)
            drawDiagramNodeCard(w - rW - 8.dp.toPx(), y1 - 16.dp.toPx(), rW, 32.dp.toPx(), rightTitle, if (isPlain) "OPEN" else "TLS ✓", null, priCol, colors, measurer, leftBar = true)
        }

        // Lane 1: Primary encrypted capsule
        val l1Start = lW + 8.dp.toPx()
        val l1End = w - rW - 8.dp.toPx()
        drawLine(priCol.copy(alpha = 0.25f), Offset(l1Start, y1), Offset(l1End, y1), 7.dp.toPx(), StrokeCap.Round)
        val c1 = CubicCurve(l1Start, y1, (l1Start + l1End) * 0.5f, y1, (l1Start + l1End) * 0.5f, y1, l1End, y1)
        with(BootfiDiagramDraw) {
            drawFlowChevrons(c1, t, 3, priCol, speed = 0.35f, sizePx = 3.dp.toPx())
        }
        val pOut = (t * 0.38f) % 1f
        val px = lerp(l1Start + 20.dp.toPx(), l1End - 20.dp.toPx(), pOut)
        drawRoundRect(priCol, Offset(px - 22.dp.toPx(), y1 - 9.dp.toPx()), Size(44.dp.toPx(), 18.dp.toPx()), CornerRadius(9.dp.toPx(), 9.dp.toPx()))
        val pLbl = measurer.measure(
            pillTxt,
            TextStyle(
                color = if (colors.isDark) Color(0xFF0B0D12) else Color.White,
                fontSize = 7.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
            ),
        )
        drawText(pLbl, topLeft = Offset(px - pLbl.size.width * 0.5f, y1 - pLbl.size.height * 0.5f))

        val antiMsg = if (isPlain) {
            if (ru) "⚠ открытый UDP (риск подмены)" else "⚠ unencrypted UDP (spoof risk)"
        } else {
            if (ru) "← anti-rebinding ✓ · зашифровано" else "← anti-rebinding ✓ · encrypted"
        }
        val am = measurer.measure(antiMsg, TextStyle(color = priCol, fontSize = 7.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis, constraints = Constraints(maxWidth = max(40f, zW - 8.dp.toPx()).toInt()))
        drawText(am, topLeft = Offset((l1Start + l1End - am.size.width) * 0.5f, y1 + 12.dp.toPx()))

        // Lane 2: Bootstrap / Fallback
        val allowPlainFb = fallbackLabel.contains("udp", ignoreCase = true) || fallbackLabel.contains("plain", ignoreCase = true)
        val fbCol = if (allowPlainFb) colors.warnFg else colors.cyanFg
        drawLine(fbCol.copy(alpha = 0.35f), Offset(l1Start + 4.dp.toPx(), y2), Offset(l1End - 4.dp.toPx(), y2), 1.8.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_4_4)
        val fbW = min(168.dp.toPx(), max(90.dp.toPx(), zW - 12.dp.toPx()))
        with(BootfiDiagramDraw) {
            drawDiagramNodeCard((l1Start + l1End - fbW) * 0.5f, y2 - 12.dp.toPx(), fbW, 24.dp.toPx(), (if (ru) "Резерв: " else "Fallback: ") + fallbackLabel, null, null, fbCol, colors, measurer, alignCenter = true)
        }

        // Lane 3: Plain UDP :53 / IPv6 leak shield
        val shieldX = lerp(l1Start, l1End, 0.55f)
        drawLine(colors.errFg.copy(alpha = 0.32f), Offset(l1Start, y3), Offset(shieldX - 4.dp.toPx(), y3), 1.5.dp.toPx(), pathEffect = BootfiDiagramDraw.DASH_3_3)
        val ux = lerp(l1Start + 6.dp.toPx(), shieldX - 8.dp.toPx(), (t * 0.62f) % 1f)
        drawCircle(colors.errFg, 3.5.dp.toPx(), Offset(ux, y3))
        drawLine(colors.errFg, Offset(shieldX, y3 - 10.dp.toPx()), Offset(shieldX, y3 + 10.dp.toPx()), 2.8.dp.toPx(), StrokeCap.Round)
        val leakTxt = if (ru) "UDP :53 утечка → ✕" else "UDP :53 leak → ✕"
        val lr = measurer.measure(leakTxt, TextStyle(color = colors.errFg, fontSize = 7.2.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace))
        drawText(lr, topLeft = Offset(shieldX + 8.dp.toPx(), y3 - lr.size.height * 0.5f))
    }
}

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
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = !hasRealHist)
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
        with(BootfiDiagramDraw) { drawDotGrid(colors, 18.dp.toPx()) }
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
        val bars = if (hasRealHist) histogram.take(12) else List(12) { idx ->
            (0.42f + 0.35f * sin(idx * 0.7f + tState.floatValue * 0.8f)).coerceIn(0.1f, 0.98f)
        }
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
