package org.bootfi.android.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

internal fun lerp(a: Float, b: Float, t: Float): Float = a + (b - a) * t

internal fun nodeKindShortLabel(kind: NodeKind): String = when (kind) {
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
    is NodeKind.Plugin -> "PLUGIN"
}

internal data class TopologyHitRect(val id: String, val rect: Rect)

internal fun DrawScope.drawPacketPill(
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
