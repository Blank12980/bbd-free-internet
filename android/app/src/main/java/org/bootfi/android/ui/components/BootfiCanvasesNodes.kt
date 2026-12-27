package org.bootfi.android.ui.components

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
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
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
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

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
