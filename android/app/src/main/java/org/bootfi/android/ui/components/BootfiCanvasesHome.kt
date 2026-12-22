package org.bootfi.android.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.ServiceAvailabilitySummary
import org.bootfi.android.model.ServiceCheckStatus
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

private val ORBIT_TILTS = floatArrayOf(-24f, 18f, 64f)

private fun shortServiceCode(category: String): String {
    val c = category.trim().lowercase(Locale.ROOT)
    return when {
        c.contains("youtube") -> "YT"
        c.contains("telegram") -> "TG"
        c.contains("discord") -> "DC"
        c.contains("whatsapp") -> "WA"
        c.contains("chatgpt") || c.contains("openai") || c == "ai" -> "AI"
        c.contains("instagram") -> "IG"
        else -> category.take(2).uppercase(Locale.ROOT)
    }
}

/**
 * #2 `hero-orb`: standalone BootfiLogo (NO outer circle/ring/badge) with radial aura,
 * upward directional torch radio arcs, 3 slowly rotating elliptical orbits with 18 tri-color comets,
 * periodic outer ripples, curved Santa hat, zero Composable-body clock reads, and proper button semantics.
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
    holdProgress: Float = 0f,
    accessibilityLabel: String = "Toggle BootFI",
) {
    val colors = LocalBootfiColors.current
    val motionCfg = LocalBootfiMotionConfig.current
    val effectiveReduced = reducedMotion || motionCfg.reducedMotion
    val tState = rememberCanvasClock(
        reducedMotion = effectiveReduced,
        slowMotion = slowMotion,
        density = density,
        active = isActive || isProbing || holdProgress > 0f,
    )
    var rippleEpoch by remember { mutableFloatStateOf(-10f) }
    var rippleClockRef by remember { mutableFloatStateOf(0f) }
    val hatPath = remember { Path() }
    val haloColor = when (holiday) {
        SeasonalThemeId.NEW_YEAR -> Color(0xFF38BDF8)
        SeasonalThemeId.HALLOWEEN -> Color(0xFFFF8A3D)
        SeasonalThemeId.CODER_DAY -> Color(0xFF4ADE80)
        SeasonalThemeId.SPRING -> Color(0xFFF472B6)
        SeasonalThemeId.APRIL_FOOLS -> Color(0xFFF59E0B)
        SeasonalThemeId.NONE -> tint
    }
    val orbitCount = when (density) {
        MotionDensity.REDUCED -> 1
        MotionDensity.ECO -> 2
        else -> 3
    }
    val cometsPerOrbit = when (density) {
        MotionDensity.REDUCED -> 0
        MotionDensity.ECO -> 3
        MotionDensity.BALANCED -> 4
        MotionDensity.MAX -> 6
    }

    val breathScale = if (effectiveReduced || !isActive) {
        1f
    } else {
        val inf = rememberInfiniteTransition(label = "hero_breath")
        val s by inf.animateFloat(
            initialValue = 0.985f,
            targetValue = 1.028f,
            animationSpec = infiniteRepeatable(
                animation = tween(if (slowMotion) 4800 else 2200, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "hero_breath_scale",
        )
        s
    }

    Box(
        modifier = modifier
            .width(256.dp)
            .height(248.dp)
            .semantics {
                role = Role.Button
                contentDescription = accessibilityLabel
            }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = {
                    rippleClockRef = tState.floatValue
                    rippleEpoch = tState.floatValue
                    onClick()
                },
            ),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val t = tState.floatValue
            val w = size.width
            val h = size.height
            if (w < 2f || h < 2f) return@Canvas
            val cx = w * 0.5f
            val cy = h * 0.5f
            val maxR = min(w, h) * 0.47f
            val logoScale = 132.dp.toPx() / 760f

            val shakeX = if (holdProgress > 0.05f) sin(t * 58f) * holdProgress * 3.dp.toPx() else 0f
            val c = Offset(cx + shakeX, cy)

            if (!colors.isHighContrast) {
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            haloColor.copy(alpha = if (isActive) 0.24f else 0.11f),
                            haloColor.copy(alpha = 0f),
                        ),
                        center = c,
                        radius = maxR * 1.06f,
                    ),
                    radius = maxR * 1.06f,
                    center = c,
                )
            }

            // Periodic outer ambient ripple
            if (isActive || isProbing) {
                val pU = (t * (if (isProbing) 0.55f else 0.28f)) % 1f
                drawCircle(
                    color = haloColor.copy(alpha = (1f - pU) * 0.26f),
                    radius = maxR * (0.66f + 0.38f * pU),
                    center = c,
                    style = Stroke(width = 1.4.dp.toPx()),
                )
            }

            // Upward directional radio arcs emitted from the raised torch (-140deg .. -40deg)
            if (isActive || isProbing) {
                val torchOrigin = Offset(c.x - 140f * logoScale, c.y - 305f * logoScale)
                val waveCount = if (isProbing) 3 else 2
                for (i in 0 until waveCount) {
                    val u = ((t * (if (isProbing) 0.72f else 0.44f)) + i.toFloat() / waveCount) % 1f
                    val r = (8f + 34f * u).dp.toPx()
                    val alpha = (1f - u) * if (isProbing) 0.65f else 0.48f
                    drawArc(
                        color = haloColor.copy(alpha = alpha),
                        startAngle = -140f,
                        sweepAngle = 100f,
                        useCenter = false,
                        topLeft = Offset(torchOrigin.x - r, torchOrigin.y - r),
                        size = Size(r * 2f, r * 2f),
                        style = Stroke(width = 1.8.dp.toPx(), cap = StrokeCap.Round),
                    )
                }
            }

            // Tap ripple ring (guard against clock reset)
            val ripAge = if (t >= rippleClockRef) t - rippleEpoch else -1f
            if (ripAge in 0f..0.75f) {
                val ru = ripAge / 0.75f
                drawCircle(
                    color = haloColor.copy(alpha = (1f - ru) * 0.62f),
                    radius = maxR * (0.48f + 0.56f * ru),
                    center = c,
                    style = Stroke(width = 2.2.dp.toPx()),
                )
            }

            // 3 slowly rotating wide orbits strictly outside the standalone emblem
            val cometColors = arrayOf(haloColor, colors.cyanFg, colors.okFg)
            for (i in 0 until orbitCount) {
                val rx = maxR * (0.86f + i * 0.04f)
                val ry = maxR * (0.72f + (i % 2) * 0.06f)
                val tilt = ORBIT_TILTS[i % ORBIT_TILTS.size] + (if (effectiveReduced) 0f else t * (if (i % 2 == 0) 4f else -3.5f))
                rotate(degrees = tilt, pivot = c) {
                    drawOval(
                        color = haloColor.copy(alpha = if (colors.isHighContrast) 0.35f else 0.18f - i * 0.02f),
                        topLeft = Offset(c.x - rx, c.y - ry),
                        size = Size(rx * 2f, ry * 2f),
                        style = Stroke(width = 1.dp.toPx()),
                    )
                    for (k in 0 until cometsPerOrbit) {
                        val dir = if (i % 2 == 0) 1f else -1f
                        val baseAng = t * (0.55f + i * 0.18f) * dir + (k * 2f * PI.toFloat() / cometsPerOrbit)
                        val cometColor = cometColors[(i + k) % cometColors.size]
                        for (tail in 2 downTo 0) {
                            val a = baseAng - tail * 0.08f * dir
                            val dot = Offset(c.x + cos(a) * rx, c.y + sin(a) * ry)
                            val f = 1f - tail * 0.30f
                            drawCircle(
                                color = cometColor.copy(alpha = (if (isActive || isProbing) 0.86f else 0.34f) * f * f),
                                radius = (1.6f + 1.2f * f).dp.toPx(),
                                center = dot,
                            )
                        }
                    }
                }
            }

            // Hold-to-stop burn arc under Lockdown
            if (holdProgress > 0.01f) {
                val br = maxR * 0.96f
                drawArc(
                    color = colors.errFg,
                    startAngle = -90f,
                    sweepAngle = 360f * holdProgress.coerceIn(0f, 1f),
                    useCenter = false,
                    topLeft = Offset(c.x - br, c.y - br),
                    size = Size(br * 2f, br * 2f),
                    style = Stroke(width = 4.5.dp.toPx(), cap = StrokeCap.Round),
                )
            }
        }

        // Standalone BootfiLogo — NO outer circle/ring/background, breathes via graphicsLayer
        BootfiLogo(
            size = 132.dp,
            tint = if (holdProgress > 0.05f) colors.errFg else tint,
            modifier = Modifier.graphicsLayer {
                scaleX = breathScale
                scaleY = breathScale
            },
        )

        if (holiday == SeasonalThemeId.NEW_YEAR) {
            // Curved tilted Santa cap sitting atop the crown
            Canvas(modifier = Modifier.fillMaxSize()) {
                val logoScale = 132.dp.toPx() / 760f
                val capX = size.width * 0.5f + 8f * logoScale
                val capY = size.height * 0.5f - 205f * logoScale
                rotate(degrees = 10f, pivot = Offset(capX, capY)) {
                    hatPath.reset()
                    hatPath.moveTo(capX - 18.dp.toPx(), capY + 4.dp.toPx())
                    hatPath.quadraticTo(capX, capY - 28.dp.toPx(), capX + 24.dp.toPx(), capY - 12.dp.toPx())
                    hatPath.lineTo(capX + 18.dp.toPx(), capY + 4.dp.toPx())
                    hatPath.close()
                    drawPath(hatPath, color = Color(0xFFEF4444))
                    drawCircle(color = Color(0xFFF8FAFC), radius = 4.5.dp.toPx(), center = Offset(capX + 24.dp.toPx(), capY - 11.dp.toPx()))
                    drawRoundRect(
                        color = Color(0xFFF8FAFC),
                        topLeft = Offset(capX - 20.dp.toPx(), capY + 1.dp.toPx()),
                        size = Size(40.dp.toPx(), 6.5.dp.toPx()),
                        cornerRadius = CornerRadius(3.5.dp.toPx(), 3.5.dp.toPx()),
                    )
                }
            }
        }
    }
}

/**
 * #3 `service-avail`: segmented bar on TOP, smooth high-res QRS ECG wave on BOTTOM.
 * Matches `dev/design_v2` `canvases-home.js:244-303`.
 */
@Composable
fun ServiceAvailabilityCanvas(
    percent: Int,
    toneColor: Color,
    isProbing: Boolean,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    modifier: Modifier = Modifier,
    hostStatuses: List<ServiceCheckStatus> = emptyList(),
) {
    val colors = LocalBootfiColors.current
    val tState = rememberCanvasClock(
        reducedMotion = reducedMotion,
        slowMotion = slowMotion,
        active = isProbing || percent > 0,
    )
    val ecgPath = remember { Path() }
    Canvas(modifier = modifier) {
        if (size.width < 4f || size.height < 4f) return@Canvas
        val t = tState.floatValue
        val w = size.width
        val h = size.height

        // Top per-check segmented availability bar
        val segCount = if (hostStatuses.isNotEmpty()) hostStatuses.size.coerceAtMost(8) else 6
        val gap = 2.5.dp.toPx()
        val segW = max(2f, (w - gap * (segCount - 1)) / segCount)
        val segY = 2.dp.toPx()
        val segH = max(4.dp.toPx(), h * 0.22f)
        val litCount = ((percent / 100f) * segCount).roundToInt()
        for (i in 0 until segCount) {
            val segColor = when {
                isProbing && hostStatuses.isEmpty() -> {
                    val active = (t * 6f).toInt() % segCount == i
                    if (active) colors.cyanFg else colors.border
                }
                isProbing -> {
                    val active = (t * 6f).toInt() % segCount == i
                    if (active) colors.cyanFg else toneColor.copy(alpha = 0.35f)
                }
                hostStatuses.isNotEmpty() -> when (hostStatuses[i]) {
                    ServiceCheckStatus.OK_DIRECT,
                    ServiceCheckStatus.OK_WITH_DESYNC,
                    ServiceCheckStatus.OK_VIA_SMART_DNS,
                    ServiceCheckStatus.OK_VIA_PROXY,
                    -> colors.okFg
                    ServiceCheckStatus.OK_VIA_RELAY -> colors.cyanFg
                    ServiceCheckStatus.DPI_THROTTLE_16K,
                    ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    -> colors.warnFg
                    else -> colors.errFg
                }
                i < litCount -> toneColor
                else -> colors.border
            }
            val sx = i * (segW + gap)
            drawRoundRect(
                color = segColor,
                topLeft = Offset(sx, segY),
                size = Size(segW, segH),
                cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
            )
        }

        // Bottom smooth high-resolution ECG traveling QRS pulse (48 samples)
        val baseEcgY = h * 0.68f
        val samples = 48
        val pulseCenter = ((t * (if (isProbing) 1.3f else 0.55f)) % 1.3f) - 0.15f
        ecgPath.reset()
        for (i in 0..samples) {
            val u = i / samples.toFloat()
            val x = u * w
            val d = u - pulseCenter
            val amp = when {
                isProbing -> sin(u * 16f - t * 8f) * h * 0.20f
                percent >= 70 && d in -0.065f..0.065f -> -sin(((d + 0.065f) / 0.13f) * PI.toFloat()) * h * 0.26f
                percent in 35..69 -> sin(u * 18f - t * 3.5f) * h * 0.13f
                percent in 1..34 -> sin(u * 8f - t * 2f) * h * 0.07f
                else -> 0f
            }
            val y = baseEcgY + amp
            if (i == 0) ecgPath.moveTo(x, y) else ecgPath.lineTo(x, y)
        }
        drawPath(
            path = ecgPath,
            color = toneColor.copy(alpha = if (percent > 0 || isProbing) 0.90f else 0.28f),
            style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round),
        )
    }
}

/**
 * #4 `service-breakdown`: multi-colored donut arcs + localized center label +
 * right-hand per-host horizontal progress bars matching `design_v2` `canvases-home.js:306-380`.
 */
@Composable
fun ServiceBreakdownCanvas(
    summary: ServiceAvailabilitySummary,
    toneColor: Color,
    reducedMotion: Boolean,
    slowMotion: Boolean,
    measurer: TextMeasurer,
    modifier: Modifier = Modifier,
    isProbing: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val motionCfg = LocalBootfiMotionConfig.current
    val effectiveReduced = reducedMotion || motionCfg.reducedMotion
    val isRussian = isRussianLocale(LocalConfiguration.current)
    val sharedMeasurer = if (LocalBootfiTextMeasurer.current != null) rememberSharedTextMeasurer() else measurer
    val tState = rememberCanvasClock(
        reducedMotion = effectiveReduced,
        slowMotion = slowMotion,
        active = isProbing,
        isOverlayCanvas = true,
    )
    val availTitle = if (isRussian) "Доступность" else "Availability"
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 4f || size.height < 4f) return@Canvas
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
        val t = tState.floatValue
        val w = size.width
        val h = size.height
        val pad = 14.dp.toPx()
        val r = min(50.dp.toPx(), h * 0.36f)
        val cx = pad + r + 8.dp.toPx()
        val cy = h * 0.5f

        drawCircle(color = colors.border, radius = r, center = Offset(cx, cy), style = Stroke(width = 10.dp.toPx()))

        val hosts = summary.hostChecks
        if (hosts.isEmpty()) {
            val sweep = 360f * (summary.percent.coerceIn(0, 100) / 100f)
            drawArc(
                color = toneColor,
                startAngle = -90f,
                sweepAngle = sweep,
                useCenter = false,
                topLeft = Offset(cx - r, cy - r),
                size = Size(r * 2f, r * 2f),
                style = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Round),
            )
        } else {
            val gapDeg = if (hosts.size > 1) 4f else 0f
            val sliceDeg = (360f - gapDeg * hosts.size) / hosts.size
            var angle = -90f
            for (hc in hosts) {
                val segCol = when (hc.status) {
                    ServiceCheckStatus.OK_DIRECT,
                    ServiceCheckStatus.OK_WITH_DESYNC,
                    ServiceCheckStatus.OK_VIA_PROXY,
                    ServiceCheckStatus.OK_VIA_SMART_DNS,
                    -> colors.okFg
                    ServiceCheckStatus.OK_VIA_RELAY -> colors.cyanFg
                    ServiceCheckStatus.DPI_THROTTLE_16K,
                    ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    -> colors.warnFg
                    else -> colors.errFg
                }
                drawArc(
                    color = segCol,
                    startAngle = angle,
                    sweepAngle = max(4f, sliceDeg),
                    useCenter = false,
                    topLeft = Offset(cx - r, cy - r),
                    size = Size(r * 2f, r * 2f),
                    style = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Butt),
                )
                angle += sliceDeg + gapDeg
            }
        }

        if (isProbing && !effectiveReduced) {
            val ang = t * 2.4f
            val dot = Offset(cx + cos(ang) * (r + 8.dp.toPx()), cy + sin(ang) * (r + 8.dp.toPx()))
            drawCircle(toneColor.copy(alpha = 0.9f), radius = 2.8.dp.toPx(), center = dot)
        }

        val innerMaxW = max(24f, r * 1.55f).toInt()
        val pctRes = sharedMeasurer.measure(
            text = "${summary.percent}%",
            style = TextStyle(color = toneColor, fontSize = 18.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
            maxLines = 1,
            constraints = Constraints(maxWidth = innerMaxW),
        )
        drawText(pctRes, topLeft = Offset(cx - pctRes.size.width * 0.5f, cy - pctRes.size.height * 0.65f))
        val subRes = sharedMeasurer.measure(
            text = availTitle,
            style = TextStyle(color = colors.fgMuted, fontSize = 8.sp, fontWeight = FontWeight.Medium),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = innerMaxW),
        )
        drawText(subRes, topLeft = Offset(cx - subRes.size.width * 0.5f, cy + pctRes.size.height * 0.30f))

        // Right-hand host rows with horizontal progress bars matching design_v2
        val rightX = cx + r + 20.dp.toPx()
        val rightW = (w - rightX - pad).coerceAtLeast(0f)
        if (rightW < 40.dp.toPx()) return@Canvas
        val visibleHosts = hosts.take(6)
        if (visibleHosts.isEmpty()) {
            val lRes = sharedMeasurer.measure(
                text = "${summary.passedChecks}/${summary.totalChecks} OK",
                style = TextStyle(color = colors.fgMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace),
                maxLines = 1,
                constraints = Constraints(maxWidth = rightW.toInt()),
            )
            drawText(lRes, topLeft = Offset(rightX, cy - lRes.size.height * 0.5f))
        } else {
            val rowH = min(26.dp.toPx(), (h - pad * 2f) / visibleHosts.size)
            val startY = (h - rowH * visibleHosts.size) * 0.5f
            visibleHosts.forEachIndexed { idx, hc ->
                val ry = startY + idx * rowH
                val (hCol, fillFrac) = when (hc.status) {
                    ServiceCheckStatus.OK_DIRECT,
                    ServiceCheckStatus.OK_WITH_DESYNC,
                    ServiceCheckStatus.OK_VIA_PROXY,
                    ServiceCheckStatus.OK_VIA_SMART_DNS,
                    -> colors.okFg to 1f
                    ServiceCheckStatus.OK_VIA_RELAY -> colors.cyanFg to 0.85f
                    ServiceCheckStatus.DPI_THROTTLE_16K,
                    ServiceCheckStatus.SERVICE_UNAVAILABLE,
                    -> colors.warnFg to 0.45f
                    else -> colors.errFg to 0.14f
                }
                val badge = when {
                    hc.httpStatus != null -> "${hc.httpStatus}"
                    hc.status == ServiceCheckStatus.OK_DIRECT -> "OK"
                    hc.status == ServiceCheckStatus.OK_WITH_DESYNC -> "DPI"
                    hc.status == ServiceCheckStatus.OK_VIA_RELAY -> "WS"
                    hc.status == ServiceCheckStatus.OK_VIA_PROXY -> "PRX"
                    else -> "ERR"
                }
                val bRes = sharedMeasurer.measure(
                    text = badge,
                    style = TextStyle(color = hCol, fontSize = 8.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace),
                    maxLines = 1,
                )
                val hName = sharedMeasurer.measure(
                    text = hc.host,
                    style = TextStyle(color = colors.fg, fontSize = 8.5.sp, fontFamily = FontFamily.Monospace),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    constraints = Constraints(maxWidth = max(20f, rightW - bRes.size.width - 8.dp.toPx()).toInt()),
                )
                drawText(hName, topLeft = Offset(rightX, ry + 2.dp.toPx()))
                drawText(bRes, topLeft = Offset(rightX + rightW - bRes.size.width, ry + 2.dp.toPx()))

                val barY = ry + hName.size.height + 3.dp.toPx()
                val barH = 4.dp.toPx()
                if (barY + barH < ry + rowH) {
                    drawRoundRect(
                        color = colors.surfaceHighest,
                        topLeft = Offset(rightX, barY),
                        size = Size(rightW, barH),
                        cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
                    )
                    drawRoundRect(
                        color = hCol,
                        topLeft = Offset(rightX, barY),
                        size = Size(max(4.dp.toPx(), rightW * fillFrac), barH),
                        cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx()),
                    )
                }
            }
        }
    }
}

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
    val tState = rememberCanvasClock(reducedMotion = reducedMotion, slowMotion = slowMotion, active = isActive)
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
        with(BootfiDiagramDraw) { drawDotGrid(colors) }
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
            val t = tState.floatValue
            for (i in fallbackDown.indices) {
                val v = if (isActive) downMbps * (0.7f + 0.16f * sin(i * 0.5f + t)) else 0f
                fallbackDown[i] = v
                if (v > maxDown) maxDown = v
            }
        } else {
            for (i in 0 until n) if (downSamples[i] > maxDown) maxDown = downSamples[i]
        }
        if (!useRealUp) {
            val t = tState.floatValue
            for (i in fallbackUp.indices) {
                val v = if (isActive) upMbps * (0.7f + 0.16f * cos(i * 0.5f + t)) else 0f
                fallbackUp[i] = v
                if (v > maxUp) maxUp = v
            }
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
        val barW = max(1.5f, innerW / n - 2f)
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
            val bh = (dv / peak).coerceIn(0f, 1f) * chartH * 0.48f
            if (bh > 1f) {
                drawRect(colors.accentFg.copy(alpha = 0.08f), Offset(x - barW * 0.5f, baseY - bh), Size(barW, bh))
            }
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
