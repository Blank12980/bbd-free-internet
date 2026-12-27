package org.bootfi.android.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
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
import org.bootfi.android.model.ServiceAvailabilitySummary
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

private val ORBIT_TILTS = floatArrayOf(-24f, 18f, 64f)

internal fun shortServiceCode(category: String): String {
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

    val breathScale = if (effectiveReduced || !isActive || motionCfg.overlayPaused) {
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
    val isRussian = isRussianLocale(LocalConfiguration.current)
    val sharedMeasurer = if (LocalBootfiTextMeasurer.current != null) rememberSharedTextMeasurer() else measurer
    val availTitle = if (isRussian) "Доступность" else "Availability"
    Canvas(modifier = modifier.bootfiStageContainer()) {
        if (size.width < 4f || size.height < 4f) return@Canvas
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
