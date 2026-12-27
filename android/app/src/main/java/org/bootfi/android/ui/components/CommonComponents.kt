package org.bootfi.android.ui.components

import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchColors
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.R
import org.bootfi.android.ui.theme.BootfiExtendedColors
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale

fun isRussianLocale(configuration: Configuration): Boolean {
    val locale = if (!configuration.locales.isEmpty) configuration.locales[0] else Locale.getDefault()
    return locale.language.equals("ru", ignoreCase = true)
}

@Composable
fun isRussianLocale(): Boolean = isRussianLocale(LocalConfiguration.current)

fun safeStartActivity(
    context: Context,
    intent: Intent,
    onFailure: (() -> Unit)? = null,
): Boolean {
    return runCatching {
        context.startActivity(intent)
        true
    }.getOrElse {
        onFailure?.invoke()
        false
    }
}

@Composable
fun bootfiSwitchColors(colors: BootfiExtendedColors = LocalBootfiColors.current): SwitchColors =
    SwitchDefaults.colors(
        checkedThumbColor = colors.onAccent,
        checkedTrackColor = colors.accent,
        checkedBorderColor = if (colors.isHighContrast) colors.borderStrong else colors.accentBorder,
        uncheckedThumbColor = colors.borderStrong,
        uncheckedTrackColor = colors.surfaceHighest,
        uncheckedBorderColor = colors.borderStrong,
    )

@Composable
fun BootfiSwitch(
    checked: Boolean,
    onCheckedChange: ((Boolean) -> Unit)?,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val colors = LocalBootfiColors.current
    Switch(
        checked = checked,
        onCheckedChange = onCheckedChange,
        enabled = enabled,
        modifier = modifier,
        thumbContent = if (checked) {
            {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = colors.accent,
                    modifier = Modifier.size(14.dp),
                )
            }
        } else {
            null
        },
        colors = bootfiSwitchColors(colors),
    )
}

/** Crisp brand vector glyphs matching `design_v2` `icons.js` `serviceGlyphs` (no single-letter placeholders). */
@Composable
fun ServiceBrandIcon(
    category: String,
    size: Dp = 32.dp,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val cat = category.trim().lowercase(Locale.ROOT)
    val (bgColor, fgColor) = when {
        cat.contains("youtube") -> Color(0x29EF4444) to (if (colors.isDark) Color(0xFFF87171) else Color(0xFFDC2626))
        cat.contains("telegram") -> Color(0x2938BDF8) to (if (colors.isDark) Color(0xFF38BDF8) else Color(0xFF0284C7))
        cat.contains("discord") -> Color(0x2E818CF8) to (if (colors.isDark) Color(0xFF818CF8) else Color(0xFF4F46E5))
        cat.contains("whatsapp") -> Color(0x2934D399) to (if (colors.isDark) Color(0xFF34D399) else Color(0xFF059669))
        cat.contains("chatgpt") || cat.contains("openai") || cat == "ai" -> Color(0x29A78BFA) to (if (colors.isDark) Color(0xFFA78BFA) else Color(0xFF7C3AED))
        cat.contains("instagram") -> Color(0x29F472B6) to (if (colors.isDark) Color(0xFFF472B6) else Color(0xFFDB2777))
        else -> Color(0x2422D3EE) to (if (colors.isDark) Color(0xFF22D3EE) else Color(0xFF0891B2))
    }
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(10.dp))
            .background(if (colors.isHighContrast) colors.surface else bgColor)
            .let { m -> if (colors.isHighContrast) m.border(colors.borderWidth, fgColor, RoundedCornerShape(10.dp)) else m },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size * 0.56f)) {
            val w = this.size.width
            val h = this.size.height
            val sw = w * 0.085f
            val stroke = Stroke(width = sw, cap = StrokeCap.Round, join = StrokeJoin.Round)
            when {
                cat.contains("youtube") -> {
                    drawRoundRect(
                        color = fgColor,
                        topLeft = Offset(w * 0.08f, h * 0.22f),
                        size = Size(w * 0.84f, h * 0.56f),
                        cornerRadius = CornerRadius(w * 0.18f, w * 0.18f),
                        style = stroke,
                    )
                    val play = Path().apply {
                        moveTo(w * 0.42f, h * 0.37f)
                        lineTo(w * 0.65f, h * 0.50f)
                        lineTo(w * 0.42f, h * 0.63f)
                        close()
                    }
                    drawPath(play, color = fgColor)
                }
                cat.contains("telegram") -> {
                    val plane = Path().apply {
                        moveTo(w * 0.90f, h * 0.18f)
                        lineTo(w * 0.10f, h * 0.49f)
                        lineTo(w * 0.38f, h * 0.59f)
                        lineTo(w * 0.78f, h * 0.31f)
                        lineTo(w * 0.48f, h * 0.67f)
                        lineTo(w * 0.72f, h * 0.84f)
                        close()
                    }
                    drawPath(plane, color = fgColor, style = stroke)
                }
                cat.contains("discord") -> {
                    val body = Path().apply {
                        moveTo(w * 0.28f, h * 0.29f)
                        quadraticTo(w * 0.50f, h * 0.20f, w * 0.72f, h * 0.29f)
                        lineTo(w * 0.83f, h * 0.72f)
                        quadraticTo(w * 0.72f, h * 0.80f, w * 0.58f, h * 0.81f)
                        lineTo(w * 0.54f, h * 0.72f)
                        lineTo(w * 0.46f, h * 0.72f)
                        lineTo(w * 0.42f, h * 0.81f)
                        quadraticTo(w * 0.28f, h * 0.80f, w * 0.17f, h * 0.72f)
                        close()
                    }
                    drawPath(body, color = fgColor, style = stroke)
                    drawCircle(fgColor, radius = w * 0.065f, center = Offset(w * 0.39f, h * 0.53f))
                    drawCircle(fgColor, radius = w * 0.065f, center = Offset(w * 0.61f, h * 0.53f))
                }
                cat.contains("whatsapp") -> {
                    val bubble = Path().apply {
                        moveTo(w * 0.50f, h * 0.12f)
                        cubicTo(w * 0.74f, h * 0.12f, w * 0.89f, h * 0.28f, w * 0.89f, h * 0.50f)
                        cubicTo(w * 0.89f, h * 0.72f, w * 0.72f, h * 0.87f, w * 0.50f, h * 0.87f)
                        lineTo(w * 0.36f, h * 0.84f)
                        lineTo(w * 0.14f, h * 0.89f)
                        lineTo(w * 0.20f, h * 0.68f)
                        cubicTo(w * 0.14f, h * 0.62f, w * 0.12f, h * 0.55f, w * 0.12f, h * 0.50f)
                        cubicTo(w * 0.12f, h * 0.28f, w * 0.28f, h * 0.12f, w * 0.50f, h * 0.12f)
                        close()
                    }
                    drawPath(bubble, color = fgColor, style = stroke)
                    val phone = Path().apply {
                        moveTo(w * 0.39f, h * 0.38f)
                        quadraticTo(w * 0.43f, h * 0.56f, w * 0.62f, h * 0.62f)
                    }
                    drawPath(phone, color = fgColor, style = Stroke(width = sw * 1.15f, cap = StrokeCap.Round))
                }
                cat.contains("chatgpt") || cat.contains("openai") || cat == "ai" -> {
                    val star = Path().apply {
                        moveTo(w * 0.50f, h * 0.10f)
                        lineTo(w * 0.61f, h * 0.39f)
                        lineTo(w * 0.90f, h * 0.50f)
                        lineTo(w * 0.61f, h * 0.61f)
                        lineTo(w * 0.50f, h * 0.90f)
                        lineTo(w * 0.39f, h * 0.61f)
                        lineTo(w * 0.10f, h * 0.50f)
                        lineTo(w * 0.39f, h * 0.39f)
                        close()
                    }
                    drawPath(star, color = fgColor, style = stroke)
                }
                cat.contains("instagram") -> {
                    drawRoundRect(
                        color = fgColor,
                        topLeft = Offset(w * 0.14f, h * 0.14f),
                        size = Size(w * 0.72f, h * 0.72f),
                        cornerRadius = CornerRadius(w * 0.21f, w * 0.21f),
                        style = stroke,
                    )
                    drawCircle(fgColor, radius = w * 0.16f, center = Offset(w * 0.50f, h * 0.50f), style = stroke)
                    drawCircle(fgColor, radius = w * 0.045f, center = Offset(w * 0.70f, h * 0.30f))
                }
                else -> {
                    val roof = Path().apply {
                        moveTo(w * 0.12f, h * 0.38f)
                        lineTo(w * 0.50f, h * 0.16f)
                        lineTo(w * 0.88f, h * 0.38f)
                    }
                    drawPath(roof, color = fgColor, style = stroke)
                    drawLine(fgColor, Offset(w * 0.22f, h * 0.44f), Offset(w * 0.22f, h * 0.76f), strokeWidth = sw, cap = StrokeCap.Round)
                    drawLine(fgColor, Offset(w * 0.41f, h * 0.44f), Offset(w * 0.41f, h * 0.76f), strokeWidth = sw, cap = StrokeCap.Round)
                    drawLine(fgColor, Offset(w * 0.59f, h * 0.44f), Offset(w * 0.59f, h * 0.76f), strokeWidth = sw, cap = StrokeCap.Round)
                    drawLine(fgColor, Offset(w * 0.78f, h * 0.44f), Offset(w * 0.78f, h * 0.76f), strokeWidth = sw, cap = StrokeCap.Round)
                    drawLine(fgColor, Offset(w * 0.12f, h * 0.82f), Offset(w * 0.88f, h * 0.82f), strokeWidth = sw, cap = StrokeCap.Round)
                }
            }
        }
    }
}

enum class SemanticTone {
    PROTECTED,
    DIRECT,
    WARNING,
    BLOCKED,
    NEUTRAL,
    DEGRADED,
    CYAN,
    VIOLET,
}

@Composable
fun BootfiLogo(
    size: Dp = 24.dp,
    tint: Color = LocalBootfiColors.current.fg,
    modifier: Modifier = Modifier,
) {
    Icon(
        painter = painterResource(R.drawable.ic_bootfi_logo),
        contentDescription = stringResource(R.string.app_name),
        tint = tint,
        modifier = modifier.size(size),
    )
}

@Composable
fun toneForeground(tone: SemanticTone): Color {
    val c = LocalBootfiColors.current
    return when (tone) {
        SemanticTone.PROTECTED -> c.okFg
        SemanticTone.DIRECT -> c.accentFg
        SemanticTone.WARNING, SemanticTone.DEGRADED -> c.warnFg
        SemanticTone.BLOCKED -> c.errFg
        SemanticTone.CYAN -> c.cyanFg
        SemanticTone.VIOLET -> c.violetFg
        SemanticTone.NEUTRAL -> c.neutralFg
    }
}

@Composable
fun toneBackground(tone: SemanticTone): Color {
    val c = LocalBootfiColors.current
    return when (tone) {
        SemanticTone.PROTECTED -> c.okBg
        SemanticTone.DIRECT -> c.accentSoft
        SemanticTone.WARNING, SemanticTone.DEGRADED -> c.warnBg
        SemanticTone.BLOCKED -> c.errBg
        SemanticTone.CYAN -> c.cyanBg
        SemanticTone.VIOLET -> c.violetBg
        SemanticTone.NEUTRAL -> c.neutralBg
    }
}

@Composable
fun StatusDot(
    tone: SemanticTone,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .size(8.dp)
            .clip(CircleShape)
            .background(toneForeground(tone)),
    )
}

/** M3 Expressive pill tag with semantic container background and HC border. */
@Composable
fun InlineStatusTag(
    text: String,
    tone: SemanticTone,
    mono: Boolean = false,
    showDot: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val fg = toneForeground(tone)
    val bg = toneBackground(tone)
    val largeFont = LocalDensity.current.fontScale >= 1.5f
    val shape = RoundedCornerShape(8.dp)
    Row(
        modifier = modifier
            .clip(shape)
            .background(bg)
            .let { m -> if (colors.isHighContrast) m.border(colors.borderWidth, fg, shape) else m }
            .padding(horizontal = 9.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        if (showDot) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(fg),
            )
        }
        Text(
            text = text,
            color = fg,
            style = if (mono) BootfiMonoStyle.copy(fontSize = 11.5.sp) else MaterialTheme.typography.labelMedium.copy(fontSize = 11.5.sp),
            fontWeight = FontWeight.SemiBold,
            maxLines = if (largeFont) 3 else 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Places [titleContent] and [trailingContent] side-by-side when [trailingContent] fits within
 * 48% of available width; otherwise cleanly stacks [trailingContent] below so titles never
 * collapse into narrow vertical columns on 360dp phones.
 */
@Composable
fun AdaptiveHeadRow(
    gap: Dp = 8.dp,
    titleContent: @Composable () -> Unit,
    trailingContent: @Composable () -> Unit,
) {
    val gapPx = with(LocalDensity.current) { gap.roundToPx() }
    Layout(
        content = {
            Box { titleContent() }
            Box { trailingContent() }
        },
        modifier = Modifier.fillMaxWidth(),
    ) { measurables, constraints ->
        val maxW = constraints.maxWidth
        val trailingPlaceable = measurables[1].measure(
            constraints.copy(minWidth = 0, minHeight = 0),
        )
        val stack = trailingPlaceable.width > (maxW * 0.48f).toInt() ||
            (maxW - trailingPlaceable.width - gapPx) < (maxW * 0.36f).toInt()
        if (stack) {
            val titlePlaceable = measurables[0].measure(
                constraints.copy(minWidth = 0, maxWidth = maxW, minHeight = 0),
            )
            val totalH = titlePlaceable.height + gapPx + trailingPlaceable.height
            layout(maxW, totalH) {
                titlePlaceable.placeRelative(0, 0)
                trailingPlaceable.placeRelative(0, titlePlaceable.height + gapPx)
            }
        } else {
            val titleMaxW = (maxW - trailingPlaceable.width - gapPx).coerceAtLeast(0)
            val titlePlaceable = measurables[0].measure(
                constraints.copy(minWidth = 0, maxWidth = titleMaxW, minHeight = 0),
            )
            val totalH = maxOf(titlePlaceable.height, trailingPlaceable.height)
            layout(maxW, totalH) {
                titlePlaceable.placeRelative(0, (totalH - titlePlaceable.height) / 2)
                trailingPlaceable.placeRelative(
                    maxW - trailingPlaceable.width,
                    (totalH - trailingPlaceable.height) / 2,
                )
            }
        }
    }
}
