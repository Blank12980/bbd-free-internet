package org.bootfi.android.ui.components

import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchColors
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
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

/** M3 Expressive tonal card (`surfaceLow`, `20.dp` radius, subtle border & `elev1`). */
@Composable
fun BootfiCard(
    modifier: Modifier = Modifier,
    kicker: String? = null,
    title: String? = null,
    trailing: (@Composable () -> Unit)? = null,
    contentPadding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(20.dp)
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = shape,
        color = colors.surfaceLow,
        border = BorderStroke(colors.borderWidth, colors.border),
        shadowElevation = colors.elev1,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(contentPadding),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (kicker != null || title != null || trailing != null) {
                val titleBlock: @Composable () -> Unit = {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        if (!kicker.isNullOrBlank()) {
                            Text(
                                text = kicker.uppercase(),
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.accentFg,
                            )
                        }
                        if (!title.isNullOrBlank()) {
                            Text(
                                text = title,
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.fg,
                            )
                        }
                    }
                }
                if (trailing != null && (kicker != null || title != null)) {
                    AdaptiveHeadRow(
                        gap = 8.dp,
                        titleContent = titleBlock,
                        trailingContent = trailing,
                    )
                } else if (trailing != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        trailing()
                    }
                } else {
                    titleBlock()
                }
            }
            content()
        }
    }
}

/** M3 Expressive filled tonal button (`secondaryContainer`, `999.dp` pill). */
@Composable
fun BootfiTonalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    compact: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val pad = if (compact) {
        PaddingValues(horizontal = 14.dp, vertical = 8.dp)
    } else {
        PaddingValues(horizontal = 20.dp, vertical = 10.dp)
    }
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.secondaryContainer,
            contentColor = colors.onSecondaryContainer,
            disabledContainerColor = colors.secondaryContainer.copy(alpha = 0.45f),
            disabledContentColor = colors.onSecondaryContainer.copy(alpha = 0.45f),
        ),
        border = if (colors.isHighContrast) BorderStroke(colors.borderWidth, colors.borderStrong) else null,
        elevation = null,
        contentPadding = pad,
        modifier = modifier.heightIn(min = 44.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 15.dp else 18.dp))
            Spacer(Modifier.width(if (compact) 6.dp else 8.dp))
        }
        Text(
            text = text,
            style = if (compact) MaterialTheme.typography.labelMedium.copy(fontSize = 12.5.sp) else MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** M3 Expressive soft primary-container button (`accentSoft`, `accentFg`). */
@Composable
fun BootfiSoftButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    compact: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val pad = if (compact) {
        PaddingValues(horizontal = 14.dp, vertical = 8.dp)
    } else {
        PaddingValues(horizontal = 20.dp, vertical = 10.dp)
    }
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.accentSoft,
            contentColor = colors.accentFg,
            disabledContainerColor = colors.accentSoft.copy(alpha = 0.45f),
            disabledContentColor = colors.accentFg.copy(alpha = 0.45f),
        ),
        border = if (colors.isHighContrast) BorderStroke(colors.borderWidth, colors.accentBorder) else null,
        elevation = null,
        contentPadding = pad,
        modifier = modifier.heightIn(min = 44.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 15.dp else 18.dp))
            Spacer(Modifier.width(if (compact) 6.dp else 8.dp))
        }
        Text(
            text = text,
            style = if (compact) MaterialTheme.typography.labelMedium.copy(fontSize = 12.5.sp) else MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** M3 Expressive ghost outlined button (`borderStrong`, `fg`, `999.dp` pill). */
@Composable
fun BootfiGhostButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    compact: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val pad = if (compact) {
        PaddingValues(horizontal = 14.dp, vertical = 8.dp)
    } else {
        PaddingValues(horizontal = 20.dp, vertical = 10.dp)
    }
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, if (enabled) colors.borderStrong else colors.border),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.fg),
        contentPadding = pad,
        modifier = modifier.heightIn(min = 44.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 15.dp else 18.dp))
            Spacer(Modifier.width(if (compact) 6.dp else 8.dp))
        }
        Text(
            text = text,
            style = if (compact) MaterialTheme.typography.labelMedium.copy(fontSize = 12.5.sp) else MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** M3 Expressive danger outline button (`errFg` border and text, `999.dp` pill). */
@Composable
fun BootfiDangerOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    compact: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val pad = if (compact) {
        PaddingValues(horizontal = 14.dp, vertical = 8.dp)
    } else {
        PaddingValues(horizontal = 20.dp, vertical = 10.dp)
    }
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, if (enabled) colors.errFg else colors.errFg.copy(alpha = 0.4f)),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.errFg),
        contentPadding = pad,
        modifier = modifier.heightIn(min = 44.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 15.dp else 18.dp))
            Spacer(Modifier.width(if (compact) 6.dp else 8.dp))
        }
        Text(
            text = text,
            style = if (compact) MaterialTheme.typography.labelMedium.copy(fontSize = 12.5.sp) else MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** M3 Expressive stat tile (`.stat-tile`: `surfaceContainer`, `12.dp` radius, mono bold value). */
@Composable
fun BootfiStatTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueColor: Color = LocalBootfiColors.current.fg,
    onClick: (() -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(12.dp)
    Surface(
        shape = shape,
        color = colors.surfaceContainer,
        border = BorderStroke(colors.borderWidth, colors.border),
        modifier = modifier
            .clip(shape)
            .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = 0.sp,
                ),
                color = colors.fgMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = value,
                style = BootfiMonoStyle.copy(fontSize = 14.sp, fontWeight = FontWeight.Bold),
                color = valueColor,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** M3 Expressive styled text field (`8.dp` radius, `borderStrong` unfocused, `accent` focused). */
@Composable
fun BootfiTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    textStyle: TextStyle = MaterialTheme.typography.bodyMedium,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    isError: Boolean = false,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    trailingIcon: (@Composable () -> Unit)? = null,
    supportingText: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier.heightIn(min = 48.dp),
        label = label?.let { l -> { Text(l, maxLines = 1, overflow = TextOverflow.Ellipsis) } },
        placeholder = placeholder?.let { p -> { Text(p, maxLines = 1, overflow = TextOverflow.Ellipsis) } },
        textStyle = textStyle,
        singleLine = singleLine,
        minLines = minLines,
        maxLines = maxLines,
        isError = isError,
        visualTransformation = visualTransformation,
        trailingIcon = trailingIcon,
        supportingText = supportingText,
        shape = RoundedCornerShape(8.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.accent,
            unfocusedBorderColor = colors.borderStrong,
            errorBorderColor = colors.errFg,
            focusedTextColor = colors.fg,
            unfocusedTextColor = colors.fg,
            errorTextColor = colors.fg,
            focusedLabelColor = colors.accentFg,
            unfocusedLabelColor = colors.fgMuted,
            errorLabelColor = colors.errFg,
            focusedPlaceholderColor = colors.fgSubtle,
            unfocusedPlaceholderColor = colors.fgSubtle,
            cursorColor = colors.accent,
            focusedContainerColor = Color.Transparent,
            unfocusedContainerColor = Color.Transparent,
            errorContainerColor = Color.Transparent,
        ),
    )
}

/** Unified M3 ModalBottomSheet header matching `.sheet-head` (`onBack`, title, optional trailing, close). */
@Composable
fun BootfiSheetHeader(
    title: String,
    onDismiss: () -> Unit,
    onBack: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = if (onBack != null) 8.dp else 18.dp, end = 8.dp, top = 2.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (onBack != null) {
                IconButton(
                    onClick = onBack,
                    modifier = Modifier.size(44.dp),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = stringResource(R.string.action_back),
                        tint = colors.fg,
                    )
                }
            }
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge.copy(fontSize = 18.sp),
                color = colors.fg,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            trailing?.invoke()
            IconButton(
                onClick = onDismiss,
                modifier = Modifier.size(44.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Close,
                    contentDescription = stringResource(R.string.action_dismiss),
                    tint = colors.fgMuted,
                )
            }
        }
        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
    }
}

/** M3 Expressive elevated card (`surfaceHigh`, `20.dp` default radius, `28.dp` on Hero, HC `outline` border, `elev2`). */
@Composable
fun BootfiElevatedCard(
    modifier: Modifier = Modifier,
    radius: Dp = 20.dp,
    contentPadding: Dp = 18.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(radius)
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = shape,
        color = if (colors.isHighContrast) colors.bg else colors.surfaceHigh,
        border = if (colors.isHighContrast) BorderStroke(colors.borderWidth, colors.borderStrong) else null,
        shadowElevation = colors.elev2,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(contentPadding),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
    }
}

/** M3 Expressive compact inner card (`surfaceContainer`, `16.dp` radius). */
@Composable
fun BootfiCompactCard(
    modifier: Modifier = Modifier,
    selected: Boolean = false,
    onClick: (() -> Unit)? = null,
    contentPadding: Dp = 12.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(16.dp)
    val mod = modifier
        .fillMaxWidth()
        .clip(shape)
        .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m }
    Surface(
        modifier = mod,
        shape = shape,
        color = colors.surfaceContainer,
        border = BorderStroke(
            width = if (selected || colors.isHighContrast) colors.borderWidth else 1.dp,
            color = if (selected) colors.accent else colors.border,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = if (contentPadding == 12.dp) 14.dp else contentPadding,
                    vertical = contentPadding,
                ),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            content = content,
        )
    }
}

/** M3 Expressive Extended FAB (`16.dp` radius, `primaryContainer` normal / `primary` HC, `elev2`). */
@Composable
fun BootfiExtendedFab(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(16.dp)
    val bg = if (colors.isHighContrast) colors.accent else colors.accentSoft
    val fg = if (colors.isHighContrast) colors.onAccent else colors.accentFg
    Surface(
        modifier = modifier
            .heightIn(min = 56.dp)
            .clip(shape)
            .clickable(role = Role.Button, onClick = onClick),
        shape = shape,
        color = bg,
        border = if (colors.isHighContrast) BorderStroke(colors.borderWidth, colors.borderStrong) else null,
        shadowElevation = colors.elev2,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = label,
                color = fg,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        }
    }
}

/** Inline 1.5s hold-to-stop button used under Android Lockdown mode. */
@Composable
fun HoldToStopButton(
    label: String,
    onConfirmed: () -> Unit,
    modifier: Modifier = Modifier,
    onProgressChanged: ((Float) -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    val scope = rememberCoroutineScope()
    val progress = remember { Animatable(0f) }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(999.dp))
            .background(colors.errBg)
            .border(colors.borderWidth, colors.errFg, RoundedCornerShape(999.dp))
            .pointerInput(Unit) {
                detectTapGestures(
                    onPress = {
                        val job = scope.launch {
                            progress.animateTo(
                                targetValue = 1f,
                                animationSpec = tween(durationMillis = 1500, easing = LinearEasing),
                            ) {
                                onProgressChanged?.invoke(value)
                            }
                            if (progress.value >= 0.99f) {
                                onConfirmed()
                            }
                        }
                        tryAwaitRelease()
                        job.cancel()
                        scope.launch {
                            progress.animateTo(0f, animationSpec = tween(durationMillis = 200)) {
                                onProgressChanged?.invoke(value)
                            }
                        }
                    },
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .matchParentSize(),
        ) {
            Box(
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .fillMaxHeight()
                    .fillMaxWidth(progress.value)
                    .background(colors.errFg),
            )
        }
        Text(
            text = label,
            color = if (progress.value > 0.52f) colors.bg else colors.errFg,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
        )
    }
}

@Composable
fun QuietSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    showTopDivider: Boolean = false,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        if (showTopDivider) {
            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
            Spacer(modifier = Modifier.height(14.dp))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = colors.accentFg,
            )
            trailing?.invoke()
        }
    }
}

@Composable
fun QuietRow(
    title: String,
    subtitle: String? = null,
    monoSubtitle: Boolean = false,
    showDivider: Boolean = true,
    onClick: (() -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    val baseMod = Modifier
        .fillMaxWidth()
        .heightIn(min = 56.dp)
        .let { m -> if (onClick != null) m.clickable(onClick = onClick) else m }
        .padding(vertical = 10.dp, horizontal = 4.dp)

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = baseMod,
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f).padding(end = if (trailing != null) 12.dp else 0.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    color = colors.fg,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
                if (!subtitle.isNullOrBlank()) {
                    Text(
                        text = subtitle,
                        color = colors.fgMuted,
                        style = if (monoSubtitle) BootfiMonoStyle else MaterialTheme.typography.labelMedium,
                    )
                }
            }
            trailing?.invoke()
        }
        if (showDivider) {
            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
        }
    }
}

@Composable
fun QuietSwitchRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    showDivider: Boolean = true,
) {
    QuietRow(
        title = title,
        subtitle = subtitle,
        showDivider = showDivider,
        onClick = { onCheckedChange(!checked) },
        trailing = {
            BootfiSwitch(
                checked = checked,
                onCheckedChange = onCheckedChange,
            )
        },
    )
}

@Composable
fun QuietAlertStrip(
    title: String,
    body: String,
    tone: SemanticTone = SemanticTone.WARNING,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    progress: Float? = null,
    reducedMotion: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val fg = toneForeground(tone)
    val bg = toneBackground(tone)
    val shape = RoundedCornerShape(16.dp)
    val titleColor = if (tone == SemanticTone.DIRECT) colors.accentFg else colors.fg
    val bodyColor = if (tone == SemanticTone.DIRECT) colors.accentFg.copy(alpha = 0.88f) else colors.fgMuted

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .border(colors.borderWidth, if (colors.isHighContrast) fg else colors.border, shape)
            .drawBehind {
                drawRect(
                    color = fg,
                    topLeft = Offset.Zero,
                    size = size.copy(width = 4.dp.toPx()),
                )
            }
            .padding(start = 16.dp, end = 14.dp, top = 12.dp, bottom = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val textBlock: @Composable () -> Unit = {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = title,
                    color = titleColor,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = body,
                    color = bodyColor,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (actionLabel != null && onAction != null) {
            AdaptiveHeadRow(
                gap = 10.dp,
                titleContent = textBlock,
                trailingContent = {
                    OutlinedButton(
                        onClick = onAction,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, if (colors.isHighContrast) fg else fg.copy(alpha = 0.45f)),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(
                            text = "$actionLabel →",
                            color = fg,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                        )
                    }
                },
            )
        } else {
            textBlock()
        }
        if (progress != null) {
            QuietProgressBar(
                progress = progress,
                tone = tone,
                reducedMotion = reducedMotion,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

@Composable
fun WarningBanner(
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    tone: SemanticTone = SemanticTone.WARNING,
) {
    QuietAlertStrip(
        title = title,
        body = body,
        tone = tone,
        actionLabel = actionLabel,
        onAction = onAction,
    )
}

/** M3 Expressive joined pill SegmentedButton (gracefully wraps on >4 items or >=150% font scale). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun <T> QuietSegmentedRow(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val fontScale = LocalDensity.current.fontScale
    val useWrap = items.size > 4 || fontScale >= 1.5f
    if (useWrap) {
        FlowRow(
            modifier = modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items.forEach { (value, label) ->
                QuietChip(label = label, selected = value == selected) { onSelect(value) }
            }
        }
        return
    }
    val shape = RoundedCornerShape(999.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .clip(shape)
            .border(colors.borderWidth, colors.borderStrong, shape),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        items.forEachIndexed { idx, (value, label) ->
            val isSelected = value == selected
            val segBg = when {
                isSelected && colors.isHighContrast -> colors.accent
                isSelected -> colors.secondaryContainer
                else -> Color.Transparent
            }
            val segFg = when {
                isSelected && colors.isHighContrast -> colors.onAccent
                isSelected -> colors.onSecondaryContainer
                else -> colors.fgMuted
            }
            Row(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .heightIn(min = 44.dp)
                    .background(segBg)
                    .clickable(role = Role.Tab) { onSelect(value) }
                    .padding(horizontal = 6.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isSelected && items.size <= 3) {
                    Icon(
                        imageVector = Icons.Rounded.Check,
                        contentDescription = null,
                        tint = segFg,
                        modifier = Modifier.size(13.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                }
                Text(
                    text = label,
                    color = segFg,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontSize = 12.sp,
                        lineHeight = 14.sp,
                    ),
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (idx < items.lastIndex) {
                Box(
                    modifier = Modifier
                        .width(colors.borderWidth)
                        .fillMaxHeight()
                        .background(colors.borderStrong),
                )
            }
        }
    }
}

/** M3 Expressive FilterChip (`8.dp` radius, transparent unselected, `secondaryContainer` selected). */
@Composable
fun QuietChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    leadingIcon: ImageVector? = null,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(8.dp)
    val bg = when {
        selected -> colors.secondaryContainer
        else -> Color.Transparent
    }
    val fg = when {
        !enabled -> colors.fgMuted.copy(alpha = 0.45f)
        selected -> colors.onSecondaryContainer
        else -> colors.fgMuted
    }
    val border = if (colors.isHighContrast || !selected) {
        BorderStroke(colors.borderWidth, if (selected) colors.borderStrong else colors.border)
    } else {
        null
    }
    Surface(
        shape = shape,
        color = bg,
        border = border,
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(shape)
            .clickable(enabled = enabled, role = Role.Checkbox, onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            when {
                selected -> Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(14.dp),
                )
                leadingIcon != null -> Icon(
                    imageVector = leadingIcon,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(14.dp),
                )
            }
            Text(
                text = label,
                color = fg,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun QuietEmptyState(
    icon: ImageVector,
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp, horizontal = 4.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        horizontalAlignment = Alignment.Start,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = colors.fgMuted,
            modifier = Modifier.size(24.dp),
        )
        Text(
            text = title,
            color = colors.fg,
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            text = body,
            color = colors.fgMuted,
            style = MaterialTheme.typography.bodyMedium,
        )
        if (actionLabel != null && onAction != null) {
            OutlinedButton(
                onClick = onAction,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text(actionLabel, color = colors.fg)
            }
        }
    }
}

@Composable
fun LockdownStopDialog(
    onConfirmStop: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(28.dp),
        containerColor = colors.surfaceHigh,
        modifier = if (colors.isHighContrast) {
            Modifier.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(28.dp))
        } else {
            Modifier
        },
        title = {
            Text(
                text = stringResource(R.string.lockdown_stop_title),
                color = colors.errFg,
                style = MaterialTheme.typography.titleLarge,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = stringResource(R.string.lockdown_stop_body),
                    color = colors.fg,
                    style = MaterialTheme.typography.bodyMedium,
                )
                HoldToStopButton(
                    label = stringResource(R.string.lockdown_hold_label),
                    onConfirmed = onConfirmStop,
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
            }
        },
    )
}
