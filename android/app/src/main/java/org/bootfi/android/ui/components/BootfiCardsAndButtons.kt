package org.bootfi.android.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Close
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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.bootfi.android.R
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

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
    enabled: Boolean = true,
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
        enabled = enabled,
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
            disabledBorderColor = colors.border,
            errorBorderColor = colors.errFg,
            focusedTextColor = colors.fg,
            unfocusedTextColor = colors.fg,
            disabledTextColor = colors.fgMuted,
            errorTextColor = colors.fg,
            focusedLabelColor = colors.accentFg,
            unfocusedLabelColor = colors.fgMuted,
            disabledLabelColor = colors.fgSubtle,
            errorLabelColor = colors.errFg,
            focusedPlaceholderColor = colors.fgSubtle,
            unfocusedPlaceholderColor = colors.fgSubtle,
            disabledPlaceholderColor = colors.fgSubtle,
            cursorColor = colors.accent,
            focusedContainerColor = Color.Transparent,
            unfocusedContainerColor = Color.Transparent,
            disabledContainerColor = Color.Transparent,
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
