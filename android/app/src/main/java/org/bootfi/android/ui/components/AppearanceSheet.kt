package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.ui.theme.BootfiAccentPresets
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.ColorBlindMode
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale

private fun parseHexInput(raw: String, allowShort: Boolean = true): String? {
    val clean = raw.trim().removePrefix("#")
    return when {
        Regex("^[0-9a-fA-F]{6}$").matches(clean) -> "#${clean.uppercase()}"
        allowShort && Regex("^[0-9a-fA-F]{3}$").matches(clean) -> {
            val expanded = buildString(6) {
                clean.forEach { append(it); append(it) }
            }
            "#${expanded.uppercase()}"
        }
        else -> null
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AppearanceModalSheet(
    themeMode: BootfiThemeMode,
    accentHex: String,
    colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    onSelectTheme: (BootfiThemeMode) -> Unit,
    onSelectAccent: (String) -> Unit,
    onSelectColorBlindMode: (ColorBlindMode) -> Unit = {},
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var hexInput by remember { mutableStateOf(accentHex) }
    var hexEditing by remember { mutableStateOf(false) }
    androidx.compose.runtime.LaunchedEffect(accentHex, hexEditing) {
        if (!hexEditing) {
            hexInput = accentHex
        }
    }
    val initHsl = remember(accentHex) {
        BootfiContrastSolver.argbToHsl(BootfiContrastSolver.hexToArgb(accentHex))
    }
    var hueSlider by remember(accentHex) { mutableFloatStateOf(initHsl.first.toFloat()) }
    var hueDragging by remember { mutableStateOf(false) }

    val rainbowStops = remember {
        List(13) { i ->
            Color(BootfiContrastSolver.hslToArgb((i * 30).toDouble(), 82.0, 58.0))
        }
    }
    val rainbowBrush = remember(rainbowStops) { Brush.horizontalGradient(rainbowStops) }

    val ratio = remember(colors.accentFg, colors.bg) {
        BootfiContrastSolver.contrastRatio(colors.accentFg.toArgb(), colors.bg.toArgb())
    }
    val tier = when {
        ratio >= 7.0 -> "AAA"
        ratio >= 4.5 -> "AA"
        else -> "LOW"
    }

    val themes = listOf(
        BootfiThemeMode.LIGHT to stringResource(R.string.theme_light),
        BootfiThemeMode.LIGHT_HIGH_CONTRAST to stringResource(R.string.theme_light_hc),
        BootfiThemeMode.DARK to stringResource(R.string.theme_dark),
        BootfiThemeMode.DARK_HIGH_CONTRAST to stringResource(R.string.theme_dark_hc),
    )

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        scrimColor = colors.scrim,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
    ) {
        BootfiSheetHeader(
            title = stringResource(R.string.appearance_title),
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {

            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = String.format(Locale.US, "WCAG %s · %.1f:1", tier, ratio),
                            style = BootfiMonoStyle.copy(fontWeight = FontWeight.Bold),
                            color = colors.fg,
                        )
                        Text(
                            text = if (isRussian) "Контраст акцента на всех 5 поверхностях" else "Accent contrast across all 5 surfaces",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                    }
                    InlineStatusTag(
                        text = tier,
                        tone = if (ratio >= 4.5) SemanticTone.PROTECTED else SemanticTone.WARNING,
                        mono = true,
                    )
                }
            }

            // Color Blindness Mode ("Режим для дальтоников")
            BootfiCompactCard(contentPadding = 12.dp) {
                Text(
                    text = stringResource(R.string.cb_mode_section_title),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.fg,
                )
                Text(
                    text = stringResource(R.string.cb_mode_section_sub),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        ColorBlindMode.NONE to stringResource(R.string.cb_mode_none),
                        ColorBlindMode.DEUTERANOPIA to stringResource(R.string.cb_mode_deuteranopia),
                        ColorBlindMode.PROTANOPIA to stringResource(R.string.cb_mode_protanopia),
                        ColorBlindMode.TRITANOPIA to stringResource(R.string.cb_mode_tritanopia),
                        ColorBlindMode.ACHROMATOPSIA to stringResource(R.string.cb_mode_achromatopsia),
                    ).forEach { (mode, label) ->
                        QuietChip(
                            label = label,
                            selected = colorBlindMode == mode,
                            onClick = { onSelectColorBlindMode(mode) },
                        )
                    }
                }
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    InlineStatusTag(text = "✓ ${stringResource(R.string.cb_preview_ok)}", tone = SemanticTone.PROTECTED)
                    InlineStatusTag(text = "! ${stringResource(R.string.cb_preview_warn)}", tone = SemanticTone.WARNING)
                    InlineStatusTag(text = "✕ ${stringResource(R.string.cb_preview_err)}", tone = SemanticTone.BLOCKED)
                    InlineStatusTag(text = "● ${stringResource(R.string.cb_preview_info)}", tone = SemanticTone.DIRECT)
                }
            }

            // 5 Labeled Monet surface swatches (Surf, Low, Mid, High, Prim)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.v2_appearance_monet_surfaces),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.fgMuted,
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        "Surf" to colors.bg,
                        "Low" to colors.surfaceLow,
                        "Mid" to colors.surfaceContainer,
                        "High" to colors.surfaceHigh,
                        "Prim" to colors.accentSoft,
                    ).forEach { (label, sw) ->
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(34.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(sw)
                                .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = label,
                                style = BootfiMonoStyle,
                                color = if (label == "Prim") colors.accentFg else colors.fgMuted,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }

            Text(
                text = stringResource(R.string.theme_section_label),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )

            // Compact theme chips (5 modes in FlowRow)
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QuietChip(
                    label = stringResource(R.string.theme_system),
                    selected = themeMode == BootfiThemeMode.SYSTEM,
                    onClick = { onSelectTheme(BootfiThemeMode.SYSTEM) },
                )
                themes.forEach { (mode, label) ->
                    QuietChip(
                        label = label,
                        selected = mode == themeMode,
                        onClick = { onSelectTheme(mode) },
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.accent_color_label),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                InlineStatusTag(
                    text = stringResource(R.string.wcag_readout_fmt, ratio, tier),
                    tone = if (ratio >= 4.5) SemanticTone.PROTECTED else SemanticTone.WARNING,
                    mono = true,
                )
            }

            // Preset swatches with outer halo ring when selected
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                BootfiAccentPresets.forEach { preset ->
                    val isSelected = accentHex.equals(preset.hex, ignoreCase = true)
                    val swatchColor = Color(BootfiContrastSolver.hexToArgb(preset.hex))
                    val presetDesc = if (isRussian) preset.labelRu else preset.labelEn
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(CircleShape)
                            .semantics { contentDescription = presetDesc }
                            .let { m ->
                                if (isSelected) m.border(2.dp, swatchColor.copy(alpha = 0.55f), CircleShape) else m
                            }
                            .clickable(role = Role.RadioButton) {
                                hexEditing = false
                                onSelectAccent(preset.hex)
                            },
                        contentAlignment = Alignment.Center,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(if (isSelected) 28.dp else 24.dp)
                                .clip(CircleShape)
                                .background(swatchColor)
                                .border(
                                    width = if (isSelected) 2.5.dp else 1.dp,
                                    color = if (isSelected) colors.fg else colors.borderStrong,
                                    shape = CircleShape,
                                ),
                        )
                    }
                }
            }

            // Rainbow hue slider track
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.accent_hue_slider),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                Box(
                    modifier = Modifier.fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 8.dp)
                            .height(10.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(rainbowBrush),
                    )
                    Slider(
                        value = hueSlider,
                        onValueChange = { hue ->
                            hueDragging = true
                            hueSlider = hue.coerceIn(0f, 359f)
                            val newArgb = BootfiContrastSolver.hslToArgb(hueSlider.toDouble(), 82.0, 58.0)
                            hexInput = BootfiContrastSolver.argbToHex(newArgb)
                        },
                        onValueChangeFinished = {
                            hueDragging = false
                            hexEditing = false
                            val newArgb = BootfiContrastSolver.hslToArgb(hueSlider.toDouble(), 82.0, 58.0)
                            val hex = BootfiContrastSolver.argbToHex(newArgb)
                            hexInput = hex
                            onSelectAccent(hex)
                        },
                        valueRange = 0f..359f,
                        colors = SliderDefaults.colors(
                            thumbColor = colors.fg,
                            activeTrackColor = Color.Transparent,
                            inactiveTrackColor = Color.Transparent,
                        ),
                    )
                }
            }

            // 6-digit (#RRGGBB) auto-apply while typing without interrupting entry; 3-digit via Apply
            val parsedHex = parseHexInput(hexInput, allowShort = true)
            val isHexValid = parsedHex != null
            BootfiTextField(
                value = hexInput,
                onValueChange = { raw ->
                    hexEditing = true
                    hexInput = raw
                    parseHexInput(raw, allowShort = false)?.let {
                        hexEditing = false
                        onSelectAccent(it)
                    }
                },
                isError = hexInput.isNotEmpty() && !isHexValid,
                label = stringResource(R.string.accent_hex_label),
                supportingText = if (hexInput.isNotEmpty() && !isHexValid) {
                    { Text(stringResource(R.string.appearance_hex_invalid), color = colors.errFg) }
                } else {
                    null
                },
                textStyle = BootfiMonoStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        parsedHex?.let {
                            hexEditing = false
                            hexInput = it
                            onSelectAccent(it)
                        }
                    },
                    enabled = isHexValid,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                ) { Text(stringResource(R.string.appearance_hex_apply)) }
                BootfiGhostButton(
                    text = stringResource(R.string.appearance_hex_reset),
                    onClick = {
                        hexEditing = false
                        hexInput = DEFAULT_ACCENT_HEX
                        onSelectAccent(DEFAULT_ACCENT_HEX)
                    },
                    modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                )
            }

            BootfiCompactCard(contentPadding = 12.dp) {
                Text(
                    text = stringResource(R.string.appearance_preview_title),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.fg,
                )
                Text(
                    text = stringResource(R.string.appearance_preview_body),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    InlineStatusTag(
                        text = stringResource(R.string.appearance_preview_btn),
                        tone = SemanticTone.DIRECT,
                    )
                    InlineStatusTag(
                        text = stringResource(R.string.appearance_preview_err),
                        tone = SemanticTone.BLOCKED,
                    )
                }
            }

            Spacer(modifier = Modifier.height(14.dp))
        }
    }
}
