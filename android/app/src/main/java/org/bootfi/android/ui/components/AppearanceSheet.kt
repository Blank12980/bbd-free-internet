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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.CalendarContext
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.ui.theme.BootfiAccentPresets
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AppearanceModalSheet(
    themeMode: BootfiThemeMode,
    accentHex: String,
    calendar: CalendarContext = SeasonalCalendarResolver.resolve(),
    reducedMotion: Boolean = false,
    slowMotion: Boolean = false,
    onOpenCalendar: () -> Unit = {},
    onSelectTheme: (BootfiThemeMode) -> Unit,
    onSelectAccent: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var hexInput by remember(accentHex) { mutableStateOf(accentHex) }
    val initHsl = remember(accentHex) {
        BootfiContrastSolver.argbToHsl(BootfiContrastSolver.hexToArgb(accentHex))
    }
    var hueSlider by remember(accentHex) { mutableFloatStateOf(initHsl.first.toFloat()) }

    val ratio = BootfiContrastSolver.contrastRatio(colors.accentFg.toArgb(), colors.bg.toArgb())
    val tier = if (ratio >= 7.0) "AAA" else "AA"

    val themes = listOf(
        BootfiThemeMode.LIGHT to stringResource(R.string.theme_light),
        BootfiThemeMode.LIGHT_HIGH_CONTRAST to stringResource(R.string.theme_light_hc),
        BootfiThemeMode.DARK to stringResource(R.string.theme_dark),
        BootfiThemeMode.DARK_HIGH_CONTRAST to stringResource(R.string.theme_dark_hc),
    )

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.bg,
        contentColor = colors.fg,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = stringResource(R.string.appearance_title),
                style = MaterialTheme.typography.titleMedium,
                color = colors.fg,
            )

            ThemePreviewCanvas(
                wcagRatio = ratio,
                reducedMotion = reducedMotion,
                slowMotion = slowMotion,
                modifier = Modifier.fillMaxWidth().height(92.dp),
            )

            // Read-only automatic seasonal theme status (no manual picker!)
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.surfaceLow,
                border = BorderStroke(colors.borderWidth, colors.border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "${calendar.themeId.emoji} ${stringResource(R.string.v2_appearance_auto_season_title)}",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.fg,
                        )
                        Text(
                            text = "${calendar.themeId.displayName(isRussian)} · ${stringResource(R.string.v2_appearance_auto_season_sub)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenCalendar,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.v2_appearance_open_calendar), color = colors.accentFg)
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.v2_appearance_monet_surfaces),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.fgMuted,
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(
                        colors.surfaceLowest,
                        colors.surfaceLow,
                        colors.surface,
                        colors.surfaceHigh,
                        colors.surfaceHighest,
                    ).forEach { sw ->
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(22.dp)
                                .clip(RoundedCornerShape(6.dp))
                                .background(sw)
                                .border(colors.borderWidth, colors.border, RoundedCornerShape(6.dp)),
                        )
                    }
                }
            }

            Text(
                text = stringResource(R.string.theme_section_label),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val sysSelected = themeMode == BootfiThemeMode.SYSTEM
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (sysSelected) colors.accentSoft else colors.surface,
                    border = BorderStroke(
                        colors.borderWidth,
                        if (sysSelected) colors.accentBorder else colors.border,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(role = Role.RadioButton) { onSelectTheme(BootfiThemeMode.SYSTEM) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.theme_system),
                                color = if (sysSelected) colors.accentFg else colors.fg,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (sysSelected) FontWeight.SemiBold else FontWeight.Medium,
                            )
                            Text(
                                text = stringResource(R.string.theme_system_sub),
                                color = colors.fgMuted,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (sysSelected) {
                            Icon(
                                imageVector = Icons.Outlined.Check,
                                contentDescription = null,
                                tint = colors.accentFg,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    }
                }
                themes.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        pair.forEach { (mode, label) ->
                            val selected = mode == themeMode
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (selected) colors.accentSoft else colors.surface,
                                border = BorderStroke(
                                    colors.borderWidth,
                                    if (selected) colors.accentBorder else colors.border,
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 50.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .clickable(role = Role.RadioButton) { onSelectTheme(mode) },
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = label,
                                        color = if (selected) colors.accentFg else colors.fg,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (selected) {
                                        Icon(
                                            imageVector = Icons.Outlined.Check,
                                            contentDescription = null,
                                            tint = colors.accentFg,
                                            modifier = Modifier.size(16.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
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
                Text(
                    text = stringResource(R.string.wcag_readout_fmt, ratio, tier),
                    style = BootfiMonoStyle,
                    color = colors.fgMuted,
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                BootfiAccentPresets.forEach { preset ->
                    val isSelected = accentHex.equals(preset.hex, ignoreCase = true)
                    val swatchColor = Color(BootfiContrastSolver.hexToArgb(preset.hex))
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .clickable(role = Role.RadioButton) {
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
                                    width = if (isSelected) 2.5.dp else 1.5.dp,
                                    color = if (isSelected) colors.fg else colors.borderStrong,
                                    shape = CircleShape,
                                ),
                        )
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.accent_hue_slider),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                Slider(
                    value = hueSlider,
                    onValueChange = { hue ->
                        hueSlider = hue
                        val newArgb = BootfiContrastSolver.hslToArgb(hue.toDouble(), 78.0, 52.0)
                        val hex = BootfiContrastSolver.argbToHex(newArgb)
                        hexInput = hex
                        onSelectAccent(hex)
                    },
                    valueRange = 0f..360f,
                    colors = SliderDefaults.colors(
                        thumbColor = colors.accentFg,
                        activeTrackColor = colors.accentFg,
                        inactiveTrackColor = colors.border,
                    ),
                )
            }

            val isHexValid = Regex("^#?[0-9a-fA-F]{6}$").matches(hexInput.trim())
            OutlinedTextField(
                value = hexInput,
                onValueChange = { raw -> hexInput = raw },
                isError = hexInput.isNotEmpty() && !isHexValid,
                label = { Text(stringResource(R.string.accent_hex_label)) },
                supportingText = if (hexInput.isNotEmpty() && !isHexValid) {
                    { Text(stringResource(R.string.appearance_hex_invalid), color = colors.errFg) }
                } else {
                    null
                },
                textStyle = BootfiMonoStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        val clean = hexInput.trim()
                        if (Regex("^#?[0-9a-fA-F]{6}$").matches(clean)) {
                            onSelectAccent(BootfiContrastSolver.normalizeHex(clean))
                        }
                    },
                    enabled = isHexValid,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.appearance_hex_apply))
                }
                OutlinedButton(
                    onClick = {
                        hexInput = DEFAULT_ACCENT_HEX
                        onSelectAccent(DEFAULT_ACCENT_HEX)
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.appearance_hex_reset), color = colors.fg)
                }
            }

            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.surface,
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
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
                        Button(
                            onClick = {},
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.heightIn(min = 44.dp),
                        ) {
                            Text(stringResource(R.string.appearance_preview_btn))
                        }
                        InlineStatusTag(
                            text = stringResource(R.string.appearance_preview_err),
                            tone = SemanticTone.BLOCKED,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))
        }
    }
}
