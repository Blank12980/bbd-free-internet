package org.bootfi.android.ui.theme

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat

@Immutable
data class BootfiExtendedColors(
    val mode: BootfiThemeMode,
    val rawAccentHex: String,
    val isDark: Boolean,
    val isHighContrast: Boolean,
    val borderWidth: Dp,
    val bg: Color,
    val surface: Color,
    val surfaceElev: Color,
    val surfaceLowest: Color,
    val surfaceLow: Color,
    val surfaceContainer: Color,
    val surfaceHigh: Color,
    val surfaceHighest: Color,
    val secondaryContainer: Color,
    val onSecondaryContainer: Color,
    val tertiary: Color,
    val tertiaryContainer: Color,
    val onTertiaryContainer: Color,
    val border: Color,
    val borderStrong: Color,
    val fg: Color,
    val fgMuted: Color,
    val fgSubtle: Color,
    val accent: Color,
    val onAccent: Color,
    val accentFg: Color,
    val accentSoft: Color,
    val accentBorder: Color,
    val okFg: Color,
    val okBg: Color,
    val warnFg: Color,
    val warnBg: Color,
    val errFg: Color,
    val errBg: Color,
    val cyanFg: Color,
    val cyanBg: Color,
    val violetFg: Color,
    val violetBg: Color,
    val neutralFg: Color,
    val neutralBg: Color,
)

private fun buildExtendedColors(mode: BootfiThemeMode, accentHex: String): BootfiExtendedColors {
    val normAccent = BootfiContrastSolver.normalizeHex(accentHex)
    val solved = BootfiContrastSolver.solveAccentTokens(mode, normAccent)
    val m = solved.monet
    val accent = Color(solved.accentArgb)
    val onAccent = Color(solved.onAccentArgb)
    val accentFg = Color(solved.accentFgArgb)
    val accentSoft = Color(solved.accentSoftArgb)
    val accentBorder = Color(solved.accentBorderArgb)

    return when (mode) {
        BootfiThemeMode.SYSTEM, BootfiThemeMode.LIGHT -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = false,
            isHighContrast = false,
            borderWidth = 1.dp,
            bg = Color(m.surface),
            surface = Color(m.low),
            surfaceElev = Color(m.high),
            surfaceLowest = Color(m.lowest),
            surfaceLow = Color(m.low),
            surfaceContainer = Color(m.container),
            surfaceHigh = Color(m.high),
            surfaceHighest = Color(m.highest),
            secondaryContainer = Color(m.secondaryContainer),
            onSecondaryContainer = Color(m.onSecondaryContainer),
            tertiary = Color(m.tertiary),
            tertiaryContainer = Color(m.tertiaryContainer),
            onTertiaryContainer = Color(m.onTertiaryContainer),
            border = Color(m.outlineVariant),
            borderStrong = Color(m.outline),
            fg = Color(0xFF1B1B21),
            fgMuted = Color(0xFF535361),
            fgSubtle = Color(0xFF575766),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF146C2E),
            okBg = Color(0xFFE6F4EA),
            warnFg = Color(0xFF9A5B00),
            warnBg = Color(0xFFFEF3DC),
            errFg = Color(0xFFB3261E),
            errBg = Color(0xFFF9DEDC),
            cyanFg = Color(0xFF00667D),
            cyanBg = Color(0xFFDCF4F9),
            violetFg = Color(0xFF5B3FC4),
            violetBg = Color(0xFFEDE7FC),
            neutralFg = Color(0xFF494957),
            neutralBg = Color(0xFFE7E6EE),
        )
        BootfiThemeMode.LIGHT_HIGH_CONTRAST -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = false,
            isHighContrast = true,
            borderWidth = 1.5.dp,
            bg = Color(0xFFFFFFFF),
            surface = Color(0xFFFFFFFF),
            surfaceElev = Color(0xFFFFFFFF),
            surfaceLowest = Color(0xFFFFFFFF),
            surfaceLow = Color(0xFFFFFFFF),
            surfaceContainer = Color(0xFFFFFFFF),
            surfaceHigh = Color(0xFFFFFFFF),
            surfaceHighest = Color(0xFFFFFFFF),
            secondaryContainer = Color(0xFFFFFFFF),
            onSecondaryContainer = Color(0xFF000000),
            tertiary = Color(m.tertiary),
            tertiaryContainer = Color(0xFFFFFFFF),
            onTertiaryContainer = Color(m.onTertiaryContainer),
            border = Color(0xFF000000),
            borderStrong = Color(0xFF000000),
            fg = Color(0xFF000000),
            fgMuted = Color(0xFF18181B),
            fgSubtle = Color(0xFF18181B),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF005A2B),
            okBg = Color(0xFFFFFFFF),
            warnFg = Color(0xFF6B3600),
            warnBg = Color(0xFFFFFFFF),
            errFg = Color(0xFF990000),
            errBg = Color(0xFFFFFFFF),
            cyanFg = Color(0xFF004E64),
            cyanBg = Color(0xFFFFFFFF),
            violetFg = Color(0xFF4C1D95),
            violetBg = Color(0xFFFFFFFF),
            neutralFg = Color(0xFF000000),
            neutralBg = Color(0xFFFFFFFF),
        )
        BootfiThemeMode.DARK -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = true,
            isHighContrast = false,
            borderWidth = 1.dp,
            bg = Color(m.surface),
            surface = Color(m.low),
            surfaceElev = Color(m.high),
            surfaceLowest = Color(m.lowest),
            surfaceLow = Color(m.low),
            surfaceContainer = Color(m.container),
            surfaceHigh = Color(m.high),
            surfaceHighest = Color(m.highest),
            secondaryContainer = Color(m.secondaryContainer),
            onSecondaryContainer = Color(m.onSecondaryContainer),
            tertiary = Color(m.tertiary),
            tertiaryContainer = Color(m.tertiaryContainer),
            onTertiaryContainer = Color(m.onTertiaryContainer),
            border = Color(m.outlineVariant),
            borderStrong = Color(m.outline),
            fg = Color(0xFFE6E7EF),
            fgMuted = Color(0xFFA4AABF),
            fgSubtle = Color(0xFF9BA2B8),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF6DD58C),
            okBg = Color(0xFF1A2F24),
            warnFg = Color(0xFFFFB951),
            warnBg = Color(0xFF312618),
            errFg = Color(0xFFF2B8B5),
            errBg = Color(0xFF361F22),
            cyanFg = Color(0xFF67D8EE),
            cyanBg = Color(0xFF162F38),
            violetFg = Color(0xFFCBBDFD),
            violetBg = Color(0xFF282342),
            neutralFg = Color(0xFFA4AABF),
            neutralBg = Color(0xFF232734),
        )
        BootfiThemeMode.DARK_HIGH_CONTRAST -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = true,
            isHighContrast = true,
            borderWidth = 1.5.dp,
            bg = Color(0xFF000000),
            surface = Color(0xFF000000),
            surfaceElev = Color(0xFF000000),
            surfaceLowest = Color(0xFF000000),
            surfaceLow = Color(0xFF000000),
            surfaceContainer = Color(0xFF000000),
            surfaceHigh = Color(0xFF000000),
            surfaceHighest = Color(0xFF0A0A0C),
            secondaryContainer = Color(0xFF000000),
            onSecondaryContainer = Color(0xFFFFFFFF),
            tertiary = Color(m.tertiary),
            tertiaryContainer = Color(0xFF000000),
            onTertiaryContainer = Color(m.onTertiaryContainer),
            border = Color(0xFFE4E4E7),
            borderStrong = Color(0xFFFFFFFF),
            fg = Color(0xFFFFFFFF),
            fgMuted = Color(0xFFE4E4E7),
            fgSubtle = Color(0xFFE4E4E7),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF5CFF9D),
            okBg = Color(0xFF000000),
            warnFg = Color(0xFFFFD447),
            warnBg = Color(0xFF000000),
            errFg = Color(0xFFFF8585),
            errBg = Color(0xFF000000),
            cyanFg = Color(0xFF5EEAFF),
            cyanBg = Color(0xFF000000),
            violetFg = Color(0xFFDFC8FF),
            violetBg = Color(0xFF000000),
            neutralFg = Color(0xFFFFFFFF),
            neutralBg = Color(0xFF000000),
        )
    }
}

val LocalBootfiColors = staticCompositionLocalOf {
    buildExtendedColors(BootfiThemeMode.DARK, DEFAULT_ACCENT_HEX)
}

@Composable
fun BootfiTheme(
    themeMode: BootfiThemeMode = BootfiThemeMode.SYSTEM,
    accentHex: String = DEFAULT_ACCENT_HEX,
    seasonalAccentHex: String? = null,
    content: @Composable () -> Unit,
) {
    val resolvedMode = themeMode.resolve(isSystemInDarkTheme())
    val effectiveAccent = if (!resolvedMode.isHighContrast && !seasonalAccentHex.isNullOrBlank()) {
        seasonalAccentHex
    } else {
        accentHex
    }
    val extended = buildExtendedColors(resolvedMode, effectiveAccent)
    val colorScheme = if (extended.isDark) {
        darkColorScheme(
            primary = extended.accent,
            onPrimary = extended.onAccent,
            primaryContainer = extended.accentSoft,
            onPrimaryContainer = extended.accentFg,
            secondaryContainer = extended.secondaryContainer,
            onSecondaryContainer = extended.onSecondaryContainer,
            tertiary = extended.tertiary,
            tertiaryContainer = extended.tertiaryContainer,
            onTertiaryContainer = extended.onTertiaryContainer,
            background = extended.bg,
            onBackground = extended.fg,
            surface = extended.surface,
            onSurface = extended.fg,
            surfaceVariant = extended.surfaceHigh,
            onSurfaceVariant = extended.fgMuted,
            surfaceContainerLowest = extended.surfaceLowest,
            surfaceContainerLow = extended.surfaceLow,
            surfaceContainer = extended.surfaceContainer,
            surfaceContainerHigh = extended.surfaceHigh,
            surfaceContainerHighest = extended.surfaceHighest,
            outline = extended.borderStrong,
            outlineVariant = extended.border,
            error = extended.errFg,
            onError = extended.bg,
            errorContainer = extended.errBg,
            onErrorContainer = extended.errFg,
        )
    } else {
        lightColorScheme(
            primary = extended.accent,
            onPrimary = extended.onAccent,
            primaryContainer = extended.accentSoft,
            onPrimaryContainer = extended.accentFg,
            secondaryContainer = extended.secondaryContainer,
            onSecondaryContainer = extended.onSecondaryContainer,
            tertiary = extended.tertiary,
            tertiaryContainer = extended.tertiaryContainer,
            onTertiaryContainer = extended.onTertiaryContainer,
            background = extended.bg,
            onBackground = extended.fg,
            surface = extended.surface,
            onSurface = extended.fg,
            surfaceVariant = extended.surfaceHigh,
            onSurfaceVariant = extended.fgMuted,
            surfaceContainerLowest = extended.surfaceLowest,
            surfaceContainerLow = extended.surfaceLow,
            surfaceContainer = extended.surfaceContainer,
            surfaceContainerHigh = extended.surfaceHigh,
            surfaceContainerHighest = extended.surfaceHighest,
            outline = extended.borderStrong,
            outlineVariant = extended.border,
            error = extended.errFg,
            onError = extended.bg,
            errorContainer = extended.errBg,
            onErrorContainer = extended.errFg,
        )
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = view.context.findActivity()?.window
            if (window != null) {
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !extended.isDark
                controller.isAppearanceLightNavigationBars = !extended.isDark
            }
        }
    }

    CompositionLocalProvider(LocalBootfiColors provides extended) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = BootfiTypography,
            content = content,
        )
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
