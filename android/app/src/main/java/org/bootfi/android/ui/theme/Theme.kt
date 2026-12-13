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
    val border: Color,
    val borderStrong: Color,
    val fg: Color,
    val fgMuted: Color,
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
    val neutralFg: Color,
    val neutralBg: Color,
)

private fun buildExtendedColors(mode: BootfiThemeMode, accentHex: String): BootfiExtendedColors {
    val normAccent = BootfiContrastSolver.normalizeHex(accentHex)
    val solved = BootfiContrastSolver.solveAccentTokens(mode, normAccent)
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
            bg = Color(0xFFFFFFFF),
            surface = Color(0xFFF6F7F9),
            surfaceElev = Color(0xFFFFFFFF),
            border = Color(0xFFE5E7EB),
            borderStrong = Color(0xFFCBD5E1),
            fg = Color(0xFF111317),
            fgMuted = Color(0xFF5B626E),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF15803D),
            okBg = Color(0xFFF0FDF4),
            warnFg = Color(0xFFB45309),
            warnBg = Color(0xFFFFFBEB),
            errFg = Color(0xFFB91C1C),
            errBg = Color(0xFFFEF2F2),
            neutralFg = Color(0xFF5B626E),
            neutralBg = Color(0xFFF1F3F5),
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
            border = Color(0xFF000000),
            borderStrong = Color(0xFF000000),
            fg = Color(0xFF000000),
            fgMuted = Color(0xFF18181B),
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
            neutralFg = Color(0xFF000000),
            neutralBg = Color(0xFFFFFFFF),
        )
        BootfiThemeMode.DARK -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = true,
            isHighContrast = false,
            borderWidth = 1.dp,
            bg = Color(0xFF0E1013),
            surface = Color(0xFF15181D),
            surfaceElev = Color(0xFF1B1F26),
            border = Color(0xFF232831),
            borderStrong = Color(0xFF353C49),
            fg = Color(0xFFECEEF2),
            fgMuted = Color(0xFF929BA8),
            accent = accent,
            onAccent = onAccent,
            accentFg = accentFg,
            accentSoft = accentSoft,
            accentBorder = accentBorder,
            okFg = Color(0xFF4ADE80),
            okBg = Color(0xFF102418),
            warnFg = Color(0xFFFBBF24),
            warnBg = Color(0xFF261C0B),
            errFg = Color(0xFFF87171),
            errBg = Color(0xFF2B1214),
            neutralFg = Color(0xFF929BA8),
            neutralBg = Color(0xFF1B1F26),
        )
        BootfiThemeMode.DARK_HIGH_CONTRAST -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            isDark = true,
            isHighContrast = true,
            borderWidth = 1.5.dp,
            bg = Color(0xFF000000),
            surface = Color(0xFF000000),
            surfaceElev = Color(0xFF09090B),
            border = Color(0xFFE4E4E7),
            borderStrong = Color(0xFFFFFFFF),
            fg = Color(0xFFFFFFFF),
            fgMuted = Color(0xFFE4E4E7),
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
    content: @Composable () -> Unit,
) {
    val resolvedMode = themeMode.resolve(isSystemInDarkTheme())
    val extended = buildExtendedColors(resolvedMode, accentHex)
    val colorScheme = if (extended.isDark) {
        darkColorScheme(
            primary = extended.accent,
            onPrimary = extended.onAccent,
            primaryContainer = extended.accentSoft,
            onPrimaryContainer = extended.accentFg,
            background = extended.bg,
            onBackground = extended.fg,
            surface = extended.surface,
            onSurface = extended.fg,
            surfaceVariant = extended.surfaceElev,
            onSurfaceVariant = extended.fgMuted,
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
            background = extended.bg,
            onBackground = extended.fg,
            surface = extended.surface,
            onSurface = extended.fg,
            surfaceVariant = extended.surfaceElev,
            onSurfaceVariant = extended.fgMuted,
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
