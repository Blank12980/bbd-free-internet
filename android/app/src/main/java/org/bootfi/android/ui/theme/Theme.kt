package org.bootfi.android.ui.theme

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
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
    val colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    val isWinterSeason: Boolean = false,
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
    val accentGlow: Color,
    val hoverTint: Color,
    val scrim: Color,
    val elev1: Dp,
    val elev2: Dp,
    val elev3: Dp,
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

private fun buildExtendedColors(
    mode: BootfiThemeMode,
    accentHex: String,
    colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    winterFrost: Boolean = false,
): BootfiExtendedColors {
    val normAccent = BootfiContrastSolver.adaptAccentForColorBlind(accentHex, colorBlindMode)
    val solved = BootfiContrastSolver.solveAccentTokens(mode, normAccent, winterFrost = winterFrost)
    val sem = BootfiContrastSolver.solveSemanticPalette(mode, colorBlindMode)
    val isMono = BootfiContrastSolver.argbToHsl(BootfiContrastSolver.hexToArgb(normAccent)).second < 8.0 ||
        normAccent.equals("#71717A", ignoreCase = true)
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
            colorBlindMode = colorBlindMode,
            isWinterSeason = winterFrost,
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
            accentGlow = accent.copy(alpha = if (isMono) 0.16f else 0.20f),
            hoverTint = Color(0x0F1B1B21),
            scrim = Color(0x610F111A),
            elev1 = 1.dp,
            elev2 = 3.dp,
            elev3 = 6.dp,
            okFg = Color(sem.okFg),
            okBg = Color(sem.okBg),
            warnFg = Color(sem.warnFg),
            warnBg = Color(sem.warnBg),
            errFg = Color(sem.errFg),
            errBg = Color(sem.errBg),
            cyanFg = Color(sem.cyanFg),
            cyanBg = Color(sem.cyanBg),
            violetFg = Color(sem.violetFg),
            violetBg = Color(sem.violetBg),
            neutralFg = Color(0xFF494957),
            neutralBg = Color(0xFFE7E6EE),
        )
        BootfiThemeMode.LIGHT_HIGH_CONTRAST -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            colorBlindMode = colorBlindMode,
            isWinterSeason = winterFrost,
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
            accentGlow = Color.Transparent,
            hoverTint = Color(0x14000000),
            scrim = Color(0xB8000000),
            elev1 = 0.dp,
            elev2 = 0.dp,
            elev3 = 0.dp,
            okFg = Color(sem.okFg),
            okBg = Color(sem.okBg),
            warnFg = Color(sem.warnFg),
            warnBg = Color(sem.warnBg),
            errFg = Color(sem.errFg),
            errBg = Color(sem.errBg),
            cyanFg = Color(sem.cyanFg),
            cyanBg = Color(sem.cyanBg),
            violetFg = Color(sem.violetFg),
            violetBg = Color(sem.violetBg),
            neutralFg = Color(0xFF000000),
            neutralBg = Color(0xFFFFFFFF),
        )
        BootfiThemeMode.DARK -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            colorBlindMode = colorBlindMode,
            isWinterSeason = winterFrost,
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
            accentGlow = accent.copy(alpha = if (isMono) 0.18f else 0.30f),
            hoverTint = Color(0x14E6E7EF),
            scrim = Color(0x9E000000),
            elev1 = 1.dp,
            elev2 = 3.dp,
            elev3 = 6.dp,
            okFg = Color(sem.okFg),
            okBg = Color(sem.okBg),
            warnFg = Color(sem.warnFg),
            warnBg = Color(sem.warnBg),
            errFg = Color(sem.errFg),
            errBg = Color(sem.errBg),
            cyanFg = Color(sem.cyanFg),
            cyanBg = Color(sem.cyanBg),
            violetFg = Color(sem.violetFg),
            violetBg = Color(sem.violetBg),
            neutralFg = Color(0xFFA4AABF),
            neutralBg = Color(0x24A4AABF),
        )
        BootfiThemeMode.DARK_HIGH_CONTRAST -> BootfiExtendedColors(
            mode = mode,
            rawAccentHex = normAccent,
            colorBlindMode = colorBlindMode,
            isWinterSeason = winterFrost,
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
            accentGlow = Color.Transparent,
            hoverTint = Color(0x24FFFFFF),
            scrim = Color(0xE0000000),
            elev1 = 0.dp,
            elev2 = 0.dp,
            elev3 = 0.dp,
            okFg = Color(sem.okFg),
            okBg = Color(sem.okBg),
            warnFg = Color(sem.warnFg),
            warnBg = Color(sem.warnBg),
            errFg = Color(sem.errFg),
            errBg = Color(sem.errBg),
            cyanFg = Color(sem.cyanFg),
            cyanBg = Color(sem.cyanBg),
            violetFg = Color(sem.violetFg),
            violetBg = Color(sem.violetBg),
            neutralFg = Color(0xFFFFFFFF),
            neutralBg = Color(0xFF000000),
        )
    }
}

val BootfiShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

val LocalBootfiColors = staticCompositionLocalOf {
    buildExtendedColors(BootfiThemeMode.DARK, DEFAULT_ACCENT_HEX)
}

@Composable
fun BootfiTheme(
    themeMode: BootfiThemeMode = BootfiThemeMode.SYSTEM,
    accentHex: String = DEFAULT_ACCENT_HEX,
    seasonalAccentHex: String? = null,
    colorBlindMode: ColorBlindMode = ColorBlindMode.NONE,
    forceWinterSeason: Boolean = false,
    content: @Composable () -> Unit,
) {
    val resolvedMode = themeMode.resolve(isSystemInDarkTheme())
    val normUser = remember(accentHex) { BootfiContrastSolver.normalizeHex(accentHex) }
    val rawEffectiveAccent = when {
        // Mandatory ±7d New Year / winter window cannot be overridden by custom user accent.
        forceWinterSeason -> "#38BDF8"
        !seasonalAccentHex.isNullOrBlank() &&
            normUser.equals(DEFAULT_ACCENT_HEX, ignoreCase = true) -> seasonalAccentHex
        else -> normUser
    }
    val extended = remember(resolvedMode, rawEffectiveAccent, colorBlindMode, forceWinterSeason) {
        buildExtendedColors(
            mode = resolvedMode,
            accentHex = rawEffectiveAccent,
            colorBlindMode = colorBlindMode,
            winterFrost = forceWinterSeason,
        )
    }
    val colorScheme = remember(extended) {
        val onErrorInk = if (extended.isDark) Color(0xFF101218) else Color(0xFFFFFFFF)
        val onTertiaryInk = if (extended.isDark) Color(0xFF101218) else Color(0xFFFFFFFF)
        if (extended.isDark) {
            darkColorScheme(
                primary = extended.accent,
                onPrimary = extended.onAccent,
                primaryContainer = extended.accentSoft,
                onPrimaryContainer = extended.accentFg,
                secondary = extended.accent,
                onSecondary = extended.onAccent,
                secondaryContainer = extended.secondaryContainer,
                onSecondaryContainer = extended.onSecondaryContainer,
                tertiary = extended.tertiary,
                onTertiary = onTertiaryInk,
                tertiaryContainer = extended.tertiaryContainer,
                onTertiaryContainer = extended.onTertiaryContainer,
                background = extended.bg,
                onBackground = extended.fg,
                surface = extended.bg,
                onSurface = extended.fg,
                surfaceVariant = extended.surfaceHigh,
                onSurfaceVariant = extended.fgMuted,
                surfaceTint = extended.accent,
                inverseSurface = Color(0xFFE6E7EF),
                inverseOnSurface = Color(0xFF1B1B21),
                inversePrimary = extended.accent,
                surfaceContainerLowest = extended.surfaceLowest,
                surfaceContainerLow = extended.surfaceLow,
                surfaceContainer = extended.surfaceContainer,
                surfaceContainerHigh = extended.surfaceHigh,
                surfaceContainerHighest = extended.surfaceHighest,
                outline = extended.borderStrong,
                outlineVariant = extended.border,
                error = extended.errFg,
                onError = onErrorInk,
                errorContainer = extended.errBg,
                onErrorContainer = extended.errFg,
                scrim = extended.scrim,
            )
        } else {
            lightColorScheme(
                primary = extended.accent,
                onPrimary = extended.onAccent,
                primaryContainer = extended.accentSoft,
                onPrimaryContainer = extended.accentFg,
                secondary = extended.accent,
                onSecondary = extended.onAccent,
                secondaryContainer = extended.secondaryContainer,
                onSecondaryContainer = extended.onSecondaryContainer,
                tertiary = extended.tertiary,
                onTertiary = onTertiaryInk,
                tertiaryContainer = extended.tertiaryContainer,
                onTertiaryContainer = extended.onTertiaryContainer,
                background = extended.bg,
                onBackground = extended.fg,
                surface = extended.bg,
                onSurface = extended.fg,
                surfaceVariant = extended.surfaceHigh,
                onSurfaceVariant = extended.fgMuted,
                surfaceTint = extended.accent,
                inverseSurface = Color(0xFF1B1B21),
                inverseOnSurface = Color(0xFFF3F2F8),
                inversePrimary = extended.accent,
                surfaceContainerLowest = extended.surfaceLowest,
                surfaceContainerLow = extended.surfaceLow,
                surfaceContainer = extended.surfaceContainer,
                surfaceContainerHigh = extended.surfaceHigh,
                surfaceContainerHighest = extended.surfaceHighest,
                outline = extended.borderStrong,
                outlineVariant = extended.border,
                error = extended.errFg,
                onError = onErrorInk,
                errorContainer = extended.errBg,
                onErrorContainer = extended.errFg,
                scrim = extended.scrim,
            )
        }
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
            shapes = BootfiShapes,
            content = content,
        )
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
