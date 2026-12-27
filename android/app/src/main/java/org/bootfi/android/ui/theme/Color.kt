package org.bootfi.android.ui.theme

import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt

const val DEFAULT_ACCENT_HEX = "#6366F1"

enum class BootfiThemeMode(
    val id: String,
    val isDark: Boolean,
    val isHighContrast: Boolean,
) {
    SYSTEM("system", isDark = false, isHighContrast = false),
    LIGHT("light", isDark = false, isHighContrast = false),
    LIGHT_HIGH_CONTRAST("light-hc", isDark = false, isHighContrast = true),
    DARK("dark", isDark = true, isHighContrast = false),
    DARK_HIGH_CONTRAST("dark-hc", isDark = true, isHighContrast = true);

    fun resolve(systemIsDark: Boolean): BootfiThemeMode =
        if (this == SYSTEM) (if (systemIsDark) DARK else LIGHT) else this

    companion object {
        fun fromId(id: String?): BootfiThemeMode =
            entries.firstOrNull { it.id == id } ?: SYSTEM
    }
}

data class AccentPreset(
    val id: String,
    val hex: String,
    val labelRu: String,
    val labelEn: String,
    val isMono: Boolean = false,
)

val BootfiAccentPresets: List<AccentPreset> = listOf(
    AccentPreset(id = "indigo", hex = "#6366F1", labelRu = "Индиго", labelEn = "Indigo"),
    AccentPreset(id = "ocean", hex = "#2563EB", labelRu = "Синий", labelEn = "Ocean Blue"),
    AccentPreset(id = "teal", hex = "#0D9488", labelRu = "Бирюзовый", labelEn = "Teal"),
    AccentPreset(id = "emerald", hex = "#10B981", labelRu = "Изумрудный", labelEn = "Emerald"),
    AccentPreset(id = "amber", hex = "#D97706", labelRu = "Янтарный", labelEn = "Amber"),
    AccentPreset(id = "crimson", hex = "#DC2626", labelRu = "Алый", labelEn = "Crimson"),
    AccentPreset(id = "mono", hex = "#71717A", labelRu = "Монохром", labelEn = "Monochrome", isMono = true),
)

enum class ColorBlindMode(val id: String) {
    NONE("none"),
    DEUTERANOPIA("deuteranopia"),
    PROTANOPIA("protanopia"),
    TRITANOPIA("tritanopia"),
    ACHROMATOPSIA("achromatopsia");

    companion object {
        fun fromId(id: String?): ColorBlindMode =
            entries.firstOrNull { it.id == id } ?: NONE
    }
}

data class SemanticColorPalette(
    val okFg: Int,
    val okBg: Int,
    val warnFg: Int,
    val warnBg: Int,
    val errFg: Int,
    val errBg: Int,
    val cyanFg: Int,
    val cyanBg: Int,
    val violetFg: Int,
    val violetBg: Int,
)

data class MonetSurfaces(
    val surface: Int,
    val lowest: Int,
    val low: Int,
    val container: Int,
    val high: Int,
    val highest: Int,
    val outline: Int,
    val outlineVariant: Int,
    val secondaryContainer: Int,
    val onSecondaryContainer: Int,
    val tertiary: Int,
    val tertiaryContainer: Int,
    val onTertiaryContainer: Int,
)

data class SolvedAccentTokens(
    val accentArgb: Int,
    val onAccentArgb: Int,
    val accentFgArgb: Int,
    val accentSoftArgb: Int,
    val accentBorderArgb: Int,
    val monet: MonetSurfaces = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.DARK, DEFAULT_ACCENT_HEX),
)

/**
 * Pure JVM Material 3 Monet tonal surface generator and WCAG relative-luminance contrast solver.
 * Guarantees >= 4.5:1 AA on normal themes and >= 7.0:1 AAA on high-contrast themes across
 * `bg`, `surface`, `surfaceHigh`, and `accentSoft` (`primaryContainer`).
 */
object BootfiContrastSolver {
    fun normalizeHex(raw: String?): String {
        if (raw.isNullOrBlank()) return DEFAULT_ACCENT_HEX
        var h = raw.trim()
        if (!h.startsWith('#')) h = "#$h"
        if (h.length == 4 && h.drop(1).all { it.isHexDigit() }) {
            h = "#${h[1]}${h[1]}${h[2]}${h[2]}${h[3]}${h[3]}"
        }
        return if (h.length == 7 && h.drop(1).all { it.isHexDigit() }) {
            h.uppercase()
        } else {
            DEFAULT_ACCENT_HEX
        }
    }

    fun hexToArgb(hex: String): Int {
        val clean = normalizeHex(hex).drop(1)
        val r = clean.substring(0, 2).toInt(16)
        val g = clean.substring(2, 4).toInt(16)
        val b = clean.substring(4, 6).toInt(16)
        return (0xFF shl 24) or (r shl 16) or (g shl 8) or b
    }

    fun argbToHex(argb: Int): String {
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return "#%02X%02X%02X".format(r, g, b)
    }

    fun relativeLuminance(argb: Int): Double {
        fun lin(c: Int): Double {
            val v = c / 255.0
            return if (v <= 0.03928) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        }
        val r = lin((argb ushr 16) and 0xFF)
        val g = lin((argb ushr 8) and 0xFF)
        val b = lin(argb and 0xFF)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fun contrastRatio(argbA: Int, argbB: Int): Double {
        val l1 = relativeLuminance(argbA)
        val l2 = relativeLuminance(argbB)
        val hi = max(l1, l2)
        val lo = min(l1, l2)
        return (hi + 0.05) / (lo + 0.05)
    }

    fun baseBgArgb(mode: BootfiThemeMode): Int = when (mode.resolve(systemIsDark = false)) {
        BootfiThemeMode.SYSTEM, BootfiThemeMode.LIGHT -> 0xFFFAF9FD.toInt()
        BootfiThemeMode.LIGHT_HIGH_CONTRAST -> 0xFFFFFFFF.toInt()
        BootfiThemeMode.DARK -> 0xFF101218.toInt()
        BootfiThemeMode.DARK_HIGH_CONTRAST -> 0xFF000000.toInt()
    }

    fun baseSurfaceArgb(mode: BootfiThemeMode): Int = when (mode.resolve(systemIsDark = false)) {
        BootfiThemeMode.SYSTEM, BootfiThemeMode.LIGHT -> 0xFFF3F2F8.toInt()
        BootfiThemeMode.LIGHT_HIGH_CONTRAST -> 0xFFFFFFFF.toInt()
        BootfiThemeMode.DARK -> 0xFF171921.toInt()
        BootfiThemeMode.DARK_HIGH_CONTRAST -> 0xFF000000.toInt()
    }

    fun argbToHsl(argb: Int): Triple<Double, Double, Double> {
        val r = ((argb ushr 16) and 0xFF) / 255.0
        val g = ((argb ushr 8) and 0xFF) / 255.0
        val b = (argb and 0xFF) / 255.0
        val mx = max(r, max(g, b))
        val mn = min(r, min(g, b))
        val l = (mx + mn) / 2.0
        if (mx == mn) return Triple(0.0, 0.0, l * 100.0)
        val d = mx - mn
        val s = if (l > 0.5) d / (2.0 - mx - mn) else d / (mx + mn)
        var h = when (mx) {
            r -> (g - b) / d + (if (g < b) 6.0 else 0.0)
            g -> (b - r) / d + 2.0
            else -> (r - g) / d + 4.0
        }
        h /= 6.0
        return Triple(h * 360.0, s * 100.0, l * 100.0)
    }

    fun hslToArgb(hDeg: Double, sPct: Double, lPct: Double): Int {
        val h = (((hDeg % 360.0) + 360.0) % 360.0) / 360.0
        val s = sPct.coerceIn(0.0, 100.0) / 100.0
        val l = lPct.coerceIn(0.0, 100.0) / 100.0
        val r: Double
        val g: Double
        val b: Double
        if (s == 0.0) {
            r = l
            g = l
            b = l
        } else {
            val q = if (l < 0.5) l * (1.0 + s) else l + s - l * s
            val p = 2.0 * l - q
            fun hue2rgb(tRaw: Double): Double {
                var t = tRaw
                if (t < 0.0) t += 1.0
                if (t > 1.0) t -= 1.0
                return when {
                    t < 1.0 / 6.0 -> p + (q - p) * 6.0 * t
                    t < 1.0 / 2.0 -> q
                    t < 2.0 / 3.0 -> p + (q - p) * (2.0 / 3.0 - t) * 6.0
                    else -> p
                }
            }
            r = hue2rgb(h + 1.0 / 3.0)
            g = hue2rgb(h)
            b = hue2rgb(h - 1.0 / 3.0)
        }
        val ri = (r * 255.0).roundToInt().coerceIn(0, 255)
        val gi = (g * 255.0).roundToInt().coerceIn(0, 255)
        val bi = (b * 255.0).roundToInt().coerceIn(0, 255)
        return (0xFF shl 24) or (ri shl 16) or (gi shl 8) or bi
    }

    fun buildMonetSurfaces(
        mode: BootfiThemeMode,
        rawHex: String,
        winterFrost: Boolean = false,
    ): MonetSurfaces {
        val resolvedMode = mode.resolve(systemIsDark = false)
        val hex = normalizeHex(rawHex)
        val (hue, sat, _) = argbToHsl(hexToArgb(hex))
        val isMono = sat < 8.0 || hex == "#71717A"
        val hSeed = when {
            isMono -> 240.0
            winterFrost && !resolvedMode.isHighContrast -> 205.0
            else -> hue
        }
        val neutralS = when {
            isMono -> 0.0
            winterFrost && !resolvedMode.isHighContrast -> if (resolvedMode.isDark) 16.0 else 18.0
            resolvedMode.isDark -> 10.0
            else -> 12.0
        }

        return when {
            resolvedMode == BootfiThemeMode.LIGHT_HIGH_CONTRAST -> MonetSurfaces(
                surface = 0xFFFFFFFF.toInt(),
                lowest = 0xFFFFFFFF.toInt(),
                low = 0xFFFFFFFF.toInt(),
                container = 0xFFFFFFFF.toInt(),
                high = 0xFFFFFFFF.toInt(),
                highest = 0xFFFFFFFF.toInt(),
                outline = 0xFF000000.toInt(),
                outlineVariant = 0xFF000000.toInt(),
                secondaryContainer = 0xFFFFFFFF.toInt(),
                onSecondaryContainer = 0xFF000000.toInt(),
                tertiary = 0xFF004E64.toInt(),
                tertiaryContainer = 0xFFFFFFFF.toInt(),
                onTertiaryContainer = 0xFF004E64.toInt(),
            )
            resolvedMode == BootfiThemeMode.DARK_HIGH_CONTRAST -> MonetSurfaces(
                surface = 0xFF000000.toInt(),
                lowest = 0xFF000000.toInt(),
                low = 0xFF000000.toInt(),
                container = 0xFF000000.toInt(),
                high = 0xFF000000.toInt(),
                highest = 0xFF0A0A0C.toInt(),
                outline = 0xFFFFFFFF.toInt(),
                outlineVariant = 0xFFE4E4E7.toInt(),
                secondaryContainer = 0xFF000000.toInt(),
                onSecondaryContainer = 0xFFFFFFFF.toInt(),
                tertiary = 0xFF5EEAFF.toInt(),
                tertiaryContainer = 0xFF000000.toInt(),
                onTertiaryContainer = 0xFF5EEAFF.toInt(),
            )
            resolvedMode.isDark -> MonetSurfaces(
                surface = hslToArgb(hSeed, neutralS, 7.0),
                lowest = hslToArgb(hSeed, neutralS, 5.0),
                low = hslToArgb(hSeed, neutralS, 10.0),
                container = hslToArgb(hSeed, neutralS, 12.5),
                high = hslToArgb(hSeed, neutralS, 15.5),
                highest = hslToArgb(hSeed, neutralS, 19.5),
                outline = hslToArgb(hSeed, max(6.0, neutralS - 2.0), 54.0),
                outlineVariant = hslToArgb(hSeed, max(5.0, neutralS - 2.0), 24.0),
                secondaryContainer = hslToArgb(hSeed, if (isMono) 0.0 else 28.0, 22.0),
                onSecondaryContainer = hslToArgb(hSeed, if (isMono) 0.0 else 35.0, 90.0),
                tertiary = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 62.0, 74.0),
                tertiaryContainer = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 38.0, 20.0),
                onTertiaryContainer = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 58.0, 88.0),
            )
            else -> MonetSurfaces(
                surface = hslToArgb(hSeed, neutralS + 8.0, 98.0),
                lowest = 0xFFFFFFFF.toInt(),
                low = hslToArgb(hSeed, neutralS + 10.0, 96.0),
                container = hslToArgb(hSeed, neutralS + 10.0, 93.5),
                high = hslToArgb(hSeed, neutralS + 10.0, 90.5),
                highest = hslToArgb(hSeed, neutralS + 10.0, 87.5),
                outline = hslToArgb(hSeed, max(4.0, neutralS), 47.0),
                outlineVariant = hslToArgb(hSeed, max(6.0, neutralS), 80.0),
                secondaryContainer = hslToArgb(hSeed, if (isMono) 0.0 else 36.0, 90.0),
                onSecondaryContainer = hslToArgb(hSeed, if (isMono) 0.0 else 40.0, 18.0),
                tertiary = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 58.0, 34.0),
                tertiaryContainer = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 55.0, 91.0),
                onTertiaryContainer = hslToArgb((hSeed + 48.0) % 360.0, if (isMono) 0.0 else 62.0, 16.0),
            )
        }
    }

    fun adaptAccentForColorBlind(rawHex: String, cbMode: ColorBlindMode): String {
        val norm = normalizeHex(rawHex)
        if (cbMode == ColorBlindMode.NONE) return norm
        if (cbMode == ColorBlindMode.ACHROMATOPSIA) return "#71717A"
        val (hue, sat, _) = argbToHsl(hexToArgb(norm))
        if (sat < 8.0 || norm == "#71717A") return norm
        return when (cbMode) {
            ColorBlindMode.DEUTERANOPIA, ColorBlindMode.PROTANOPIA -> when {
                hue in 75.0..165.0 -> "#2563EB" // Shift ambiguous green to CVD-safe blue
                hue <= 25.0 || hue >= 335.0 -> "#D97706" // Shift ambiguous red to warm amber
                else -> norm
            }
            ColorBlindMode.TRITANOPIA -> when {
                hue in 200.0..260.0 -> "#0D9488" // Shift blue to distinct teal
                hue in 45.0..75.0 -> "#DC2626" // Shift yellow to distinct crimson
                else -> norm
            }
            else -> norm
        }
    }

    fun solveSemanticPalette(mode: BootfiThemeMode, cbMode: ColorBlindMode): SemanticColorPalette {
        val resolved = mode.resolve(systemIsDark = false)
        val isDark = resolved.isDark
        val isHc = resolved.isHighContrast
        return when (cbMode) {
            ColorBlindMode.NONE -> when {
                isHc && !isDark -> SemanticColorPalette(
                    okFg = 0xFF005A2B.toInt(), okBg = 0xFFFFFFFF.toInt(),
                    warnFg = 0xFF6B3600.toInt(), warnBg = 0xFFFFFFFF.toInt(),
                    errFg = 0xFF990000.toInt(), errBg = 0xFFFFFFFF.toInt(),
                    cyanFg = 0xFF004E64.toInt(), cyanBg = 0xFFFFFFFF.toInt(),
                    violetFg = 0xFF4C1D95.toInt(), violetBg = 0xFFFFFFFF.toInt(),
                )
                isHc && isDark -> SemanticColorPalette(
                    okFg = 0xFF5CFF9D.toInt(), okBg = 0xFF000000.toInt(),
                    warnFg = 0xFFFFD447.toInt(), warnBg = 0xFF000000.toInt(),
                    errFg = 0xFFFF8585.toInt(), errBg = 0xFF000000.toInt(),
                    cyanFg = 0xFF5EEAFF.toInt(), cyanBg = 0xFF000000.toInt(),
                    violetFg = 0xFFDFC8FF.toInt(), violetBg = 0xFF000000.toInt(),
                )
                isDark -> SemanticColorPalette(
                    okFg = 0xFF6DD58C.toInt(), okBg = 0x246DD58C,
                    warnFg = 0xFFFFB951.toInt(), warnBg = 0x24FFB951,
                    errFg = 0xFFF2B8B5.toInt(), errBg = 0x26F2B8B5,
                    cyanFg = 0xFF67D8EE.toInt(), cyanBg = 0x2467D8EE,
                    violetFg = 0xFFCBBDFD.toInt(), violetBg = 0x24CBBDFD,
                )
                else -> SemanticColorPalette(
                    okFg = 0xFF146C2E.toInt(), okBg = 0xFFE6F4EA.toInt(),
                    warnFg = 0xFF9A5B00.toInt(), warnBg = 0xFFFEF3DC.toInt(),
                    errFg = 0xFFB3261E.toInt(), errBg = 0xFFF9DEDC.toInt(),
                    cyanFg = 0xFF00667D.toInt(), cyanBg = 0xFFDCF4F9.toInt(),
                    violetFg = 0xFF5B3FC4.toInt(), violetBg = 0xFFEDE7FC.toInt(),
                )
            }
            // Okabe-Ito CVD-safe: Blue (ok), Amber/Gold (warn), Magenta/Vermilion (err)
            ColorBlindMode.DEUTERANOPIA, ColorBlindMode.PROTANOPIA -> when {
                isHc && !isDark -> SemanticColorPalette(
                    okFg = 0xFF003B73.toInt(), okBg = 0xFFFFFFFF.toInt(),
                    warnFg = 0xFF614000.toInt(), warnBg = 0xFFFFFFFF.toInt(),
                    errFg = 0xFF8A145A.toInt(), errBg = 0xFFFFFFFF.toInt(),
                    cyanFg = 0xFF004E64.toInt(), cyanBg = 0xFFFFFFFF.toInt(),
                    violetFg = 0xFF42307D.toInt(), violetBg = 0xFFFFFFFF.toInt(),
                )
                isHc && isDark -> SemanticColorPalette(
                    okFg = 0xFF7CC4FF.toInt(), okBg = 0xFF000000.toInt(),
                    warnFg = 0xFFFFDA66.toInt(), warnBg = 0xFF000000.toInt(),
                    errFg = 0xFFFF9BD5.toInt(), errBg = 0xFF000000.toInt(),
                    cyanFg = 0xFF6EE7FF.toInt(), cyanBg = 0xFF000000.toInt(),
                    violetFg = 0xFFD8CCFF.toInt(), violetBg = 0xFF000000.toInt(),
                )
                isDark -> SemanticColorPalette(
                    okFg = 0xFF69B4FF.toInt(), okBg = 0x2469B4FF,
                    warnFg = 0xFFFFC95C.toInt(), warnBg = 0x24FFC95C,
                    errFg = 0xFFF598CA.toInt(), errBg = 0x26F598CA,
                    cyanFg = 0xFF6AD5E8.toInt(), cyanBg = 0x246AD5E8,
                    violetFg = 0xFFC5BFFF.toInt(), violetBg = 0x24C5BFFF,
                )
                else -> SemanticColorPalette(
                    okFg = 0xFF0055A4.toInt(), okBg = 0xFFE3F0FC.toInt(),
                    warnFg = 0xFF8A5400.toInt(), warnBg = 0xFFFFF2CC.toInt(),
                    errFg = 0xFF9C1F62.toInt(), errBg = 0xFFFBE4F0.toInt(),
                    cyanFg = 0xFF00647A.toInt(), cyanBg = 0xFFDBF2F7.toInt(),
                    violetFg = 0xFF53409E.toInt(), violetBg = 0xFFECE9FA.toInt(),
                )
            }
            // Tritanopia-safe: Teal (ok), Rose-Magenta (warn), Crimson (err)
            ColorBlindMode.TRITANOPIA -> when {
                isHc && !isDark -> SemanticColorPalette(
                    okFg = 0xFF005252.toInt(), okBg = 0xFFFFFFFF.toInt(),
                    warnFg = 0xFF7A1D56.toInt(), warnBg = 0xFFFFFFFF.toInt(),
                    errFg = 0xFF8C0D0D.toInt(), errBg = 0xFFFFFFFF.toInt(),
                    cyanFg = 0xFF004F5E.toInt(), cyanBg = 0xFFFFFFFF.toInt(),
                    violetFg = 0xFF4A255E.toInt(), violetBg = 0xFFFFFFFF.toInt(),
                )
                isHc && isDark -> SemanticColorPalette(
                    okFg = 0xFF5CF2E8.toInt(), okBg = 0xFF000000.toInt(),
                    warnFg = 0xFFFF9CD9.toInt(), warnBg = 0xFF000000.toInt(),
                    errFg = 0xFFFF8F8F.toInt(), errBg = 0xFF000000.toInt(),
                    cyanFg = 0xFF7CE8F2.toInt(), cyanBg = 0xFF000000.toInt(),
                    violetFg = 0xFFE5C1F5.toInt(), violetBg = 0xFF000000.toInt(),
                )
                isDark -> SemanticColorPalette(
                    okFg = 0xFF5CD6CE.toInt(), okBg = 0x245CD6CE,
                    warnFg = 0xFFF296CC.toInt(), warnBg = 0x24F296CC,
                    errFg = 0xFFFF8F8F.toInt(), errBg = 0x26FF8F8F,
                    cyanFg = 0xFF6DD4DF.toInt(), cyanBg = 0x246DD4DF,
                    violetFg = 0xFFD9B2EB.toInt(), violetBg = 0x24D9B2EB,
                )
                else -> SemanticColorPalette(
                    okFg = 0xFF00645E.toInt(), okBg = 0xFFDEF5F3.toInt(),
                    warnFg = 0xFF942268.toInt(), warnBg = 0xFFFCE3F2.toInt(),
                    errFg = 0xFFB01E1E.toInt(), errBg = 0xFFFBE1E1.toInt(),
                    cyanFg = 0xFF006470.toInt(), cyanBg = 0xFFDCF3F5.toInt(),
                    violetFg = 0xFF67357D.toInt(), violetBg = 0xFFF2E6F7.toInt(),
                )
            }
            // Achromatopsia: luminance-stepped monochrome
            ColorBlindMode.ACHROMATOPSIA -> when {
                isHc && !isDark -> SemanticColorPalette(
                    okFg = 0xFF363636.toInt(), okBg = 0xFFFFFFFF.toInt(),
                    warnFg = 0xFF474747.toInt(), warnBg = 0xFFFFFFFF.toInt(),
                    errFg = 0xFF000000.toInt(), errBg = 0xFFFFFFFF.toInt(),
                    cyanFg = 0xFF545454.toInt(), cyanBg = 0xFFFFFFFF.toInt(),
                    violetFg = 0xFF1F1F1F.toInt(), violetBg = 0xFFFFFFFF.toInt(),
                )
                isHc && isDark -> SemanticColorPalette(
                    okFg = 0xFFD9D9D9.toInt(), okBg = 0xFF000000.toInt(),
                    warnFg = 0xFFC2C2C2.toInt(), warnBg = 0xFF000000.toInt(),
                    errFg = 0xFFFFFFFF.toInt(), errBg = 0xFF000000.toInt(),
                    cyanFg = 0xFFADADAD.toInt(), cyanBg = 0xFF000000.toInt(),
                    violetFg = 0xFFEBEBEB.toInt(), violetBg = 0xFF000000.toInt(),
                )
                isDark -> SemanticColorPalette(
                    okFg = 0xFFF2F2F2.toInt(), okBg = 0x26FFFFFF,
                    warnFg = 0xFFD1D1D6.toInt(), warnBg = 0x24D1D1D6,
                    errFg = 0xFFFAFAFA.toInt(), errBg = 0x33FFFFFF,
                    cyanFg = 0xFFB8B8C0.toInt(), cyanBg = 0x24B8B8C0,
                    violetFg = 0xFFA1A1AA.toInt(), violetBg = 0x24A1A1AA,
                )
                else -> SemanticColorPalette(
                    okFg = 0xFF1C1C1E.toInt(), okBg = 0xFFE5E5EA.toInt(),
                    warnFg = 0xFF3A3A3C.toInt(), warnBg = 0xFFECECF0.toInt(),
                    errFg = 0xFF0A0A0C.toInt(), errBg = 0xFFDCDCE2.toInt(),
                    cyanFg = 0xFF48484A.toInt(), cyanBg = 0xFFE8E8ED.toInt(),
                    violetFg = 0xFF525256.toInt(), violetBg = 0xFFEDEDEF.toInt(),
                )
            }
        }
    }

    fun chartPalette(colors: BootfiExtendedColors): List<androidx.compose.ui.graphics.Color> =
        when (colors.colorBlindMode) {
            ColorBlindMode.NONE -> listOf(
                colors.accentFg,
                colors.okFg,
                colors.cyanFg,
                colors.warnFg,
                colors.violetFg,
                colors.errFg,
            )
            ColorBlindMode.DEUTERANOPIA, ColorBlindMode.PROTANOPIA -> listOf(
                colors.okFg,     // blue
                colors.warnFg,   // amber/gold
                colors.errFg,    // magenta/rose
                colors.cyanFg,   // sky/cyan
                colors.violetFg, // indigo
                colors.fgMuted,  // slate
            )
            ColorBlindMode.TRITANOPIA -> listOf(
                colors.okFg,     // teal
                colors.errFg,    // crimson
                colors.warnFg,   // rose-magenta
                colors.cyanFg,   // aqua
                colors.violetFg, // plum
                colors.fgMuted,  // neutral
            )
            ColorBlindMode.ACHROMATOPSIA -> if (colors.isDark) {
                listOf(
                    androidx.compose.ui.graphics.Color(0xFFFFFFFF),
                    androidx.compose.ui.graphics.Color(0xFFD4D4D8),
                    androidx.compose.ui.graphics.Color(0xFFA1A1AA),
                    androidx.compose.ui.graphics.Color(0xFF71717A),
                    androidx.compose.ui.graphics.Color(0xFF52525B),
                    androidx.compose.ui.graphics.Color(0xFF3F3F46),
                )
            } else {
                listOf(
                    androidx.compose.ui.graphics.Color(0xFF09090B),
                    androidx.compose.ui.graphics.Color(0xFF27272A),
                    androidx.compose.ui.graphics.Color(0xFF52525B),
                    androidx.compose.ui.graphics.Color(0xFF71717A),
                    androidx.compose.ui.graphics.Color(0xFFA1A1AA),
                    androidx.compose.ui.graphics.Color(0xFFD4D4D8),
                )
            }
        }

    fun solveAccentTokens(
        mode: BootfiThemeMode,
        rawHex: String,
        winterFrost: Boolean = false,
    ): SolvedAccentTokens {
        val resolvedMode = mode.resolve(systemIsDark = false)
        val isDark = resolvedMode.isDark
        val isHc = resolvedMode.isHighContrast
        val minRatio = if (isHc) 7.0 else 4.5
        val bg = baseBgArgb(resolvedMode)
        val surface = baseSurfaceArgb(resolvedMode)
        val hex = normalizeHex(rawHex)
        val argb = hexToArgb(hex)
        val (hue, sat, lit) = argbToHsl(argb)
        val monet = buildMonetSurfaces(resolvedMode, hex, winterFrost = winterFrost)

        if (sat < 8.0 || hex == "#71717A") {
            return when (resolvedMode) {
                BootfiThemeMode.SYSTEM, BootfiThemeMode.LIGHT -> SolvedAccentTokens(
                    accentArgb = 0xFF1E2028.toInt(),
                    onAccentArgb = 0xFFFFFFFF.toInt(),
                    accentFgArgb = 0xFF1E2028.toInt(),
                    accentSoftArgb = 0xFFE4E6EE.toInt(),
                    accentBorderArgb = 0xFF1E2028.toInt(),
                    monet = monet,
                )
                BootfiThemeMode.LIGHT_HIGH_CONTRAST -> SolvedAccentTokens(
                    accentArgb = 0xFF000000.toInt(),
                    onAccentArgb = 0xFFFFFFFF.toInt(),
                    accentFgArgb = 0xFF000000.toInt(),
                    accentSoftArgb = 0xFFFFFFFF.toInt(),
                    accentBorderArgb = 0xFF000000.toInt(),
                    monet = monet,
                )
                BootfiThemeMode.DARK -> SolvedAccentTokens(
                    accentArgb = 0xFFE6E8F0.toInt(),
                    onAccentArgb = 0xFF11131A.toInt(),
                    accentFgArgb = 0xFFE6E8F0.toInt(),
                    accentSoftArgb = 0xFF282C38.toInt(),
                    accentBorderArgb = 0xFFE6E8F0.toInt(),
                    monet = monet,
                )
                BootfiThemeMode.DARK_HIGH_CONTRAST -> SolvedAccentTokens(
                    accentArgb = 0xFFFFFFFF.toInt(),
                    onAccentArgb = 0xFF000000.toInt(),
                    accentFgArgb = 0xFFFFFFFF.toInt(),
                    accentSoftArgb = 0xFF000000.toInt(),
                    accentBorderArgb = 0xFFFFFFFF.toInt(),
                    monet = monet,
                )
            }
        }

        // Compute primaryContainer (soft) BEFORE solving accentFg so accentFg clears ALL 5 surfaces.
        val soft = if (isHc) {
            bg
        } else if (isDark) {
            hslToArgb(hue, min(48.0, sat), 21.0)
        } else {
            hslToArgb(hue, min(68.0, sat), 91.0)
        }

        // 1. Solve accentFg against baseBg, baseSurface, monet.surface, monet.low, monet.high, AND soft.
        var accentFg = argb
        var lFg = lit
        var sFg = max(sat, if (isHc) 78.0 else 65.0)
        for (i in 0 until 110) {
            val cand = hslToArgb(hue, sFg, lFg)
            if (
                contrastRatio(cand, bg) >= minRatio &&
                contrastRatio(cand, surface) >= minRatio &&
                contrastRatio(cand, monet.surface) >= minRatio &&
                contrastRatio(cand, monet.low) >= minRatio &&
                contrastRatio(cand, monet.high) >= minRatio &&
                contrastRatio(cand, soft) >= minRatio
            ) {
                accentFg = cand
                break
            }
            lFg = if (isDark) min(98.0, lFg + 1.4) else max(6.0, lFg - 1.4)
            if (i > 48 && isHc) sFg = max(20.0, sFg - 1.5)
            accentFg = cand
        }
        if (
            contrastRatio(accentFg, bg) < minRatio ||
            contrastRatio(accentFg, surface) < minRatio ||
            contrastRatio(accentFg, monet.surface) < minRatio ||
            contrastRatio(accentFg, monet.low) < minRatio ||
            contrastRatio(accentFg, monet.high) < minRatio ||
            contrastRatio(accentFg, soft) < minRatio
        ) {
            accentFg = if (isDark) 0xFFFFFFFF.toInt() else 0xFF000000.toInt()
        }

        // 2. Solve accentFill + onAccent (primary buttons & switches)
        var accentFill: Int
        var onAccent: Int
        val sFill = max(sat, 58.0)
        val white = 0xFFFFFFFF.toInt()
        val black = 0xFF000000.toInt()
        val darkInk = 0xFF0B0D14.toInt()

        if (isHc) {
            var bestFill: Int? = null
            var bestOn: Int? = null
            val targets = if (isDark) listOf(black, white) else listOf(white, black)
            for (fgTry in targets) {
                if (bestFill != null) break
                for (step in 0..90) {
                    val lTry = if (fgTry == black) min(96.0, 52.0 + step * 0.52) else max(12.0, 48.0 - step * 0.42)
                    val fillTry = hslToArgb(hue, min(92.0, sFill), lTry)
                    if (contrastRatio(fillTry, fgTry) >= 7.0 && contrastRatio(fillTry, bg) >= 3.2) {
                        bestFill = fillTry
                        bestOn = fgTry
                        break
                    }
                }
            }
            if (bestFill != null && bestOn != null) {
                accentFill = bestFill
                onAccent = bestOn
            } else {
                accentFill = if (isDark) white else black
                onAccent = if (isDark) black else white
            }
        } else {
            var foundFill: Int? = null
            var foundOn: Int? = null
            var lStart = lit
            for (k in 0 until 72) {
                val cTry = hslToArgb(hue, sFill, lStart)
                val cw = contrastRatio(cTry, white)
                val cb = contrastRatio(cTry, darkInk)
                if (cw >= 4.5 && cw >= cb) {
                    foundFill = cTry
                    foundOn = white
                    break
                }
                if (cb >= 4.5) {
                    foundFill = cTry
                    foundOn = darkInk
                    break
                }
                lStart = if (isDark) min(82.0, lStart + 1.4) else max(22.0, lStart - 1.4)
            }
            if (foundFill != null && foundOn != null) {
                accentFill = foundFill
                onAccent = foundOn
            } else {
                accentFill = accentFg
                onAccent = if (contrastRatio(accentFg, white) >= contrastRatio(accentFg, darkInk)) white else darkInk
            }
        }

        return SolvedAccentTokens(
            accentArgb = accentFill,
            onAccentArgb = onAccent,
            accentFgArgb = accentFg,
            accentSoftArgb = soft,
            accentBorderArgb = if (isHc) accentFg else accentFill,
            monet = monet,
        )
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'
}
