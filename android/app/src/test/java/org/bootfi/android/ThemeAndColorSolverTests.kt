package org.bootfi.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeAndColorSolverTests {

    @Test
    fun themeMode_fromIdAndResolve_coverAllModes() {
        assertEquals(BootfiThemeMode.SYSTEM, BootfiThemeMode.fromId(null))
        assertEquals(BootfiThemeMode.SYSTEM, BootfiThemeMode.fromId("unknown"))
        assertEquals(BootfiThemeMode.LIGHT, BootfiThemeMode.fromId("light"))
        assertEquals(BootfiThemeMode.LIGHT_HIGH_CONTRAST, BootfiThemeMode.fromId("light-hc"))
        assertEquals(BootfiThemeMode.DARK, BootfiThemeMode.fromId("dark"))
        assertEquals(BootfiThemeMode.DARK_HIGH_CONTRAST, BootfiThemeMode.fromId("dark-hc"))

        assertEquals(BootfiThemeMode.DARK, BootfiThemeMode.SYSTEM.resolve(systemIsDark = true))
        assertEquals(BootfiThemeMode.LIGHT, BootfiThemeMode.SYSTEM.resolve(systemIsDark = false))
        assertEquals(BootfiThemeMode.LIGHT_HIGH_CONTRAST, BootfiThemeMode.LIGHT_HIGH_CONTRAST.resolve(systemIsDark = true))
        assertEquals(BootfiThemeMode.DARK_HIGH_CONTRAST, BootfiThemeMode.DARK_HIGH_CONTRAST.resolve(systemIsDark = false))
    }

    @Test
    fun contrastSolver_normalizeHex_and_roundtrips() {
        assertEquals(DEFAULT_ACCENT_HEX, BootfiContrastSolver.normalizeHex(null))
        assertEquals(DEFAULT_ACCENT_HEX, BootfiContrastSolver.normalizeHex("   "))
        assertEquals(DEFAULT_ACCENT_HEX, BootfiContrastSolver.normalizeHex("zzzzzz"))
        assertEquals("#AABBCC", BootfiContrastSolver.normalizeHex("abc"))
        assertEquals("#AABBCC", BootfiContrastSolver.normalizeHex("#aBc"))
        assertEquals("#1234EF", BootfiContrastSolver.normalizeHex("1234ef"))
        assertEquals("#1234EF", BootfiContrastSolver.normalizeHex("  #1234ef  "))

        for (hex in listOf("#000000", "#FFFFFF", "#6366F1", "#10B981", "#D97706", "#DC2626", "#71717A")) {
            val argb = BootfiContrastSolver.hexToArgb(hex)
            assertEquals(hex, BootfiContrastSolver.argbToHex(argb))
            val (h, s, l) = BootfiContrastSolver.argbToHsl(argb)
            val back = BootfiContrastSolver.hslToArgb(h, s, l)
            assertEquals(argb, back)
        }

        val bwRatio = BootfiContrastSolver.contrastRatio(0xFF000000.toInt(), 0xFFFFFFFF.toInt())
        assertTrue("Expected ~21:1 black/white contrast, got $bwRatio", bwRatio > 20.9)
        assertEquals(1.0, BootfiContrastSolver.contrastRatio(0xFF6366F1.toInt(), 0xFF6366F1.toInt()), 0.001)
        assertEquals(0.0, BootfiContrastSolver.relativeLuminance(0xFF000000.toInt()), 0.0001)
        assertEquals(1.0, BootfiContrastSolver.relativeLuminance(0xFFFFFFFF.toInt()), 0.0001)
    }

    @Test
    fun solveAccentTokens_satisfiesWcagAaAndAaaAcrossAllModesAndPresets() {
        val hexes = BootfiAccentPresets.map { it.hex } + listOf("#000000", "#FFFFFF", "#FFFF00", "#0000FF")
        for (mode in BootfiThemeMode.entries) {
            val resolved = mode.resolve(systemIsDark = false)
            val minRatio = if (resolved.isHighContrast) 7.0 else 4.5
            val bg = BootfiContrastSolver.baseBgArgb(resolved)
            val surface = BootfiContrastSolver.baseSurfaceArgb(resolved)
            assertNotEquals(0, bg)
            assertNotEquals(0, surface)

            for (hex in hexes) {
                val solved = BootfiContrastSolver.solveAccentTokens(mode, hex)
                val monet = solved.monet
                val checks = listOf(bg, surface, monet.surface, monet.low, monet.high, solved.accentSoftArgb)
                for (surf in checks) {
                    val ratio = BootfiContrastSolver.contrastRatio(solved.accentFgArgb, surf)
                    assertTrue(
                        "Mode=$mode hex=$hex accentFg contrast $ratio < $minRatio",
                        ratio + 0.05 >= minRatio,
                    )
                }
                val btnRatio = BootfiContrastSolver.contrastRatio(solved.accentArgb, solved.onAccentArgb)
                assertTrue(
                    "Mode=$mode hex=$hex button contrast $btnRatio < $minRatio",
                    btnRatio + 0.05 >= minRatio,
                )
            }
        }
    }

    @Test
    fun monetSurfaces_distinguishDarkLightMonoAndHighContrast() {
        val lightMono = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.LIGHT, "#71717A")
        val lightColor = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.LIGHT, "#6366F1")
        assertNotEquals(lightMono.container, lightColor.container)

        val darkHc = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.DARK_HIGH_CONTRAST, "#6366F1")
        assertEquals(0xFF000000.toInt(), darkHc.surface)
        assertEquals(0xFFFFFFFF.toInt(), darkHc.outline)

        val lightHc = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.LIGHT_HIGH_CONTRAST, "#6366F1")
        assertEquals(0xFFFFFFFF.toInt(), lightHc.surface)
        assertEquals(0xFF000000.toInt(), lightHc.outline)

        val dark = BootfiContrastSolver.buildMonetSurfaces(BootfiThemeMode.DARK, "#0D9488")
        assertTrue(BootfiContrastSolver.relativeLuminance(dark.lowest) < BootfiContrastSolver.relativeLuminance(dark.highest))
    }
}
