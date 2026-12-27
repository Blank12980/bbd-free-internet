package org.bootfi.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.bootfi.android.nativebridge.loadNativeEngineLibrary
import org.bootfi.android.ui.theme.BootfiAccentPresets
import org.bootfi.android.ui.theme.BootfiCodeStyle
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.BootfiShapes
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.BootfiTypography
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX
import org.bootfi.android.ui.theme.LocalBootfiColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class UiThemeRobolectricTests {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun nativeBridgeLoaderRequestsBootfiJniAndPropagatesUnsatisfiedLinkError() {
        val loaded = mutableListOf<String>()
        loadNativeEngineLibrary { name -> loaded += name }
        assertEquals(listOf("bootfi_jni"), loaded)

        var caught: UnsatisfiedLinkError? = null
        try {
            loadNativeEngineLibrary { throw UnsatisfiedLinkError("missing lib") }
        } catch (err: UnsatisfiedLinkError) {
            caught = err
        }
        assertNotNull(caught)
        assertEquals("missing lib", caught?.message)
    }

    @Test
    fun bootfiThemeRendersAllModesAccentsAndSeasonalOverride() {
        val modeState = mutableStateOf(BootfiThemeMode.SYSTEM)
        val accentState = mutableStateOf(DEFAULT_ACCENT_HEX)
        val seasonalState = mutableStateOf<String?>("#10B981")

        composeRule.setContent {
            BootfiTheme(
                themeMode = modeState.value,
                accentHex = accentState.value,
                seasonalAccentHex = seasonalState.value,
            ) {
                val c = LocalBootfiColors.current
                Column(Modifier.background(c.bg)) {
                    Text(
                        text = "mode=${c.mode.id}:dark=${c.isDark}:hc=${c.isHighContrast}",
                        style = BootfiTypography.bodyMedium,
                        color = c.fg,
                    )
                    Text(text = "mono", style = BootfiMonoStyle, color = c.accentFg)
                    Text(text = "code", style = BootfiCodeStyle, color = MaterialTheme.colorScheme.primary)
                }
            }
        }

        val configs = listOf(
            Triple(BootfiThemeMode.SYSTEM, DEFAULT_ACCENT_HEX, "#10B981"),
            Triple(BootfiThemeMode.LIGHT, "#2563EB", "#10B981"),
            Triple(BootfiThemeMode.LIGHT_HIGH_CONTRAST, "#71717A", null),
            Triple(BootfiThemeMode.DARK, "#6366F1", null),
            Triple(BootfiThemeMode.DARK, "#71717A", null),
            Triple(BootfiThemeMode.DARK_HIGH_CONTRAST, "#DC2626", null),
        )
        for ((mode, accent, seasonal) in configs) {
            composeRule.runOnIdle {
                modeState.value = mode
                accentState.value = accent
                seasonalState.value = seasonal
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithText("mono").assertIsDisplayed()
            composeRule.onNodeWithText("code").assertIsDisplayed()
        }
        assertTrue(BootfiAccentPresets.isNotEmpty())
        assertEquals(DEFAULT_ACCENT_HEX, BootfiContrastSolver.normalizeHex("not-a-hex"))
        assertNotNull(BootfiShapes.medium)
    }

    @Test
    fun bootfiThemeSupportsAllColorBlindModesAndMandatoryWinterOverride() {
        var capturedAccent = androidx.compose.ui.graphics.Color.Unspecified
        var capturedWinter = false
        var capturedCb = org.bootfi.android.ui.theme.ColorBlindMode.NONE
        composeRule.setContent {
            BootfiTheme(
                themeMode = BootfiThemeMode.DARK,
                accentHex = "#DC2626",
                colorBlindMode = org.bootfi.android.ui.theme.ColorBlindMode.DEUTERANOPIA,
                forceWinterSeason = true,
            ) {
                capturedAccent = LocalBootfiColors.current.accent
                capturedWinter = LocalBootfiColors.current.isWinterSeason
                capturedCb = LocalBootfiColors.current.colorBlindMode
                Text("winter-cb", color = LocalBootfiColors.current.fg)
            }
        }
        composeRule.waitForIdle()
        assertTrue(capturedWinter)
        assertEquals(org.bootfi.android.ui.theme.ColorBlindMode.DEUTERANOPIA, capturedCb)
        assertTrue(capturedAccent != androidx.compose.ui.graphics.Color.Unspecified)
        composeRule.onNodeWithText("winter-cb").assertIsDisplayed()
    }

    @Test
    @Config(sdk = [34], qualifiers = "night")
    fun bootfiThemeSystemModeResolvesDarkInNightQualifier() {
        var resolvedDark = false
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.SYSTEM) {
                resolvedDark = LocalBootfiColors.current.isDark
                Text("night-ok", color = LocalBootfiColors.current.fg)
            }
        }
        composeRule.waitForIdle()
        assertTrue(resolvedDark)
        composeRule.onNodeWithText("night-ok").assertIsDisplayed()
    }
}
