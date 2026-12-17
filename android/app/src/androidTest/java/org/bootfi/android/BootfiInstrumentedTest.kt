package org.bootfi.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.ui.MainActivity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BootfiInstrumentedTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun nativeLibraryLoadsOnDeviceAndValidatesProfiles() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val validJson = BootfiJson.encodeToString(ProfileConfig())
        val validRaw = NativeEngine.nativeValidateConfig(validJson, ctx.packageName)
        val validReport = BootfiJson.decodeFromString<ValidationReportDto>(validRaw)
        assertTrue("Expected valid default profile: $validRaw", validReport.valid)

        // S12/S13: AllowList containing own package or strict mode without external node must fail closed.
        val badProfile = ProfileConfig(
            killSwitch = KillSwitchMode.STRICT,
            scope = ScopeConfig.AllowList(setOf(ctx.packageName)),
        )
        val badRaw = NativeEngine.nativeValidateConfig(
            BootfiJson.encodeToString(badProfile),
            ctx.packageName,
        )
        val badReport = BootfiJson.decodeFromString<ValidationReportDto>(badRaw)
        assertFalse(badReport.valid)

        // Verify repeated JNI calls do not crash or leak.
        repeat(100) {
            val res = NativeEngine.nativeValidateConfig(validJson, ctx.packageName)
            assertTrue(res.contains("\"valid\":true"))
        }
    }

    @Test
    fun mainActivityRendersPrimaryUi() {
        composeRule.onNodeWithText("BootFI").assertIsDisplayed()
        composeRule.onNodeWithText("01 / 03").assertIsDisplayed()
        fun text(id: Int) = composeRule.onNodeWithText(composeRule.activity.getString(id))
        text(R.string.action_next).performScrollTo().performClick()
        composeRule.onNodeWithText("02 / 03").performScrollTo().assertIsDisplayed()
        text(R.string.privacy_toggle_bg_probes).performScrollTo().assertIsDisplayed()
        text(R.string.onb_to_calibration).performScrollTo().performClick()
        composeRule.onNodeWithText("03 / 03").performScrollTo().assertIsDisplayed()
        text(R.string.onb_cal_title).assertIsDisplayed()
        text(R.string.onb_autotune_run).performScrollTo().assertIsDisplayed()
    }
}
