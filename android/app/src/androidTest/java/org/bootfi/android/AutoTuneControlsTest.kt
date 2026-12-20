package org.bootfi.android

import android.os.SystemClock
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.screens.HomeAutoTuneSection
import org.bootfi.android.ui.theme.BootfiTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AutoTuneControlsTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun retriesUseTheSelectedRoleAndServerWaitCannotBeAccelerated() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val actions = mutableListOf<String>()
        val model = mutableStateOf(AutoTuneSnapshot(
            phase = AutoTunePhase.PARTIAL,
            retryDeadlineMonoMs = SystemClock.elapsedRealtime() + 120_000L,
            retryAttempt = 1,
            retryLimit = 3,
            retryProfile = "base",
            retryService = "youtube",
            retryRole = "youtube.video",
            services = listOf(
                AutoTuneServiceBadge("youtube", "YouTube", "blocked", profileId = "base", role = "youtube.video"),
                AutoTuneServiceBadge("telegram", "Telegram", "ok", profileId = "base", confirmed = true),
            ),
        ))
        compose.setContent {
            BootfiTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    HomeAutoTuneSection(
                        state = MainUiState(service = ServiceSnapshot(sessionId = 1L, autoTune = model.value)),
                        onCheckService = { role, pack -> actions.add("$pack/$role") },
                        onRetuneStrategiesNow = { actions.add("all") },
                        onCancelAutoTune = { actions.add("pause") },
                        onRestoreAutonomousMode = {}, onNavigateNetworkSettings = {}, onNavigateProfiles = {},
                        onRevertAutoTuneOverride = {}, onPromoteAutoTuneOverride = {}, onEnableCfProxyAndRetune = {},
                    )
                }
            }
        }
        fun label(id: Int) = compose.onNodeWithText(app.getString(id))
        compose.onNodeWithText("Telegram · " + app.getString(R.string.tune_checked)).assertIsDisplayed()
        label(R.string.tune_try).performScrollTo().performClick()
        compose.runOnIdle { model.value = model.value.copy(retryHttpCode = 429) }
        label(R.string.tune_try).assertDoesNotExist()
        label(R.string.tune_rate).assertIsDisplayed()
        label(R.string.tune_pause).performScrollTo().performClick()
        compose.runOnIdle {
            model.value = model.value.copy(retryDeadlineMonoMs = null, pauseReason = "user")
        }
        label(R.string.tune_resume).performScrollTo().performClick()
        compose.runOnIdle { assertEquals(listOf("base/youtube.video", "pause", "base/youtube.video"), actions) }
    }
}
