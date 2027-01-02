package org.bootfi.android

import android.app.Application
import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.AppPowerPolicy
import org.bootfi.android.model.PowerSaveMode
import org.bootfi.android.model.PowerSettings
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.VpnPowerPolicy
import org.bootfi.android.service.handleDeadNativeSession
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.screens.PowerSubSection
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h2400dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PowerAndStabilityTests {
    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var app: Application

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        BootfiSharedStores.resetForTests()
        BootfiSharedStores.installTestSecretStore(SecretStore(InMemorySecretBackend()))
    }

    @After
    fun tearDown() {
        BootfiSharedStores.resetForTests()
    }

    @Test
    fun powerSettingsSerializeAndDefaultSafelyForLegacyProfiles() {
        val original = PowerSettings(
            mode = PowerSaveMode.ECO,
            pauseProbesOnScreenOff = false,
            adaptiveSleepEnabled = true,
            excludeEcoAppsFromVpn = true,
            appPolicies = mapOf(
                "org.example.chat" to AppPowerPolicy.ALWAYS_ACTIVE,
                "org.example.heavy" to AppPowerPolicy.ECO,
            ),
        )
        val encoded = BootfiJson.encodeToString(PowerSettings.serializer(), original)
        assertEquals(original, BootfiJson.decodeFromString(PowerSettings.serializer(), encoded))

        val legacyProfile = BootfiJson.decodeFromString(
            ProfileConfig.serializer(),
            """{"profile_id":"legacy-1","name":"Legacy"}""",
        )
        assertEquals(PowerSaveMode.BALANCED, legacyProfile.powerSettings.mode)
        assertTrue(legacyProfile.powerSettings.pauseProbesOnScreenOff)
        assertTrue(legacyProfile.powerSettings.adaptiveSleepEnabled)
        assertFalse(legacyProfile.powerSettings.excludeEcoAppsFromVpn)
        assertTrue(legacyProfile.powerSettings.appPolicies.isEmpty())
    }

    @Test
    fun vpnPowerPolicyCoversBackoffPollingNotificationsAndEcoExclusions() {
        assertEquals(5_000L, VpnPowerPolicy.reconnectDelayMs(-1))
        assertEquals(5_000L, VpnPowerPolicy.reconnectDelayMs(0))
        assertEquals(15_000L, VpnPowerPolicy.reconnectDelayMs(1))
        assertEquals(45_000L, VpnPowerPolicy.reconnectDelayMs(2))
        assertEquals(120_000L, VpnPowerPolicy.reconnectDelayMs(3))
        assertEquals(300_000L, VpnPowerPolicy.reconnectDelayMs(4))
        assertEquals(300_000L, VpnPowerPolicy.reconnectDelayMs(99))

        assertTrue(VpnPowerPolicy.shouldDeferAutoTuneProbes(isDeviceIdle = true, isScreenOff = false, pauseProbesOnScreenOff = false))
        assertTrue(VpnPowerPolicy.shouldDeferAutoTuneProbes(isDeviceIdle = false, isScreenOff = true, pauseProbesOnScreenOff = true))
        assertFalse(VpnPowerPolicy.shouldDeferAutoTuneProbes(isDeviceIdle = false, isScreenOff = true, pauseProbesOnScreenOff = false))
        assertFalse(VpnPowerPolicy.shouldDeferAutoTuneProbes(isDeviceIdle = false, isScreenOff = false, pauseProbesOnScreenOff = true))

        assertTrue(VpnPowerPolicy.shouldSuspendDiagPolling(uiVisible = false, isDeviceIdle = true, isScreenOff = false, adaptiveSleepEnabled = true))
        assertTrue(VpnPowerPolicy.shouldSuspendDiagPolling(uiVisible = false, isDeviceIdle = false, isScreenOff = true, adaptiveSleepEnabled = true))
        assertFalse(VpnPowerPolicy.shouldSuspendDiagPolling(uiVisible = true, isDeviceIdle = true, isScreenOff = true, adaptiveSleepEnabled = true))
        assertFalse(VpnPowerPolicy.shouldSuspendDiagPolling(uiVisible = false, isDeviceIdle = true, isScreenOff = true, adaptiveSleepEnabled = false))

        assertEquals(2_500L, VpnPowerPolicy.diagPollIntervalMs(uiVisible = true, mode = PowerSaveMode.ECO))
        assertEquals(60_000L, VpnPowerPolicy.diagPollIntervalMs(uiVisible = false, mode = PowerSaveMode.ECO))
        assertEquals(15_000L, VpnPowerPolicy.diagPollIntervalMs(uiVisible = false, mode = PowerSaveMode.PERFORMANCE))
        assertEquals(30_000L, VpnPowerPolicy.diagPollIntervalMs(uiVisible = false, mode = PowerSaveMode.BALANCED))

        assertFalse(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = true, isDeviceIdle = true, isScreenOff = true, uiVisible = false, elapsedSinceLastMs = 0L))
        assertTrue(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = true, isScreenOff = false, uiVisible = true, elapsedSinceLastMs = 60_000L))
        assertTrue(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = false, isScreenOff = true, uiVisible = false, elapsedSinceLastMs = 60_000L))
        assertTrue(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = false, isScreenOff = false, uiVisible = true, elapsedSinceLastMs = 1_000L))
        assertFalse(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = false, isScreenOff = false, uiVisible = true, elapsedSinceLastMs = 2_500L))
        assertTrue(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = false, isScreenOff = false, uiVisible = false, elapsedSinceLastMs = 5_000L))
        assertFalse(VpnPowerPolicy.shouldThrottleRoutineNotification(stateChanged = false, isDeviceIdle = false, isScreenOff = false, uiVisible = false, elapsedSinceLastMs = 20_000L))

        val profile = BootfiDefaultPresets.defaultServicesProfile().copy(
            powerSettings = PowerSettings(
                excludeEcoAppsFromVpn = true,
                appPolicies = mapOf(
                    "org.bootfi.android" to AppPowerPolicy.ECO,
                    "org.example.eco" to AppPowerPolicy.ECO,
                    "org.example.chat" to AppPowerPolicy.ALWAYS_ACTIVE,
                    "" to AppPowerPolicy.ECO,
                ),
            ),
        )
        assertEquals(setOf("org.example.eco"), VpnPowerPolicy.ecoExcludedPackages(profile, "org.bootfi.android"))
        assertTrue(VpnPowerPolicy.ecoExcludedPackages(profile.copy(powerSettings = profile.powerSettings.copy(excludeEcoAppsFromVpn = false)), "org.bootfi.android").isEmpty())
    }

    @Test
    fun tunSignatureIncludesEcoExcludedPackagesOnlyForAllOrDenyScope() {
        val base = BootfiDefaultPresets.defaultServicesProfile().copy(
            scope = ScopeConfig.AllApps,
            powerSettings = PowerSettings(
                excludeEcoAppsFromVpn = false,
                appPolicies = mapOf("org.example.b" to AppPowerPolicy.ECO, "org.example.a" to AppPowerPolicy.ECO),
            ),
        )
        val ecoAll = base.copy(powerSettings = base.powerSettings.copy(excludeEcoAppsFromVpn = true))
        val ecoDeny = ecoAll.copy(scope = ScopeConfig.DenyList(setOf("org.example.skip")))
        val ecoAllow = ecoAll.copy(scope = ScopeConfig.AllowList(setOf("org.example.keep")))

        assertTrue(TunSignatureHash.buildCanonicalSignature(base).excludedEcoPackages.isEmpty())
        assertEquals(listOf("org.example.a", "org.example.b"), TunSignatureHash.buildCanonicalSignature(ecoAll).excludedEcoPackages)
        assertEquals(listOf("org.example.a", "org.example.b"), TunSignatureHash.buildCanonicalSignature(ecoDeny).excludedEcoPackages)
        assertTrue(TunSignatureHash.buildCanonicalSignature(ecoAllow).excludedEcoPackages.isEmpty())
        assertNotEquals(TunSignatureHash.compute(base), TunSignatureHash.compute(ecoAll))
    }

    @Test
    fun bootPolicyAndDesiredRunningPersistenceSupportUserUnlocked() {
        val repo = BootfiSharedStores.profileRepository(app)
        assertFalse(repo.isVpnDesiredRunning())
        repo.setVpnDesiredRunning(true)
        assertTrue(repo.isVpnDesiredRunning())
        repo.setVpnDesiredRunning(false)
        assertFalse(repo.isVpnDesiredRunning())

        assertTrue(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_USER_UNLOCKED,
                optInEnabled = false,
                hasVpnConsent = true,
                elapsedRealtimeMs = 999_999L,
                vpnDesiredRunning = true,
            ),
        )
        assertFalse(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_USER_UNLOCKED,
                optInEnabled = false,
                hasVpnConsent = true,
                elapsedRealtimeMs = 1_000L,
                vpnDesiredRunning = false,
            ),
        )
        assertTrue(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_MY_PACKAGE_REPLACED,
                optInEnabled = false,
                hasVpnConsent = true,
                elapsedRealtimeMs = 999_999L,
                vpnDesiredRunning = true,
            ),
        )
    }

    @Test
    fun handleDeadNativeSessionClearsMatchingSessionOnlyOnce() {
        val repo = BootfiSharedStores.profileRepository(app)
        repo.setVpnDesiredRunning(false)
        val controller = Robolectric.buildService(BootfiVpnService::class.java).create()
        val service = controller.get()
        try {
            service.activeSessionIdRef.set(42L)
            BootfiVpnService.updateGlobalState {
                it.copy(
                    sessionId = 42L,
                    diagnostics = it.diagnostics.copy(active = true),
                )
            }
            service.handleDeadNativeSession(99L, "wrong_sid")
            assertEquals(42L, service.activeSessionIdRef.get())

            service.handleDeadNativeSession(42L, "native_stopped")
            assertNull(service.activeSessionIdRef.get())
            assertNull(BootfiVpnService.globalState.value.sessionId)
            assertFalse(BootfiVpnService.globalState.value.diagnostics.active)
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun powerSubSectionRendersAndEmitsModeSwitchAndPerAppPolicyChanges() {
        val capturedSettings = mutableListOf<PowerSettings>()
        val capturedPolicies = mutableListOf<Pair<String, AppPowerPolicy>>()
        var ensuredApps = false

        val uiState = MainUiState(
            profile = BootfiDefaultPresets.defaultServicesProfile().copy(
                powerSettings = PowerSettings(
                    mode = PowerSaveMode.BALANCED,
                    appPolicies = mapOf("org.example.chat" to AppPowerPolicy.ALWAYS_ACTIVE),
                ),
            ),
            installedApps = listOf(
                InstalledAppEntry("org.example.chat", "Chat Messenger", 10101, isSystem = false),
                InstalledAppEntry("org.example.video", "Video Hub", 10102, isSystem = false),
            ),
        )
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    PowerSubSection(
                        state = uiState,
                        onUpdatePowerSettings = { capturedSettings.add(it) },
                        onSetAppPowerPolicy = { pkg, policy -> capturedPolicies.add(pkg to policy) },
                        onEnsureAppsLoaded = { ensuredApps = true },
                        onSetIncludeSystemApps = {},
                    )
                }
            }
        }
        composeRule.waitForIdle()
        assertTrue(ensuredApps)
        composeRule.onNodeWithText("Chat Messenger").assertIsDisplayed()
        composeRule.onNodeWithText("Video Hub").assertIsDisplayed()

        composeRule.onNodeWithText("Performance").performClick()
        composeRule.waitForIdle()
        assertEquals(PowerSaveMode.PERFORMANCE, capturedSettings.last().mode)

        // Click "Eco" segmented option on the mode card (first occurrence in tree)
        val ecoNodes = composeRule.onAllNodesWithText("Eco")
        ecoNodes[0].performClick()
        composeRule.waitForIdle()
        assertEquals(PowerSaveMode.ECO, capturedSettings.last().mode)

        // Last "Eco" occurrence belongs to Video Hub row
        val ecoCount = ecoNodes.fetchSemanticsNodes().size
        ecoNodes[ecoCount - 1].performClick()
        composeRule.waitForIdle()
        assertEquals("org.example.video" to AppPowerPolicy.ECO, capturedPolicies.last())
    }

    @Test
    fun encryptedSecretBackend_bindsRefWithAadAndReadsLegacyUnprefixed() {
        val prefs = app.getSharedPreferences("test_aad_secrets", android.content.Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val keyGen = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }
        val key = keyGen.generateKey()
        val backend = org.bootfi.android.data.EncryptedSecretBackend(prefs) { key }

        assertTrue(backend.putSecretChecked("ref_a", "top-secret-a"))
        val stored = prefs.getString("ref_a", null)
        org.junit.Assert.assertNotNull(stored)
        assertTrue("Expected v2: prefix for AAD ciphertext", stored!!.startsWith("v2:"))
        assertEquals(
            org.bootfi.android.data.SecretReadResult.Present("top-secret-a"),
            backend.readSecret("ref_a"),
        )

        // Copying ciphertext to another ref must fail GCM authentication due to ref-bound AAD.
        prefs.edit().putString("ref_b", stored).commit()
        assertEquals(
            org.bootfi.android.data.SecretReadResult.Corrupted("aead_bad_tag"),
            backend.readSecret("ref_b"),
        )

        // Legacy unprefixed ciphertext (encrypted without AAD) remains readable.
        val legacyCipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        val iv = ByteArray(12) { (it + 1).toByte() }
        legacyCipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key, javax.crypto.spec.GCMParameterSpec(128, iv))
        val ct = legacyCipher.doFinal("legacy-secret-val".toByteArray(Charsets.UTF_8))
        val combined = iv + ct
        prefs.edit().putString("ref_legacy", android.util.Base64.encodeToString(combined, android.util.Base64.NO_WRAP)).commit()
        assertEquals(
            org.bootfi.android.data.SecretReadResult.Present("legacy-secret-val"),
            backend.readSecret("ref_legacy"),
        )
    }
}
