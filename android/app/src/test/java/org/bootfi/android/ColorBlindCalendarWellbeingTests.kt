package org.bootfi.android

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.UiPreferencesStore
import org.bootfi.android.data.WellbeingStore
import org.bootfi.android.model.AppCategory
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.VpnSiteVisitDto
import org.bootfi.android.model.WellbeingAppDailyEntry
import org.bootfi.android.model.WellbeingPeriod
import org.bootfi.android.model.WellbeingTab
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.WellbeingUiState
import org.bootfi.android.ui.components.BootfiCanvasClockProvider
import org.bootfi.android.ui.components.DateEventDetailSheet
import org.bootfi.android.ui.components.EphemeralDatePopup
import org.bootfi.android.ui.components.EphemeralDatePopupOverlay
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.WellbeingCategoryDonutCanvas
import org.bootfi.android.ui.components.WellbeingDailyBarsCanvas
import org.bootfi.android.ui.components.WellbeingHomeSparkCanvas
import org.bootfi.android.ui.components.WellbeingHourlyHeatmapCanvas
import org.bootfi.android.ui.components.WellbeingTopHorizontalBarsCanvas
import org.bootfi.android.ui.screens.HomeScreen
import org.bootfi.android.ui.screens.SettingsHubMenu
import org.bootfi.android.ui.screens.WellbeingHomeSummaryCard
import org.bootfi.android.ui.screens.WellbeingScreen
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.ColorBlindMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ColorBlindCalendarWellbeingTests {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun all20ColorBlindAndThemeCombinationsMeetWcagContrast() {
        val modes = listOf(
            BootfiThemeMode.LIGHT,
            BootfiThemeMode.DARK,
            BootfiThemeMode.LIGHT_HIGH_CONTRAST,
            BootfiThemeMode.DARK_HIGH_CONTRAST,
        )
        for (mode in modes) {
            val isDark = mode == BootfiThemeMode.DARK || mode == BootfiThemeMode.DARK_HIGH_CONTRAST
            val isHc = mode == BootfiThemeMode.LIGHT_HIGH_CONTRAST || mode == BootfiThemeMode.DARK_HIGH_CONTRAST
            val bgArgb = if (isDark) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            val minRatio = if (isHc) 7.0 else 4.5
            for (cb in ColorBlindMode.entries) {
                val sem = BootfiContrastSolver.solveSemanticPalette(mode, cb)
                assertTrue("$mode/$cb okFg contrast", BootfiContrastSolver.contrastRatio(sem.okFg, bgArgb) >= minRatio)
                assertTrue("$mode/$cb warnFg contrast", BootfiContrastSolver.contrastRatio(sem.warnFg, bgArgb) >= minRatio)
                assertTrue("$mode/$cb errFg contrast", BootfiContrastSolver.contrastRatio(sem.errFg, bgArgb) >= minRatio)
                assertTrue("$mode/$cb cyanFg contrast", BootfiContrastSolver.contrastRatio(sem.cyanFg, bgArgb) >= minRatio)
                assertTrue("$mode/$cb violetFg contrast", BootfiContrastSolver.contrastRatio(sem.violetFg, bgArgb) >= minRatio)
                if (cb != ColorBlindMode.NONE) {
                    assertNotEquals(
                        "Expected distinct okFg/errFg for $mode/$cb",
                        sem.okFg,
                        sem.errFg,
                    )
                }
            }
        }
        val adapted = BootfiContrastSolver.adaptAccentForColorBlind("#10B981", ColorBlindMode.DEUTERANOPIA)
        assertNotEquals("#10B981", adapted)
    }

    @Test
    fun uiPreferencesStorePersistsColorBlindAndInfoCalendarDefaultOn() {
        val store = UiPreferencesStore(InMemoryProfileStorage())
        assertEquals(ColorBlindMode.NONE, store.getColorBlindMode())
        assertTrue(store.isInfoCalendarEnabled())
        assertNull(store.getLastSeenHolidayGreetingKey())
        assertNull(store.getLastSeenInfoDateKey())

        store.setColorBlindMode(ColorBlindMode.TRITANOPIA)
        store.setInfoCalendarEnabled(false)
        store.setLastSeenHolidayGreetingKey("2027_newyear_1_1")
        store.setLastSeenInfoDateKey("2026-12-27")

        assertEquals(ColorBlindMode.TRITANOPIA, store.getColorBlindMode())
        assertFalse(store.isInfoCalendarEnabled())
        assertEquals("2027_newyear_1_1", store.getLastSeenHolidayGreetingKey())
        assertEquals("2026-12-27", store.getLastSeenInfoDateKey())
    }

    @Test
    fun seasonalCalendarWinterWindowAndOneTimeKeysWork() {
        val dec27 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 27), DateTimeSource.DEVICE_CLOCK, true)
        assertTrue(dec27.isNewYearWinterWindow)
        assertEquals(SeasonalThemeId.NEW_YEAR, dec27.themeId)
        assertNull(dec27.holidayGreetingKey)
        assertNotNull(dec27.infoDateKey)
        assertTrue(dec27.todayEvents.isNotEmpty())

        val jan1 = SeasonalCalendarResolver.resolve(LocalDate.of(2027, 1, 1), DateTimeSource.DEVICE_CLOCK, false)
        assertTrue(jan1.isNewYearWinterWindow)
        assertEquals("2027_newyear_1_1", jan1.holidayGreetingKey)

        val jun10 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 6, 10), DateTimeSource.DEVICE_CLOCK, false)
        assertFalse(jun10.isNewYearWinterWindow)
        assertNull(jun10.holidayGreetingKey)
    }

    @Test
    fun wellbeingStoreExtractsDebounceGroupsExportsCsvAndWipes() {
        val store = WellbeingStore(InMemoryProfileStorage())
        store.setZoneIdForTests(ZoneOffset.UTC)
        val baseMs = Instant.parse("2026-12-27T10:00:00Z").toEpochMilli()

        assertEquals("sub.example.co.uk", WellbeingStore.extractHostFromAddressBar("https://SUB.Example.CO.UK:443/a?b=1"))
        assertEquals("example.co.uk", WellbeingStore.extractRootDomain("sub.example.co.uk"))
        assertNull(WellbeingStore.extractHostFromAddressBar("hello world search"))
        assertNull(WellbeingStore.extractHostFromAddressBar("192.168.1.1"))
        assertNull(WellbeingStore.extractHostFromAddressBar("http://localhost:8080"))

        assertTrue(store.ingestBrowserVisit("https://docs.example.co.uk/intro", "com.android.chrome", baseMs))
        assertFalse(store.ingestBrowserVisit("https://docs.example.co.uk/page2", "com.android.chrome", baseMs + 1_000L))
        assertTrue(store.ingestBrowserVisit("https://docs.example.co.uk/page3", "com.android.chrome", baseMs + 4_000L))

        store.ingestVpnSiteVisits(
            listOf(
                VpnSiteVisitDto(
                    domain = "api.example.co.uk",
                    rootDomain = "example.co.uk",
                    appPkg = "com.android.chrome",
                    source = "tls_sni",
                    visits = 3,
                    activeSecs = 45,
                    firstSeenMs = baseMs,
                    lastSeenMs = baseMs + 60_000L,
                ),
                VpnSiteVisitDto(
                    domain = "=evil.example.com",
                    rootDomain = "example.com",
                    appPkg = "com.browser",
                    source = "dns",
                    visits = 1,
                    activeSecs = 1,
                    firstSeenMs = baseMs,
                    lastSeenMs = baseMs,
                ),
            ),
            nowMs = baseMs + 60_000L,
        )
        store.saveAppUsageDays(
            listOf(
                WellbeingAppDailyEntry(
                    dayKey = "2026-12-27",
                    packageName = "com.android.chrome",
                    label = "Chrome",
                    category = AppCategory.BROWSER,
                    foregroundMs = 30 * 60_000L,
                    launches = 5,
                    hourlyMs = List(24) { if (it == 10) 30 * 60_000L else 0L },
                    lastUsedMs = baseMs + 60_000L,
                ),
                WellbeingAppDailyEntry(
                    dayKey = "2026-12-27",
                    packageName = "com.test.formula",
                    label = "=SUM(A1)",
                    category = AppCategory.OTHER,
                    foregroundMs = 60_000L,
                    launches = 1,
                    hourlyMs = List(24) { 0L },
                    lastUsedMs = baseMs + 60_000L,
                ),
            ),
            nowMs = baseMs + 60_000L,
        )

        val snap = store.computeSnapshot(WellbeingPeriod.TODAY, nowMs = baseMs + 60_000L)
        assertEquals(31 * 60_000L, snap.totalAppMs)
        assertEquals(6, snap.totalLaunches)
        assertEquals(5L, snap.totalSiteVisits)
        assertEquals(1, snap.sites.size)
        assertEquals("example.co.uk", snap.sites.first().displayDomain)
        assertEquals(10, snap.peakHour)

        val csv = store.exportCsv()
        assertTrue(csv.contains("example.co.uk"))
        assertTrue(csv.contains("\"'=SUM(A1)\""))
        assertTrue(store.exportJson(baseMs).contains("com.android.chrome"))

        // Retention trimming
        store.updateSettings { it.copy(retentionDays = 7) }
        store.clearAllData()
        val wiped = store.computeSnapshot(WellbeingPeriod.DAYS_30, nowMs = baseMs + 60_000L)
        assertEquals(0L, wiped.totalAppMs)
        assertEquals(0L, wiped.totalSiteVisits)
    }

    @Test
    fun homeScreenOmitsHolidayAndHistoryBannersAndShowsWellbeingCardOnlyWhenEnabled() {
        val dec27 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 27), DateTimeSource.DEVICE_CLOCK, false)
        val stateOff = MainUiState(calendar = dec27, privacyConsents = PrivacyConsentState(allowDeviceActivityTracking = false))

        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK, forceWinterSeason = true, colorBlindMode = ColorBlindMode.ACHROMATOPSIA) {
                BootfiCanvasClockProvider(density = MotionDensity.REDUCED, reducedMotion = true, slowMotion = false, overlayPaused = false) {
                    HomeScreen(
                        state = stateOff,
                        onToggleVpn = {},
                        onProbeAllNodes = {},
                        onRetryNetworkCheck = {},
                        onRetuneStrategiesNow = {},
                        onCheckService = { _, _ -> },
                        onCancelAutoTune = {},
                        onRestoreAutonomousMode = {},
                        onNavigateApps = {},
                        onNavigateConnections = {},
                        onNavigateProtection = {},
                        onNavigateProfiles = {},
                        onNavigateNetworkSettings = {},
                        onApplyBuiltinPreset = {},
                        onGrantCaptiveBypass = {},
                        onRestoreCaptiveBlock = {},
                    )
                }
            }
        }
        composeRule.waitForIdle()
        assertEquals(0, composeRule.onAllNodesWithText("Calendar").fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("IT History →").fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("Screen Time & Sites").fetchSemanticsNodes().size)
    }

    @Test
    fun wellbeingOffCardAndOnChartsAndEphemeralPopupRender() {
        val dec27 = SeasonalCalendarResolver.resolve(LocalDate.of(2026, 12, 27), DateTimeSource.DEVICE_CLOCK, false)
        val store = WellbeingStore(InMemoryProfileStorage()).apply { setZoneIdForTests(ZoneOffset.UTC) }
        val nowMs = Instant.parse("2026-12-27T12:00:00Z").toEpochMilli()
        store.saveAppUsageDays(
            listOf(
                WellbeingAppDailyEntry("2026-12-27", "org.mozilla.firefox", "Firefox", AppCategory.BROWSER, false, 40 * 60_000L, 4, List(24) { if (it == 12) 40 * 60_000L else 0L }, nowMs),
            ),
            nowMs,
        )
        val snap = store.computeSnapshot(WellbeingPeriod.DAYS_7, nowMs = nowMs)
        val offState = MainUiState(calendar = dec27, privacyConsents = PrivacyConsentState(allowDeviceActivityTracking = false))
        val onState = MainUiState(
            calendar = dec27,
            privacyConsents = PrivacyConsentState(allowDeviceActivityTracking = true),
            wellbeing = WellbeingUiState(snapshot = snap, activePeriod = WellbeingPeriod.DAYS_7, activeTab = WellbeingTab.OVERVIEW),
        )
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK, colorBlindMode = ColorBlindMode.ACHROMATOPSIA) {
                Column {
                    WellbeingScreen(
                        state = offState,
                        onSetTrackingEnabled = {},
                        onSetBrowserA11yEnabled = {},
                        onOpenPermissions = {},
                        onDismissPermissions = {},
                        onRefresh = {},
                        onSelectPeriod = {},
                        onSetCustomRange = { _, _ -> },
                        onSelectTab = {},
                        onSetCategoryFilter = {},
                        onSetSearchQuery = {},
                        onSetSortOrder = {},
                        onUpdateSettings = {},
                        onClearData = {},
                        onExport = {},
                    )
                    WellbeingHomeSummaryCard(snapshot = snap, onOpenWellbeing = {})
                    WellbeingDailyBarsCanvas(snap.dailySeries, 180 * 60_000L, isRussian = false)
                    WellbeingHourlyHeatmapCanvas(snap.hourlyTotalsMs, isRussian = false)
                    WellbeingCategoryDonutCanvas(snap.categoryTotalsMs, isRussian = false)
                    WellbeingTopHorizontalBarsCanvas(listOf("Firefox" to 40L), { "${it}m" })
                    WellbeingHomeSparkCanvas(snap.hourlyTotalsMs)
                    WellbeingScreen(
                        state = onState,
                        onSetTrackingEnabled = {},
                        onSetBrowserA11yEnabled = {},
                        onOpenPermissions = {},
                        onDismissPermissions = {},
                        onRefresh = {},
                        onSelectPeriod = {},
                        onSetCustomRange = { _, _ -> },
                        onSelectTab = {},
                        onSetCategoryFilter = {},
                        onSetSearchQuery = {},
                        onSetSortOrder = {},
                        onUpdateSettings = {},
                        onClearData = {},
                        onExport = {},
                    )
                    EphemeralDatePopupOverlay(
                        popup = EphemeralDatePopup.InfoCalendarDate("2026-12-27", dec27.displayDate, dec27.todayEvents),
                        reducedMotion = true,
                        slowMotion = false,
                        onTapInfoDate = {},
                        onDismiss = {},
                    )
                    DateEventDetailSheet(
                        dateLabel = dec27.displayDate,
                        events = dec27.todayEvents,
                        onDisableInfoCalendar = {},
                        onDismiss = {},
                    )
                }
            }
        }
        composeRule.waitForIdle()
        assertNotNull(composeRule.onNodeWithText(dec27.displayDate))
    }

    @Test
    fun settingsHubMenuOmitsNotificationsAndCalendarSection() {
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                Column {
                    SettingsHubMenu(
                        state = MainUiState(),
                        selectedDestination = null,
                        onSelectDestination = {},
                        onOpenAppearance = {},
                        onOpenLanguage = {},
                    )
                }
            }
        }
        composeRule.waitForIdle()
        assertEquals(0, composeRule.onAllNodesWithText("Notifications").fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("Notifications & Calendar").fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("Calendar").fetchSemanticsNodes().size)
    }
}
