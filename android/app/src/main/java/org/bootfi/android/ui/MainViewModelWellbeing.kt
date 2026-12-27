package org.bootfi.android.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.bootfi.android.R
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.UsageStatsCollector
import org.bootfi.android.model.AppCategory
import org.bootfi.android.model.VpnSiteVisitDto
import org.bootfi.android.model.WellbeingPeriod
import org.bootfi.android.model.WellbeingPermissionStatus
import org.bootfi.android.model.WellbeingSettings
import org.bootfi.android.model.WellbeingSortOrder
import org.bootfi.android.model.WellbeingTab
import org.bootfi.android.model.WellbeingUiSnapshot
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiSiteAccessibilityService
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.data.BootfiJson
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId

data class WellbeingUiState(
    val snapshot: WellbeingUiSnapshot = WellbeingUiSnapshot(),
    val settings: WellbeingSettings = WellbeingSettings(),
    val permissions: WellbeingPermissionStatus = WellbeingPermissionStatus(),
    val activePeriod: WellbeingPeriod = WellbeingPeriod.TODAY,
    val activeTab: WellbeingTab = WellbeingTab.OVERVIEW,
    val customStartDay: String = LocalDate.now().minusDays(6).toString(),
    val customEndDay: String = LocalDate.now().toString(),
    val categoryFilter: AppCategory? = null,
    val searchQuery: String = "",
    val sortOrder: WellbeingSortOrder = WellbeingSortOrder.DURATION_DESC,
    val loading: Boolean = false,
    val showPermissionSheet: Boolean = false,
)

internal fun MainViewModel.setDeviceActivityTrackingImpl(enabled: Boolean) {
    val app = getApplication<Application>()
    val updated = profileRepo.updatePrivacyConsents { prev ->
        if (enabled) {
            prev.copy(allowDeviceActivityTracking = true)
        } else {
            prev.copy(
                allowDeviceActivityTracking = false,
                allowBrowserAccessibilityTracking = false,
            )
        }
    }
    _privacyConsents.value = updated
    BootfiSiteAccessibilityService.trackingEnabled =
        updated.allowDeviceActivityTracking && updated.allowBrowserAccessibilityTracking
    val sid = BootfiVpnService.globalState.value.sessionId
    if (sid != null) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { NativeEngine.nativeSetSiteTrackingEnabled(sid, enabled) }
        }
    }
    val hasUsage = UsageStatsCollector.hasUsageAccess(app)
    val hasA11y = UsageStatsCollector.isAccessibilityServiceEnabled(app)
    val vpnActive = sid != null
    _wellbeing.value = _wellbeing.value.copy(
        permissions = WellbeingPermissionStatus(
            hasUsageAccess = hasUsage,
            hasAccessibilityEnabled = hasA11y,
            vpnActive = vpnActive,
        ),
        showPermissionSheet = enabled && !hasUsage,
    )
    if (enabled) {
        refreshWellbeingDataImpl(collectUsage = true)
    } else {
        pushToast(appStr(R.string.wb_disabled_toast), tone = ToastTone.NEUTRAL)
    }
}

internal fun MainViewModel.setBrowserAccessibilityTrackingImpl(enabled: Boolean) {
    val app = getApplication<Application>()
    val cur = _privacyConsents.value
    val effective = enabled && cur.allowDeviceActivityTracking
    val updated = profileRepo.updatePrivacyConsents {
        it.copy(allowBrowserAccessibilityTracking = effective)
    }
    _privacyConsents.value = updated
    BootfiSiteAccessibilityService.trackingEnabled =
        updated.allowDeviceActivityTracking && updated.allowBrowserAccessibilityTracking
    val hasA11y = UsageStatsCollector.isAccessibilityServiceEnabled(app)
    _wellbeing.value = _wellbeing.value.copy(
        permissions = _wellbeing.value.permissions.copy(hasAccessibilityEnabled = hasA11y),
        showPermissionSheet = effective && !hasA11y,
    )
}

internal fun MainViewModel.dismissWellbeingPermissionSheetImpl() {
    _wellbeing.value = _wellbeing.value.copy(showPermissionSheet = false)
}

internal fun MainViewModel.openWellbeingPermissionSheetImpl() {
    val app = getApplication<Application>()
    _wellbeing.value = _wellbeing.value.copy(
        permissions = WellbeingPermissionStatus(
            hasUsageAccess = UsageStatsCollector.hasUsageAccess(app),
            hasAccessibilityEnabled = UsageStatsCollector.isAccessibilityServiceEnabled(app),
            vpnActive = BootfiVpnService.globalState.value.sessionId != null,
        ),
        showPermissionSheet = true,
    )
}

internal fun MainViewModel.refreshWellbeingIfEnabledImpl() {
    if (_privacyConsents.value.allowDeviceActivityTracking) {
        refreshWellbeingDataImpl(collectUsage = true)
    }
}

internal fun MainViewModel.refreshWellbeingDataImpl(collectUsage: Boolean = true) {
    val app = getApplication<Application>()
    val wbState = _wellbeing.value
    val consents = _privacyConsents.value
    val hasUsage = UsageStatsCollector.hasUsageAccess(app)
    val hasA11y = UsageStatsCollector.isAccessibilityServiceEnabled(app)
    val sid = BootfiVpnService.globalState.value.sessionId
    _wellbeing.value = wbState.copy(
        loading = true,
        permissions = WellbeingPermissionStatus(hasUsage, hasA11y, sid != null),
    )
    viewModelScope.launch(Dispatchers.IO) {
        val store = BootfiSharedStores.wellbeingStore(app)
        val nowMs = System.currentTimeMillis()
        if (consents.allowDeviceActivityTracking) {
            if (sid != null) {
                val raw = runCatching { NativeEngine.nativeDrainSiteVisits(sid) }.getOrNull()
                if (!raw.isNullOrBlank() && raw != "[]") {
                    val records = runCatching {
                        BootfiJson.decodeFromString<List<VpnSiteVisitDto>>(raw)
                    }.getOrDefault(emptyList())
                    if (records.isNotEmpty()) {
                        store.ingestVpnSiteVisits(records, nowMs)
                    }
                }
            }
            if (collectUsage && hasUsage) {
                val lookbackDays = when (wbState.activePeriod) {
                    WellbeingPeriod.TODAY -> 1L
                    WellbeingPeriod.DAYS_7 -> 7L
                    WellbeingPeriod.DAYS_30 -> 30L
                    WellbeingPeriod.CUSTOM -> store.getSettings().retentionDays.toLong().coerceAtMost(30L)
                }
                val startMs = LocalDate.now(ZoneId.systemDefault())
                    .minusDays((lookbackDays - 1L).coerceAtLeast(0L))
                    .atStartOfDay(ZoneId.systemDefault())
                    .toInstant()
                    .toEpochMilli()
                val collected = UsageStatsCollector.collectAppUsage(app, startMs, nowMs)
                if (collected.isNotEmpty()) {
                    store.saveAppUsageDays(collected, nowMs)
                }
            }
        }
        val settings = store.getSettings()
        val snap = store.computeSnapshot(
            period = _wellbeing.value.activePeriod,
            customStartDay = _wellbeing.value.customStartDay,
            customEndDay = _wellbeing.value.customEndDay,
            categoryFilter = _wellbeing.value.categoryFilter,
            searchQuery = _wellbeing.value.searchQuery,
            sortOrder = _wellbeing.value.sortOrder,
            nowMs = Instant.now().toEpochMilli(),
        )
        _wellbeing.value = _wellbeing.value.copy(
            snapshot = snap,
            settings = settings,
            loading = false,
            permissions = WellbeingPermissionStatus(
                hasUsageAccess = UsageStatsCollector.hasUsageAccess(app),
                hasAccessibilityEnabled = UsageStatsCollector.isAccessibilityServiceEnabled(app),
                vpnActive = BootfiVpnService.globalState.value.sessionId != null,
            ),
        )
    }
}

internal fun MainViewModel.setWellbeingPeriodImpl(period: WellbeingPeriod) {
    _wellbeing.value = _wellbeing.value.copy(activePeriod = period)
    refreshWellbeingDataImpl(collectUsage = true)
}

internal fun MainViewModel.setWellbeingCustomRangeImpl(startDay: String, endDay: String) {
    _wellbeing.value = _wellbeing.value.copy(
        activePeriod = WellbeingPeriod.CUSTOM,
        customStartDay = startDay,
        customEndDay = endDay,
    )
    refreshWellbeingDataImpl(collectUsage = true)
}

internal fun MainViewModel.setWellbeingTabImpl(tab: WellbeingTab) {
    _wellbeing.value = _wellbeing.value.copy(activeTab = tab)
}

internal fun MainViewModel.setWellbeingCategoryFilterImpl(category: AppCategory?) {
    _wellbeing.value = _wellbeing.value.copy(categoryFilter = category)
    refreshWellbeingDataImpl(collectUsage = false)
}

internal fun MainViewModel.setWellbeingSearchQueryImpl(query: String) {
    _wellbeing.value = _wellbeing.value.copy(searchQuery = query)
    refreshWellbeingDataImpl(collectUsage = false)
}

internal fun MainViewModel.setWellbeingSortOrderImpl(order: WellbeingSortOrder) {
    _wellbeing.value = _wellbeing.value.copy(sortOrder = order)
    refreshWellbeingDataImpl(collectUsage = false)
}

internal fun MainViewModel.updateWellbeingSettingsImpl(transform: (WellbeingSettings) -> WellbeingSettings) {
    val store = BootfiSharedStores.wellbeingStore(getApplication())
    val next = store.updateSettings(transform)
    _wellbeing.value = _wellbeing.value.copy(settings = next)
    refreshWellbeingDataImpl(collectUsage = false)
}

internal fun MainViewModel.clearWellbeingDataImpl() {
    val store = BootfiSharedStores.wellbeingStore(getApplication())
    store.clearAllData()
    refreshWellbeingDataImpl(collectUsage = false)
    pushToast(appStr(R.string.wb_cleared_toast), tone = ToastTone.OK)
}

internal fun MainViewModel.shareWellbeingExportImpl(asCsv: Boolean) {
    val app = getApplication<Application>()
    viewModelScope.launch(Dispatchers.IO) {
        val store = BootfiSharedStores.wellbeingStore(app)
        val body = if (asCsv) store.exportCsv() else store.exportJson()
        val mime = if (asCsv) "text/csv" else "application/json"
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_TEXT, body)
            putExtra(Intent.EXTRA_SUBJECT, if (asCsv) "bootfi-wellbeing.csv" else "bootfi-wellbeing.json")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching {
            app.startActivity(Intent.createChooser(sendIntent, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }.onFailure {
            pushToast(appStr(R.string.wb_export_ready_toast), tone = ToastTone.OK)
        }
    }
}
