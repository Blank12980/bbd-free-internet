package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AppCategory
import org.bootfi.android.model.WellbeingAppSummary
import org.bootfi.android.model.WellbeingPeriod
import org.bootfi.android.model.WellbeingSettings
import org.bootfi.android.model.WellbeingSiteSummary
import org.bootfi.android.model.WellbeingSortOrder
import org.bootfi.android.model.WellbeingTab
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.WellbeingCategoryDonutCanvas
import org.bootfi.android.ui.components.WellbeingDailyBarsCanvas
import org.bootfi.android.ui.components.WellbeingHourlyHeatmapCanvas
import org.bootfi.android.ui.components.WellbeingTopHorizontalBarsCanvas
import org.bootfi.android.ui.components.formatDurationCompact
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WellbeingScreen(
    state: MainUiState,
    onSetTrackingEnabled: (Boolean) -> Unit,
    onSetBrowserA11yEnabled: (Boolean) -> Unit,
    onOpenPermissions: () -> Unit,
    onDismissPermissions: () -> Unit,
    onRefresh: () -> Unit,
    onSelectPeriod: (WellbeingPeriod) -> Unit,
    onSetCustomRange: (String, String) -> Unit,
    onSelectTab: (WellbeingTab) -> Unit,
    onSetCategoryFilter: (AppCategory?) -> Unit,
    onSetSearchQuery: (String) -> Unit,
    onSetSortOrder: (WellbeingSortOrder) -> Unit,
    onUpdateSettings: ((WellbeingSettings) -> WellbeingSettings) -> Unit,
    onClearData: () -> Unit,
    onExport: (asCsv: Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val wb = state.wellbeing
    val snap = wb.snapshot
    val enabled = state.privacyConsents.allowDeviceActivityTracking

    var showCustomDialog by remember { mutableStateOf(false) }
    var showClearDialog by remember { mutableStateOf(false) }
    var selectedApp by remember { mutableStateOf<WellbeingAppSummary?>(null) }
    var selectedSite by remember { mutableStateOf<WellbeingSiteSummary?>(null) }
    var domainDraft by remember { mutableStateOf("") }

    LaunchedEffect(enabled) {
        if (enabled) onRefresh()
    }

    if (wb.showPermissionSheet) {
        WellbeingPermissionSheet(
            permissions = wb.permissions,
            onRefresh = onRefresh,
            onDismiss = onDismissPermissions,
        )
    }
    if (showCustomDialog) {
        WellbeingCustomRangeDialog(
            initialStart = wb.customStartDay,
            initialEnd = wb.customEndDay,
            onApply = onSetCustomRange,
            onDismiss = { showCustomDialog = false },
        )
    }
    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            containerColor = colors.surfaceHigh,
            title = { Text(stringResource(R.string.wb_clear_title), color = colors.fg) },
            text = { Text(stringResource(R.string.wb_clear_body), color = colors.fgMuted) },
            confirmButton = {
                Button(
                    onClick = {
                        showClearDialog = false
                        onClearData()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = colors.bg),
                ) { Text(stringResource(R.string.privacy_clear_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }
    selectedApp?.let { app ->
        WellbeingAppDetailSheet(
            app = app,
            dailyGoalMs = wb.settings.dailyGoalMinutes * 60_000L,
            onExcludeApp = {
                onUpdateSettings { it.copy(excludedPackages = it.excludedPackages + app.packageName) }
            },
            onDismiss = { selectedApp = null },
        )
    }
    selectedSite?.let { site ->
        WellbeingSiteDetailSheet(
            site = site,
            onExcludeDomain = {
                onUpdateSettings { it.copy(excludedDomains = it.excludedDomains + site.rootDomain) }
            },
            onDismiss = { selectedSite = null },
        )
    }

    if (!enabled) {
        BootfiCard(
            kicker = stringResource(R.string.wb_kicker),
            title = stringResource(R.string.wb_off_title),
        ) {
            Text(
                text = stringResource(R.string.wb_off_body),
                style = MaterialTheme.typography.bodyMedium,
                color = colors.fgMuted,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                InlineStatusTag(text = stringResource(R.string.wb_badge_local_only), tone = SemanticTone.PROTECTED)
                InlineStatusTag(text = stringResource(R.string.wb_badge_opt_in), tone = SemanticTone.DIRECT)
            }
            Button(
                onClick = { onSetTrackingEnabled(true) },
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.wb_enable_btn)) }
        }
        return
    }

    if (!wb.permissions.hasUsageAccess) {
        QuietAlertStrip(
            title = stringResource(R.string.wb_perm_banner_title),
            body = stringResource(R.string.wb_perm_banner_body),
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.wb_perm_grant_cta),
            onAction = onOpenPermissions,
        )
    }

    QuietSegmentedRow(
        items = listOf(
            WellbeingPeriod.TODAY to stringResource(R.string.wb_period_today),
            WellbeingPeriod.DAYS_7 to stringResource(R.string.wb_period_7d),
            WellbeingPeriod.DAYS_30 to stringResource(R.string.wb_period_30d),
            WellbeingPeriod.CUSTOM to stringResource(R.string.wb_period_custom),
        ),
        selected = wb.activePeriod,
        onSelect = { p -> if (p == WellbeingPeriod.CUSTOM) showCustomDialog = true else onSelectPeriod(p) },
    )

    QuietSegmentedRow(
        items = listOf(
            WellbeingTab.OVERVIEW to stringResource(R.string.wb_tab_overview),
            WellbeingTab.APPS to stringResource(R.string.wb_tab_apps),
            WellbeingTab.SITES to stringResource(R.string.wb_tab_sites),
            WellbeingTab.SETTINGS to stringResource(R.string.wb_tab_settings),
        ),
        selected = wb.activeTab,
        onSelect = onSelectTab,
    )

    when (wb.activeTab) {
        WellbeingTab.OVERVIEW -> {
            BootfiCard(
                title = formatDurationCompact(snap.totalAppMs, isRussian),
                kicker = "${snap.startDayKey} → ${snap.endDayKey}",
                trailing = {
                    InlineStatusTag(
                        text = stringResource(R.string.wb_home_sites_fmt, snap.uniqueSitesCount),
                        tone = SemanticTone.DIRECT,
                        mono = true,
                    )
                },
            ) {
                LinearProgressIndicator(
                    progress = { snap.goalProgressFraction.coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth(),
                    color = if (snap.goalProgressFraction > 1f) colors.warnFg else colors.accentFg,
                    trackColor = colors.surfaceHigh,
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "${stringResource(R.string.wb_launches_label)}: ${snap.totalLaunches}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = "${stringResource(R.string.wb_visits_unit)}: ${snap.totalSiteVisits}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                    snap.peakHour?.let { hr ->
                        Text(
                            text = "${stringResource(R.string.wb_peak_hour_label)}: ${String.format(java.util.Locale.US, "%02d:00", hr)}",
                            style = BootfiMonoStyle,
                            color = colors.fgMuted,
                        )
                    }
                }
            }

            BootfiCard(title = stringResource(R.string.wb_chart_daily)) {
                WellbeingDailyBarsCanvas(
                    dailySeries = snap.dailySeries,
                    dailyGoalMs = wb.settings.dailyGoalMinutes * 60_000L,
                    isRussian = isRussian,
                )
            }

            BootfiCard(title = stringResource(R.string.wb_chart_hourly)) {
                WellbeingHourlyHeatmapCanvas(
                    hourlyValues = snap.hourlyTotalsMs,
                    isRussian = isRussian,
                )
            }

            BootfiCard(title = stringResource(R.string.wb_chart_categories)) {
                WellbeingCategoryDonutCanvas(
                    categoryTotals = snap.categoryTotalsMs,
                    isRussian = isRussian,
                )
            }

            if (snap.apps.isNotEmpty()) {
                BootfiCard(title = stringResource(R.string.wb_top_apps_title)) {
                    WellbeingTopHorizontalBarsCanvas(
                        items = snap.apps.take(5).map { it.label to it.foregroundMs },
                        valueFormatter = { formatDurationCompact(it, isRussian) },
                    )
                }
            }
            if (snap.sites.isNotEmpty()) {
                BootfiCard(title = stringResource(R.string.wb_top_sites_title)) {
                    WellbeingTopHorizontalBarsCanvas(
                        items = snap.sites.take(5).map { it.displayDomain to it.visits },
                        valueFormatter = { "$it" },
                    )
                }
            }
        }

        WellbeingTab.APPS -> {
            OutlinedTextField(
                value = wb.searchQuery,
                onValueChange = onSetSearchQuery,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.wb_search_apps_hint)) },
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                QuietChip(
                    label = stringResource(R.string.wb_filter_all),
                    selected = wb.categoryFilter == null,
                    onClick = { onSetCategoryFilter(null) },
                )
                AppCategory.entries.forEach { cat ->
                    QuietChip(
                        label = cat.label(isRussian),
                        selected = wb.categoryFilter == cat,
                        onClick = { onSetCategoryFilter(cat) },
                    )
                }
            }
            QuietSegmentedRow(
                items = listOf(
                    WellbeingSortOrder.DURATION_DESC to stringResource(R.string.wb_sort_time),
                    WellbeingSortOrder.VISITS_DESC to stringResource(R.string.wb_sort_launches),
                    WellbeingSortOrder.ALPHA_ASC to stringResource(R.string.wb_sort_alpha),
                ),
                selected = wb.sortOrder,
                onSelect = onSetSortOrder,
            )
            BootfiCard(title = stringResource(R.string.wb_tab_apps)) {
                if (snap.apps.isEmpty()) {
                    Text(stringResource(R.string.wb_empty_apps), color = colors.fgMuted, style = MaterialTheme.typography.bodySmall)
                } else {
                    WellbeingTopHorizontalBarsCanvas(
                        items = snap.apps.take(6).map { it.label to it.foregroundMs },
                        valueFormatter = { formatDurationCompact(it, isRussian) },
                    )
                    snap.apps.forEachIndexed { idx, app ->
                        QuietRow(
                            title = app.label,
                            subtitle = "${app.category.label(isRussian)} · ${app.launches}×",
                            trailing = {
                                Text(
                                    text = formatDurationCompact(app.foregroundMs, isRussian),
                                    style = BootfiMonoStyle.copy(fontWeight = FontWeight.SemiBold),
                                    color = colors.fg,
                                )
                            },
                            showDivider = idx < snap.apps.lastIndex,
                            onClick = { selectedApp = app },
                        )
                    }
                }
            }
        }

        WellbeingTab.SITES -> {
            OutlinedTextField(
                value = wb.searchQuery,
                onValueChange = onSetSearchQuery,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.wb_search_sites_hint)) },
            )
            QuietSegmentedRow(
                items = listOf(
                    WellbeingSortOrder.DURATION_DESC to stringResource(R.string.wb_sort_time),
                    WellbeingSortOrder.VISITS_DESC to stringResource(R.string.wb_sort_visits),
                    WellbeingSortOrder.ALPHA_ASC to stringResource(R.string.wb_sort_alpha),
                ),
                selected = wb.sortOrder,
                onSelect = onSetSortOrder,
            )
            BootfiCard(title = stringResource(R.string.wb_tab_sites)) {
                QuietSwitchRow(
                    title = stringResource(R.string.wb_group_root_title),
                    checked = wb.settings.groupByRootDomain,
                    onCheckedChange = { checked -> onUpdateSettings { it.copy(groupByRootDomain = checked) } },
                )
                if (snap.sites.isEmpty()) {
                    Text(stringResource(R.string.wb_empty_sites), color = colors.fgMuted, style = MaterialTheme.typography.bodySmall)
                } else {
                    WellbeingTopHorizontalBarsCanvas(
                        items = snap.sites.take(6).map { it.displayDomain to it.visits },
                        valueFormatter = { "$it" },
                    )
                    snap.sites.forEachIndexed { idx, site ->
                        QuietRow(
                            title = site.displayDomain,
                            subtitle = "${site.visits} ${stringResource(R.string.wb_visits_unit)} · ${site.sources.joinToString(", ")}",
                            trailing = {
                                Text(
                                    text = formatDurationCompact(site.activeSecs * 1_000L, isRussian),
                                    style = BootfiMonoStyle.copy(fontWeight = FontWeight.SemiBold),
                                    color = colors.fg,
                                )
                            },
                            showDivider = idx < snap.sites.lastIndex,
                            onClick = { selectedSite = site },
                        )
                    }
                }
            }
        }

        WellbeingTab.SETTINGS -> {
            BootfiCard(title = stringResource(R.string.wb_tab_settings)) {
                QuietSwitchRow(
                    title = stringResource(R.string.wb_enable_switch_title),
                    subtitle = stringResource(R.string.wb_badge_local_only),
                    checked = enabled,
                    onCheckedChange = onSetTrackingEnabled,
                )
                QuietSwitchRow(
                    title = stringResource(R.string.wb_perm_a11y_title),
                    subtitle = stringResource(R.string.wb_perm_a11y_desc),
                    checked = state.privacyConsents.allowBrowserAccessibilityTracking,
                    onCheckedChange = onSetBrowserA11yEnabled,
                )
                QuietSwitchRow(
                    title = stringResource(R.string.wb_show_home_card_title),
                    checked = wb.settings.showHomeCard,
                    onCheckedChange = { c -> onUpdateSettings { it.copy(showHomeCard = c) } },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.wb_hide_system_title),
                    checked = wb.settings.hideSystemApps,
                    onCheckedChange = { c -> onUpdateSettings { it.copy(hideSystemApps = c) } },
                    showDivider = false,
                )
                OutlinedButton(
                    onClick = onOpenPermissions,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.wb_manage_permissions), color = colors.accentFg) }
            }

            BootfiCard(title = stringResource(R.string.wb_retention_and_goal_title)) {
                Text(stringResource(R.string.wb_retention_label), color = colors.fgMuted, style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(7, 14, 30, 90).forEach { d ->
                        QuietChip(
                            label = "${d}d",
                            selected = wb.settings.retentionDays == d,
                            onClick = { onUpdateSettings { it.copy(retentionDays = d) } },
                        )
                    }
                }
                Text(stringResource(R.string.wb_daily_goal_label), color = colors.fgMuted, style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(60, 120, 180, 240, 360).forEach { mins ->
                        QuietChip(
                            label = formatDurationCompact(mins * 60_000L, isRussian),
                            selected = wb.settings.dailyGoalMinutes == mins,
                            onClick = { onUpdateSettings { it.copy(dailyGoalMinutes = mins) } },
                        )
                    }
                }
            }

            BootfiCard(title = stringResource(R.string.wb_exclusions_title)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = domainDraft,
                        onValueChange = { domainDraft = it },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        label = { Text(stringResource(R.string.wb_exclude_domain_hint)) },
                    )
                    OutlinedButton(
                        onClick = {
                            val d = domainDraft.trim().lowercase(java.util.Locale.ROOT)
                            if (d.contains('.')) {
                                onUpdateSettings { it.copy(excludedDomains = it.excludedDomains + d) }
                                domainDraft = ""
                            }
                        },
                        modifier = Modifier.heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }
                if (wb.settings.excludedDomains.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        wb.settings.excludedDomains.sorted().forEach { dom ->
                            QuietChip(
                                label = "$dom ×",
                                selected = false,
                                onClick = { onUpdateSettings { it.copy(excludedDomains = it.excludedDomains - dom) } },
                            )
                        }
                    }
                }
                if (wb.settings.excludedPackages.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        wb.settings.excludedPackages.sorted().forEach { pkg ->
                            QuietChip(
                                label = "$pkg ×",
                                selected = false,
                                onClick = { onUpdateSettings { it.copy(excludedPackages = it.excludedPackages - pkg) } },
                            )
                        }
                    }
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { onExport(false) },
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text("JSON", color = colors.fg) }
                OutlinedButton(
                    onClick = { onExport(true) },
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text("CSV", color = colors.fg) }
                OutlinedButton(
                    onClick = { showClearDialog = true },
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.wb_clear_short), color = colors.errFg) }
            }
        }
    }
}
