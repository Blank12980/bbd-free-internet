package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.TechHistoryCategory
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class NotifSheetTab { ALERTS, ERRORS, CALENDAR }

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun NotificationsCalendarSheet(
    state: MainUiState,
    initialTab: NotifSheetTab = NotifSheetTab.ALERTS,
    onSyncNetworkDate: () -> Unit,
    onTriggerToastDemo: (ToastTone) -> Unit,
    onUnlockFireworks: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit,
    onOpenDpiLab: () -> Unit,
    onOpenUpdates: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    val measurer = rememberTextMeasurer()

    var activeTab by remember(initialTab) { mutableStateOf(initialTab) }
    var lockScreenPublic by remember { mutableStateOf(true) }
    var loaderMode by remember { mutableStateOf(LoaderVisualMode.CONNECTING) }
    var historyCategory by remember { mutableStateOf<TechHistoryCategory?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.bg,
        contentColor = colors.fg,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = stringResource(R.string.v2_notif_sheet_title),
                style = MaterialTheme.typography.titleLarge,
                color = colors.fg,
            )

            QuietSegmentedRow(
                items = listOf(
                    NotifSheetTab.ALERTS to stringResource(R.string.v2_notif_tab_alerts),
                    NotifSheetTab.ERRORS to stringResource(R.string.v2_notif_tab_errors),
                    NotifSheetTab.CALENDAR to stringResource(R.string.v2_notif_tab_calendar),
                ),
                selected = activeTab,
                onSelect = { activeTab = it },
            )

            when (activeTab) {
                NotifSheetTab.ALERTS -> {
                    val alerts = buildList {
                        state.activeAutoOverride?.let {
                            add(Triple("AutoTune Overlay", "Active: ${it.desyncMode.name.lowercase()}", SemanticTone.DIRECT to onOpenAutoTuneCenter))
                        }
                        if (state.updateInfo?.isUpdateAvailable == true) {
                            add(Triple("Update ${state.updateInfo.latestTag}", "Verified SHA-256 GitHub Release", SemanticTone.PROTECTED to onOpenUpdates))
                        }
                        if (state.service.networkState.captivePortal) {
                            add(Triple(stringResource(R.string.captive_title), stringResource(R.string.captive_body), SemanticTone.WARNING to onOpenDpiLab))
                        }
                        if (state.service.networkState.privateDnsMode == "strict") {
                            add(Triple(stringResource(R.string.pdns_conflict_title, state.service.networkState.privateDnsServer.orEmpty()), stringResource(R.string.pdns_conflict_body), SemanticTone.WARNING to onOpenDpiLab))
                        }
                    }
                    if (alerts.isEmpty()) {
                        QuietAlertStrip(
                            title = stringResource(R.string.v2_notif_all_clear_title),
                            body = stringResource(R.string.v2_notif_all_clear_body),
                            tone = SemanticTone.PROTECTED,
                        )
                    } else {
                        alerts.forEach { (title, body, pair) ->
                            QuietAlertStrip(
                                title = title,
                                body = body,
                                tone = pair.first,
                                actionLabel = stringResource(R.string.v2_action_open),
                                onAction = {
                                    onDismiss()
                                    pair.second()
                                },
                            )
                        }
                    }

                    // Android lock-screen PRIVATE/PUBLIC preview
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = colors.surfaceContainer,
                        border = BorderStroke(colors.borderWidth, colors.border),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(stringResource(R.string.v2_notif_shade_preview), style = MaterialTheme.typography.labelMedium, color = colors.accentFg)
                                QuietChip(
                                    label = if (lockScreenPublic) "PUBLIC" else "PRIVATE",
                                    selected = !lockScreenPublic,
                                ) { lockScreenPublic = !lockScreenPublic }
                            }
                            Text(
                                text = if (lockScreenPublic) {
                                    "BootFI · ${stringResource(if (state.service.runState == VpnRunState.RUNNING) R.string.status_running else R.string.status_stopped)}"
                                } else {
                                    "BootFI · ${state.profile.name} · ${state.service.diagnostics.activeFlows} flows"
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.fg,
                            )
                            Text(
                                text = if (lockScreenPublic) {
                                    stringResource(R.string.v2_notif_public_desc)
                                } else {
                                    "DNS: ${state.profile.dns::class.simpleName} · ${state.profile.killSwitch.name}"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }

                    QuietSectionHeader(title = stringResource(R.string.v2_notif_toast_test))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip("OK", false) { onTriggerToastDemo(ToastTone.OK) }
                        QuietChip("Warn", false) { onTriggerToastDemo(ToastTone.WARN) }
                        QuietChip("Error", false) { onTriggerToastDemo(ToastTone.ERR) }
                    }
                }

                NotifSheetTab.ERRORS -> {
                    Text(stringResource(R.string.v2_loader_preview_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
                    BootfiExpressiveLoader(
                        mode = loaderMode,
                        progressPct = if (loaderMode == LoaderVisualMode.VERIFYING) 84 else 62,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        measurer = measurer,
                        modifier = Modifier.fillMaxWidth().height(150.dp),
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip("Connect", loaderMode == LoaderVisualMode.CONNECTING) { loaderMode = LoaderVisualMode.CONNECTING }
                        QuietChip("AutoTune", loaderMode == LoaderVisualMode.PROBING) { loaderMode = LoaderVisualMode.PROBING }
                        QuietChip("SHA-256", loaderMode == LoaderVisualMode.VERIFYING) { loaderMode = LoaderVisualMode.VERIFYING }
                        QuietChip("Recover", loaderMode == LoaderVisualMode.RECOVERING) { loaderMode = LoaderVisualMode.RECOVERING }
                    }

                    QuietSectionHeader(title = stringResource(R.string.v2_skeleton_preview_title), showTopDivider = true)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SkeletonBlock(modifier = Modifier.fillMaxWidth(0.6f).height(16.dp))
                        SkeletonBlock(modifier = Modifier.fillMaxWidth(0.92f).height(14.dp))
                        SkeletonBlock(modifier = Modifier.fillMaxWidth().height(38.dp))
                    }

                    state.service.lastError?.takeIf { it.isNotBlank() }?.let { err ->
                        QuietAlertStrip(
                            title = stringResource(R.string.status_error),
                            body = err,
                            tone = SemanticTone.BLOCKED,
                        )
                    }
                }

                NotifSheetTab.CALENDAR -> {
                    val cal = state.calendar
                    // Date source indicator (auto-only — ZERO manual theme picker!)
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = colors.surfaceContainer,
                        border = BorderStroke(colors.borderWidth, colors.border),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(stringResource(R.string.v2_cal_source_title), style = MaterialTheme.typography.labelSmall, color = colors.accentFg)
                                    Text("${cal.displayDate} (day ${cal.date.dayOfYear})", style = MaterialTheme.typography.titleMedium, color = colors.fg)
                                }
                                InlineStatusTag(
                                    text = stringResource(
                                        if (cal.source == DateTimeSource.NETWORK_HTTP_DATE) R.string.v2_cal_source_net else R.string.v2_cal_source_clock,
                                    ),
                                    tone = if (cal.source == DateTimeSource.NETWORK_HTTP_DATE) SemanticTone.PROTECTED else SemanticTone.WARNING,
                                )
                            }
                            Button(
                                onClick = onSyncNetworkDate,
                                enabled = !state.calendarSyncing,
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.secondaryContainer, contentColor = colors.onSecondaryContainer),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                            ) {
                                Text(
                                    text = if (state.calendarSyncing) stringResource(R.string.probing) else stringResource(R.string.v2_cal_sync_btn),
                                )
                            }
                            Text(
                                text = stringResource(R.string.v2_cal_auto_only_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }

                    // Automatic schedule list (read-only status badges)
                    QuietSectionHeader(title = stringResource(R.string.v2_cal_windows_title))
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(
                            SeasonalThemeId.NEW_YEAR,
                            SeasonalThemeId.HALLOWEEN,
                            SeasonalThemeId.SPRING,
                            SeasonalThemeId.APRIL_FOOLS,
                            SeasonalThemeId.CODER_DAY,
                        ).forEach { theme ->
                            val isActive = cal.themeId == theme
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(if (isActive) colors.accentSoft else colors.surfaceContainer)
                                    .border(colors.borderWidth, if (isActive) colors.accentBorder else colors.border, RoundedCornerShape(10.dp))
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("${theme.emoji} ${theme.displayName(isRussian)}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = if (isActive) colors.accentFg else colors.fg)
                                    Text(theme.windowLabel(isRussian), style = MaterialTheme.typography.labelSmall, color = if (isActive) colors.accentFg else colors.fgMuted)
                                }
                                InlineStatusTag(
                                    text = stringResource(if (isActive) R.string.v2_cal_active_now else R.string.v2_cal_by_date),
                                    tone = if (isActive) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                )
                            }
                        }
                    }

                    // Today's peak fact or upcoming event
                    if (cal.holidayFact.isNotBlank() || cal.todayEvents.isNotEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.accentSoft,
                            border = BorderStroke(colors.borderWidth, colors.accentBorder),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(stringResource(R.string.v2_cal_fact_of_day), style = MaterialTheme.typography.labelSmall, color = colors.accentFg, fontWeight = FontWeight.Bold)
                                if (cal.holidayFact.isNotBlank()) {
                                    Text(cal.holidayFact, style = MaterialTheme.typography.bodyMedium, color = colors.fg)
                                }
                                cal.todayEvents.forEach { ev ->
                                    Text("${ev.year} · ${ev.title(isRussian)}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                                    Text(ev.fact(isRussian), style = MaterialTheme.typography.bodySmall, color = colors.accentFg)
                                }
                            }
                        }
                    } else {
                        cal.nextEvent?.let { nxt ->
                            QuietAlertStrip(
                                title = stringResource(R.string.v2_cal_next_event_fmt, nxt.dateLabel, nxt.daysUntil),
                                body = "${nxt.event.year} · ${nxt.event.title(isRussian)}",
                                tone = SemanticTone.DIRECT,
                            )
                        }
                    }

                    // Filterable IT History Chronicle (18 events)
                    QuietSectionHeader(title = stringResource(R.string.v2_cal_history_title), showTopDivider = true)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip(stringResource(R.string.diag_filter_all), historyCategory == null) { historyCategory = null }
                        TechHistoryCategory.entries.forEach { cat ->
                            QuietChip(cat.label(isRussian), historyCategory == cat) { historyCategory = cat }
                        }
                    }
                    val filtered = SeasonalCalendarResolver.EVENTS.filter { historyCategory == null || it.category == historyCategory }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        filtered.forEach { ev ->
                            val isToday = ev.matches(cal.date)
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (isToday) colors.accentSoft else colors.surfaceContainer,
                                border = BorderStroke(colors.borderWidth, if (isToday) colors.accentBorder else colors.border),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("${if (ev.isDay256) "Day 256" else "${ev.day}/${ev.month}"} · ${ev.year}", style = BootfiMonoStyle, color = if (isToday) colors.accentFg else colors.fgMuted)
                                        Text(ev.category.label(isRussian), style = MaterialTheme.typography.labelSmall, color = if (isToday) colors.accentFg else colors.cyanFg)
                                    }
                                    Text(ev.title(isRussian) + if (isToday) " ★" else "", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                                    Text(ev.fact(isRussian), style = MaterialTheme.typography.bodySmall, color = if (isToday) colors.accentFg else colors.fgMuted)
                                }
                            }
                        }
                    }

                    // Easter eggs tracker
                    QuietSectionHeader(title = stringResource(R.string.v2_eggs_title_fmt, state.easterEggsFound.size), showTopDivider = true)
                    OutlinedButton(
                        onClick = onUnlockFireworks,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.v2_eggs_fireworks_btn), color = colors.fg)
                    }
                    QuietRow(title = "5× BootFI logo", trailing = { InlineStatusTag(if ("logo_5x" in state.easterEggsFound) "✓" else "${state.logoTapCount}/5", if ("logo_5x" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL) })
                    QuietRow(title = "7× version tap (Dev)", trailing = { InlineStatusTag(if ("dev_7x" in state.easterEggsFound) "✓" else "Updates", if ("dev_7x" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL) })
                    QuietRow(title = "Dry-Run secret domain", subtitle = "arpanet.1969 / santa.northpole / 0x100", showDivider = false, trailing = { InlineStatusTag(if ("secret_domain" in state.easterEggsFound) "✓" else "?", if ("secret_domain" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL) })
                }
            }
            Spacer(Modifier.height(14.dp))
        }
    }
}
