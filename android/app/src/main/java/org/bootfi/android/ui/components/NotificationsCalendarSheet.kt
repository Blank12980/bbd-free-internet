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
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.DateTimeSource
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.TechHistoryCategory
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

enum class NotifSheetTab { ALERTS, ERRORS, CALENDAR }

private data class ErrorScenario(
    val code: String,
    val labelRu: String,
    val labelEn: String,
    val fixRu: String,
    val fixEn: String,
)

private val ErrorScenarios = listOf(
    ErrorScenario("VPN_REVOKED", "VPN отозван", "VPN revoked", "Повторите запрос разрешения VpnService.", "Re-grant VpnService permission."),
    ErrorScenario("CAPTIVE", "Captive Portal", "Captive Portal", "Включите временный обход на 5 мин для авторизации.", "Enable 5m temporary bypass to sign in."),
    ErrorScenario("STRICT_PDNS", "Private DNS", "Private DNS", "Отключите строгий Private DNS в настройках Android.", "Disable strict Private DNS in Android settings."),
    ErrorScenario("DNS_POISON", "Подмена DNS", "DNS poison", "Переключитесь на DoH/DoT с bootstrap IP.", "Switch to DoH/DoT with bootstrap IPs."),
    ErrorScenario("DPI_RST", "DPI RST", "DPI RST", "Запустите AutoTune или выберите FAKE_TTL_OOB.", "Run AutoTune or select FAKE_TTL_OOB."),
    ErrorScenario("HTTP_429", "HTTP 429", "HTTP 429", "Сработает backoff по Retry-After; подождите таймер.", "Retry-After backoff active; wait for cooldown."),
    ErrorScenario("PROXY_407", "Proxy 407", "Proxy 407", "Проверьте логин/пароль узла в Keystore.", "Check node credentials in Keystore."),
    ErrorScenario("KEYSTORE_LOCK", "Keystore", "Keystore", "Разблокируйте устройство и повторите загрузку профиля.", "Unlock device and retry profile load."),
    ErrorScenario("CERT_MITM", "TLS MITM", "TLS MITM", "Обнаружена подмена сертификата; проверьте сеть.", "Certificate interception detected; check network."),
    ErrorScenario("SHA_FAIL", "SHA-256", "SHA-256", "Хеш APK не совпал — загрузка отклонена.", "APK digest mismatch — download rejected."),
)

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
    onOpenHome: () -> Unit = {},
    onOpenProtection: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val configuration = LocalConfiguration.current
    val isRussian = if (!configuration.locales.isEmpty) {
        configuration.locales[0].language.equals("ru", ignoreCase = true)
    } else {
        java.util.Locale.getDefault().language.equals("ru", ignoreCase = true)
    }

    var activeTab by remember(initialTab) { mutableStateOf(initialTab) }
    var lockScreenPublic by remember { mutableStateOf(true) }
    var loaderMode by remember { mutableStateOf(LoaderVisualMode.CONNECTING) }
    var historyCategory by remember { mutableStateOf<TechHistoryCategory?>(null) }
    var selectedError by remember { mutableStateOf(ErrorScenarios.first()) }

    val filteredHistory = remember(historyCategory) {
        SeasonalCalendarResolver.EVENTS.filter { historyCategory == null || it.category == historyCategory }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
        scrimColor = colors.scrim,
    ) {
        BootfiSheetHeader(
            title = stringResource(R.string.v2_notif_sheet_title),
            onDismiss = onDismiss,
            trailing = if (activeTab == NotifSheetTab.CALENDAR) {
                { InlineStatusTag(text = "AUTO ONLY", tone = SemanticTone.DIRECT, mono = true) }
            } else {
                null
            },
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {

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
                            add(Triple(stringResource(R.string.captive_title), stringResource(R.string.captive_body), SemanticTone.WARNING to onOpenHome))
                        }
                        if (state.service.networkState.privateDnsMode == "strict") {
                            add(Triple(stringResource(R.string.pdns_conflict_title, state.service.networkState.privateDnsServer.orEmpty()), stringResource(R.string.pdns_conflict_body), SemanticTone.WARNING to onOpenProtection))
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

                    // Android lock-screen PRIVATE/PUBLIC preview with live ↓ Mbps
                    BootfiCompactCard(contentPadding = 12.dp) {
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
                                "BootFI · ${state.profile.name} · ${state.service.diagnostics.activeFlows} flows · ↓ ${String.format(java.util.Locale.US, "%.1f", state.liveDownMbps)} Mbps"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.fg,
                        )
                        Text(
                            text = if (lockScreenPublic) {
                                stringResource(R.string.v2_notif_public_desc)
                            } else {
                                val dnsLabel = when (state.profile.dns) {
                                    is DnsConfig.SystemTunnel -> stringResource(R.string.v2_dns_label_system)
                                    is DnsConfig.DoH -> stringResource(R.string.v2_dns_label_doh)
                                    is DnsConfig.DoT -> stringResource(R.string.v2_dns_label_dot)
                                    is DnsConfig.PlainUdp -> stringResource(R.string.v2_dns_label_plain)
                                }
                                "DNS: $dnsLabel · ${state.profile.killSwitch.name}"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                    }

                    QuietSectionHeader(title = stringResource(R.string.v2_notif_toast_test))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip("OK", false) { onTriggerToastDemo(ToastTone.OK) }
                        QuietChip("Warn", false) { onTriggerToastDemo(ToastTone.WARN) }
                        QuietChip("Error", false) { onTriggerToastDemo(ToastTone.ERR) }
                        QuietChip(stringResource(R.string.v2_notif_toast_ok_undo), false) { onTriggerToastDemo(ToastTone.OK) }
                        QuietChip("Holiday", false) { onUnlockFireworks() }
                    }
                }

                NotifSheetTab.ERRORS -> {
                    Text(stringResource(R.string.v2_loader_preview_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
                    val modeTone = when (loaderMode) {
                        LoaderVisualMode.CONNECTING -> SemanticTone.DIRECT
                        LoaderVisualMode.PROBING -> SemanticTone.PROTECTED
                        LoaderVisualMode.VERIFYING -> SemanticTone.CYAN
                        LoaderVisualMode.RECOVERING -> SemanticTone.WARNING
                    }
                    val modePct = if (loaderMode == LoaderVisualMode.VERIFYING) 84 else 62
                    BootfiCompactCard(contentPadding = 12.dp) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                QuietSpinner(color = toneForeground(modeTone), reducedMotion = state.dev.reducedMotion)
                                Text(
                                    text = loaderMode.name.lowercase().replaceFirstChar { it.uppercase() },
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.fg,
                                )
                            }
                            Text(
                                text = "$modePct%",
                                style = BootfiMonoStyle.copy(fontWeight = FontWeight.Bold),
                                color = toneForeground(modeTone),
                            )
                        }
                        QuietProgressBar(
                            progress = modePct / 100f,
                            tone = modeTone,
                            reducedMotion = state.dev.reducedMotion,
                            slowMotion = state.dev.slowMotion,
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip("Connect", loaderMode == LoaderVisualMode.CONNECTING) { loaderMode = LoaderVisualMode.CONNECTING }
                        QuietChip("AutoTune", loaderMode == LoaderVisualMode.PROBING) { loaderMode = LoaderVisualMode.PROBING }
                        QuietChip("SHA-256", loaderMode == LoaderVisualMode.VERIFYING) { loaderMode = LoaderVisualMode.VERIFYING }
                        QuietChip("Recover", loaderMode == LoaderVisualMode.RECOVERING) { loaderMode = LoaderVisualMode.RECOVERING }
                    }

                    QuietSectionHeader(
                        title = stringResource(R.string.v2_notif_scenarios_title, ErrorScenarios.size),
                        showTopDivider = true,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        ErrorScenarios.forEach { sc ->
                            QuietChip(
                                label = if (isRussian) sc.labelRu else sc.labelEn,
                                selected = selectedError.code == sc.code,
                            ) { selectedError = sc }
                        }
                    }
                    QuietAlertStrip(
                        title = "${selectedError.code} · ${if (isRussian) selectedError.labelRu else selectedError.labelEn}",
                        body = if (isRussian) selectedError.fixRu else selectedError.fixEn,
                        tone = SemanticTone.BLOCKED,
                    )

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
                    BootfiCompactCard(contentPadding = 12.dp) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(stringResource(R.string.v2_cal_source_title), style = MaterialTheme.typography.labelSmall, color = colors.accentFg)
                                Text(
                                    text = stringResource(R.string.v2_cal_day_of_year_fmt, cal.displayDate, cal.date.dayOfYear),
                                    style = MaterialTheme.typography.titleMedium,
                                    color = colors.fg,
                                )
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
                            Text(if (state.calendarSyncing) stringResource(R.string.probing) else stringResource(R.string.v2_cal_sync_btn))
                        }
                        Text(stringResource(R.string.v2_cal_auto_only_note), style = MaterialTheme.typography.bodySmall, color = colors.fgMuted)
                    }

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

                    if (cal.holidayFact.isNotBlank() || cal.todayEvents.isNotEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.accentSoft,
                            border = BorderStroke(colors.borderWidth, colors.accentBorder),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(stringResource(R.string.v2_cal_fact_of_day), style = MaterialTheme.typography.labelSmall, color = colors.accentFg, fontWeight = FontWeight.Bold)
                                if (cal.holidayFact.isNotBlank()) Text(cal.holidayFact, style = MaterialTheme.typography.bodyMedium, color = colors.fg)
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

                    // IT History Chronicle (single smooth scroll inside ModalBottomSheet — no nested verticalScroll)
                    QuietSectionHeader(title = stringResource(R.string.v2_cal_history_title), showTopDivider = true)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip(stringResource(R.string.diag_filter_all), historyCategory == null) { historyCategory = null }
                        TechHistoryCategory.entries.forEach { cat ->
                            QuietChip(cat.label(isRussian), historyCategory == cat) { historyCategory = cat }
                        }
                    }
                    BootfiCompactCard(contentPadding = 10.dp) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            filteredHistory.forEach { ev ->
                                val isToday = ev.matches(cal.date)
                                val dateTag = if (ev.isDay256) {
                                    stringResource(R.string.v2_cal_day_256)
                                } else {
                                    "${ev.day}/${ev.month}"
                                }
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = if (isToday) colors.accentSoft else colors.surfaceLow,
                                    border = BorderStroke(colors.borderWidth, if (isToday) colors.accentBorder else colors.border),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text("$dateTag · ${ev.year}", style = BootfiMonoStyle, color = if (isToday) colors.accentFg else colors.fgMuted)
                                            Text(ev.category.label(isRussian), style = MaterialTheme.typography.labelSmall, color = if (isToday) colors.accentFg else colors.cyanFg)
                                        }
                                        Text(ev.title(isRussian) + if (isToday) " ★" else "", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                                        Text(ev.fact(isRussian), style = MaterialTheme.typography.bodySmall, color = if (isToday) colors.accentFg else colors.fgMuted)
                                    }
                                }
                            }
                        }
                    }

                    // Easter eggs tracker (4/4 incl. fireworks)
                    QuietSectionHeader(title = stringResource(R.string.v2_eggs_title_fmt, state.easterEggsFound.size, 4), showTopDivider = true)
                    OutlinedButton(
                        onClick = onUnlockFireworks,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) { Text(stringResource(R.string.v2_eggs_fireworks_btn), color = colors.fg) }
                    QuietRow(
                        title = stringResource(R.string.v2_egg_logo_title),
                        trailing = {
                            InlineStatusTag(
                                if ("logo_5x" in state.easterEggsFound) "✓" else "${state.logoTapCount}/5",
                                if ("logo_5x" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            )
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.v2_egg_dev_title),
                        trailing = {
                            InlineStatusTag(
                                if ("dev_7x" in state.easterEggsFound) "✓" else stringResource(R.string.v2_egg_dev_hint),
                                if ("dev_7x" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            )
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.v2_egg_domain_title),
                        subtitle = "arpanet.1969 / santa.northpole / 0x100",
                        trailing = {
                            InlineStatusTag(
                                if ("secret_domain" in state.easterEggsFound) "✓" else "?",
                                if ("secret_domain" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            )
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.v2_egg_fireworks_title),
                        subtitle = stringResource(R.string.v2_egg_fireworks_hint),
                        showDivider = false,
                        trailing = {
                            InlineStatusTag(
                                if ("fireworks" in state.easterEggsFound) "✓" else "?",
                                if ("fireworks" in state.easterEggsFound) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            )
                        },
                    )
                }
            }
            Spacer(Modifier.height(14.dp))
        }
    }
}
