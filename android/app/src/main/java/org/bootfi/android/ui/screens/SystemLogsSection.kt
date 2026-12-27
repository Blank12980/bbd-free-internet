package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.DiagnosticsSkeleton
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.SkeletonBlock
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun LogSubSection(
    state: MainUiState,
    onSelectDiagnosticLevel: (DiagnosticReportLevel) -> Unit,
    onRefreshDiagnostics: (DiagnosticReportLevel) -> Unit,
    onCancelDiagnosticReport: () -> Unit,
    onSaveDiagnosticArtifact: (Uri, String) -> Unit,
    onPreviewRoute: (String?, String, PreviewDestinationKindDto, Boolean) -> Unit,
    onRunAvailabilityDiagnostics: (AvailabilityDiagMode) -> Unit,
    onApplyRecommendedDesync: (TcpDesyncMode, Map<String, TcpDesyncMode>) -> Unit,
    onProbeAllNodes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
    onClearQualityHistory: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    var eventFilter by remember { mutableStateOf(EventFilter.ALL) }
    var historyFilter by remember { mutableStateOf(HistoryCategoryFilter.ALL) }
    var showClearHistoryDialog by remember { mutableStateOf(false) }
    var pendingSaveArtifactId by remember { mutableStateOf<String?>(null) }
    var showExtendedConfirm by remember { mutableStateOf(false) }

    val createReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val expectedId = pendingSaveArtifactId
        pendingSaveArtifactId = null
        if (uri != null && expectedId != null) {
            onSaveDiagnosticArtifact(uri, expectedId)
        }
    }

    if (showExtendedConfirm) {
        AlertDialog(
            onDismissRequest = { showExtendedConfirm = false },
            containerColor = colors.surfaceElev,
            title = { Text(stringResource(R.string.diag_report_extended_confirm_title), color = colors.fg) },
            text = { Text(stringResource(R.string.diag_report_extended_confirm_body), color = colors.fgMuted) },
            dismissButton = {
                TextButton(
                    onClick = { showExtendedConfirm = false },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showExtendedConfirm = false
                        onSelectDiagnosticLevel(DiagnosticReportLevel.EXTENDED)
                        onRefreshDiagnostics(DiagnosticReportLevel.EXTENDED)
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_apply))
                }
            },
        )
    }

    if (state.isSkeletonForced) {
        DiagnosticsSkeleton(
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
        return
    }

    val diag = state.service.diagnostics
    AvailabilityDiagnosticsCard(
        runningMode = state.availabilityDiagRunning,
        report = state.availabilityDiagReport,
        reducedMotion = state.dev.reducedMotion,
        onRunQuick = { onRunAvailabilityDiagnostics(AvailabilityDiagMode.QUICK) },
        onRunFull = { onRunAvailabilityDiagnostics(AvailabilityDiagMode.FULL) },
        onApplyRecommendedDesync = onApplyRecommendedDesync,
        onCopyReport = { json ->
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("BootFI Availability Diagnostics", json))
            onPushToast(copiedMsg, null, ToastTone.OK, null, null)
        },
    )

    QuietSectionHeader(title = stringResource(R.string.diag_summary_title), showTopDivider = true)
    Column {
        QuietRow(
            title = stringResource(R.string.diag_summary_title),
            trailing = {
                Text("gen ${diag.networkGeneration} · v${diag.policyVersion}", style = BootfiMonoStyle, color = colors.fgMuted)
            },
        )
        QuietRow(
            title = stringResource(R.string.diag_net_identity, state.service.networkState.transport, state.service.networkState.identity, state.service.networkState.privateDnsMode),
            trailing = null,
        )
        QuietRow(
            title = stringResource(R.string.home_traffic_row),
            showDivider = false,
            trailing = {
                Text("${formatBytesHuman(diag.totalUpBytes)} / ${formatBytesHuman(diag.totalDownBytes)}", style = BootfiMonoStyle, color = colors.fgMuted)
            },
        )
    }

    QuietSectionHeader(title = stringResource(R.string.diag_report_title), showTopDivider = true)
    QuietSegmentedRow(
        items = listOf(
            DiagnosticReportLevel.MINIMAL to stringResource(R.string.diag_level_minimal),
            DiagnosticReportLevel.STANDARD to stringResource(R.string.diag_level_standard),
            DiagnosticReportLevel.EXTENDED to stringResource(R.string.diag_level_extended),
        ),
        selected = state.selectedDiagLevel,
        onSelect = { lvl ->
            if (lvl == DiagnosticReportLevel.EXTENDED) {
                showExtendedConfirm = true
            } else {
                onSelectDiagnosticLevel(lvl)
            }
        },
    )

    val exportState = state.diagnosticExport
    val isBuilding = exportState is DiagnosticExportState.Building
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = {
                if (state.selectedDiagLevel == DiagnosticReportLevel.EXTENDED &&
                    exportState !is DiagnosticExportState.Ready
                ) {
                    showExtendedConfirm = true
                } else {
                    onRefreshDiagnostics(state.selectedDiagLevel)
                }
            },
            enabled = !isBuilding,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (isBuilding) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(stringResource(R.string.diag_generate_preview))
        }
        if (isBuilding) {
            OutlinedButton(
                onClick = onCancelDiagnosticReport,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.action_cancel), color = colors.errFg)
            }
        } else {
            OutlinedButton(
                onClick = onProbeAllNodes,
                enabled = state.probeAllProgress == null,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (state.probeAllProgress != null) {
                    QuietSpinner(color = colors.fg, reducedMotion = state.dev.reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.action_probe_all), color = colors.fg)
            }
        }
    }

    when (exportState) {
        DiagnosticExportState.Idle -> {
            Text(
                text = stringResource(R.string.diag_report_excludes_note),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        }
        is DiagnosticExportState.Building -> {
            Text(
                text = stringResource(R.string.diag_report_building),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
            SkeletonBlock(modifier = Modifier.fillMaxWidth().heightIn(min = 96.dp))
        }
        DiagnosticExportState.Cancelled -> {
            QuietAlertStrip(
                title = stringResource(R.string.diag_report_cancelled),
                body = stringResource(R.string.diag_report_excludes_note),
                tone = SemanticTone.NEUTRAL,
            )
        }
        is DiagnosticExportState.Failed -> {
            QuietAlertStrip(
                title = stringResource(R.string.diag_report_failed),
                body = exportState.reasonCode,
                tone = SemanticTone.BLOCKED,
                actionLabel = stringResource(R.string.action_retry),
                onAction = { onRefreshDiagnostics(state.selectedDiagLevel) },
            )
        }
        is DiagnosticExportState.Ready -> {
            val art = exportState.artifact
            val levelLabel = when (art.level) {
                DiagnosticReportLevel.MINIMAL -> stringResource(R.string.diag_level_minimal)
                DiagnosticReportLevel.STANDARD -> stringResource(R.string.diag_level_standard)
                DiagnosticReportLevel.EXTENDED -> stringResource(R.string.diag_level_extended)
            }
            val sessionLabel = stringResource(
                if (art.sessionActive) R.string.diag_report_active_session else R.string.diag_report_no_session,
            )
            QuietRow(
                title = stringResource(R.string.diag_report_meta_fmt, levelLabel, art.byteSize),
                subtitle = "$sessionLabel · ${stringResource(R.string.diag_report_excludes_note)}",
                showDivider = false,
            )
            if (art.truncatedEventsCount > 0) {
                Text(
                    text = stringResource(R.string.diag_report_truncated_fmt, art.truncatedEventsCount),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.warnFg,
                )
            }
            Text(
                text = art.contentJson,
                style = BootfiMonoStyle,
                color = colors.fg,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.surface)
                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                    .padding(12.dp),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("BootFI Diagnostics", art.contentJson))
                        onPushToast(
                            copiedMsg,
                            context.getString(R.string.diag_report_clipboard_note),
                            ToastTone.OK,
                            null,
                            null,
                        )
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_copy), color = colors.fg)
                }
                OutlinedButton(
                    onClick = {
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "BootFI Diagnostics")
                            putExtra(Intent.EXTRA_TEXT, art.contentJson)
                        }
                        safeStartActivity(context, Intent.createChooser(send, context.getString(R.string.action_share)))
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_share), color = colors.fg)
                }
                OutlinedButton(
                    onClick = {
                        pendingSaveArtifactId = art.artifactId
                        createReportLauncher.launch("bootfi-diagnostics.json")
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(Icons.Outlined.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_export_file), color = colors.fg)
                }
            }
        }
    }

    val timeFmt = remember { DateFormat.getTimeInstance(DateFormat.SHORT) }
    val isRuLog = isRussianLocale()
    val filteredEvents = remember(state.service.recentEvents, eventFilter) {
        state.service.recentEvents.filter { ev ->
            val t = ev.eventType.lowercase()
            val r = ev.reason.orEmpty().lowercase()
            when (eventFilter) {
                EventFilter.ALL -> true
                EventFilter.TUNNEL -> t.contains("tunnel") || t.contains("proxy") || t.contains("node") || r.contains("tunnel")
                EventFilter.BYPASS -> t.contains("desync") || t.contains("bypass") || t.contains("dpi") || r.contains("desync")
                EventFilter.DNS -> t.contains("dns") || r.contains("dns")
                EventFilter.BLOCKED -> ev.isBlockAction
            }
        }
    }
    val visibleEvents = remember(filteredEvents) { filteredEvents.take(25) }
    val visibleEventJsons = remember(state.service.recentEventJsons, eventFilter) {
        if (eventFilter == EventFilter.ALL) state.service.recentEventJsons.take(20) else emptyList()
    }

    BootfiCard(title = stringResource(R.string.diag_events_title)) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            QuietChip(stringResource(R.string.diag_filter_all), eventFilter == EventFilter.ALL) { eventFilter = EventFilter.ALL }
            QuietChip(if (isRuLog) "Туннель" else "Tunnel", eventFilter == EventFilter.TUNNEL) { eventFilter = EventFilter.TUNNEL }
            QuietChip(if (isRuLog) "Обход" else "Bypass", eventFilter == EventFilter.BYPASS) { eventFilter = EventFilter.BYPASS }
            QuietChip("DNS", eventFilter == EventFilter.DNS) { eventFilter = EventFilter.DNS }
            QuietChip(stringResource(R.string.diag_filter_blocked), eventFilter == EventFilter.BLOCKED) { eventFilter = EventFilter.BLOCKED }
        }
        if (visibleEvents.isEmpty() && visibleEventJsons.isEmpty()) {
            QuietEmptyState(
                icon = Icons.Outlined.BugReport,
                title = stringResource(R.string.diag_events_empty),
                body = stringResource(R.string.diag_events_empty_filter),
                actionLabel = if (eventFilter != EventFilter.ALL) stringResource(R.string.action_reset_filters) else null,
                onAction = if (eventFilter != EventFilter.ALL) ({ eventFilter = EventFilter.ALL }) else null,
            )
        } else if (visibleEvents.isNotEmpty()) {
            visibleEvents.forEachIndexed { idx, ev ->
                QuietRow(
                    title = formatEventHuman(ev, timeFmt),
                    subtitle = ev.eventType,
                    monoSubtitle = true,
                    showDivider = idx < visibleEvents.lastIndex,
                    trailing = { StatusDot(tone = if (ev.isBlockAction) SemanticTone.BLOCKED else SemanticTone.NEUTRAL) },
                )
            }
        } else {
            visibleEventJsons.forEachIndexed { idx, ev ->
                QuietRow(
                    title = ev,
                    showDivider = idx < visibleEventJsons.lastIndex,
                )
            }
        }
    }

    if (showClearHistoryDialog) {
        AlertDialog(
            onDismissRequest = { showClearHistoryDialog = false },
            containerColor = colors.surface,
            title = { Text(stringResource(R.string.history_clear_dialog_title), color = colors.fg) },
            text = {
                Text(
                    text = stringResource(R.string.history_clear_dialog_body),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClearHistoryDialog = false
                        onClearQualityHistory()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                ) {
                    Text(stringResource(R.string.privacy_clear_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearHistoryDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    val filteredHistory = remember(state.qualityHistory, historyFilter) {
        state.qualityHistory.filter { entry ->
            when (historyFilter) {
                HistoryCategoryFilter.ALL -> true
                HistoryCategoryFilter.NETWORK -> entry.category == QualityEventCategory.NETWORK
                HistoryCategoryFilter.POLICY -> entry.category == QualityEventCategory.POLICY || entry.category == QualityEventCategory.OVERRIDE
                HistoryCategoryFilter.PROBES -> entry.category == QualityEventCategory.PROBES
            }
        }
    }
    val visibleHistory = remember(filteredHistory) { filteredHistory.take(25) }
    BootfiCard(
        title = "${stringResource(R.string.history_section_title)} · ${pluralStringResource(R.plurals.history_entries_plurals, filteredHistory.size, filteredHistory.size)}",
        trailing = {
            if (state.qualityHistory.isNotEmpty()) {
                TextButton(onClick = { showClearHistoryDialog = true }) {
                    Text(stringResource(R.string.history_clear_action), color = colors.warnFg)
                }
            }
        },
    ) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            QuietChip(stringResource(R.string.history_filter_all), historyFilter == HistoryCategoryFilter.ALL) {
                historyFilter = HistoryCategoryFilter.ALL
            }
            QuietChip(stringResource(R.string.history_filter_network), historyFilter == HistoryCategoryFilter.NETWORK) {
                historyFilter = HistoryCategoryFilter.NETWORK
            }
            QuietChip(stringResource(R.string.history_filter_policy), historyFilter == HistoryCategoryFilter.POLICY) {
                historyFilter = HistoryCategoryFilter.POLICY
            }
            QuietChip(stringResource(R.string.history_filter_probes), historyFilter == HistoryCategoryFilter.PROBES) {
                historyFilter = HistoryCategoryFilter.PROBES
            }
        }
        if (visibleHistory.isEmpty()) {
            Text(
                text = stringResource(R.string.history_empty),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        } else {
            visibleHistory.forEachIndexed { idx, entry ->
                val timeStr = timeFmt.format(Date(entry.timestampMs))
                QuietRow(
                    title = "$timeStr · ${entry.category.name.lowercase()} · ${entry.outcome}",
                    subtitle = entry.reasonCode ?: entry.detailKey,
                    monoSubtitle = true,
                    showDivider = idx < visibleHistory.lastIndex,
                )
            }
        }
    }
}
