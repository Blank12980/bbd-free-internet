package org.bootfi.android.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.BarChart
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.WellbeingAppSummary
import org.bootfi.android.model.WellbeingPermissionStatus
import org.bootfi.android.model.WellbeingSiteSummary
import org.bootfi.android.model.WellbeingUiSnapshot
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiSheetHeader
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.WellbeingDailyBarsCanvas
import org.bootfi.android.ui.components.WellbeingHomeSparkCanvas
import org.bootfi.android.ui.components.WellbeingHourlyHeatmapCanvas
import org.bootfi.android.ui.components.formatDurationCompact
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.time.LocalDate

@Composable
fun WellbeingHomeSummaryCard(
    snapshot: WellbeingUiSnapshot,
    onOpenWellbeing: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    BootfiCompactCard(
        modifier = modifier,
        onClick = onOpenWellbeing,
        contentPadding = 12.dp,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Outlined.BarChart,
                    contentDescription = null,
                    tint = colors.accentFg,
                    modifier = Modifier.size(19.dp),
                )
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = stringResource(R.string.wb_home_card_title),
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = colors.fg,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${formatDurationCompact(snapshot.totalAppMs, isRussian)} · " +
                            stringResource(R.string.wb_home_sites_fmt, snapshot.uniqueSitesCount),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                    contentDescription = null,
                    tint = colors.fgMuted,
                    modifier = Modifier.size(18.dp),
                )
            }
            WellbeingHomeSparkCanvas(hourlyTotalsMs = snapshot.hourlyTotalsMs)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WellbeingPermissionSheet(
    permissions: WellbeingPermissionStatus,
    onRefresh: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
        scrimColor = colors.scrim,
    ) {
        BootfiSheetHeader(
            title = stringResource(R.string.wb_perm_sheet_title),
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = stringResource(R.string.wb_perm_sheet_body),
                style = MaterialTheme.typography.bodyMedium,
                color = colors.fgMuted,
            )
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(R.string.wb_perm_usage_title), color = colors.fg, style = MaterialTheme.typography.titleSmall)
                    InlineStatusTag(
                        text = if (permissions.hasUsageAccess) stringResource(R.string.wb_state_granted) else stringResource(R.string.wb_state_missing),
                        tone = if (permissions.hasUsageAccess) SemanticTone.PROTECTED else SemanticTone.WARNING,
                    )
                }
                Text(stringResource(R.string.wb_perm_usage_desc), color = colors.fgMuted, style = MaterialTheme.typography.bodySmall)
                Button(
                    onClick = { safeStartActivity(context, Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.wb_perm_open_usage)) }
            }
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(R.string.wb_perm_a11y_title), color = colors.fg, style = MaterialTheme.typography.titleSmall)
                    InlineStatusTag(
                        text = if (permissions.hasAccessibilityEnabled) stringResource(R.string.wb_state_granted) else stringResource(R.string.wb_state_optional),
                        tone = if (permissions.hasAccessibilityEnabled) SemanticTone.PROTECTED else SemanticTone.DIRECT,
                    )
                }
                Text(stringResource(R.string.wb_perm_a11y_desc), color = colors.fgMuted, style = MaterialTheme.typography.bodySmall)
                OutlinedButton(
                    onClick = { safeStartActivity(context, Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.wb_perm_open_a11y), color = colors.accentFg) }
                TextButton(
                    onClick = {
                        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.fromParts("package", context.packageName, null)
                        }
                        safeStartActivity(context, intent)
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 40.dp),
                ) { Text(stringResource(R.string.wb_perm_restricted_hint), color = colors.fgMuted) }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = {
                    onRefresh()
                    onDismiss()
                }) { Text(stringResource(R.string.wb_perm_done), color = colors.accentFg) }
            }
            Spacer(Modifier.height(10.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun WellbeingAppDetailSheet(
    app: WellbeingAppSummary,
    dailyGoalMs: Long,
    onExcludeApp: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
        scrimColor = colors.scrim,
    ) {
        BootfiSheetHeader(title = app.label, onDismiss = onDismiss)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                InlineStatusTag(text = app.category.label(isRussian), tone = SemanticTone.DIRECT)
                InlineStatusTag(text = formatDurationCompact(app.foregroundMs, isRussian), tone = SemanticTone.PROTECTED, mono = true)
                InlineStatusTag(text = "${app.launches}×", tone = SemanticTone.NEUTRAL, mono = true)
            }
            Text(text = app.packageName, style = BootfiMonoStyle, color = colors.fgMuted)
            Text(text = stringResource(R.string.wb_chart_hourly), style = MaterialTheme.typography.titleSmall, color = colors.fg)
            WellbeingHourlyHeatmapCanvas(hourlyValues = app.hourlyMs, isRussian = isRussian)
            if (app.dailyMs.size > 1) {
                Text(text = stringResource(R.string.wb_chart_daily), style = MaterialTheme.typography.titleSmall, color = colors.fg)
                WellbeingDailyBarsCanvas(dailySeries = app.dailyMs, dailyGoalMs = dailyGoalMs, isRussian = isRussian)
            }
            OutlinedButton(
                onClick = {
                    onExcludeApp()
                    onDismiss()
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
            ) { Text(stringResource(R.string.wb_exclude_app), color = colors.errFg) }
            Spacer(Modifier.height(10.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun WellbeingSiteDetailSheet(
    site: WellbeingSiteSummary,
    onExcludeDomain: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
        scrimColor = colors.scrim,
    ) {
        BootfiSheetHeader(title = site.displayDomain, onDismiss = onDismiss)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                InlineStatusTag(text = "${site.visits} ${stringResource(R.string.wb_visits_unit)}", tone = SemanticTone.DIRECT, mono = true)
                InlineStatusTag(text = formatDurationCompact(site.activeSecs * 1_000L, isRussian), tone = SemanticTone.PROTECTED, mono = true)
                site.sources.sorted().forEach { src ->
                    InlineStatusTag(text = src, tone = SemanticTone.NEUTRAL, mono = true)
                }
            }
            site.topAppPkg?.let {
                Text(text = "${stringResource(R.string.wb_top_app_label)}: $it", style = BootfiMonoStyle, color = colors.fgMuted)
            }
            if (site.subdomains.size > 1) {
                Text(
                    text = site.subdomains.take(12).joinToString(", "),
                    style = BootfiMonoStyle,
                    color = colors.fgMuted,
                )
            }
            Text(text = stringResource(R.string.wb_chart_hourly), style = MaterialTheme.typography.titleSmall, color = colors.fg)
            WellbeingHourlyHeatmapCanvas(
                hourlyValues = site.hourlyVisits,
                isRussian = isRussian,
                valueFormatter = { "$it" },
            )
            if (site.dailyVisits.size > 1) {
                Text(text = stringResource(R.string.wb_chart_daily), style = MaterialTheme.typography.titleSmall, color = colors.fg)
                WellbeingDailyBarsCanvas(
                    dailySeries = site.dailyVisits,
                    dailyGoalMs = 0L,
                    isRussian = isRussian,
                    valueFormatter = { "$it" },
                )
            }
            OutlinedButton(
                onClick = {
                    onExcludeDomain()
                    onDismiss()
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
            ) { Text(stringResource(R.string.wb_exclude_domain), color = colors.errFg) }
            Spacer(Modifier.height(10.dp))
        }
    }
}

@Composable
fun WellbeingCustomRangeDialog(
    initialStart: String,
    initialEnd: String,
    onApply: (String, String) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    var start by remember { mutableStateOf(initialStart) }
    var end by remember { mutableStateOf(initialEnd) }
    val valid = remember(start, end) {
        runCatching { LocalDate.parse(start.trim()); LocalDate.parse(end.trim()); true }.getOrDefault(false)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceHigh,
        title = { Text(stringResource(R.string.wb_custom_range_title), color = colors.fg) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = start,
                    onValueChange = { start = it },
                    singleLine = true,
                    label = { Text(stringResource(R.string.wb_range_start)) },
                    placeholder = { Text("YYYY-MM-DD") },
                )
                OutlinedTextField(
                    value = end,
                    onValueChange = { end = it },
                    singleLine = true,
                    label = { Text(stringResource(R.string.wb_range_end)) },
                    placeholder = { Text("YYYY-MM-DD") },
                )
            }
        },
        confirmButton = {
            Button(
                enabled = valid,
                onClick = {
                    onApply(start.trim(), end.trim())
                    onDismiss()
                },
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            ) { Text(stringResource(R.string.action_save)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel), color = colors.fgMuted) }
        },
    )
}
