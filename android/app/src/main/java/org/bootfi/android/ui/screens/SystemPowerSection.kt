package org.bootfi.android.ui.screens

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.BatterySaver
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.bootfi.android.R
import org.bootfi.android.model.AppPowerPolicy
import org.bootfi.android.model.PowerSaveMode
import org.bootfi.android.model.PowerSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.LocalBootfiColors

private enum class PowerAppFilter { ALL, ALWAYS_ACTIVE, ECO, BALANCED }

internal fun isIgnoringBatteryOptimizationsSafe(context: Context): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
    return runCatching { pm.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(true)
}

@SuppressLint("BatteryLife")
internal fun openBatteryOptimizationSettings(context: Context) {
    val direct = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
        Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    } else {
        null
    }
    val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    if (direct == null || runCatching { context.startActivity(direct) }.isFailure) {
        runCatching { context.startActivity(fallback) }
    }
}

@Composable
internal fun PowerSubSection(
    state: MainUiState,
    onUpdatePowerSettings: (PowerSettings) -> Unit,
    onSetAppPowerPolicy: (String, AppPowerPolicy) -> Unit,
    onEnsureAppsLoaded: () -> Unit,
    onSetIncludeSystemApps: (Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val settings = state.profile.powerSettings

    var ignoringOpt by remember { mutableStateOf(isIgnoringBatteryOptimizationsSafe(context)) }
    var searchQuery by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(PowerAppFilter.ALL) }

    LaunchedEffect(Unit) {
        onEnsureAppsLoaded()
    }
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                ignoringOpt = isIgnoringBatteryOptimizationsSafe(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        BootfiCard(kicker = stringResource(R.string.power_system_kicker)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = if (ignoringOpt) Icons.Outlined.BatteryChargingFull else Icons.Outlined.BatterySaver,
                    contentDescription = null,
                    tint = if (ignoringOpt) colors.accent else colors.warnFg,
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (ignoringOpt) {
                            stringResource(R.string.power_unrestricted_title)
                        } else {
                            stringResource(R.string.power_restricted_title)
                        },
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    Text(
                        text = if (ignoringOpt) {
                            stringResource(R.string.power_unrestricted_sub)
                        } else {
                            stringResource(R.string.power_restricted_sub)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                }
            }
            if (!ignoringOpt) {
                QuietAlertStrip(
                    title = stringResource(R.string.power_restricted_title),
                    body = stringResource(R.string.power_restricted_warning),
                    tone = SemanticTone.WARNING,
                )
            }
            BootfiTonalButton(
                text = if (ignoringOpt) {
                    stringResource(R.string.power_open_battery_settings)
                } else {
                    stringResource(R.string.power_disable_optimization_btn)
                },
                onClick = { openBatteryOptimizationSettings(context) },
                modifier = Modifier.fillMaxWidth(),
            )
        }

        BootfiCard(kicker = stringResource(R.string.power_last_exit_kicker)) {
            Text(
                text = state.service.lastExitSummary ?: stringResource(R.string.power_last_exit_unknown),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        }

        BootfiCard(kicker = stringResource(R.string.power_mode_kicker)) {
            val modeItems = listOf(
                PowerSaveMode.PERFORMANCE to stringResource(R.string.power_mode_perf),
                PowerSaveMode.BALANCED to stringResource(R.string.power_mode_balanced),
                PowerSaveMode.ECO to stringResource(R.string.power_mode_eco),
            )
            QuietSegmentedRow(
                items = modeItems,
                selected = settings.mode,
                onSelect = { selectedMode ->
                    onUpdatePowerSettings(settings.copy(mode = selectedMode))
                },
            )
            Text(
                text = when (settings.mode) {
                    PowerSaveMode.PERFORMANCE -> stringResource(R.string.power_mode_perf_desc)
                    PowerSaveMode.BALANCED -> stringResource(R.string.power_mode_balanced_desc)
                    PowerSaveMode.ECO -> stringResource(R.string.power_mode_eco_desc)
                },
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )
        }

        BootfiCard(kicker = stringResource(R.string.power_idle_kicker), contentPadding = 12.dp) {
            QuietSwitchRow(
                title = stringResource(R.string.power_pause_probes_title),
                subtitle = stringResource(R.string.power_pause_probes_sub),
                checked = settings.pauseProbesOnScreenOff,
                onCheckedChange = { checked ->
                    onUpdatePowerSettings(settings.copy(pauseProbesOnScreenOff = checked))
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.power_adaptive_sleep_title),
                subtitle = stringResource(R.string.power_adaptive_sleep_sub),
                checked = settings.adaptiveSleepEnabled,
                onCheckedChange = { checked ->
                    onUpdatePowerSettings(settings.copy(adaptiveSleepEnabled = checked))
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.power_exclude_eco_title),
                subtitle = stringResource(R.string.power_exclude_eco_sub),
                checked = settings.excludeEcoAppsFromVpn,
                onCheckedChange = { checked ->
                    onUpdatePowerSettings(settings.copy(excludeEcoAppsFromVpn = checked))
                },
                showDivider = false,
            )
        }

        QuietSectionHeader(title = stringResource(R.string.power_apps_section_title))
        Text(
            text = stringResource(R.string.power_apps_section_sub),
            style = MaterialTheme.typography.bodySmall,
            color = colors.fgMuted,
        )

        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            placeholder = { Text(stringResource(R.string.power_apps_search_hint)) },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        val filterItems = listOf(
            PowerAppFilter.ALL to stringResource(R.string.power_filter_all),
            PowerAppFilter.ALWAYS_ACTIVE to stringResource(R.string.power_policy_always),
            PowerAppFilter.ECO to stringResource(R.string.power_policy_eco),
            PowerAppFilter.BALANCED to stringResource(R.string.power_policy_balanced),
        )
        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            items(filterItems) { (item, label) ->
                QuietChip(
                    label = label,
                    selected = filter == item,
                    onClick = { filter = item },
                )
            }
        }

        QuietSwitchRow(
            title = stringResource(R.string.apps_show_system),
            checked = state.includeSystemApps,
            onCheckedChange = onSetIncludeSystemApps,
            showDivider = false,
        )

        val q = searchQuery.trim().lowercase()
        val filteredApps = state.installedApps.filter { app ->
            val policy = settings.appPolicies[app.packageName] ?: AppPowerPolicy.BALANCED
            val matchesQuery = q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            val matchesFilter = when (filter) {
                PowerAppFilter.ALL -> true
                PowerAppFilter.ALWAYS_ACTIVE -> policy == AppPowerPolicy.ALWAYS_ACTIVE
                PowerAppFilter.ECO -> policy == AppPowerPolicy.ECO
                PowerAppFilter.BALANCED -> policy == AppPowerPolicy.BALANCED
            }
            matchesQuery && matchesFilter
        }

        if (filteredApps.isEmpty()) {
            BootfiCompactCard {
                Text(
                    text = stringResource(R.string.power_apps_empty),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
            }
        } else {
            val policyItems = listOf(
                AppPowerPolicy.ALWAYS_ACTIVE to stringResource(R.string.power_policy_always),
                AppPowerPolicy.BALANCED to stringResource(R.string.power_policy_balanced),
                AppPowerPolicy.ECO to stringResource(R.string.power_policy_eco),
            )
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                filteredApps.take(80).forEach { app ->
                    val current = settings.appPolicies[app.packageName] ?: AppPowerPolicy.BALANCED
                    BootfiCompactCard {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = app.label,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        color = colors.fg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = app.packageName,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.fgMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            QuietSegmentedRow(
                                items = policyItems,
                                selected = current,
                                onSelect = { selectedPolicy ->
                                    onSetAppPowerPolicy(app.packageName, selectedPolicy)
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}
