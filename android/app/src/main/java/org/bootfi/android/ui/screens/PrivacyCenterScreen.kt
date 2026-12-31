package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.OutboundEndpointCategory
import org.bootfi.android.data.OutboundEndpointRegistry
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DnsFallbackMode
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PrivacyCenterScreen(
    state: MainUiState,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onSetBackgroundAutoTuneProbes: (Boolean) -> Unit,
    onSetAllowExternalCfProxyRelay: (Boolean) -> Unit,
    onSetAllowSignedWasmTransports: (Boolean) -> Unit = {},
    onSetAllowRustPlugins: (Boolean) -> Unit = {},
    onSetAllowUnsignedLocalPlugins: (Boolean) -> Unit = {},
    onSetAllowExternalProxyScrapers: (Boolean) -> Unit = {},
    onSetAllowDnsTunneling: (Boolean) -> Unit = {},
    onSetAllowUnifiedPushBootstrap: (Boolean) -> Unit = {},
    onSetAllowExternalUrnetworkSdk: (Boolean) -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
    onSetInfoCalendarEnabled: (Boolean) -> Unit = {},
    onSetDeviceActivityTracking: (Boolean) -> Unit = {},
    onSetBrowserAccessibilityTracking: (Boolean) -> Unit = {},
    onSetRememberNetworkStrategies: (Boolean) -> Unit,
    onSetHistoryRetentionPolicy: (HistoryRetentionPolicy) -> Unit,
    onRevokeAllOptionalConsents: () -> Unit,
    onClearLearnedNetworks: () -> Unit,
    onClearQualityHistory: () -> Unit = {},
    onOpenUpdates: () -> Unit,
    onOpenNetworkSettings: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onNavigateApps: () -> Unit,
    onNavigateConnections: () -> Unit,
    onNavigateProtection: () -> Unit,
    onOpenDpiLab: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val consents = state.privacyConsents
    val dateTimeFmt = remember { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT) }
    var showClearDialog by remember { mutableStateOf(false) }
    var showClearHistoryDialog by remember { mutableStateOf(false) }

    val enabledOptionalBgCount = listOf(
        consents.autoCheckUpdates,
        consents.backgroundAutoTuneProbes,
        consents.allowExternalCfProxyRelay,
        consents.allowSignedWasmTransports,
        consents.allowRustPlugins,
        consents.allowExternalProxyScrapers,
        consents.allowDnsTunneling,
        consents.allowUnifiedPushBootstrap,
        consents.allowExternalUrnetworkSdk,
        consents.allowAnonymousTelemetry,
    ).count { it }

    val cfProxyNodeCount = remember(state.profile.nodes) {
        state.profile.nodes.count {
            val compat = it.kind as? NodeKind.LocalCompat
            compat != null && compat.telegramCfProxyEnabled
        }
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            containerColor = colors.surfaceHigh,
            title = { Text(stringResource(R.string.privacy_clear_dialog_title), color = colors.fg) },
            text = {
                Text(
                    text = stringResource(R.string.privacy_clear_dialog_body, state.learnedNetworksCount),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClearDialog = false
                        onClearLearnedNetworks()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                ) { Text(stringResource(R.string.privacy_clear_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    if (showClearHistoryDialog) {
        AlertDialog(
            onDismissRequest = { showClearHistoryDialog = false },
            containerColor = colors.surfaceHigh,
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
                ) { Text(stringResource(R.string.privacy_clear_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { showClearHistoryDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    // Top summary strip with inline "Revoke all"
    val canRevoke = enabledOptionalBgCount > 0 || consents.rememberNetworkStrategies || consents.allowUnsignedLocalPlugins
    QuietAlertStrip(
        title = stringResource(R.string.privacy_header_summary_fmt, enabledOptionalBgCount),
        body = stringResource(R.string.privacy_header_detail),
        tone = if (enabledOptionalBgCount == 0) SemanticTone.PROTECTED else SemanticTone.DIRECT,
        actionLabel = if (canRevoke) stringResource(R.string.privacy_revoke_all) else null,
        onAction = if (canRevoke) onRevokeAllOptionalConsents else null,
    )

    // Card 1: Local Memory
    BootfiCard(
        kicker = if (isRussian) "Устройство" else "On-device",
        title = stringResource(R.string.privacy_local_section),
    ) {
        QuietSwitchRow(
            title = stringResource(R.string.info_calendar_toggle_title),
            subtitle = stringResource(R.string.info_calendar_toggle_sub),
            checked = state.infoCalendarEnabled,
            onCheckedChange = onSetInfoCalendarEnabled,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_wellbeing),
            subtitle = stringResource(R.string.privacy_toggle_wellbeing_sub),
            checked = consents.allowDeviceActivityTracking,
            onCheckedChange = onSetDeviceActivityTracking,
        )
        if (consents.allowDeviceActivityTracking) {
            QuietSwitchRow(
                title = stringResource(R.string.privacy_toggle_wellbeing_a11y),
                subtitle = stringResource(R.string.privacy_toggle_wellbeing_a11y_sub),
                checked = consents.allowBrowserAccessibilityTracking,
                onCheckedChange = onSetBrowserAccessibilityTracking,
            )
        }
        QuietSwitchRow(
            title = stringResource(R.string.privacy_remember_nets),
            subtitle = stringResource(R.string.privacy_remember_nets_sub),
            checked = consents.rememberNetworkStrategies,
            onCheckedChange = onSetRememberNetworkStrategies,
            showDivider = false,
        )
        Text(
            text = stringResource(R.string.privacy_retention_title),
            style = MaterialTheme.typography.labelMedium,
            color = colors.fgMuted,
        )
        QuietSegmentedRow(
            items = listOf(
                HistoryRetentionPolicy.SESSION_ONLY to stringResource(R.string.privacy_retention_session),
                HistoryRetentionPolicy.DAYS_7 to stringResource(R.string.privacy_retention_7d),
                HistoryRetentionPolicy.DAYS_30 to stringResource(R.string.privacy_retention_30d),
            ),
            selected = consents.historyRetention,
            onSelect = onSetHistoryRetentionPolicy,
        )
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = { showClearDialog = true },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(
                    text = "${if (isRussian) "Сети" else "Nets"} (${state.learnedNetworksCount})",
                    color = colors.fg,
                    maxLines = 1,
                )
            }
            OutlinedButton(
                onClick = { showClearHistoryDialog = true },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(
                    text = "${if (isRussian) "История" else "History"} (${state.qualityHistory.size})",
                    color = colors.fg,
                    maxLines = 1,
                )
            }
        }
    }

    // Card 2: Compact 10-Consents Card
    BootfiCard(
        kicker = "Opt-In",
        title = if (isRussian) "Согласия (10 модулей)" else "Optional Consents (10)",
        trailing = {
            InlineStatusTag(
                text = "$enabledOptionalBgCount / 10",
                tone = if (enabledOptionalBgCount == 0) SemanticTone.PROTECTED else SemanticTone.DIRECT,
                mono = true,
            )
        },
    ) {
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_updates),
            checked = consents.autoCheckUpdates,
            onCheckedChange = onSetAutoCheckUpdates,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_bg_probes),
            checked = consents.backgroundAutoTuneProbes,
            onCheckedChange = onSetBackgroundAutoTuneProbes,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_cf_relay),
            subtitle = stringResource(R.string.privacy_cf_relay_active_fmt, cfProxyNodeCount),
            checked = consents.allowExternalCfProxyRelay,
            onCheckedChange = onSetAllowExternalCfProxyRelay,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_wasm),
            subtitle = stringResource(R.string.privacy_toggle_wasm_sub),
            checked = consents.allowSignedWasmTransports,
            onCheckedChange = onSetAllowSignedWasmTransports,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_rust_plugins),
            subtitle = stringResource(R.string.privacy_toggle_rust_plugins_sub),
            checked = consents.allowRustPlugins,
            onCheckedChange = onSetAllowRustPlugins,
        )
        if (consents.allowRustPlugins) {
            QuietSwitchRow(
                title = stringResource(R.string.privacy_toggle_unsigned_plugins),
                subtitle = stringResource(R.string.privacy_toggle_unsigned_plugins_sub),
                checked = consents.allowUnsignedLocalPlugins,
                onCheckedChange = onSetAllowUnsignedLocalPlugins,
            )
        }
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_proxy_pools),
            subtitle = stringResource(R.string.privacy_toggle_proxy_pools_sub),
            checked = consents.allowExternalProxyScrapers,
            onCheckedChange = onSetAllowExternalProxyScrapers,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_dns_tunnel),
            subtitle = stringResource(R.string.privacy_toggle_dns_tunnel_sub),
            checked = consents.allowDnsTunneling,
            onCheckedChange = onSetAllowDnsTunneling,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_unified_push),
            subtitle = stringResource(R.string.privacy_toggle_unified_push_sub),
            checked = consents.allowUnifiedPushBootstrap,
            onCheckedChange = onSetAllowUnifiedPushBootstrap,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_urnetwork),
            subtitle = stringResource(R.string.privacy_toggle_urnetwork_sub),
            checked = consents.allowExternalUrnetworkSdk,
            onCheckedChange = onSetAllowExternalUrnetworkSdk,
        )
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_telemetry),
            subtitle = stringResource(R.string.privacy_toggle_telemetry_sub),
            checked = consents.allowAnonymousTelemetry,
            onCheckedChange = onSetAllowAnonymousTelemetry,
            showDivider = consents.allowAnonymousTelemetry,
        )
        if (consents.allowAnonymousTelemetry) {
            var endpointDraft by remember(consents.telemetryEndpointUrl) {
                mutableStateOf(consents.telemetryEndpointUrl)
            }
            val telSourceLabel = when {
                consents.telemetryEndpointUrl.isNotBlank() -> consents.telemetryEndpointUrl
                state.telemetryManifest.resolvedWorkerUrl.isNotBlank() ->
                    "manifest · ${state.telemetryManifest.resolvedWorkerUrl}"
                else -> stringResource(R.string.v2_tel_manifest_unconfigured)
            }
            Text(
                text = stringResource(R.string.v2_privacy_tel_source_fmt, telSourceLabel),
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
            OutlinedTextField(
                value = endpointDraft,
                onValueChange = { endpointDraft = it },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.privacy_telemetry_endpoint_label)) },
                placeholder = { Text(stringResource(R.string.privacy_telemetry_endpoint_hint)) },
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { onSetTelemetryEndpointUrl(endpointDraft) },
                    modifier = Modifier.heightIn(min = 42.dp),
                ) { Text(stringResource(R.string.action_save)) }
                OutlinedButton(
                    onClick = onOpenDpiLab,
                    modifier = Modifier.heightIn(min = 42.dp),
                ) { Text(stringResource(R.string.v2_dpi_open_lab), color = colors.accentFg) }
            }
        }
    }

    // Card 3: Separate Outbound Endpoint Registry
    BootfiCard(title = stringResource(R.string.privacy_endpoints_section)) {
        OutboundEndpointRegistry.entries.forEachIndexed { idx, entry ->
            val (active, lastObservedMs) = when (entry.category) {
                OutboundEndpointCategory.UPDATES_CHECK -> consents.autoCheckUpdates to consents.lastAutoUpdateCheckMs
                OutboundEndpointCategory.CF_DIRECTORY_REFRESH -> false to consents.lastCfDirectoryFetchMs
                OutboundEndpointCategory.ACTIVE_DPI_PROBES -> consents.backgroundAutoTuneProbes to consents.lastActiveProbeMs
                OutboundEndpointCategory.ANONYMOUS_TELEMETRY -> consents.allowAnonymousTelemetry to consents.lastTelemetryUploadMs
                OutboundEndpointCategory.CF_PROXY_RELAY -> consents.allowExternalCfProxyRelay to null
                OutboundEndpointCategory.SIGNED_WASM_TRANSPORTS -> consents.allowSignedWasmTransports to null
                OutboundEndpointCategory.RUST_PLUGINS -> consents.allowRustPlugins to null
                OutboundEndpointCategory.EXTERNAL_PROXY_POOLS -> consents.allowExternalProxyScrapers to null
                OutboundEndpointCategory.DNS_TUNNELING -> consents.allowDnsTunneling to null
                OutboundEndpointCategory.UNIFIED_PUSH_BOOTSTRAP -> consents.allowUnifiedPushBootstrap to null
                OutboundEndpointCategory.EXTERNAL_URNETWORK_HOOK -> consents.allowExternalUrnetworkSdk to null
                OutboundEndpointCategory.PERSONAL_CF_WORKER -> (state.personalWorker.config.enabled && state.personalWorker.config.isConfigured()) to state.personalWorker.config.lastCapabilities?.checkedAtMs
                OutboundEndpointCategory.CLOUDFLARE_API_PROVISIONING -> false to null
                OutboundEndpointCategory.NODE_PROBES -> false to null
                OutboundEndpointCategory.DNS_RESOLVER -> true to null
            }
            val lastObservedText = lastObservedMs?.let { dateTimeFmt.format(Date(it)) }
                ?: stringResource(R.string.privacy_last_unknown)

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = entry.recipient,
                        style = MaterialTheme.typography.labelLarge,
                        color = colors.fg,
                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                    )
                    InlineStatusTag(
                        text = if (active) (if (isRussian) "Активно" else "Active") else (if (isRussian) "Выкл" else "Off"),
                        tone = if (active) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                    )
                }
                Text(
                    text = "${stringResource(R.string.privacy_purpose_fmt, entry.purpose)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                Text(
                    text = "${stringResource(R.string.privacy_data_fmt, entry.dataDisclosed)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                if (lastObservedMs != null) {
                    Text(
                        text = stringResource(R.string.privacy_last_observed_fmt, lastObservedText),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
                when (entry.category) {
                    OutboundEndpointCategory.UPDATES_CHECK -> {
                        TextButton(onClick = onOpenUpdates) {
                            Text(stringResource(R.string.settings_hub_updates_title), color = colors.accentFg)
                        }
                    }
                    OutboundEndpointCategory.ACTIVE_DPI_PROBES -> {
                        TextButton(onClick = onOpenDiagnostics) {
                            Text(stringResource(R.string.privacy_link_diag), color = colors.accentFg)
                        }
                    }
                    OutboundEndpointCategory.CF_DIRECTORY_REFRESH -> {
                        TextButton(onClick = onOpenNetworkSettings) {
                            Text(stringResource(R.string.privacy_manual_only_badge), color = colors.accentFg)
                        }
                    }
                    OutboundEndpointCategory.NODE_PROBES -> {
                        TextButton(onClick = onNavigateConnections) {
                            Text(stringResource(R.string.action_nodes), color = colors.accentFg)
                        }
                    }
                    OutboundEndpointCategory.DNS_RESOLVER -> {
                        val dnsLabel = when (val d = state.profile.dns) {
                            DnsConfig.SystemTunnel -> "System"
                            is DnsConfig.DoH -> "DoH (${d.fallbackMode.name.lowercase()})"
                            is DnsConfig.DoT -> "DoT (${d.fallbackMode.name.lowercase()})"
                            is DnsConfig.PlainUdp -> "UDP (${DnsFallbackMode.MAX_AVAILABILITY.name.lowercase()})"
                        }
                        QuietRow(
                            title = stringResource(R.string.privacy_user_dns_badge),
                            subtitle = dnsLabel,
                            showDivider = false,
                            onClick = onNavigateProtection,
                        )
                    }
                    else -> Unit
                }
            }
            if (idx < OutboundEndpointRegistry.entries.lastIndex) {
                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
            }
        }
    }

    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedButton(
            onClick = onNavigateApps,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
        ) { Text(stringResource(R.string.privacy_link_apps), color = colors.fg) }
        OutlinedButton(
            onClick = onNavigateProtection,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
        ) { Text(stringResource(R.string.privacy_link_dns), color = colors.fg) }
        OutlinedButton(
            onClick = onOpenDiagnostics,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
        ) { Text(stringResource(R.string.privacy_link_diag), color = colors.fg) }
    }

    Text(
        text = stringResource(R.string.privacy_diag_notice),
        style = MaterialTheme.typography.bodySmall,
        color = colors.fgMuted,
    )
}
