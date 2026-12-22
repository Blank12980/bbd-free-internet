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
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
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
    onSetAllowExternalProxyScrapers: (Boolean) -> Unit = {},
    onSetAllowDnsTunneling: (Boolean) -> Unit = {},
    onSetAllowUnifiedPushBootstrap: (Boolean) -> Unit = {},
    onSetAllowExternalUrnetworkSdk: (Boolean) -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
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
    val consents = state.privacyConsents
    var showClearDialog by remember { mutableStateOf(false) }
    var showClearHistoryDialog by remember { mutableStateOf(false) }

    val enabledOptionalBgCount = listOf(
        consents.autoCheckUpdates,
        consents.backgroundAutoTuneProbes,
        consents.allowExternalCfProxyRelay,
        consents.allowSignedWasmTransports,
        consents.allowExternalProxyScrapers,
        consents.allowDnsTunneling,
        consents.allowUnifiedPushBootstrap,
        consents.allowExternalUrnetworkSdk,
        consents.allowAnonymousTelemetry,
    ).count { it }

    val cfProxyNodeCount = state.profile.nodes.count {
        val compat = it.kind as? NodeKind.LocalCompat
        compat != null && compat.telegramCfProxyEnabled
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            containerColor = colors.surface,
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
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = colors.onAccent),
                ) {
                    Text(stringResource(R.string.privacy_clear_confirm))
                }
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
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = colors.onAccent),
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

    QuietAlertStrip(
        title = stringResource(R.string.privacy_header_summary_fmt, enabledOptionalBgCount),
        body = stringResource(R.string.privacy_header_detail),
        tone = if (enabledOptionalBgCount == 0) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
    )

    if (enabledOptionalBgCount > 0 || consents.rememberNetworkStrategies) {
        OutlinedButton(
            onClick = onRevokeAllOptionalConsents,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.privacy_revoke_all), color = colors.fg)
        }
    }

    QuietSectionHeader(title = stringResource(R.string.privacy_local_section), showTopDivider = true)
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
        OutlinedButton(
            onClick = { showClearDialog = true },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(
                text = "${stringResource(R.string.privacy_clear_local_data)} (${state.learnedNetworksCount})",
                color = colors.fg,
            )
        }
        OutlinedButton(
            onClick = { showClearHistoryDialog = true },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(
                text = "${stringResource(R.string.history_clear_action)} (${state.qualityHistory.size})",
                color = colors.fg,
            )
        }
    }

    QuietSectionHeader(title = stringResource(R.string.privacy_endpoints_section), showTopDivider = true)
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        OutboundEndpointRegistry.entries.forEachIndexed { idx, entry ->
            val lastObservedMs = when (entry.category) {
                OutboundEndpointCategory.UPDATES_CHECK -> consents.lastAutoUpdateCheckMs
                OutboundEndpointCategory.CF_DIRECTORY_REFRESH -> consents.lastCfDirectoryFetchMs
                OutboundEndpointCategory.ACTIVE_DPI_PROBES -> consents.lastActiveProbeMs
                OutboundEndpointCategory.ANONYMOUS_TELEMETRY -> consents.lastTelemetryUploadMs
                OutboundEndpointCategory.NODE_PROBES,
                OutboundEndpointCategory.DNS_RESOLVER,
                OutboundEndpointCategory.CF_PROXY_RELAY,
                OutboundEndpointCategory.SIGNED_WASM_TRANSPORTS,
                OutboundEndpointCategory.EXTERNAL_PROXY_POOLS,
                OutboundEndpointCategory.DNS_TUNNELING,
                OutboundEndpointCategory.UNIFIED_PUSH_BOOTSTRAP,
                OutboundEndpointCategory.EXTERNAL_URNETWORK_HOOK,
                -> null
            }
            val lastObservedText = lastObservedMs?.let {
                DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
            } ?: stringResource(R.string.privacy_last_unknown)

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                when (entry.category) {
                    OutboundEndpointCategory.UPDATES_CHECK -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_updates),
                            checked = consents.autoCheckUpdates,
                            onCheckedChange = onSetAutoCheckUpdates,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.ACTIVE_DPI_PROBES -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_bg_probes),
                            checked = consents.backgroundAutoTuneProbes,
                            onCheckedChange = onSetBackgroundAutoTuneProbes,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.CF_PROXY_RELAY -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_cf_relay),
                            subtitle = stringResource(R.string.privacy_cf_relay_active_fmt, cfProxyNodeCount),
                            checked = consents.allowExternalCfProxyRelay,
                            onCheckedChange = onSetAllowExternalCfProxyRelay,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.SIGNED_WASM_TRANSPORTS -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_wasm),
                            subtitle = stringResource(R.string.privacy_toggle_wasm_sub),
                            checked = consents.allowSignedWasmTransports,
                            onCheckedChange = onSetAllowSignedWasmTransports,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.EXTERNAL_PROXY_POOLS -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_proxy_pools),
                            subtitle = stringResource(R.string.privacy_toggle_proxy_pools_sub),
                            checked = consents.allowExternalProxyScrapers,
                            onCheckedChange = onSetAllowExternalProxyScrapers,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.DNS_TUNNELING -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_dns_tunnel),
                            subtitle = stringResource(R.string.privacy_toggle_dns_tunnel_sub),
                            checked = consents.allowDnsTunneling,
                            onCheckedChange = onSetAllowDnsTunneling,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.UNIFIED_PUSH_BOOTSTRAP -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_unified_push),
                            subtitle = stringResource(R.string.privacy_toggle_unified_push_sub),
                            checked = consents.allowUnifiedPushBootstrap,
                            onCheckedChange = onSetAllowUnifiedPushBootstrap,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.EXTERNAL_URNETWORK_HOOK -> {
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_urnetwork),
                            subtitle = stringResource(R.string.privacy_toggle_urnetwork_sub),
                            checked = consents.allowExternalUrnetworkSdk,
                            onCheckedChange = onSetAllowExternalUrnetworkSdk,
                            showDivider = false,
                        )
                    }
                    OutboundEndpointCategory.ANONYMOUS_TELEMETRY -> {
                        var endpointDraft by remember(consents.telemetryEndpointUrl) {
                            mutableStateOf(consents.telemetryEndpointUrl)
                        }
                        QuietSwitchRow(
                            title = stringResource(R.string.privacy_toggle_telemetry),
                            subtitle = stringResource(R.string.privacy_toggle_telemetry_sub),
                            checked = consents.allowAnonymousTelemetry,
                            onCheckedChange = onSetAllowAnonymousTelemetry,
                            showDivider = false,
                        )
                        if (consents.allowAnonymousTelemetry) {
                            val telSourceLabel = when {
                                consents.telemetryEndpointUrl.isNotBlank() -> consents.telemetryEndpointUrl
                                state.telemetryManifest.resolvedWorkerUrl.isNotBlank() ->
                                    "manifest · ${state.telemetryManifest.resolvedWorkerUrl}"
                                else -> stringResource(R.string.v2_tel_manifest_unconfigured)
                            }
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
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
                                        modifier = Modifier.heightIn(min = 44.dp),
                                    ) {
                                        Text(stringResource(R.string.action_save))
                                    }
                                    OutlinedButton(
                                        onClick = onOpenDpiLab,
                                        modifier = Modifier.heightIn(min = 44.dp),
                                    ) {
                                        Text(stringResource(R.string.v2_dpi_open_lab), color = colors.accentFg)
                                    }
                                }
                            }
                        }
                    }
                    OutboundEndpointCategory.CF_DIRECTORY_REFRESH -> {
                        QuietRow(
                            title = entry.recipient,
                            showDivider = false,
                            onClick = onOpenNetworkSettings,
                            trailing = {
                                InlineStatusTag(
                                    text = stringResource(R.string.privacy_manual_only_badge),
                                    tone = SemanticTone.NEUTRAL,
                                    showDot = false,
                                )
                            },
                        )
                    }
                    OutboundEndpointCategory.NODE_PROBES -> {
                        QuietRow(
                            title = entry.recipient,
                            showDivider = false,
                            onClick = onNavigateConnections,
                            trailing = {
                                InlineStatusTag(
                                    text = stringResource(R.string.privacy_manual_only_badge),
                                    tone = SemanticTone.NEUTRAL,
                                    showDot = false,
                                )
                            },
                        )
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
                            trailing = {
                                Text(dnsLabel, style = BootfiMonoStyle, color = colors.fgMuted)
                            },
                        )
                    }
                }

                Column(
                    modifier = Modifier.padding(horizontal = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    Text(
                        text = stringResource(R.string.privacy_recipient_fmt, entry.recipient),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fg,
                    )
                    Text(
                        text = stringResource(R.string.privacy_purpose_fmt, entry.purpose),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = stringResource(R.string.privacy_data_fmt, entry.dataDisclosed),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = stringResource(R.string.privacy_revoke_effect_fmt, entry.revocationEffect),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    if (entry.category == OutboundEndpointCategory.UPDATES_CHECK ||
                        entry.category == OutboundEndpointCategory.CF_DIRECTORY_REFRESH ||
                        entry.category == OutboundEndpointCategory.ACTIVE_DPI_PROBES
                    ) {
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
                        else -> Unit
                    }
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
        ) {
            Text(stringResource(R.string.privacy_link_apps), color = colors.fg)
        }
        OutlinedButton(
            onClick = onNavigateProtection,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
        ) {
            Text(stringResource(R.string.privacy_link_dns), color = colors.fg)
        }
        OutlinedButton(
            onClick = onOpenDiagnostics,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
        ) {
            Text(stringResource(R.string.privacy_link_diag), color = colors.fg)
        }
    }

    Text(
        text = stringResource(R.string.privacy_diag_notice),
        style = MaterialTheme.typography.bodySmall,
        color = colors.fgMuted,
    )
}
