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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.DiagnosticsSkeleton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.SkeletonBlock
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

enum class SystemSubTab { LOG, NET, PROFILES, UPDATES, DEV }

private enum class EventFilter { ALL, BLOCKED }

@Composable
fun SystemScreen(
    state: MainUiState,
    subTab: SystemSubTab,
    onSelectSubTab: (SystemSubTab) -> Unit,
    hasVpnConsent: Boolean,
    onOpenAppearance: () -> Unit,
    onVersionTapped: () -> Boolean,
    onSetDevModeEnabled: (Boolean) -> Unit,
    onUpdateDev: ((DevUiSettings) -> DevUiSettings) -> Unit,
    onTriggerTimedSkeleton: () -> Unit,
    onReopenOnboarding: () -> Unit,
    onOpenLockdownDialog: () -> Unit,
    onToggleVpn: () -> Unit,
    onReloadPolicy: () -> Unit,
    onValidateProfile: () -> Unit,
    onClearProbes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
    onRefreshDiagnostics: () -> Unit,
    onProbeAllNodes: () -> Unit,
    onSetAutoRouting: (Boolean) -> Unit,
    onUpdateMtu: (Int, Int) -> Unit,
    onUpdateLocalCompat: (Boolean, Int?, Boolean, Boolean, Int, Int, Boolean) -> Unit,
    onExportProfile: () -> String,
    onPreviewImport: (String) -> Unit,
    onApplyImport: () -> Unit,
    onDismissImport: () -> Unit,
    onRollback: () -> Boolean,
    onSaveNamedProfile: (String) -> Unit,
    onSwitchNamedProfile: (String) -> Unit,
    onDeleteNamedProfile: (String) -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadInstallUpdate: () -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
) {
    val activeSub = if (subTab == SystemSubTab.DEV && !state.dev.devModeEnabled) SystemSubTab.LOG else subTab
    val tabs = buildList {
        add(SystemSubTab.LOG to stringResource(R.string.sys_tab_log))
        add(SystemSubTab.NET to stringResource(R.string.sys_tab_net))
        add(SystemSubTab.PROFILES to stringResource(R.string.sys_tab_profiles))
        add(SystemSubTab.UPDATES to stringResource(R.string.sys_tab_updates))
        if (state.dev.devModeEnabled) add(SystemSubTab.DEV to stringResource(R.string.sys_tab_dev))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        QuietSegmentedRow(
            items = tabs,
            selected = activeSub,
            onSelect = onSelectSubTab,
        )

        when (activeSub) {
            SystemSubTab.LOG -> LogSubSection(
                state = state,
                onRefreshDiagnostics = onRefreshDiagnostics,
                onProbeAllNodes = onProbeAllNodes,
                onPushToast = onPushToast,
            )
            SystemSubTab.NET -> NetworkSubSection(
                state = state,
                onSetAutoRouting = onSetAutoRouting,
                onUpdateMtu = onUpdateMtu,
                onUpdateLocalCompat = onUpdateLocalCompat,
            )
            SystemSubTab.PROFILES -> ProfilesSubSection(
                state = state,
                onExportProfile = onExportProfile,
                onPreviewImport = onPreviewImport,
                onApplyImport = onApplyImport,
                onDismissImport = onDismissImport,
                onRollback = onRollback,
                onSaveNamedProfile = onSaveNamedProfile,
                onSwitchNamedProfile = onSwitchNamedProfile,
                onDeleteNamedProfile = onDeleteNamedProfile,
                onPushToast = onPushToast,
            )
            SystemSubTab.UPDATES -> UpdatesSubSection(
                state = state,
                onVersionTapped = {
                    val unlocked = onVersionTapped()
                    if (unlocked && activeSub != SystemSubTab.DEV) {
                        onSelectSubTab(SystemSubTab.DEV)
                    }
                },
                onOpenAppearance = onOpenAppearance,
                onCheckUpdates = onCheckUpdates,
                onDownloadInstallUpdate = onDownloadInstallUpdate,
                onSetAutoCheckUpdates = onSetAutoCheckUpdates,
            )
            SystemSubTab.DEV -> DeveloperSection(
                state = state,
                hasVpnConsent = hasVpnConsent,
                onSetDevModeEnabled = onSetDevModeEnabled,
                onUpdateDev = onUpdateDev,
                onTriggerTimedSkeleton = onTriggerTimedSkeleton,
                onReopenOnboarding = onReopenOnboarding,
                onOpenLockdownDialog = onOpenLockdownDialog,
                onToggleVpn = onToggleVpn,
                onProbeAllNodes = onProbeAllNodes,
                onReloadPolicy = onReloadPolicy,
                onValidateProfile = onValidateProfile,
                onClearProbes = onClearProbes,
                onPushToast = onPushToast,
                onExportDiagnostics = {
                    onRefreshDiagnostics()
                    state.diagnosticsPreview.ifBlank { onExportProfile() }
                },
            )
        }
    }
}

@Composable
private fun LogSubSection(
    state: MainUiState,
    onRefreshDiagnostics: () -> Unit,
    onProbeAllNodes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    var eventFilter by remember { mutableStateOf(EventFilter.ALL) }

    val createReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null && state.diagnosticsPreview.isNotBlank()) {
            val ok = runCatching {
                context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                    it.write(state.diagnosticsPreview)
                }
                true
            }.getOrDefault(false)
            if (ok) onPushToast(context.getString(R.string.feedback_saved), null, ToastTone.OK, null, null)
        }
    }

    LaunchedEffect(Unit) {
        onRefreshDiagnostics()
    }

    if (state.isSkeletonForced) {
        DiagnosticsSkeleton(
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
        return
    }

    val diag = state.service.diagnostics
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

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = onRefreshDiagnostics,
            enabled = !state.diagnosticsLoading,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (state.diagnosticsLoading) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(stringResource(R.string.diag_generate_preview))
        }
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

    if (state.diagnosticsLoading) {
        SkeletonBlock(modifier = Modifier.fillMaxWidth().heightIn(min = 96.dp))
    } else if (state.diagnosticsPreview.isNotBlank()) {
        Text(
            text = state.diagnosticsPreview,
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
                    cm.setPrimaryClip(ClipData.newPlainText("BootFI Diagnostics", state.diagnosticsPreview))
                    onPushToast(copiedMsg, null, ToastTone.OK, null, null)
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
                        putExtra(Intent.EXTRA_TEXT, state.diagnosticsPreview)
                    }
                    context.startActivity(Intent.createChooser(send, context.getString(R.string.action_share)))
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
                onClick = { createReportLauncher.launch("bootfi-diagnostics.json") },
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

    QuietSectionHeader(
        title = stringResource(R.string.diag_events_title),
        showTopDivider = true,
        trailing = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                QuietChip(stringResource(R.string.diag_filter_all), eventFilter == EventFilter.ALL) { eventFilter = EventFilter.ALL }
                QuietChip(stringResource(R.string.diag_filter_blocked), eventFilter == EventFilter.BLOCKED) { eventFilter = EventFilter.BLOCKED }
            }
        },
    )

    val filteredEvents = state.service.recentEvents.filter { eventFilter == EventFilter.ALL || it.isBlockAction }
    if (filteredEvents.isEmpty() && state.service.recentEventJsons.isEmpty()) {
        QuietEmptyState(
            icon = Icons.Outlined.BugReport,
            title = stringResource(R.string.diag_events_empty),
            body = stringResource(R.string.diag_events_empty_filter),
            actionLabel = if (eventFilter != EventFilter.ALL) stringResource(R.string.action_reset_filters) else null,
            onAction = if (eventFilter != EventFilter.ALL) ({ eventFilter = EventFilter.ALL }) else null,
        )
    } else if (filteredEvents.isNotEmpty()) {
        Column {
            filteredEvents.take(25).forEachIndexed { idx, ev ->
                QuietRow(
                    title = formatEventHuman(ev),
                    subtitle = ev.eventType,
                    monoSubtitle = true,
                    showDivider = idx < filteredEvents.take(25).lastIndex,
                    trailing = { StatusDot(tone = if (ev.isBlockAction) SemanticTone.BLOCKED else SemanticTone.NEUTRAL) },
                )
            }
        }
    } else {
        Column {
            state.service.recentEventJsons.take(20).forEachIndexed { idx, ev ->
                QuietRow(
                    title = ev,
                    showDivider = idx < state.service.recentEventJsons.take(20).lastIndex,
                )
            }
        }
    }
}

@Composable
private fun NetworkSubSection(
    state: MainUiState,
    onSetAutoRouting: (Boolean) -> Unit,
    onUpdateMtu: (Int, Int) -> Unit,
    onUpdateLocalCompat: (Boolean, Int?, Boolean, Boolean, Int, Int, Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var tunMtuText by remember(state.profile.mtu.tunMtu) { mutableStateOf(state.profile.mtu.tunMtu.toString()) }
    var wgMtuText by remember(state.profile.mtu.wireguardMtu) { mutableStateOf(state.profile.mtu.wireguardMtu.toString()) }

    val compatNode = state.profile.nodes.firstOrNull { it.kind is NodeKind.LocalCompat }
    val compat = (compatNode?.kind as? NodeKind.LocalCompat) ?: NodeKind.LocalCompat()
    var compatEnabled by remember(compatNode?.enabled) { mutableStateOf(compatNode?.enabled ?: false) }
    var tlsSplit by remember(compat.tlsRecordSplit) { mutableStateOf(compat.tlsRecordSplit) }
    var quicV2 by remember(compat.quicUpgradeV2) { mutableStateOf(compat.quicUpgradeV2) }
    var preferIpv4 by remember(compat.preferIpv4) { mutableStateOf(compat.preferIpv4) }
    var tcpSplitText by remember(compat.tcpSplitPos) { mutableStateOf((compat.tcpSplitPos ?: 2).toString()) }
    var udpDecoyText by remember(compat.udpDecoyCount) { mutableStateOf(compat.udpDecoyCount.toString()) }
    var udplenText by remember(compat.udplenPadding) { mutableStateOf(compat.udplenPadding.toString()) }

    QuietSectionHeader(title = stringResource(R.string.adv_routing_mtu_title))
    QuietSwitchRow(
        title = stringResource(R.string.adv_auto_routing),
        checked = state.profile.autoRouting,
        onCheckedChange = onSetAutoRouting,
        showDivider = false,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = tunMtuText,
            onValueChange = { tunMtuText = it },
            label = { Text(stringResource(R.string.adv_tun_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedTextField(
            value = wgMtuText,
            onValueChange = { wgMtuText = it },
            label = { Text(stringResource(R.string.adv_wg_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
    }
    OutlinedButton(
        onClick = { onUpdateMtu(tunMtuText.toIntOrNull() ?: 1420, wgMtuText.toIntOrNull() ?: 1280) },
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(stringResource(R.string.action_save), color = colors.fg)
    }

    QuietSectionHeader(title = stringResource(R.string.adv_local_compat_title), showTopDivider = true)
    Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
    Column {
        QuietSwitchRow(stringResource(R.string.adv_local_compat_enable), checked = compatEnabled, onCheckedChange = { compatEnabled = it })
        QuietSwitchRow(stringResource(R.string.adv_tls_record_split), checked = tlsSplit, onCheckedChange = { tlsSplit = it })
        QuietSwitchRow(stringResource(R.string.adv_quic_upgrade), checked = quicV2, onCheckedChange = { quicV2 = it })
        QuietSwitchRow(stringResource(R.string.adv_prefer_ipv4), checked = preferIpv4, onCheckedChange = { preferIpv4 = it }, showDivider = false)
    }
    OutlinedTextField(
        value = tcpSplitText,
        onValueChange = { tcpSplitText = it },
        label = { Text(stringResource(R.string.adv_tcp_split_pos)) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = udpDecoyText,
            onValueChange = { udpDecoyText = it },
            label = { Text(stringResource(R.string.adv_udp_decoy_count)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedTextField(
            value = udplenText,
            onValueChange = { udplenText = it },
            label = { Text(stringResource(R.string.adv_udplen_pad)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
    }
    Button(
        onClick = {
            onUpdateLocalCompat(
                compatEnabled,
                tcpSplitText.toIntOrNull()?.coerceIn(1, 64),
                tlsSplit,
                quicV2,
                udpDecoyText.toIntOrNull() ?: 1,
                udplenText.toIntOrNull() ?: 0,
                preferIpv4,
            )
        },
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(stringResource(R.string.action_save))
    }
}

@Composable
private fun ProfilesSubSection(
    state: MainUiState,
    onExportProfile: () -> String,
    onPreviewImport: (String) -> Unit,
    onApplyImport: () -> Unit,
    onDismissImport: () -> Unit,
    onRollback: () -> Boolean,
    onSaveNamedProfile: (String) -> Unit,
    onSwitchNamedProfile: (String) -> Unit,
    onDeleteNamedProfile: (String) -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    val savedMsg = stringResource(R.string.feedback_saved)
    val rollbackOkMsg = stringResource(R.string.feedback_rollback_ok)
    val rollbackNoneMsg = stringResource(R.string.feedback_rollback_none)

    var newProfileName by remember { mutableStateOf("") }
    var importJsonText by remember { mutableStateOf("") }

    val exportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null) {
            val ok = runCatching {
                context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                    it.write(onExportProfile())
                }
                true
            }.getOrDefault(false)
            if (ok) onPushToast(savedMsg, null, ToastTone.OK, null, null)
        }
    }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val raw = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (!raw.isNullOrBlank()) {
                importJsonText = raw
                onPreviewImport(raw)
            }
        }
    }

    QuietSectionHeader(title = stringResource(R.string.adv_named_profiles))
    Column {
        state.savedProfiles.forEachIndexed { idx, prof ->
            val isCurrent = prof.profileId == state.profile.profileId
            QuietRow(
                title = prof.name,
                subtitle = "r${prof.revision} · ${prof.killSwitch.name} · ${prof.dns::class.simpleName ?: "DNS"}",
                monoSubtitle = true,
                showDivider = idx < state.savedProfiles.lastIndex,
                trailing = {
                    if (isCurrent) {
                        InlineStatusTag(text = stringResource(R.string.enabled), tone = SemanticTone.PROTECTED)
                    } else {
                        Row {
                            TextButton(onClick = { onSwitchNamedProfile(prof.profileId) }, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.action_apply), color = colors.accentFg)
                            }
                            TextButton(onClick = { onDeleteNamedProfile(prof.profileId) }, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.action_delete), color = colors.errFg)
                            }
                        }
                    }
                },
            )
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = newProfileName,
            onValueChange = { newProfileName = it },
            label = { Text(stringResource(R.string.adv_new_profile_hint)) },
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedButton(
            onClick = {
                if (newProfileName.isNotBlank()) {
                    onSaveNamedProfile(newProfileName)
                    newProfileName = ""
                }
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_create_profile), color = colors.fg)
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedButton(
            onClick = {
                val json = onExportProfile()
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("BootFI Profile", json))
                onPushToast(copiedMsg, null, ToastTone.OK, null, null)
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.adv_export_profile), color = colors.fg)
        }
        OutlinedButton(
            onClick = { exportFileLauncher.launch("bootfi-profile.json") },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_export_file), color = colors.fg)
        }
    }

    OutlinedButton(
        onClick = {
            val ok = onRollback()
            onPushToast(if (ok) rollbackOkMsg else rollbackNoneMsg, null, if (ok) ToastTone.OK else ToastTone.WARN, null, null)
        },
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.adv_rollback), color = colors.fg)
    }

    QuietSectionHeader(title = stringResource(R.string.adv_preview_import), showTopDivider = true)
    OutlinedTextField(
        value = importJsonText,
        onValueChange = { importJsonText = it },
        label = { Text(stringResource(R.string.adv_import_json_hint)) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        minLines = 3,
        maxLines = 6,
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = { onPreviewImport(importJsonText) },
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.adv_preview_import))
        }
        OutlinedButton(
            onClick = { importFileLauncher.launch(arrayOf("application/json", "*/*")) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_import_file), color = colors.fg)
        }
    }

    state.importPreview?.let { preview ->
        val valid = state.importPreviewValidation?.valid == true
        QuietAlertStrip(
            title = if (valid) {
                stringResource(R.string.adv_import_valid, preview.nodes.size)
            } else {
                state.importPreviewValidation?.errors?.firstOrNull()?.message
                    ?: stringResource(R.string.banner_validation_title)
            },
            body = stringResource(
                R.string.adv_import_diff,
                preview.killSwitch.name,
                preview.dns::class.simpleName ?: "DNS",
                preview.appRules.size,
            ),
            tone = if (valid) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
            actionLabel = if (valid) stringResource(R.string.action_apply) else stringResource(R.string.action_cancel),
            onAction = if (valid) onApplyImport else onDismissImport,
        )
    }
}

@Composable
private fun UpdatesSubSection(
    state: MainUiState,
    onVersionTapped: () -> Unit,
    onOpenAppearance: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadInstallUpdate: () -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current

    QuietSectionHeader(title = stringResource(R.string.adv_updates_title))
    Column {
        QuietRow(
            title = stringResource(R.string.adv_current_version, BuildConfig.VERSION_NAME, BuildConfig.GITHUB_REPO),
            subtitle = stringResource(R.string.version_tap_hint),
            onClick = onVersionTapped,
            trailing = { Text("v${BuildConfig.VERSION_NAME}", style = BootfiMonoStyle, color = colors.fgMuted) },
        )
        QuietSwitchRow(
            title = stringResource(R.string.adv_auto_check_updates),
            checked = state.autoCheckUpdates,
            onCheckedChange = onSetAutoCheckUpdates,
            showDivider = false,
        )
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = onCheckUpdates,
            enabled = !state.updateChecking && !state.updateDownloading,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (state.updateChecking) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(if (state.updateChecking) stringResource(R.string.probing) else stringResource(R.string.action_check_updates))
        }
        val releaseUrl = state.updateInfo?.htmlUrl ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases"
        OutlinedButton(
            onClick = { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(releaseUrl))) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_open_release), color = colors.fg)
        }
    }

    state.updateInfo?.let { info ->
        if (info.isUpdateAvailable) {
            val prog = state.updateProgress
            val progressText = when {
                prog == null -> info.releaseNotes.ifBlank { info.htmlUrl }
                prog.stage == "verify" -> stringResource(R.string.upd_verifying_sha)
                else -> stringResource(
                    R.string.upd_downloading_fmt,
                    formatBytesHuman(prog.downloadedBytes),
                    formatBytesHuman(prog.totalBytes),
                    (prog.fraction * 100f).toInt().coerceIn(0, 100),
                )
            }
            QuietAlertStrip(
                title = stringResource(R.string.adv_update_available, info.latestTag),
                body = progressText,
                tone = SemanticTone.PROTECTED,
                actionLabel = if (state.updateDownloading) null else stringResource(R.string.action_download_install),
                onAction = if (state.updateDownloading) null else onDownloadInstallUpdate,
                progress = prog?.fraction,
                reducedMotion = state.dev.reducedMotion,
            )
        } else {
            Text(stringResource(R.string.adv_update_latest), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
        }
    }

    state.updateStatusMessage?.let { msg ->
        val text = when (msg) {
            "UP_TO_DATE" -> stringResource(R.string.adv_update_latest)
            "INSTALL_LAUNCHED" -> stringResource(R.string.adv_update_verified)
            "INSTALL_PERM_NEEDED" -> stringResource(R.string.adv_update_perm_needed)
            else -> msg
        }
        Text(text, style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
    }

    QuietSectionHeader(title = stringResource(R.string.appearance_title), showTopDivider = true)
    QuietRow(
        title = stringResource(R.string.adv_appearance_row),
        showDivider = false,
        onClick = onOpenAppearance,
        trailing = {
            Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
        },
    )

    QuietSectionHeader(title = stringResource(R.string.adv_about_title), showTopDivider = true)
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        BootfiLogo(size = 34.dp, tint = colors.fg)
        Text(
            text = stringResource(R.string.adv_about_body),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.fgMuted,
            modifier = Modifier.weight(1f),
        )
    }
}

private fun formatEventHuman(ev: EngineEventDto): String {
    val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(ev.timestampMs))
    val details = buildList {
        ev.appId?.let { add(it) }
        ev.reason?.let { add(it) }
    }.joinToString(" · ")
    return if (details.isNotEmpty()) "$time · $details" else "$time · ${ev.eventType}"
}
