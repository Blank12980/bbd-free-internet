package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import org.bootfi.android.ui.components.WarningBanner

@Composable
fun AdvancedScreen(
    state: MainUiState,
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
    onPostBanner: (String) -> Unit,
) {
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    val savedMsg = stringResource(R.string.feedback_saved)
    val rollbackOkMsg = stringResource(R.string.feedback_rollback_ok)
    val rollbackNoneMsg = stringResource(R.string.feedback_rollback_none)

    var tunMtuText by remember(state.profile.mtu.tunMtu) {
        mutableStateOf(state.profile.mtu.tunMtu.toString())
    }
    var wgMtuText by remember(state.profile.mtu.wireguardMtu) {
        mutableStateOf(state.profile.mtu.wireguardMtu.toString())
    }
    var importJsonText by remember { mutableStateOf("") }
    var newProfileName by remember { mutableStateOf("") }

    val compatNode = state.profile.nodes.firstOrNull { it.kind is NodeKind.LocalCompat }
    val compat = (compatNode?.kind as? NodeKind.LocalCompat) ?: NodeKind.LocalCompat()
    var compatEnabled by remember(compatNode?.enabled) { mutableStateOf(compatNode?.enabled ?: false) }
    var tlsSplit by remember(compat.tlsRecordSplit) { mutableStateOf(compat.tlsRecordSplit) }
    var quicV2 by remember(compat.quicUpgradeV2) { mutableStateOf(compat.quicUpgradeV2) }
    var preferIpv4 by remember(compat.preferIpv4) { mutableStateOf(compat.preferIpv4) }
    var tcpSplitText by remember(compat.tcpSplitPos) { mutableStateOf((compat.tcpSplitPos ?: 2).toString()) }
    var udpDecoyText by remember(compat.udpDecoyCount) { mutableStateOf(compat.udpDecoyCount.toString()) }
    var udplenText by remember(compat.udplenPadding) { mutableStateOf(compat.udplenPadding.toString()) }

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
            if (ok) onPostBanner(savedMsg)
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionCard(title = stringResource(R.string.adv_updates_title)) {
            Text(
                text = stringResource(
                    R.string.adv_current_version,
                    BuildConfig.VERSION_NAME,
                    BuildConfig.GITHUB_REPO,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_auto_check_updates))
                Switch(checked = state.autoCheckUpdates, onCheckedChange = onSetAutoCheckUpdates)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onCheckUpdates,
                    enabled = !state.updateChecking && !state.updateDownloading,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        if (state.updateChecking) {
                            stringResource(R.string.probing)
                        } else {
                            stringResource(R.string.action_check_updates)
                        },
                    )
                }
                val releaseUrl = state.updateInfo?.htmlUrl
                    ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases"
                OutlinedButton(
                    onClick = {
                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(releaseUrl)))
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_open_release))
                }
            }
            state.updateInfo?.let { info ->
                if (info.isUpdateAvailable) {
                    WarningBanner(
                        title = stringResource(R.string.adv_update_available, info.latestTag),
                        body = info.releaseNotes.ifBlank { info.htmlUrl },
                        tone = SemanticTone.PROTECTED,
                        actionLabel = if (state.updateDownloading) {
                            stringResource(R.string.probing)
                        } else {
                            stringResource(R.string.action_download_install)
                        },
                        onAction = if (!state.updateDownloading) onDownloadInstallUpdate else null,
                    )
                } else {
                    Text(stringResource(R.string.adv_update_latest), style = MaterialTheme.typography.labelMedium)
                }
            }
            state.updateStatusMessage?.let { msg ->
                val text = when (msg) {
                    "UP_TO_DATE" -> stringResource(R.string.adv_update_latest)
                    "INSTALL_LAUNCHED" -> stringResource(R.string.adv_update_verified)
                    "INSTALL_PERM_NEEDED" -> stringResource(R.string.adv_update_perm_needed)
                    else -> msg
                }
                Text(text, style = MaterialTheme.typography.labelMedium)
            }
        }

        SectionCard(title = stringResource(R.string.adv_routing_mtu_title)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_auto_routing))
                Switch(checked = state.profile.autoRouting, onCheckedChange = onSetAutoRouting)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = tunMtuText,
                    onValueChange = { tunMtuText = it },
                    label = { Text(stringResource(R.string.adv_tun_mtu)) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = wgMtuText,
                    onValueChange = { wgMtuText = it },
                    label = { Text(stringResource(R.string.adv_wg_mtu)) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }
            Button(onClick = {
                onUpdateMtu(
                    tunMtuText.toIntOrNull() ?: 1420,
                    wgMtuText.toIntOrNull() ?: 1280,
                )
            }) {
                Text(stringResource(R.string.action_save))
            }
        }

        SectionCard(title = stringResource(R.string.adv_local_compat_title)) {
            Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_local_compat_enable))
                Switch(checked = compatEnabled, onCheckedChange = { compatEnabled = it })
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_tls_record_split))
                Switch(checked = tlsSplit, onCheckedChange = { tlsSplit = it })
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_quic_upgrade))
                Switch(checked = quicV2, onCheckedChange = { quicV2 = it })
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.adv_prefer_ipv4))
                Switch(checked = preferIpv4, onCheckedChange = { preferIpv4 = it })
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = tcpSplitText,
                    onValueChange = { tcpSplitText = it },
                    label = { Text(stringResource(R.string.adv_tcp_split_pos)) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = udpDecoyText,
                    onValueChange = { udpDecoyText = it },
                    label = { Text(stringResource(R.string.adv_udp_decoy_count)) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = udplenText,
                    onValueChange = { udplenText = it },
                    label = { Text(stringResource(R.string.adv_udplen_pad)) },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }
            Button(onClick = {
                onUpdateLocalCompat(
                    compatEnabled,
                    tcpSplitText.toIntOrNull()?.coerceIn(1, 64),
                    tlsSplit,
                    quicV2,
                    udpDecoyText.toIntOrNull() ?: 1,
                    udplenText.toIntOrNull() ?: 0,
                    preferIpv4,
                )
            }) {
                Text(stringResource(R.string.action_save))
            }
        }

        SectionCard(title = stringResource(R.string.adv_profile_mgmt_title)) {
            Text(stringResource(R.string.adv_named_profiles), style = MaterialTheme.typography.labelMedium)
            state.savedProfiles.forEach { prof ->
                val isCurrent = prof.profileId == state.profile.profileId
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("${prof.name} (r${prof.revision})", modifier = Modifier.weight(1f))
                    if (isCurrent) {
                        StatusBadge(text = stringResource(R.string.enabled), tone = SemanticTone.PROTECTED)
                    } else {
                        Row {
                            TextButton(onClick = { onSwitchNamedProfile(prof.profileId) }) {
                                Text(stringResource(R.string.action_apply))
                            }
                            TextButton(onClick = { onDeleteNamedProfile(prof.profileId) }) {
                                Text(stringResource(R.string.action_delete))
                            }
                        }
                    }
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
                OutlinedButton(onClick = {
                    if (newProfileName.isNotBlank()) {
                        onSaveNamedProfile(newProfileName)
                        newProfileName = ""
                    }
                }) {
                    Text(stringResource(R.string.action_create_profile))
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
                        onPostBanner(copiedMsg)
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.adv_export_profile))
                }
                OutlinedButton(
                    onClick = { exportFileLauncher.launch("bootfi-profile.json") },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_export_file))
                }
            }
            OutlinedButton(
                onClick = {
                    val ok = onRollback()
                    onPostBanner(if (ok) rollbackOkMsg else rollbackNoneMsg)
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.adv_rollback))
            }
            OutlinedTextField(
                value = importJsonText,
                onValueChange = { importJsonText = it },
                label = { Text(stringResource(R.string.adv_import_json_hint)) },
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
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.adv_preview_import))
                }
                OutlinedButton(
                    onClick = { importFileLauncher.launch(arrayOf("application/json", "*/*")) },
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_import_file))
                }
            }

            state.importPreview?.let { preview ->
                val valid = state.importPreviewValidation?.valid == true
                WarningBanner(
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

        SectionCard(title = stringResource(R.string.adv_about_title)) {
            Text(stringResource(R.string.adv_about_body), style = MaterialTheme.typography.bodyMedium)
        }
    }
}
