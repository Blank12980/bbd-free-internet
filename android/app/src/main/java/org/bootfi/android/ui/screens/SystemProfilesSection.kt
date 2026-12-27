package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.RollbackAttemptResult
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
internal fun ProfilesSubSection(
    state: MainUiState,
    onExportProfile: () -> String,
    onExportProfileToUri: (Uri) -> Unit,
    onPreviewImport: (String) -> Unit,
    onPreviewImportFromUri: (Uri, (String) -> Unit) -> Unit,
    onCancelImport: () -> Unit,
    onApplyImport: (ImportApplyMode) -> Unit,
    onDismissImport: () -> Unit,
    onAcceptPresetUpgrade: () -> Unit,
    onKeepMinePreset: () -> Unit,
    onRollback: () -> RollbackAttemptResult,
    onConfirmRollback: () -> Boolean,
    onDismissRollback: () -> Unit,
    onSaveNamedProfile: (String) -> Unit,
    onSwitchNamedProfile: (String) -> Unit,
    onDeleteNamedProfile: (String) -> Unit,
    onApplyBuiltinPreset: (String) -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)
    val rollbackOkMsg = stringResource(R.string.feedback_rollback_ok)
    val rollbackNoneMsg = stringResource(R.string.feedback_rollback_none)

    var newProfileName by remember { mutableStateOf("") }
    var importJsonText by remember { mutableStateOf("") }

    val exportFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null) {
            onExportProfileToUri(uri)
        }
    }

    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            onPreviewImportFromUri(uri) { loadedText ->
                importJsonText = loadedText
            }
        }
    }

    state.presetUpgradeProposal?.let { proposal ->
        val privacyDiffs = proposal.differences.count { it.affectsPrivacy }
        QuietAlertStrip(
            title = stringResource(R.string.preset_diff_title),
            body = "${proposal.differences.size} changes ($privacyDiffs privacy)",
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.preset_diff_accept),
            onAction = onAcceptPresetUpgrade,
        )
        TextButton(
            onClick = onKeepMinePreset,
            modifier = Modifier.heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.preset_diff_keep_mine), color = colors.fgMuted)
        }
    }

    val isRussian = isRussianLocale()
    QuietSectionHeader(title = stringResource(R.string.presets_builtin_title))
    Text(
        text = stringResource(R.string.presets_builtin_note),
        style = MaterialTheme.typography.bodyMedium,
        color = colors.fgMuted,
    )
    val builtinPresets = remember { BootfiDefaultPresets.allPresets() }
    Column {
        builtinPresets.forEachIndexed { idx, preset ->
            val isActivePreset = state.profile.profileId == preset.id
            QuietRow(
                title = if (isRussian) preset.titleRu else preset.titleEn,
                subtitle = if (isRussian) preset.summaryRu else preset.summaryEn,
                showDivider = idx < builtinPresets.lastIndex,
                trailing = {
                    if (isActivePreset) {
                        InlineStatusTag(text = stringResource(R.string.enabled), tone = SemanticTone.PROTECTED)
                    } else {
                        TextButton(
                            onClick = { onApplyBuiltinPreset(preset.id) },
                            modifier = Modifier.heightIn(min = 44.dp),
                        ) {
                            Text(stringResource(R.string.action_apply), color = colors.accentFg)
                        }
                    }
                },
            )
        }
    }

    QuietSectionHeader(title = stringResource(R.string.adv_named_profiles), showTopDivider = true)
    Column {
        state.savedProfiles.forEachIndexed { idx, prof ->
            val isSelected = prof.profileId == state.profile.profileId
            val isApplied = state.service.applyStatus.appliedProfileId == prof.profileId &&
                state.service.applyStatus.appliedRevision == prof.revision
            val badgeText = when {
                isApplied -> stringResource(R.string.profile_badge_applied)
                isSelected && state.service.sessionId != null -> stringResource(R.string.profile_badge_pending)
                isSelected -> stringResource(R.string.profile_badge_selected)
                else -> null
            }
            val profDnsLabel = when (prof.dns) {
                DnsConfig.SystemTunnel -> "SystemTunnel"
                is DnsConfig.DoH -> "DoH"
                is DnsConfig.DoT -> "DoT"
                is DnsConfig.PlainUdp -> "PlainUdp"
            }
            QuietRow(
                title = prof.name,
                subtitle = "r${prof.revision} · ${prof.killSwitch.name} · $profDnsLabel",
                monoSubtitle = true,
                showDivider = idx < state.savedProfiles.lastIndex,
                trailing = {
                    if (isSelected) {
                        InlineStatusTag(
                            text = badgeText ?: stringResource(R.string.profile_badge_selected),
                            tone = if (isApplied) SemanticTone.PROTECTED else SemanticTone.DIRECT,
                        )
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

    state.pendingRollback?.let { pending ->
        AlertDialog(
            onDismissRequest = onDismissRollback,
            containerColor = colors.surfaceElev,
            title = {
                Text(stringResource(R.string.rollback_relax_title), color = colors.fg)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(
                            R.string.rollback_relax_body_fmt,
                            pending.confirmedRevision,
                            pending.relaxations.size,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                    )
                    pending.relaxations.forEach { diff ->
                        Text(
                            text = "${diff.fieldKey}: ${diff.currentValue} -> ${diff.candidateValue}",
                            style = BootfiMonoStyle,
                            color = colors.warnFg,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val applied = onConfirmRollback()
                        onPushToast(
                            if (applied) rollbackOkMsg else rollbackNoneMsg,
                            null,
                            if (applied) ToastTone.OK else ToastTone.WARN,
                            null,
                            null,
                        )
                    },
                ) {
                    Text(stringResource(R.string.rollback_relax_confirm), color = colors.errFg)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissRollback) {
                    Text(stringResource(R.string.action_cancel), color = colors.fg)
                }
            },
        )
    }

    OutlinedButton(
        onClick = {
            when (onRollback()) {
                RollbackAttemptResult.APPLIED ->
                    onPushToast(rollbackOkMsg, null, ToastTone.OK, null, null)
                RollbackAttemptResult.UNAVAILABLE ->
                    onPushToast(rollbackNoneMsg, null, ToastTone.WARN, null, null)
                RollbackAttemptResult.NEEDS_CONFIRMATION -> Unit
            }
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

    if (state.importBusy) {
        OutlinedButton(
            onClick = onCancelImport,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.action_cancel), color = colors.errFg)
        }
    }

    state.importPreview?.let { preview ->
        val valid = state.importPreviewValidation?.valid == true
        val firstErr = state.importPreviewValidation?.errors?.firstOrNull()
        val translatedPreviewErr = firstErr?.let {
            BootfiErrorTranslator.translateValidation(it.code, it.message, isRussian)
        }
        QuietAlertStrip(
            title = if (valid) {
                stringResource(R.string.adv_import_valid, preview.nodes.size)
            } else {
                translatedPreviewErr ?: stringResource(R.string.banner_validation_title)
            },
            body = stringResource(
                R.string.adv_import_diff,
                preview.killSwitch.name,
                when (preview.dns) {
                    DnsConfig.SystemTunnel -> "SystemTunnel"
                    is DnsConfig.DoH -> "DoH"
                    is DnsConfig.DoT -> "DoT"
                    is DnsConfig.PlainUdp -> "PlainUdp"
                },
                preview.appRules.size,
            ),
            tone = if (valid) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
            actionLabel = stringResource(R.string.action_cancel),
            onAction = onDismissImport,
        )
        if (valid) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = { onApplyImport(ImportApplyMode.CREATE_NEW) },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.import_conflict_new))
                }
                OutlinedButton(
                    onClick = { onApplyImport(ImportApplyMode.REPLACE_SELECTED) },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.import_conflict_replace), color = colors.fg)
                }
            }
        }
    }
}
