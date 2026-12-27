package org.bootfi.android.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.model.InstalledPluginRecord
import org.bootfi.android.model.PluginAttachmentConfig
import org.bootfi.android.model.PluginFieldType
import org.bootfi.android.model.PluginHookKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiSheetHeader
import org.bootfi.android.ui.components.BootfiSoftButton
import org.bootfi.android.ui.components.BootfiTextField
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PluginsScreen(
    state: MainUiState,
    onImportPluginUri: (android.net.Uri) -> Unit,
    onSetPluginEnabled: (String, Boolean) -> Unit,
    onRemovePlugin: (String) -> Unit,
    onAddTrustedSigner: (String) -> Boolean,
    onRemoveTrustedSigner: (String) -> Unit,
    onSavePluginAttachment: (PluginAttachmentConfig, Map<String, String>, Set<String>) -> Unit,
    onCreateNodeFromPlugin: (InstalledPluginRecord) -> Unit,
    onProbePlugin: (String) -> Unit,
    onOpenPrivacyCenter: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    var showSignersSheet by remember { mutableStateOf(false) }
    var editingPlugin by remember { mutableStateOf<InstalledPluginRecord?>(null) }
    var pendingDelete by remember { mutableStateOf<InstalledPluginRecord?>(null) }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            onImportPluginUri(uri)
        }
    }

    if (!state.privacyConsents.allowRustPlugins) {
        QuietAlertStrip(
            title = stringResource(R.string.plugins_consent_off_title),
            body = stringResource(R.string.plugins_consent_off_body),
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.settings_hub_privacy_title),
            onAction = onOpenPrivacyCenter,
        )
    } else if (state.privacyConsents.allowUnsignedLocalPlugins) {
        QuietAlertStrip(
            title = stringResource(R.string.plugins_unsigned_dev_title),
            body = stringResource(R.string.plugins_unsigned_dev_body),
            tone = SemanticTone.WARNING,
        )
    }

    BootfiCard(
        kicker = "ABI v1 · wasmi",
        title = stringResource(R.string.plugins_screen_title),
        trailing = {
            InlineStatusTag(
                text = "${state.installedPlugins.count { it.enabled }}/${state.installedPlugins.size}",
                tone = if (state.privacyConsents.allowRustPlugins) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                mono = true,
            )
        },
    ) {
        Text(
            text = stringResource(R.string.plugins_screen_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.fgMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            BootfiTonalButton(
                text = stringResource(R.string.plugins_import_btn),
                icon = Icons.Outlined.Add,
                onClick = { importLauncher.launch(arrayOf("application/json", "application/octet-stream", "*/*")) },
                modifier = Modifier.weight(1f),
            )
            BootfiSoftButton(
                text = stringResource(R.string.plugins_signers_btn, state.trustedPluginSigners.size),
                icon = Icons.Outlined.Key,
                onClick = { showSignersSheet = true },
                modifier = Modifier.weight(1f),
            )
        }
    }

    if (state.installedPlugins.isEmpty()) {
        QuietEmptyState(
            icon = Icons.Outlined.Extension,
            title = stringResource(R.string.plugins_empty_title),
            body = stringResource(R.string.plugins_empty_body),
        )
    } else {
        state.installedPlugins.forEach { rec ->
            val probe = state.pluginProbeResults[rec.id]
            val trustTone = when {
                rec.isSigned -> SemanticTone.PROTECTED
                state.privacyConsents.allowUnsignedLocalPlugins -> SemanticTone.WARNING
                else -> SemanticTone.BLOCKED
            }
            val trustLabel = when {
                rec.isSigned -> stringResource(R.string.plugins_trust_signed)
                state.privacyConsents.allowUnsignedLocalPlugins -> stringResource(R.string.plugins_trust_dev_pinned)
                else -> stringResource(R.string.plugins_trust_untrusted)
            }
            val canAddAsNode = PluginHookKind.TRANSPORT_TCP in rec.manifest.hooks ||
                PluginHookKind.TRANSPORT_UDP in rec.manifest.hooks

            BootfiCard(
                kicker = "${rec.manifest.id} · v${rec.manifest.version}",
                title = rec.manifest.name,
                trailing = {
                    InlineStatusTag(text = trustLabel, tone = trustTone)
                },
            ) {
                if (rec.manifest.description.isNotBlank()) {
                    Text(
                        text = rec.manifest.description,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                    )
                }
                if (rec.manifest.author.isNotBlank() || rec.manifest.license.isNotBlank()) {
                    Text(
                        text = listOf(rec.manifest.author, rec.manifest.license)
                            .filter { it.isNotBlank() }
                            .joinToString(" · "),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
                if (rec.manifest.hooks.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        rec.manifest.hooks.forEach { hook ->
                            QuietChip(
                                label = hook.name.lowercase().replace('_', ' '),
                                selected = true,
                                onClick = {},
                            )
                        }
                    }
                }
                QuietSwitchRow(
                    title = stringResource(R.string.enabled),
                    subtitle = if (probe != null) {
                        if (probe.ok) probe.detail ?: "OK" else probe.error ?: stringResource(R.string.probe_failed)
                    } else {
                        stringResource(R.string.plugins_caps_count_fmt, rec.manifest.capabilities.size)
                    },
                    checked = rec.enabled,
                    onCheckedChange = { onSetPluginEnabled(rec.id, it) },
                    showDivider = false,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BootfiSoftButton(
                        text = stringResource(R.string.plugins_configure_btn),
                        icon = Icons.Outlined.Settings,
                        onClick = { editingPlugin = rec },
                        compact = true,
                    )
                    BootfiSoftButton(
                        text = stringResource(R.string.plugins_probe_btn),
                        icon = Icons.Outlined.PlayArrow,
                        onClick = { onProbePlugin(rec.id) },
                        compact = true,
                    )
                    if (canAddAsNode) {
                        BootfiTonalButton(
                            text = stringResource(R.string.plugins_add_node_btn),
                            icon = Icons.Outlined.Add,
                            onClick = { onCreateNodeFromPlugin(rec) },
                            compact = true,
                        )
                    }
                    BootfiDangerOutlineButton(
                        text = stringResource(R.string.action_delete),
                        icon = Icons.Outlined.Delete,
                        onClick = { pendingDelete = rec },
                        compact = true,
                    )
                }
            }
        }
    }

    pendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            containerColor = colors.surfaceHigh,
            title = { Text(stringResource(R.string.action_delete), color = colors.fg) },
            text = { Text(target.manifest.name, color = colors.fgMuted) },
            confirmButton = {
                TextButton(
                    onClick = {
                        onRemovePlugin(target.id)
                        pendingDelete = null
                    },
                ) { Text(stringResource(R.string.action_delete), color = colors.errFg) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    if (showSignersSheet) {
        var newKeyHex by remember { mutableStateOf("") }
        var keyError by remember { mutableStateOf<String?>(null) }
        ModalBottomSheet(
            onDismissRequest = { showSignersSheet = false },
            containerColor = colors.surfaceHigh,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BootfiSheetHeader(
                    title = stringResource(R.string.plugins_signers_title),
                    onDismiss = { showSignersSheet = false },
                )
                Text(
                    text = stringResource(R.string.plugins_signers_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                BootfiTextField(
                    value = newKeyHex,
                    onValueChange = {
                        newKeyHex = it
                        keyError = null
                    },
                    label = stringResource(R.string.plugins_signer_key_label),
                    placeholder = stringResource(R.string.plugins_signer_key_placeholder),
                    isError = keyError != null,
                    supportingText = keyError?.let { msg -> { Text(msg, color = colors.errFg) } },
                )
                val signerKeyErrorMsg = stringResource(R.string.plugins_signer_key_error)
                BootfiTonalButton(
                    text = stringResource(R.string.plugins_signer_add_btn),
                    icon = Icons.Outlined.Add,
                    onClick = {
                        if (onAddTrustedSigner(newKeyHex)) {
                            newKeyHex = ""
                            keyError = null
                        } else {
                            keyError = signerKeyErrorMsg
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                HorizontalDivider(color = colors.border)
                state.trustedPluginSigners.forEach { pk ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "${pk.take(16)}…${pk.takeLast(8)}",
                            style = BootfiMonoStyle,
                            color = colors.fg,
                        )
                        TextButton(onClick = { onRemoveTrustedSigner(pk) }) {
                            Text(stringResource(R.string.action_delete), color = colors.errFg)
                        }
                    }
                }
                Spacer(modifier = Modifier.height(20.dp))
            }
        }
    }

    editingPlugin?.let { rec ->
        val existing = state.profile.plugins.find { it.pluginId == rec.id }
        val savedConfigJson = existing?.configJson
        val existingObj = remember(savedConfigJson) {
            runCatching {
                if (savedConfigJson.isNullOrBlank()) null
                else BootfiJson.parseToJsonElement(savedConfigJson).jsonObject
            }.getOrNull()
        }
        val fieldValues = remember(rec.id) {
            mutableStateMapOf<String, String>().apply {
                rec.manifest.configSchema.forEach { field ->
                    if (field.fieldType != PluginFieldType.SECRET_REF) {
                        val saved = runCatching { existingObj?.get(field.key)?.jsonPrimitive?.content }.getOrNull()
                        put(field.key, saved ?: field.defaultValue.orEmpty())
                    }
                }
            }
        }
        val secretInputs = remember(rec.id) { mutableStateMapOf<String, String>() }
        var clearSecretSlots by remember(rec.id) { mutableStateOf<Set<String>>(emptySet()) }
        var selectedHooks by remember(rec.id) {
            mutableStateOf(
                existing?.enabledHooks?.takeIf { it.isNotEmpty() }?.toSet()
                    ?: rec.manifest.hooks.toSet(),
            )
        }
        var targetDomains by remember(rec.id) {
            mutableStateOf(existing?.targetDomains?.joinToString(", ").orEmpty())
        }
        var targetNodes by remember(rec.id) {
            mutableStateOf(existing?.targetNodeIds?.joinToString(", ").orEmpty())
        }
        var priorityStr by remember(rec.id) {
            mutableStateOf((existing?.priority ?: 100).toString())
        }
        var rawJsonOverride by remember(rec.id) {
            mutableStateOf(savedConfigJson.orEmpty())
        }
        var useRawJson by remember(rec.id) { mutableStateOf(false) }
        var hooksError by remember(rec.id) { mutableStateOf(false) }
        var rawJsonError by remember(rec.id) { mutableStateOf(false) }

        fun buildMergedFormJson(baseObj: JsonObject?): JsonObject = buildJsonObject {
            baseObj?.forEach { (k, v) -> put(k, v) }
            rec.manifest.configSchema.forEach { field ->
                if (field.fieldType == PluginFieldType.SECRET_REF) return@forEach
                val raw = fieldValues[field.key]?.trim().orEmpty()
                if (raw.isEmpty()) return@forEach
                when (field.fieldType) {
                    PluginFieldType.INTEGER -> raw.toLongOrNull()?.let { put(field.key, it) }
                    PluginFieldType.BOOLEAN -> put(field.key, raw.equals("true", ignoreCase = true))
                    else -> put(field.key, JsonPrimitive(raw))
                }
            }
        }

        ModalBottomSheet(
            onDismissRequest = { editingPlugin = null },
            containerColor = colors.surfaceHigh,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BootfiSheetHeader(
                    title = rec.manifest.name,
                    onDismiss = { editingPlugin = null },
                )
                Text(
                    text = rec.id,
                    style = BootfiMonoStyle,
                    color = colors.fgMuted,
                )
                Text(
                    text = stringResource(R.string.plugins_hooks_label),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    rec.manifest.hooks.forEach { hook ->
                        val active = hook in selectedHooks
                        QuietChip(
                            label = hook.name.lowercase().replace('_', ' '),
                            selected = active,
                            onClick = {
                                selectedHooks = if (active) selectedHooks - hook else selectedHooks + hook
                                hooksError = false
                            },
                        )
                    }
                }
                if (hooksError) {
                    Text(
                        text = stringResource(R.string.plugins_hooks_min_one),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.errFg,
                    )
                }
                BootfiTextField(
                    value = priorityStr,
                    onValueChange = { priorityStr = it.filter(Char::isDigit) },
                    label = stringResource(R.string.plugins_priority_label),
                )
                BootfiTextField(
                    value = targetDomains,
                    onValueChange = { targetDomains = it },
                    label = stringResource(R.string.plugins_domains_label),
                    placeholder = "*.example.com, api.example.org",
                )
                BootfiTextField(
                    value = targetNodes,
                    onValueChange = { targetNodes = it },
                    label = stringResource(R.string.plugins_nodes_label),
                    placeholder = "wg1, proxy1",
                )
                QuietSwitchRow(
                    title = stringResource(R.string.plugins_raw_json_toggle),
                    checked = useRawJson,
                    onCheckedChange = { enableRaw ->
                        rawJsonError = false
                        if (enableRaw) {
                            rawJsonOverride = buildMergedFormJson(existingObj).toString()
                        } else {
                            val parsed = runCatching {
                                if (rawJsonOverride.isBlank()) null
                                else BootfiJson.parseToJsonElement(rawJsonOverride.trim()).jsonObject
                            }.getOrNull()
                            if (parsed != null) {
                                rec.manifest.configSchema.forEach { field ->
                                    if (field.fieldType != PluginFieldType.SECRET_REF) {
                                        val saved = runCatching { parsed[field.key]?.jsonPrimitive?.content }.getOrNull()
                                        if (saved != null) fieldValues[field.key] = saved
                                    }
                                }
                            }
                        }
                        useRawJson = enableRaw
                    },
                    showDivider = false,
                )
                if (useRawJson) {
                    BootfiTextField(
                        value = rawJsonOverride,
                        onValueChange = {
                            rawJsonOverride = it
                            rawJsonError = false
                        },
                        label = "config_json",
                        singleLine = false,
                        isError = rawJsonError,
                        supportingText = if (rawJsonError) {
                            { Text(stringResource(R.string.plugins_raw_json_invalid), color = colors.errFg) }
                        } else null,
                    )
                } else {
                    rec.manifest.configSchema.forEach { field ->
                        when (field.fieldType) {
                            PluginFieldType.SECRET_REF -> {
                                val hasSaved = existing?.secretRefs?.containsKey(field.key) == true
                                val willClear = field.key in clearSecretSlots
                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    BootfiTextField(
                                        value = secretInputs[field.key].orEmpty(),
                                        onValueChange = {
                                            secretInputs[field.key] = it
                                            if (it.isNotEmpty()) clearSecretSlots = clearSecretSlots - field.key
                                        },
                                        label = field.label,
                                        placeholder = when {
                                            willClear -> stringResource(R.string.plugins_secret_will_clear)
                                            hasSaved -> stringResource(R.string.plugins_secret_saved_hint)
                                            field.description.isNotBlank() -> field.description
                                            else -> stringResource(R.string.plugins_secret_placeholder)
                                        },
                                        visualTransformation = PasswordVisualTransformation(),
                                    )
                                    if (hasSaved && !willClear) {
                                        TextButton(
                                            onClick = {
                                                secretInputs.remove(field.key)
                                                clearSecretSlots = clearSecretSlots + field.key
                                            },
                                        ) {
                                            Text(stringResource(R.string.plugins_secret_clear_btn), color = colors.errFg)
                                        }
                                    } else if (willClear) {
                                        Text(
                                            text = stringResource(R.string.plugins_secret_will_clear),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = colors.warnFg,
                                        )
                                    }
                                }
                            }
                            PluginFieldType.BOOLEAN -> {
                                val cur = fieldValues[field.key].equals("true", ignoreCase = true)
                                QuietSwitchRow(
                                    title = field.label,
                                    subtitle = field.description.ifBlank { null },
                                    checked = cur,
                                    onCheckedChange = { fieldValues[field.key] = it.toString() },
                                    showDivider = false,
                                )
                            }
                            PluginFieldType.ENUM -> {
                                Text(
                                    text = field.label,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.fgMuted,
                                )
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    field.enumOptions.forEach { opt ->
                                        QuietChip(
                                            label = opt,
                                            selected = fieldValues[field.key] == opt,
                                            onClick = { fieldValues[field.key] = opt },
                                        )
                                    }
                                }
                            }
                            else -> {
                                BootfiTextField(
                                    value = fieldValues[field.key].orEmpty(),
                                    onValueChange = { fieldValues[field.key] = it },
                                    label = field.label,
                                    placeholder = field.description.ifBlank { field.defaultValue.orEmpty() },
                                )
                            }
                        }
                    }
                }
                BootfiTonalButton(
                    text = stringResource(R.string.action_save),
                    onClick = {
                        if (rec.manifest.hooks.isNotEmpty() && selectedHooks.isEmpty()) {
                            hooksError = true
                            return@BootfiTonalButton
                        }
                        val finalJson = if (useRawJson) {
                            val trimmed = rawJsonOverride.trim()
                            if (trimmed.isEmpty()) {
                                ""
                            } else {
                                val parsed = runCatching { BootfiJson.parseToJsonElement(trimmed).jsonObject }.getOrNull()
                                if (parsed == null) {
                                    rawJsonError = true
                                    return@BootfiTonalButton
                                }
                                parsed.toString()
                            }
                        } else {
                            buildMergedFormJson(existingObj).toString()
                        }
                        val att = PluginAttachmentConfig(
                            pluginId = rec.id,
                            enabled = existing?.enabled ?: true,
                            priority = priorityStr.toIntOrNull()?.coerceIn(1, 999) ?: 100,
                            enabledHooks = selectedHooks.toList(),
                            configJson = finalJson,
                            secretRefs = existing?.secretRefs.orEmpty(),
                            targetDomains = targetDomains.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                            targetNodeIds = targetNodes.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                        )
                        onSavePluginAttachment(att, secretInputs.toMap(), clearSecretSlots)
                        editingPlugin = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(20.dp))
            }
        }
    }
}
