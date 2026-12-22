package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DomainDnsPolicy
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainProbeSpec
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.RoutePipelineCanvas
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ProfilesScreen(
    state: MainUiState,
    onSetRulePrecedence: (RulePrecedenceMode) -> Unit,
    onToggleProfile: (String) -> Unit,
    onMoveProfile: (String, Int) -> Unit,
    onUpsertProfile: (DomainProfileConfig) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onToggleRule: (String, String) -> Unit,
    onMoveRule: (String, String, Int) -> Unit,
    onUpsertRule: (String, DomainServiceRule) -> Unit,
    onDeleteRule: (String, String) -> Unit,
    onPreviewDomainRoute: (String) -> Unit,
    onNavigateConnections: () -> Unit,
    onOpenManualApps: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val profiles = state.profile.domainProfiles
    val hasExternalNode = state.profile.hasEnabledExternalNode()
    val scroll = rememberScrollState()

    var editingProfileId by remember { mutableStateOf<String?>(null) }
    var showCreateProfileDialog by remember { mutableStateOf(false) }
    var previewDomainInput by remember { mutableStateOf("chatgpt.com") }

    val editingProfile = editingProfileId?.let { id -> profiles.firstOrNull { it.id == id } }

    if (showCreateProfileDialog) {
        CreateDomainProfileDialog(
            onDismiss = { showCreateProfileDialog = false },
            onCreate = { name, desc, domainsCsv ->
                val cleanName = name.trim()
                if (cleanName.isNotEmpty()) {
                    val id = "custom_" + UUID.randomUUID().toString().take(8)
                    val initialDomains = domainsCsv
                        .split(',', '\n', ';', ' ')
                        .map { it.trim().lowercase() }
                        .filter { it.contains('.') }
                    val rules = if (initialDomains.isNotEmpty()) {
                        listOf(
                            DomainServiceRule(
                                id = "rule_" + UUID.randomUUID().toString().take(6),
                                label = initialDomains.first(),
                                enabled = true,
                                domains = initialDomains,
                                probes = listOf(DomainProbeSpec(host = initialDomains.first().removePrefix("*."), checkGeoBlock = true)),
                            ),
                        )
                    } else {
                        emptyList()
                    }
                    onUpsertProfile(
                        DomainProfileConfig(
                            id = id,
                            name = cleanName,
                            description = desc.trim(),
                            enabled = true,
                            builtin = false,
                            rules = rules,
                        ),
                    )
                    showCreateProfileDialog = false
                    editingProfileId = id
                }
            },
        )
    }

    if (editingProfile != null) {
        DomainProfileEditorSheet(
            profile = editingProfile,
            externalNodes = state.profile.nodes.filter { it.kind.isExternalTunnel() },
            onDismiss = { editingProfileId = null },
            onSaveProfileMeta = { newName, newDesc ->
                onUpsertProfile(editingProfile.copy(name = newName, description = newDesc))
            },
            onToggleRule = { rid -> onToggleRule(editingProfile.id, rid) },
            onMoveRule = { rid, delta -> onMoveRule(editingProfile.id, rid, delta) },
            onUpsertRule = { rule -> onUpsertRule(editingProfile.id, rule) },
            onDeleteRule = { rid -> onDeleteRule(editingProfile.id, rid) },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        QuietSectionHeader(title = stringResource(R.string.profiles_header_title))

        Text(
            text = stringResource(R.string.profiles_header_desc),
            style = MaterialTheme.typography.bodySmall,
            color = colors.fgMuted,
        )

        // Precedence toggle: default is AppRulesFirst (Manual App Rules > Domain Profiles)
        Text(
            text = stringResource(R.string.profiles_precedence_title),
            style = MaterialTheme.typography.labelMedium,
            color = colors.fgMuted,
        )
        QuietSegmentedRow(
            items = listOf(
                RulePrecedenceMode.APP_RULES_FIRST to stringResource(R.string.profiles_precedence_apps_first),
                RulePrecedenceMode.DOMAIN_PROFILES_FIRST to stringResource(R.string.profiles_precedence_domains_first),
            ),
            selected = state.profile.rulePrecedence,
            onSelect = onSetRulePrecedence,
        )

        // Action strip: New profile (+ Nodes shortcut when external node is missing)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { showCreateProfileDialog = true },
                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
            ) {
                Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.profiles_create_btn))
            }
            if (!hasExternalNode) {
                OutlinedButton(onClick = onNavigateConnections) {
                    Text(stringResource(R.string.profiles_open_nodes_action))
                }
            }
        }

        if (!hasExternalNode) {
            QuietAlertStrip(
                title = stringResource(R.string.profiles_need_external_node_title),
                body = stringResource(R.string.profiles_need_external_node_body),
                tone = SemanticTone.WARNING,
                actionLabel = stringResource(R.string.profiles_open_nodes_action),
                onAction = onNavigateConnections,
            )
        }

        // Stacked domain profile priority list (#1 highest)
        QuietSectionHeader(title = stringResource(R.string.profiles_stack_title))

        if (profiles.isEmpty()) {
            QuietAlertStrip(
                title = stringResource(R.string.profiles_empty_title),
                body = stringResource(R.string.profiles_empty_desc),
                tone = SemanticTone.WARNING,
            )
        } else {
            val liveBadges = state.service.autoTune.services
            profiles.forEachIndexed { idx, dp ->
                val enabledRules = dp.rules.count { it.enabled }
                val needsExternal = dp.id != DomainProfileDefaults.PACK_BASE_ID && !hasExternalNode
                val effectiveEnabled = dp.enabled && !needsExternal
                fun ruleTone(rule: DomainServiceRule): SemanticTone {
                    if (!effectiveEnabled || !rule.enabled) return SemanticTone.NEUTRAL
                    val badge = liveBadges.firstOrNull { b ->
                        (b.profileId == null || b.profileId == dp.id) && b.category == rule.id
                    }
                    if (badge != null) {
                        val isBlocked = badge.status.contains("block") ||
                            badge.status.startsWith("dpi_") ||
                            badge.status == "dns_poison" ||
                            badge.status == "mitm" ||
                            badge.status == "offline"
                        val isPassing = !badge.isProbing && (
                            badge.status == "ok" ||
                                badge.status == "ws" ||
                                badge.status == "proxy" ||
                                badge.status == "wss_relay" ||
                                (badge.strategy != null && !isBlocked)
                            )
                        return when {
                            badge.isProbing -> SemanticTone.DIRECT
                            badge.status == "outage" -> SemanticTone.WARNING
                            isBlocked -> SemanticTone.BLOCKED
                            isPassing -> SemanticTone.PROTECTED
                            else -> SemanticTone.NEUTRAL
                        }
                    }
                    val rb = rule.resolvedBinding ?: return SemanticTone.NEUTRAL
                    return when {
                        rb.rootCause == BlockRootCause.SERVICE_OUTAGE -> SemanticTone.WARNING
                        rb.rootCause != BlockRootCause.NONE -> SemanticTone.BLOCKED
                        rb.method == DomainStrategyMethod.USER_PROXY ||
                            rb.method == DomainStrategyMethod.WSS_RELAY -> SemanticTone.DIRECT
                        else -> SemanticTone.PROTECTED
                    }
                }
                val ruleTones = dp.rules.map { it to ruleTone(it) }
                val checkedOkCount = ruleTones.count { (r, t) ->
                    r.enabled && (t == SemanticTone.PROTECTED || t == SemanticTone.DIRECT)
                }
                val anyChecked = effectiveEnabled && ruleTones.any { (r, t) -> r.enabled && t != SemanticTone.NEUTRAL }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(
                        1.dp,
                        if (effectiveEnabled) colors.accentBorder else colors.border,
                    ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            FlowRow(
                                modifier = Modifier.weight(1f).padding(end = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "#${idx + 1}",
                                    style = BootfiMonoStyle,
                                    color = if (effectiveEnabled) colors.accentFg else colors.fgMuted,
                                )
                                Text(
                                    text = dp.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (needsExternal) colors.fgMuted else colors.fg,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (needsExternal) {
                                    InlineStatusTag(
                                        text = stringResource(R.string.profiles_locked_need_node),
                                        tone = SemanticTone.WARNING,
                                    )
                                } else if (dp.builtin) {
                                    InlineStatusTag(
                                        text = stringResource(R.string.profiles_builtin_badge),
                                        tone = SemanticTone.NEUTRAL,
                                    )
                                }
                            }
                            Switch(
                                checked = effectiveEnabled,
                                onCheckedChange = { onToggleProfile(dp.id) },
                                colors = SwitchDefaults.colors(checkedThumbColor = colors.onAccent, checkedTrackColor = colors.accentFg),
                            )
                        }

                        if (dp.description.isNotBlank()) {
                            Text(
                                text = dp.description,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }

                        // Compact rule chips reflecting real status
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            ruleTones.take(6).forEach { (rule, tone) ->
                                InlineStatusTag(text = rule.label, tone = tone)
                            }
                            if (dp.rules.size > 6) {
                                InlineStatusTag(text = "+${dp.rules.size - 6}", tone = SemanticTone.NEUTRAL)
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = if (anyChecked) {
                                    stringResource(
                                        R.string.profiles_rules_ok_fmt,
                                        enabledRules,
                                        dp.rules.size,
                                        checkedOkCount,
                                    )
                                } else {
                                    "$enabledRules/${dp.rules.size} · ${stringResource(R.string.profiles_not_checked)}"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.fgMuted,
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(
                                    onClick = { onMoveProfile(dp.id, -1) },
                                    enabled = idx > 0,
                                ) {
                                    Icon(
                                        Icons.Outlined.KeyboardArrowUp,
                                        contentDescription = stringResource(R.string.profiles_move_up),
                                        tint = if (idx > 0) colors.fg else colors.fgMuted.copy(alpha = 0.4f),
                                    )
                                }
                                IconButton(
                                    onClick = { onMoveProfile(dp.id, +1) },
                                    enabled = idx < profiles.lastIndex,
                                ) {
                                    Icon(
                                        Icons.Outlined.KeyboardArrowDown,
                                        contentDescription = stringResource(R.string.profiles_move_down),
                                        tint = if (idx < profiles.lastIndex) colors.fg else colors.fgMuted.copy(alpha = 0.4f),
                                    )
                                }
                                IconButton(onClick = { editingProfileId = dp.id }) {
                                    Icon(
                                        Icons.Outlined.Edit,
                                        contentDescription = stringResource(R.string.profiles_edit_rules),
                                        tint = colors.accentFg,
                                    )
                                }
                                if (!dp.builtin) {
                                    IconButton(onClick = { onDeleteProfile(dp.id) }) {
                                        Icon(
                                            Icons.Outlined.Delete,
                                            contentDescription = stringResource(R.string.action_delete),
                                            tint = colors.errFg,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Domain Route Preview card
        QuietSectionHeader(title = stringResource(R.string.profiles_domain_preview_title))
        val previewReady = state.domainPreviewState as? RoutePreviewState.Ready
        val dryRunStage = when {
            previewReady == null -> 2
            previewReady.response.precedenceWinner?.contains("app", ignoreCase = true) == true -> 1
            previewReady.response.matchedProfileId != null -> 2
            else -> 3
        }
        val dryRunDest = when (previewReady?.response?.policyDecision?.lowercase()) {
            "tunnel", "proxy", "node" -> "tunnel"
            "desync", "dpi_desync", "bypass" -> "bypass"
            "block", "blocked", "drop" -> "blocked"
            else -> "direct"
        }
        RoutePipelineCanvas(
            appsFirst = state.profile.rulePrecedence == RulePrecedenceMode.APP_RULES_FIRST,
            dryRunStage = dryRunStage,
            dryRunDest = dryRunDest,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(152.dp),
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("chatgpt.com", "youtube.com", "t.me", "sberbank.ru", "arpanet.1969", "0x100").forEach { d ->
                QuietChip(d, previewDomainInput.equals(d, ignoreCase = true)) {
                    previewDomainInput = d
                    onPreviewDomainRoute(d)
                }
            }
        }
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = previewDomainInput,
                        onValueChange = { previewDomainInput = it },
                        label = { Text(stringResource(R.string.profiles_domain_preview_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onPreviewDomainRoute(previewDomainInput) },
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
                    ) {
                        Text(stringResource(R.string.profiles_domain_preview_check))
                    }
                }
                when (val prev = state.domainPreviewState) {
                    is RoutePreviewState.Ready -> {
                        val r = prev.response
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                InlineStatusTag(text = r.policyDecision.uppercase(), tone = SemanticTone.DIRECT)
                                r.precedenceWinner?.let { w ->
                                    InlineStatusTag(text = w, tone = SemanticTone.PROTECTED)
                                }
                                r.matchedProfileId?.let { pid ->
                                    val rlabel = r.matchedRuleId?.let { "$pid:$it" } ?: pid
                                    InlineStatusTag(text = rlabel, tone = SemanticTone.NEUTRAL)
                                }
                            }
                            Text(
                                text = r.evidence,
                                style = BootfiMonoStyle,
                                color = colors.fgMuted,
                            )
                            r.effectiveDns?.let { edns ->
                                Text(
                                    text = "DNS: $edns",
                                    style = BootfiMonoStyle,
                                    color = colors.fg,
                                )
                            }
                        }
                    }
                    is RoutePreviewState.Unavailable -> {
                        Text(
                            text = prev.detail ?: prev.reasonCode,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.errFg,
                        )
                    }
                    RoutePreviewState.Idle -> {}
                }
            }
        }

        // Manual Per-App Rules link card (Apps are manual-only, excluded from AutoTune)
        QuietRow(
            title = stringResource(R.string.profiles_manual_apps_title),
            subtitle = stringResource(R.string.profiles_manual_apps_desc_fmt, state.profile.appRules.size),
            onClick = onOpenManualApps,
            trailing = {
                Icon(Icons.Outlined.Apps, contentDescription = null, tint = colors.accentFg)
            },
        )

        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun CreateDomainProfileDialog(
    onDismiss: () -> Unit,
    onCreate: (name: String, description: String, domainsCsv: String) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var name by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var domainsCsv by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surface,
        title = { Text(stringResource(R.string.profiles_create_dialog_title), color = colors.fg) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.profiles_name_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = description,
                    onValueChange = { description = it },
                    label = { Text(stringResource(R.string.profiles_desc_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = domainsCsv,
                    onValueChange = { domainsCsv = it },
                    label = { Text(stringResource(R.string.profiles_initial_domains_label)) },
                    placeholder = { Text("example.com, *.example.com") },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(name, description, domainsCsv) },
                enabled = name.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
            }
        },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DomainProfileEditorSheet(
    profile: DomainProfileConfig,
    externalNodes: List<org.bootfi.android.model.NodeConfig>,
    onDismiss: () -> Unit,
    onSaveProfileMeta: (name: String, description: String) -> Unit,
    onToggleRule: (String) -> Unit,
    onMoveRule: (String, Int) -> Unit,
    onUpsertRule: (DomainServiceRule) -> Unit,
    onDeleteRule: (String) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var name by remember(profile.id) { mutableStateOf(profile.name) }
    var desc by remember(profile.id) { mutableStateOf(profile.description) }
    var editingRule by remember { mutableStateOf<DomainServiceRule?>(null) }

    if (editingRule != null) {
        DomainRuleEditDialog(
            initial = editingRule!!,
            externalNodes = externalNodes,
            onDismiss = { editingRule = null },
            onSave = { updated ->
                onUpsertRule(updated)
                editingRule = null
            },
        )
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 580.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = profile.name,
                style = MaterialTheme.typography.titleLarge,
                color = colors.fg,
            )
            if (profile.description.isNotBlank()) {
                Text(
                    text = profile.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
            }
            if (!profile.builtin) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.profiles_name_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = desc,
                    onValueChange = { desc = it },
                    label = { Text(stringResource(R.string.profiles_desc_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(onClick = { onSaveProfileMeta(name.ifBlank { profile.name }, desc) }) {
                    Text(stringResource(R.string.action_save))
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.profiles_rules_section),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = {
                        editingRule = DomainServiceRule(
                            id = "rule_" + UUID.randomUUID().toString().take(6),
                            label = "",
                            enabled = true,
                        )
                    },
                ) {
                    Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.profiles_add_rule_btn))
                }
            }

            profile.rules.forEachIndexed { idx, rule ->
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.bg,
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "#${idx + 1} · ${rule.label}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                color = if (rule.enabled) colors.fg else colors.fgMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Switch(checked = rule.enabled, onCheckedChange = { onToggleRule(rule.id) })
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = rule.domains.joinToString(", "),
                                    style = BootfiMonoStyle,
                                    color = colors.fgMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                rule.resolvedBinding?.let { rb ->
                                    val detail = listOfNotNull(
                                        rb.method.name.lowercase(),
                                        rb.desyncMode?.name?.lowercase(),
                                        rb.rttMs?.let { "${it}ms" },
                                    ).joinToString(" · ")
                                    Text(
                                        text = detail,
                                        style = BootfiMonoStyle,
                                        color = colors.okFg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            IconButton(onClick = { onMoveRule(rule.id, -1) }, enabled = idx > 0) {
                                Icon(Icons.Outlined.KeyboardArrowUp, contentDescription = null, tint = if (idx > 0) colors.fg else colors.fgMuted.copy(alpha = 0.4f))
                            }
                            IconButton(onClick = { onMoveRule(rule.id, +1) }, enabled = idx < profile.rules.lastIndex) {
                                Icon(Icons.Outlined.KeyboardArrowDown, contentDescription = null, tint = if (idx < profile.rules.lastIndex) colors.fg else colors.fgMuted.copy(alpha = 0.4f))
                            }
                            IconButton(onClick = { editingRule = rule }) {
                                Icon(Icons.Outlined.Edit, contentDescription = null, tint = colors.accentFg)
                            }
                            IconButton(onClick = { onDeleteRule(rule.id) }) {
                                Icon(Icons.Outlined.Delete, contentDescription = null, tint = colors.errFg)
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

private enum class RuleActionChoice { AUTO, DIRECT, DPI_DESYNC, NODE, BLOCK }
private enum class RuleDnsChoice { AUTO, CLEAN_DOH }

@Composable
private fun DomainRuleEditDialog(
    initial: DomainServiceRule,
    externalNodes: List<org.bootfi.android.model.NodeConfig>,
    onDismiss: () -> Unit,
    onSave: (DomainServiceRule) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var label by remember { mutableStateOf(initial.label) }
    var domainsCsv by remember { mutableStateOf(initial.domains.joinToString(", ")) }
    var cidrsCsv by remember { mutableStateOf(initial.cidrs.joinToString(", ")) }
    var actionChoice by remember {
        mutableStateOf(
            when (initial.action) {
                DomainRouteAction.Auto -> RuleActionChoice.AUTO
                DomainRouteAction.Direct -> RuleActionChoice.DIRECT
                is DomainRouteAction.DpiDesync -> RuleActionChoice.DPI_DESYNC
                is DomainRouteAction.SmartDns -> RuleActionChoice.AUTO
                is DomainRouteAction.Node -> RuleActionChoice.NODE
                DomainRouteAction.Block -> RuleActionChoice.BLOCK
            },
        )
    }
    var selectedNodeId by remember {
        mutableStateOf((initial.action as? DomainRouteAction.Node)?.nodeId ?: externalNodes.firstOrNull()?.id.orEmpty())
    }
    var dnsChoice by remember {
        mutableStateOf(
            when (initial.dnsPolicy) {
                DomainDnsPolicy.CleanDoh -> RuleDnsChoice.CLEAN_DOH
                else -> RuleDnsChoice.AUTO
            },
        )
    }
    var blockQuic by remember { mutableStateOf(initial.blockQuic443) }
    var udpVoice by remember { mutableStateOf(initial.udpVoiceCompat) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surface,
        title = { Text(stringResource(R.string.profiles_edit_rule_title), color = colors.fg) },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 460.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text(stringResource(R.string.profiles_rule_name_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = domainsCsv,
                    onValueChange = { domainsCsv = it },
                    label = { Text(stringResource(R.string.profiles_rule_domains_label)) },
                    placeholder = { Text("chatgpt.com, *.openai.com") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = cidrsCsv,
                    onValueChange = { cidrsCsv = it },
                    label = { Text(stringResource(R.string.profiles_rule_cidrs_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = stringResource(R.string.profiles_rule_action_label),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                QuietSegmentedRow(
                    items = listOf(
                        RuleActionChoice.AUTO to "Auto",
                        RuleActionChoice.DPI_DESYNC to "Desync",
                        RuleActionChoice.NODE to stringResource(R.string.profiles_action_node),
                        RuleActionChoice.BLOCK to stringResource(R.string.profiles_action_block),
                    ),
                    selected = actionChoice,
                    onSelect = { actionChoice = it },
                )
                if (actionChoice == RuleActionChoice.NODE && externalNodes.isNotEmpty()) {
                    Text(
                        text = stringResource(R.string.profiles_select_node_label),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.fgMuted,
                    )
                    QuietSegmentedRow(
                        items = externalNodes.take(4).map { it.id to it.name },
                        selected = selectedNodeId,
                        onSelect = { selectedNodeId = it },
                    )
                }
                Text(
                    text = "DNS",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                QuietSegmentedRow(
                    items = listOf(
                        RuleDnsChoice.AUTO to "Auto",
                        RuleDnsChoice.CLEAN_DOH to "Clean DoH",
                    ),
                    selected = dnsChoice,
                    onSelect = { dnsChoice = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.profiles_block_quic_label),
                    checked = blockQuic,
                    onCheckedChange = { blockQuic = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.profiles_udp_compat_label),
                    checked = udpVoice,
                    onCheckedChange = { udpVoice = it },
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val domains = domainsCsv
                        .split(',', '\n', ';', ' ')
                        .map { it.trim().lowercase() }
                        .filter { it.isNotEmpty() }
                    val cidrs = cidrsCsv
                        .split(',', '\n', ';', ' ')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    val action = when (actionChoice) {
                        RuleActionChoice.AUTO -> DomainRouteAction.Auto
                        RuleActionChoice.DIRECT -> DomainRouteAction.Direct
                        RuleActionChoice.DPI_DESYNC -> DomainRouteAction.DpiDesync()
                        RuleActionChoice.NODE -> if (selectedNodeId.isNotBlank()) {
                            DomainRouteAction.Node(selectedNodeId)
                        } else {
                            DomainRouteAction.Auto
                        }
                        RuleActionChoice.BLOCK -> DomainRouteAction.Block
                    }
                    val dnsPolicy = when (dnsChoice) {
                        RuleDnsChoice.AUTO -> DomainDnsPolicy.Auto
                        RuleDnsChoice.CLEAN_DOH -> DomainDnsPolicy.CleanDoh
                    }
                    val firstHost = domains.firstOrNull()?.removePrefix("*.")?.trim()
                    val nextProbes = if (initial.probes.isNotEmpty()) {
                        initial.probes
                    } else if (!firstHost.isNullOrBlank()) {
                        listOf(DomainProbeSpec(host = firstHost, checkGeoBlock = true))
                    } else {
                        emptyList()
                    }
                    onSave(
                        initial.copy(
                            label = label.trim().ifBlank { domains.firstOrNull() ?: initial.id },
                            domains = domains,
                            cidrs = cidrs,
                            action = action,
                            dnsPolicy = dnsPolicy,
                            blockQuic443 = blockQuic,
                            udpVoiceCompat = udpVoice,
                            probes = nextProbes,
                        ),
                    )
                },
                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
            }
        },
    )
}
