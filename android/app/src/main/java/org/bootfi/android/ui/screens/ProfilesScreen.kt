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
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.Speed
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
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DomainDnsPolicy
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainProbeSpec
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.SmartDnsProtocol
import org.bootfi.android.model.SmartDnsProvider
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PhysicalNetworkKind
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date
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
    onToggleSmartDns: (String) -> Unit,
    onAddCustomSmartDns: (SmartDnsProvider) -> Unit,
    onDeleteCustomSmartDns: (String) -> Unit,
    onRunCalibration: (AvailabilityDiagMode) -> Unit,
    onPreviewDomainRoute: (String) -> Unit,
    onOpenManualApps: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val profiles = state.profile.domainProfiles
    val scroll = rememberScrollState()

    var editingProfileId by remember { mutableStateOf<String?>(null) }
    var showCreateProfileDialog by remember { mutableStateOf(false) }
    var showSmartDnsSheet by remember { mutableStateOf(false) }
    var showCalibrationSheet by remember { mutableStateOf(false) }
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
            smartDnsCatalog = state.profile.smartDnsCatalog,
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

    if (showSmartDnsSheet) {
        SmartDnsCatalogSheet(
            providers = state.profile.smartDnsCatalog,
            workingHosts = state.service.autoTune.workingSmartDns,
            onDismiss = { showSmartDnsSheet = false },
            onToggle = onToggleSmartDns,
            onAddCustom = onAddCustomSmartDns,
            onDeleteCustom = onDeleteCustomSmartDns,
        )
    }

    if (showCalibrationSheet) {
        CalibrationSheet(
            state = state,
            onDismiss = { showCalibrationSheet = false },
            onRunCalibration = onRunCalibration,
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

        // Action strip: Calibration + Smart DNS (18) + Create + Manual Apps
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(onClick = { showCalibrationSheet = true }) {
                Icon(Icons.Outlined.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.profiles_calibrate_btn))
            }
            OutlinedButton(onClick = { showSmartDnsSheet = true }) {
                Icon(Icons.Outlined.Dns, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    stringResource(
                        R.string.profiles_smart_dns_btn_fmt,
                        state.profile.smartDnsCatalog.count { it.enabled },
                        state.profile.smartDnsCatalog.size,
                    ),
                )
            }
            Button(
                onClick = { showCreateProfileDialog = true },
                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
            ) {
                Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.profiles_create_btn))
            }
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
            profiles.forEachIndexed { idx, dp ->
                val enabledRules = dp.rules.count { it.enabled }
                val calibratedOk = dp.rules.count { it.resolvedBinding != null }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(
                        1.dp,
                        if (dp.enabled) colors.accentBorder else colors.border,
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
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "#${idx + 1}",
                                    style = BootfiMonoStyle,
                                    color = if (dp.enabled) colors.accentFg else colors.fgMuted,
                                )
                                Text(
                                    text = dp.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = colors.fg,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (dp.builtin) {
                                    InlineStatusTag(
                                        text = stringResource(R.string.profiles_builtin_badge),
                                        tone = SemanticTone.NEUTRAL,
                                    )
                                }
                            }
                            Switch(
                                checked = dp.enabled,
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

                        // Compact rule chips showing winning methods
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            dp.rules.take(6).forEach { rule ->
                                val tone = when {
                                    !rule.enabled -> SemanticTone.NEUTRAL
                                    rule.resolvedBinding?.method == DomainStrategyMethod.SMART_DNS ||
                                        rule.resolvedBinding?.method == DomainStrategyMethod.SMART_DNS_WITH_DESYNC -> SemanticTone.PROTECTED
                                    rule.resolvedBinding?.method == DomainStrategyMethod.USER_PROXY ||
                                        rule.resolvedBinding?.method == DomainStrategyMethod.WSS_RELAY -> SemanticTone.DIRECT
                                    rule.resolvedBinding?.rootCause == BlockRootCause.SERVICE_GEO_BLOCKED ||
                                        rule.resolvedBinding?.rootCause == BlockRootCause.BOTH_PATH_AND_SERVICE -> SemanticTone.WARNING
                                    else -> SemanticTone.PROTECTED
                                }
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
                                text = stringResource(
                                    R.string.profiles_rule_summary_fmt,
                                    enabledRules,
                                    dp.rules.size,
                                    calibratedOk,
                                ),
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
    smartDnsCatalog: List<SmartDnsProvider>,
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
            smartDnsCatalog = smartDnsCatalog,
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
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                QuietSectionHeader(title = stringResource(R.string.profiles_rules_section))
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
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "#${idx + 1} · ${rule.label}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                color = colors.fg,
                            )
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
                                    rb.smartDnsId,
                                    rb.rttMs?.let { "${it}ms" },
                                ).joinToString(" · ")
                                Text(
                                    text = detail,
                                    style = BootfiMonoStyle,
                                    color = colors.okFg,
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
                        Switch(checked = rule.enabled, onCheckedChange = { onToggleRule(rule.id) })
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

private enum class RuleActionChoice { AUTO, DIRECT, DPI_DESYNC, SMART_DNS, NODE, BLOCK }
private enum class RuleDnsChoice { AUTO, CLEAN_DOH, SMART_DNS }

@Composable
private fun DomainRuleEditDialog(
    initial: DomainServiceRule,
    externalNodes: List<org.bootfi.android.model.NodeConfig>,
    smartDnsCatalog: List<SmartDnsProvider>,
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
                is DomainRouteAction.SmartDns -> RuleActionChoice.SMART_DNS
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
                is DomainDnsPolicy.SmartDns -> RuleDnsChoice.SMART_DNS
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
                        RuleActionChoice.SMART_DNS to "Smart DNS",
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
                        RuleDnsChoice.SMART_DNS to "Smart DNS",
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
                        RuleActionChoice.SMART_DNS -> DomainRouteAction.SmartDns(
                            providerId = smartDnsCatalog.firstOrNull { it.enabled }?.id,
                        )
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
                        RuleDnsChoice.SMART_DNS -> DomainDnsPolicy.SmartDns()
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SmartDnsCatalogSheet(
    providers: List<SmartDnsProvider>,
    workingHosts: List<String>,
    onDismiss: () -> Unit,
    onToggle: (String) -> Unit,
    onAddCustom: (SmartDnsProvider) -> Unit,
    onDeleteCustom: (String) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var newHost by remember { mutableStateOf("") }
    var newProtocol by remember { mutableStateOf(SmartDnsProtocol.DOH) }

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
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.profiles_smart_dns_sheet_title),
                style = MaterialTheme.typography.titleLarge,
                color = colors.fg,
            )
            Text(
                text = stringResource(R.string.profiles_smart_dns_sheet_desc),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )

            // Add custom Smart DNS form
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = newHost,
                    onValueChange = { newHost = it },
                    label = { Text(stringResource(R.string.profiles_add_smart_dns_hint)) },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = {
                        newProtocol = if (newProtocol == SmartDnsProtocol.DOH) SmartDnsProtocol.DOT else SmartDnsProtocol.DOH
                    },
                ) {
                    Text(if (newProtocol == SmartDnsProtocol.DOH) "DoH" else "DoT")
                }
                Button(
                    onClick = {
                        val h = newHost.trim()
                            .removePrefix("https://")
                            .removePrefix("http://")
                            .substringBefore('/')
                        if (h.contains('.')) {
                            onAddCustom(
                                SmartDnsProvider(
                                    id = "custom_sdns_" + UUID.randomUUID().toString().take(6),
                                    label = h,
                                    host = h,
                                    port = if (newProtocol == SmartDnsProtocol.DOT) 853 else 443,
                                    path = if (newProtocol == SmartDnsProtocol.DOT) "" else "/dns-query",
                                    protocol = newProtocol,
                                    enabled = true,
                                    isCustom = true,
                                ),
                            )
                            newHost = ""
                        }
                    },
                    enabled = newHost.contains('.'),
                ) {
                    Text("+")
                }
            }

            HorizontalDivider(color = colors.border)

            providers.forEach { p ->
                val isWorking = workingHosts.any { it.contains(p.host, ignoreCase = true) || it == p.id }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(text = p.label, style = BootfiMonoStyle, color = colors.fg)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            InlineStatusTag(
                                text = if (p.protocol == SmartDnsProtocol.DOT) "DoT:${p.port}" else "DoH",
                                tone = SemanticTone.NEUTRAL,
                            )
                            if (isWorking) {
                                InlineStatusTag(text = "OK", tone = SemanticTone.PROTECTED)
                            }
                        }
                    }
                    if (p.isCustom) {
                        IconButton(onClick = { onDeleteCustom(p.id) }) {
                            Icon(Icons.Outlined.Delete, contentDescription = null, tint = colors.errFg)
                        }
                    }
                    Switch(checked = p.enabled, onCheckedChange = { onToggle(p.id) })
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CalibrationSheet(
    state: MainUiState,
    onDismiss: () -> Unit,
    onRunCalibration: (AvailabilityDiagMode) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val cal = state.calibration
    val phys = state.livePhysicalNetwork
    val timeFmt = remember { DateFormat.getTimeInstance(DateFormat.SHORT) }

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
                text = stringResource(R.string.calibration_sheet_title),
                style = MaterialTheme.typography.titleLarge,
                color = colors.fg,
            )
            Text(
                text = stringResource(R.string.calibration_sheet_desc),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val netTone = when (phys.kind) {
                    PhysicalNetworkKind.WIFI, PhysicalNetworkKind.CELLULAR -> SemanticTone.PROTECTED
                    PhysicalNetworkKind.OTHER -> SemanticTone.DIRECT
                    PhysicalNetworkKind.NONE -> SemanticTone.BLOCKED
                }
                InlineStatusTag(
                    text = when (phys.kind) {
                        PhysicalNetworkKind.WIFI -> stringResource(R.string.calibration_net_wifi)
                        PhysicalNetworkKind.CELLULAR -> stringResource(R.string.calibration_net_cellular)
                        PhysicalNetworkKind.OTHER -> stringResource(R.string.calibration_net_other)
                        PhysicalNetworkKind.NONE -> stringResource(R.string.calibration_net_none)
                    },
                    tone = netTone,
                )
                cal.calibratedWifiAtMs?.let { ts ->
                    InlineStatusTag(text = "Wi-Fi: ${timeFmt.format(Date(ts))}", tone = SemanticTone.PROTECTED)
                }
                cal.calibratedCellularAtMs?.let { ts ->
                    InlineStatusTag(text = "4G/5G: ${timeFmt.format(Date(ts))}", tone = SemanticTone.PROTECTED)
                }
            }

            if (cal.inProgress) {
                QuietProgressBar(progress = cal.progressPct / 100f, tone = SemanticTone.DIRECT)
                Text(
                    text = "${cal.progressPct}% · ${cal.stage}",
                    style = BootfiMonoStyle,
                    color = colors.accentFg,
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onRunCalibration(AvailabilityDiagMode.FULL) },
                    enabled = !cal.inProgress && phys.kind != PhysicalNetworkKind.NONE,
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
                ) {
                    Text(stringResource(R.string.calibration_run_now))
                }
            }

            cal.lastReport?.targets?.filter { it.category != "reference" }?.forEach { t ->
                val isOk = t.status.name.startsWith("OK_")
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.bg, RoundedCornerShape(8.dp))
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(t.label, style = MaterialTheme.typography.bodyMedium, color = colors.fg)
                        Text(
                            text = "${t.rootCause.name.lowercase()} -> ${t.winningMethod?.name?.lowercase() ?: t.status.name.lowercase()}",
                            style = BootfiMonoStyle,
                            color = if (isOk) colors.okFg else colors.warnFg,
                        )
                    }
                    t.tlsRttMs?.let { rtt ->
                        Text("${rtt}ms", style = BootfiMonoStyle, color = colors.fgMuted)
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}
