package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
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
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AppsSkeleton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

private enum class RuleFilter { ALL, TUNNEL, DIRECT, BLOCKED }

private enum class ScopeTab { ALL, DENY, ALLOW }

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(
    state: MainUiState,
    onSelectScope: (ScopeConfig) -> Unit,
    onToggleScopePackage: (String, Boolean) -> Unit,
    onIncludeSystemApps: (Boolean) -> Unit,
    onSetAppRule: (String, AppRule?) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var query by remember { mutableStateOf("") }
    var ruleFilter by remember { mutableStateOf(RuleFilter.ALL) }
    var editingApp by remember { mutableStateOf<InstalledAppEntry?>(null) }

    val scope = state.profile.scope
    val scopePackages = when (scope) {
        is ScopeConfig.DenyList -> scope.packages
        is ScopeConfig.AllowList -> scope.packages
        ScopeConfig.AllApps -> emptySet()
    }
    val selectedScopeTab = when (scope) {
        ScopeConfig.AllApps -> ScopeTab.ALL
        is ScopeConfig.DenyList -> ScopeTab.DENY
        is ScopeConfig.AllowList -> ScopeTab.ALLOW
    }
    val externalNodes = state.profile.nodes.filter {
        it.enabled && it.kind !is NodeKind.Direct
    }

    val filtered = remember(state.installedApps, state.profile.appRules, query, ruleFilter) {
        state.installedApps.filter { app ->
            val matchesQuery = query.isBlank() ||
                app.label.contains(query, ignoreCase = true) ||
                app.packageName.contains(query, ignoreCase = true)
            val rule = state.profile.appRules[app.packageName]
            val matchesFilter = when (ruleFilter) {
                RuleFilter.ALL -> true
                RuleFilter.TUNNEL -> rule?.kind == AppRuleKind.MANDATORY_TUNNEL || rule?.kind == AppRuleKind.MANDATORY_NODE
                RuleFilter.DIRECT -> rule?.kind == AppRuleKind.DIRECT_ONLY
                RuleFilter.BLOCKED -> rule?.kind == AppRuleKind.BLOCKED
            }
            matchesQuery && matchesFilter
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                QuietSegmentedRow(
                    items = listOf(
                        ScopeTab.ALL to stringResource(R.string.scope_all_short),
                        ScopeTab.DENY to "${stringResource(R.string.scope_deny_short)} (${scopePackages.size})",
                        ScopeTab.ALLOW to "${stringResource(R.string.scope_allow_short)} (${scopePackages.size})",
                    ),
                    selected = selectedScopeTab,
                    onSelect = { tab ->
                        when (tab) {
                            ScopeTab.ALL -> onSelectScope(ScopeConfig.AllApps)
                            ScopeTab.DENY -> onSelectScope(ScopeConfig.DenyList(scopePackages))
                            ScopeTab.ALLOW -> onSelectScope(ScopeConfig.AllowList(scopePackages))
                        }
                    },
                )

                if (state.service.isLockdownEnabled && scope !is ScopeConfig.AllApps) {
                    QuietAlertStrip(
                        title = stringResource(R.string.apps_lockdown_warn_title),
                        body = stringResource(R.string.apps_lockdown_warn_body),
                        tone = SemanticTone.DEGRADED,
                    )
                }

                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.apps_search_hint)) },
                    singleLine = true,
                    trailingIcon = {
                        if (query.isNotEmpty()) {
                            IconButton(onClick = { query = "" }) {
                                Icon(Icons.Outlined.Close, contentDescription = stringResource(R.string.action_reset_filters))
                            }
                        }
                    },
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    FlowRow(
                        modifier = Modifier.weight(1f),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        QuietChip(stringResource(R.string.scope_all_short), ruleFilter == RuleFilter.ALL) { ruleFilter = RuleFilter.ALL }
                        QuietChip(stringResource(R.string.rule_tunnel), ruleFilter == RuleFilter.TUNNEL) { ruleFilter = RuleFilter.TUNNEL }
                        QuietChip(stringResource(R.string.rule_direct), ruleFilter == RuleFilter.DIRECT) { ruleFilter = RuleFilter.DIRECT }
                        QuietChip(stringResource(R.string.rule_block), ruleFilter == RuleFilter.BLOCKED) { ruleFilter = RuleFilter.BLOCKED }
                    }
                    Text(
                        text = "${filtered.size}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                        modifier = Modifier.padding(start = 8.dp),
                    )
                }

                QuietSwitchRow(
                    title = stringResource(R.string.apps_show_system),
                    checked = state.includeSystemApps,
                    onCheckedChange = onIncludeSystemApps,
                    showDivider = false,
                )
            }
        }

        if (state.isSkeletonForced || (state.appsLoading && query.isBlank())) {
            item {
                AppsSkeleton(
                    reducedMotion = state.dev.reducedMotion,
                    slowMotion = state.dev.slowMotion,
                )
            }
        } else if (filtered.isEmpty()) {
            item {
                QuietEmptyState(
                    icon = Icons.Outlined.Apps,
                    title = stringResource(R.string.apps_empty),
                    body = stringResource(R.string.diag_events_empty_filter),
                    actionLabel = stringResource(R.string.action_reset_filters),
                    onAction = {
                        query = ""
                        ruleFilter = RuleFilter.ALL
                    },
                )
            }
        } else {
            itemsIndexed(filtered, key = { _, a -> a.packageName }) { idx, app ->
                val rule = state.profile.appRules[app.packageName]
                val kind = rule?.kind ?: AppRuleKind.AUTO
                val quality = rule?.quality ?: QualityProfile.DEFAULT
                val inScope = app.packageName in scopePackages

                val (ruleText, tone) = when (kind) {
                    AppRuleKind.AUTO -> {
                        val pinnedName = rule?.allowedNodes?.firstOrNull()?.let { nid ->
                            state.profile.nodes.firstOrNull { it.id == nid }?.name
                        }
                        if (pinnedName != null) {
                            pinnedName to SemanticTone.DIRECT
                        } else {
                            stringResource(R.string.rule_default) to SemanticTone.NEUTRAL
                        }
                    }
                    AppRuleKind.DIRECT_ONLY -> stringResource(R.string.rule_direct) to SemanticTone.DIRECT
                    AppRuleKind.MANDATORY_TUNNEL -> stringResource(R.string.rule_tunnel) to SemanticTone.PROTECTED
                    AppRuleKind.MANDATORY_NODE -> {
                        val nodeName = state.profile.nodes.firstOrNull { it.id == rule?.allowedNodes?.firstOrNull() }?.name
                            ?: stringResource(R.string.rule_pin_node)
                        nodeName to SemanticTone.PROTECTED
                    }
                    AppRuleKind.BLOCKED -> stringResource(R.string.rule_block) to SemanticTone.BLOCKED
                }

                val sub = buildString {
                    append(app.packageName)
                    append(" · ")
                    append(quality.name)
                    if (scope !is ScopeConfig.AllApps && inScope) {
                        append(if (scope is ScopeConfig.DenyList) " · ${stringResource(R.string.scope_deny_short)}" else " · ${stringResource(R.string.scope_allow_short)}")
                    }
                }

                QuietRow(
                    title = app.label,
                    subtitle = sub,
                    monoSubtitle = true,
                    showDivider = idx < filtered.lastIndex,
                    onClick = { editingApp = app },
                    trailing = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            InlineStatusTag(text = ruleText, tone = tone, showDot = false)
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                                contentDescription = null,
                                tint = colors.fgMuted,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    },
                )
            }
        }
    }

    val activeApp = editingApp
    if (activeApp != null) {
        val currentRule = state.profile.appRules[activeApp.packageName]
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { editingApp = null },
            sheetState = sheetState,
            containerColor = colors.bg,
            contentColor = colors.fg,
        ) {
            AppRuleSheetContent(
                app = activeApp,
                scope = scope,
                inScope = activeApp.packageName in scopePackages,
                rule = currentRule,
                externalNodes = externalNodes,
                onToggleScope = { checked -> onToggleScopePackage(activeApp.packageName, checked) },
                onSetRule = { nextRule -> onSetAppRule(activeApp.packageName, nextRule) },
                onDone = { editingApp = null },
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppRuleSheetContent(
    app: InstalledAppEntry,
    scope: ScopeConfig,
    inScope: Boolean,
    rule: AppRule?,
    externalNodes: List<NodeConfig>,
    onToggleScope: (Boolean) -> Unit,
    onSetRule: (AppRule?) -> Unit,
    onDone: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val kind = rule?.kind ?: AppRuleKind.AUTO
    val quality = rule?.quality ?: QualityProfile.DEFAULT

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(text = app.label, style = MaterialTheme.typography.titleMedium, color = colors.fg)
        Text(text = app.packageName, style = BootfiMonoStyle, color = colors.fgMuted)

        if (scope !is ScopeConfig.AllApps) {
            QuietSwitchRow(
                title = stringResource(R.string.apps_scope_checked),
                checked = inScope,
                onCheckedChange = onToggleScope,
            )
        }

        Text(
            text = stringResource(R.string.apps_rule_sheet_title),
            style = MaterialTheme.typography.labelMedium,
            color = colors.fgMuted,
        )

        val options = buildList {
            add(AppRuleKind.AUTO to stringResource(R.string.rule_default))
            add(AppRuleKind.DIRECT_ONLY to stringResource(R.string.rule_direct))
            add(AppRuleKind.MANDATORY_TUNNEL to stringResource(R.string.rule_tunnel))
            if (externalNodes.isNotEmpty()) {
                add(AppRuleKind.MANDATORY_NODE to stringResource(R.string.rule_pin_node))
            }
            add(AppRuleKind.BLOCKED to stringResource(R.string.rule_block))
        }

        Column {
            options.forEachIndexed { idx, (optKind, label) ->
                val selected = kind == optKind
                QuietRow(
                    title = label,
                    showDivider = idx < options.lastIndex,
                    onClick = {
                        when (optKind) {
                            AppRuleKind.AUTO -> onSetRule(null)
                            AppRuleKind.DIRECT_ONLY -> onSetRule(AppRule(kind = AppRuleKind.DIRECT_ONLY, quality = quality))
                            AppRuleKind.MANDATORY_TUNNEL -> onSetRule(
                                AppRule(kind = AppRuleKind.MANDATORY_TUNNEL, quality = quality, allowDirect = false),
                            )
                            AppRuleKind.MANDATORY_NODE -> onSetRule(
                                AppRule(
                                    kind = AppRuleKind.MANDATORY_NODE,
                                    quality = quality,
                                    allowDirect = false,
                                    allowedNodes = listOfNotNull(rule?.allowedNodes?.firstOrNull() ?: externalNodes.firstOrNull()?.id),
                                ),
                            )
                            AppRuleKind.BLOCKED -> onSetRule(
                                AppRule(kind = AppRuleKind.BLOCKED, allowDirect = false),
                            )
                        }
                    },
                    trailing = {
                        if (selected) {
                            Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                        }
                    },
                )
            }
        }

        if (kind == AppRuleKind.MANDATORY_NODE && externalNodes.isNotEmpty()) {
            Text(
                text = stringResource(R.string.apps_pinned_node_title),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                externalNodes.forEach { n ->
                    QuietChip(
                        label = n.name,
                        selected = n.id in (rule?.allowedNodes.orEmpty()),
                        onClick = {
                            onSetRule(
                                (rule ?: AppRule()).copy(
                                    kind = AppRuleKind.MANDATORY_NODE,
                                    allowDirect = false,
                                    allowedNodes = listOf(n.id),
                                ),
                            )
                        },
                    )
                }
            }
        }

        if (kind != AppRuleKind.BLOCKED) {
            Text(
                text = stringResource(R.string.apps_quality_title),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QualityProfile.entries.forEach { qp ->
                    QuietChip(
                        label = qp.name.lowercase(),
                        selected = quality == qp,
                        onClick = {
                            val base = rule ?: AppRule()
                            onSetRule(base.copy(quality = qp))
                        },
                    )
                }
            }
        }

        Button(
            onClick = onDone,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_done))
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}
