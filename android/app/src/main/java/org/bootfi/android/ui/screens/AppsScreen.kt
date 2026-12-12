package org.bootfi.android.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.WarningBanner

private enum class RuleFilter { ALL, TUNNEL, DIRECT, BLOCKED }

@Composable
fun AppsScreen(
    state: MainUiState,
    onSelectScope: (ScopeConfig) -> Unit,
    onToggleScopePackage: (String, Boolean) -> Unit,
    onIncludeSystemApps: (Boolean) -> Unit,
    onSetAppRule: (String, AppRule?) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var ruleFilter by remember { mutableStateOf(RuleFilter.ALL) }

    val scope = state.profile.scope
    val scopePackages = when (scope) {
        is ScopeConfig.DenyList -> scope.packages
        is ScopeConfig.AllowList -> scope.packages
        ScopeConfig.AllApps -> emptySet()
    }
    val externalNodes = state.profile.nodes.filter {
        it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat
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
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            SectionCard(title = stringResource(R.string.apps_scope_title)) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = scope is ScopeConfig.AllApps,
                        onClick = { onSelectScope(ScopeConfig.AllApps) },
                        label = { Text(stringResource(R.string.scope_all_short)) },
                    )
                    FilterChip(
                        selected = scope is ScopeConfig.DenyList,
                        onClick = { onSelectScope(ScopeConfig.DenyList(scopePackages)) },
                        label = { Text(stringResource(R.string.scope_deny_short)) },
                    )
                    FilterChip(
                        selected = scope is ScopeConfig.AllowList,
                        onClick = { onSelectScope(ScopeConfig.AllowList(scopePackages)) },
                        label = { Text(stringResource(R.string.scope_allow_short)) },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(stringResource(R.string.apps_show_system))
                    Switch(checked = state.includeSystemApps, onCheckedChange = onIncludeSystemApps)
                }
                if (state.service.isLockdownEnabled && scope !is ScopeConfig.AllApps) {
                    WarningBanner(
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
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilterChip(
                        selected = ruleFilter == RuleFilter.ALL,
                        onClick = { ruleFilter = RuleFilter.ALL },
                        label = { Text(stringResource(R.string.scope_all_short)) },
                    )
                    FilterChip(
                        selected = ruleFilter == RuleFilter.TUNNEL,
                        onClick = { ruleFilter = RuleFilter.TUNNEL },
                        label = { Text(stringResource(R.string.rule_tunnel)) },
                    )
                    FilterChip(
                        selected = ruleFilter == RuleFilter.DIRECT,
                        onClick = { ruleFilter = RuleFilter.DIRECT },
                        label = { Text(stringResource(R.string.rule_direct)) },
                    )
                    FilterChip(
                        selected = ruleFilter == RuleFilter.BLOCKED,
                        onClick = { ruleFilter = RuleFilter.BLOCKED },
                        label = { Text(stringResource(R.string.rule_block)) },
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                SectionCard(title = stringResource(R.string.apps_empty)) {}
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val rule = state.profile.appRules[app.packageName]
                val kind = rule?.kind
                val quality = rule?.quality ?: QualityProfile.DEFAULT
                val inScopeSet = app.packageName in scopePackages

                SectionCard(title = app.label) {
                    Text(app.packageName, style = MaterialTheme.typography.labelMedium)

                    if (scope !is ScopeConfig.AllApps) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = inScopeSet,
                                onCheckedChange = { checked ->
                                    onToggleScopePackage(app.packageName, checked)
                                },
                            )
                            Text(
                                text = stringResource(R.string.apps_scope_checked),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FilterChip(
                            selected = kind == null || kind == AppRuleKind.AUTO,
                            onClick = { onSetAppRule(app.packageName, null) },
                            label = { Text(stringResource(R.string.rule_default)) },
                        )
                        FilterChip(
                            selected = kind == AppRuleKind.DIRECT_ONLY,
                            onClick = {
                                onSetAppRule(
                                    app.packageName,
                                    AppRule(kind = AppRuleKind.DIRECT_ONLY, quality = quality),
                                )
                            },
                            label = { Text(stringResource(R.string.rule_direct)) },
                        )
                        FilterChip(
                            selected = kind == AppRuleKind.MANDATORY_TUNNEL,
                            onClick = {
                                onSetAppRule(
                                    app.packageName,
                                    AppRule(
                                        kind = AppRuleKind.MANDATORY_TUNNEL,
                                        quality = quality,
                                        allowDirect = false,
                                    ),
                                )
                            },
                            label = { Text(stringResource(R.string.rule_tunnel)) },
                        )
                        if (externalNodes.isNotEmpty()) {
                            FilterChip(
                                selected = kind == AppRuleKind.MANDATORY_NODE,
                                onClick = {
                                    onSetAppRule(
                                        app.packageName,
                                        AppRule(
                                            kind = AppRuleKind.MANDATORY_NODE,
                                            quality = quality,
                                            allowDirect = false,
                                            allowedNodes = listOf(externalNodes.first().id),
                                        ),
                                    )
                                },
                                label = { Text(stringResource(R.string.rule_pin_node)) },
                            )
                        }
                        FilterChip(
                            selected = kind == AppRuleKind.BLOCKED,
                            onClick = {
                                onSetAppRule(
                                    app.packageName,
                                    AppRule(kind = AppRuleKind.BLOCKED, allowDirect = false),
                                )
                            },
                            label = { Text(stringResource(R.string.rule_block)) },
                        )
                    }

                    if (kind == AppRuleKind.MANDATORY_NODE && externalNodes.isNotEmpty()) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            externalNodes.forEach { n ->
                                FilterChip(
                                    selected = n.id in (rule?.allowedNodes.orEmpty()),
                                    onClick = {
                                        onSetAppRule(
                                            app.packageName,
                                            (rule ?: AppRule()).copy(
                                                kind = AppRuleKind.MANDATORY_NODE,
                                                allowDirect = false,
                                                allowedNodes = listOf(n.id),
                                            ),
                                        )
                                    },
                                    label = { Text(n.name) },
                                )
                            }
                        }
                    }

                    if (kind != AppRuleKind.BLOCKED) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.quality_label, ""),
                                style = MaterialTheme.typography.labelMedium,
                            )
                            QualityProfile.entries.forEach { qp ->
                                FilterChip(
                                    selected = quality == qp,
                                    onClick = {
                                        val base = rule ?: AppRule()
                                        onSetAppRule(app.packageName, base.copy(quality = qp))
                                    },
                                    label = { Text(qp.name.lowercase()) },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
