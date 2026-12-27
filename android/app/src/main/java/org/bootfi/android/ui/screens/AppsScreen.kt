package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlin.math.abs
import org.bootfi.android.R
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AppsSkeleton
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiSheetHeader
import org.bootfi.android.ui.components.BootfiTextField
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ServiceBrandIcon
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

private enum class RuleFilter { ALL, TUNNEL, DIRECT, BLOCKED, OUTSIDE_VPN, CUSTOM }

private enum class ScopeTab { ALL, DENY, ALLOW }

private fun isCapturedByScope(packageName: String, scope: ScopeConfig): Boolean = when (scope) {
    ScopeConfig.AllApps -> true
    is ScopeConfig.DenyList -> packageName !in scope.packages
    is ScopeConfig.AllowList -> packageName in scope.packages
}

private val AppBadgePalette = listOf(
    Color(0xFF38BDF8),
    Color(0xFF4ADE80),
    Color(0xFFA78BFA),
    Color(0xFFF59E0B),
    Color(0xFFF472B6),
    Color(0xFF2DD4BF),
)

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(
    state: MainUiState,
    onSelectScope: (ScopeConfig) -> Unit,
    onToggleScopePackage: (String, Boolean) -> Unit,
    onIncludeSystemApps: (Boolean) -> Unit,
    onSetAppRule: (String, AppRule?) -> Unit,
    onSetAppDnsOverride: (String, DnsConfig?) -> Unit = { _, _ -> },
    onPreviewRoute: (String?, String, PreviewDestinationKindDto, Boolean) -> Unit,
    onClearRoutePreview: () -> Unit,
    onEnsureAppsLoaded: () -> Unit = {},
) {
    LaunchedEffect(Unit) {
        onEnsureAppsLoaded()
    }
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
    val externalNodes = remember(state.profile.nodes) {
        state.profile.nodes.filter { it.enabled && it.kind !is NodeKind.Direct }
    }
    val nodeById = remember(state.profile.nodes) {
        state.profile.nodes.associateBy { it.id }
    }

    val installedSet = remember(state.installedApps) {
        state.installedApps.mapTo(hashSetOf()) { it.packageName }
    }
    val (matchedInstalledCount, missingConfiguredCount) = remember(state.installedApps, scope) {
        when (scope) {
            ScopeConfig.AllApps -> state.installedApps.size to 0
            is ScopeConfig.DenyList ->
                state.installedApps.count { it.packageName !in scope.packages } to
                    scope.packages.count { it !in installedSet }
            is ScopeConfig.AllowList ->
                state.installedApps.count { it.packageName in scope.packages } to
                    scope.packages.count { it !in installedSet }
        }
    }

    val filtered = remember(state.installedApps, state.profile.appRules, scope, query, ruleFilter) {
        state.installedApps.filter { app ->
            val matchesQuery = query.isBlank() ||
                app.label.contains(query, ignoreCase = true) ||
                app.packageName.contains(query, ignoreCase = true)
            val rule = state.profile.appRules[app.packageName]
            val captured = isCapturedByScope(app.packageName, scope)
            val matchesFilter = when (ruleFilter) {
                RuleFilter.ALL -> true
                RuleFilter.TUNNEL -> rule?.kind == AppRuleKind.MANDATORY_TUNNEL || rule?.kind == AppRuleKind.MANDATORY_NODE
                RuleFilter.DIRECT -> rule?.kind == AppRuleKind.DIRECT_ONLY
                RuleFilter.BLOCKED -> rule?.kind == AppRuleKind.BLOCKED
                RuleFilter.OUTSIDE_VPN -> !captured
                RuleFilter.CUSTOM -> rule != null
            }
            matchesQuery && matchesFilter
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item(key = "controls") {
            val precedenceLabel = when (state.profile.rulePrecedence) {
                RulePrecedenceMode.APP_RULES_FIRST -> stringResource(R.string.profiles_precedence_apps_first)
                RulePrecedenceMode.DOMAIN_PROFILES_FIRST -> stringResource(R.string.profiles_precedence_domains_first)
            }
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                QuietAlertStrip(
                    title = stringResource(R.string.apps_manual_only_title),
                    body = stringResource(R.string.apps_manual_only_body_fmt, precedenceLabel),
                    tone = SemanticTone.DIRECT,
                )
                BootfiCard(title = stringResource(R.string.apps_scope_title)) {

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

                Text(
                    text = stringResource(
                        R.string.apps_scope_stats_fmt,
                        matchedInstalledCount,
                        missingConfiguredCount.coerceAtLeast(state.service.missingScopePackages),
                    ),
                    style = BootfiMonoStyle,
                    color = colors.fgMuted,
                )

                if (scope is ScopeConfig.AllowList && scope.packages.isEmpty()) {
                    QuietAlertStrip(
                        title = stringResource(R.string.banner_validation_title),
                        body = stringResource(R.string.onb_scope_allow_sub),
                        tone = SemanticTone.BLOCKED,
                    )
                }

                if (state.service.isLockdownEnabled && scope !is ScopeConfig.AllApps) {
                    QuietAlertStrip(
                        title = stringResource(R.string.apps_lockdown_warn_title),
                        body = stringResource(R.string.apps_lockdown_warn_body),
                        tone = SemanticTone.DEGRADED,
                    )
                }

                BootfiTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = stringResource(R.string.apps_search_hint),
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
                        QuietChip(stringResource(R.string.apps_filter_outside_vpn), ruleFilter == RuleFilter.OUTSIDE_VPN) {
                            ruleFilter = RuleFilter.OUTSIDE_VPN
                        }
                        QuietChip(stringResource(R.string.apps_filter_custom), ruleFilter == RuleFilter.CUSTOM) {
                            ruleFilter = RuleFilter.CUSTOM
                        }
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
            itemsIndexed(filtered, key = { _, a -> a.packageName }) { _, app ->
                val rule = state.profile.appRules[app.packageName]
                val kind = rule?.kind ?: AppRuleKind.AUTO
                val quality = rule?.quality ?: QualityProfile.DEFAULT
                val captured = isCapturedByScope(app.packageName, scope)
                val badgeColor = AppBadgePalette[abs(app.packageName.hashCode()) % AppBadgePalette.size]

                val (ruleText, tone) = when {
                    !captured -> stringResource(R.string.apps_badge_outside_vpn) to SemanticTone.NEUTRAL
                    kind == AppRuleKind.AUTO -> {
                        val pinnedName = rule?.allowedNodes?.firstOrNull()?.let { nid -> nodeById[nid]?.name }
                        if (pinnedName != null) pinnedName to SemanticTone.DIRECT
                        else stringResource(R.string.rule_default) to SemanticTone.NEUTRAL
                    }
                    kind == AppRuleKind.DIRECT_ONLY -> stringResource(R.string.rule_direct) to SemanticTone.DIRECT
                    kind == AppRuleKind.MANDATORY_TUNNEL -> stringResource(R.string.rule_tunnel) to SemanticTone.PROTECTED
                    kind == AppRuleKind.MANDATORY_NODE -> {
                        val nodeName = rule?.allowedNodes?.firstOrNull()?.let { nid -> nodeById[nid]?.name }
                            ?: stringResource(R.string.rule_pin_node)
                        nodeName to SemanticTone.PROTECTED
                    }
                    else -> stringResource(R.string.rule_block) to SemanticTone.BLOCKED
                }

                val dnsShort = when (rule?.dnsOverride) {
                    is DnsConfig.DoH -> "DoH"
                    is DnsConfig.DoT -> "DoT"
                    DnsConfig.SystemTunnel -> "SysDNS"
                    is DnsConfig.PlainUdp -> "UDP"
                    null -> "DNS: INHERIT"
                }
                val sub = "${app.packageName} · $dnsShort"
                val knownBrand = when {
                    app.packageName.contains("youtube", ignoreCase = true) -> "youtube"
                    app.packageName.contains("telegram", ignoreCase = true) -> "telegram"
                    app.packageName.contains("discord", ignoreCase = true) -> "discord"
                    app.packageName.contains("whatsapp", ignoreCase = true) -> "whatsapp"
                    app.packageName.contains("instagram", ignoreCase = true) -> "instagram"
                    app.packageName.contains("twitter", ignoreCase = true) -> "twitter"
                    app.packageName.contains("openai", ignoreCase = true) || app.packageName.contains("chatgpt", ignoreCase = true) -> "chatgpt"
                    else -> null
                }

                BootfiCompactCard(onClick = { editingApp = app }, contentPadding = 10.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (knownBrand != null) {
                            ServiceBrandIcon(category = knownBrand, size = 32.dp)
                        } else {
                            Box(
                                modifier = Modifier
                                    .size(32.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(badgeColor.copy(alpha = 0.2f)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = app.label.take(1).uppercase(),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = badgeColor,
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = app.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = colors.fg,
                                    maxLines = 1,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                if (!captured) {
                                    InlineStatusTag(text = stringResource(R.string.apps_badge_outside_vpn), tone = SemanticTone.NEUTRAL, showDot = false)
                                }
                            }
                            Text(
                                text = sub,
                                style = BootfiMonoStyle,
                                color = colors.fgMuted,
                                maxLines = 1,
                            )
                        }
                        InlineStatusTag(text = ruleText, tone = tone, showDot = false)
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                            contentDescription = null,
                            tint = colors.fgMuted,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }

    val activeApp = editingApp
    if (activeApp != null) {
        val currentRule = state.profile.appRules[activeApp.packageName]
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = {
                editingApp = null
                onClearRoutePreview()
            },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            scrimColor = colors.scrim,
            containerColor = colors.surfaceLow,
            contentColor = colors.fg,
        ) {
            BootfiSheetHeader(
                title = activeApp.label,
                onDismiss = {
                    editingApp = null
                    onClearRoutePreview()
                },
            )
            AppRuleSheetContent(
                app = activeApp,
                scope = scope,
                inScope = activeApp.packageName in scopePackages,
                capturedByVpn = isCapturedByScope(activeApp.packageName, scope),
                rule = currentRule,
                defaultAllowDirect = state.profile.defaultRule.allowDirect,
                externalNodes = externalNodes,
                sessionActive = state.service.sessionId != null,
                routePreview = state.routePreview,
                onToggleScope = { checked -> onToggleScopePackage(activeApp.packageName, checked) },
                onSetRule = { nextRule -> onSetAppRule(activeApp.packageName, nextRule) },
                onSetDnsOverride = { dns -> onSetAppDnsOverride(activeApp.packageName, dns) },
                onPreviewRoute = { dest, useActive ->
                    onPreviewRoute(activeApp.packageName, "tcp", dest, useActive)
                },
                onDone = {
                    editingApp = null
                    onClearRoutePreview()
                },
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
    capturedByVpn: Boolean,
    rule: AppRule?,
    defaultAllowDirect: Boolean,
    externalNodes: List<NodeConfig>,
    sessionActive: Boolean,
    routePreview: RoutePreviewState,
    onToggleScope: (Boolean) -> Unit,
    onSetRule: (AppRule?) -> Unit,
    onSetDnsOverride: (DnsConfig?) -> Unit,
    onPreviewRoute: (PreviewDestinationKindDto, Boolean) -> Unit,
    onDone: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val kind = rule?.kind ?: AppRuleKind.AUTO
    val quality = rule?.quality ?: QualityProfile.DEFAULT
    var previewDest by remember { mutableStateOf(PreviewDestinationKindDto.PUBLIC_V4) }
    var previewUseActive by remember(sessionActive) { mutableStateOf(sessionActive) }

    val pinnedNodeId = rule?.allowedNodes?.firstOrNull()
    val pinnedNodeMissing = kind == AppRuleKind.MANDATORY_NODE &&
        externalNodes.none { it.id == pinnedNodeId }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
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

        QuietSegmentedRow(
            items = options,
            selected = kind,
            onSelect = { optKind ->
                val existingDns = rule?.dnsOverride
                when (optKind) {
                    AppRuleKind.AUTO -> if (existingDns == null && quality == QualityProfile.DEFAULT) {
                        onSetRule(null)
                    } else {
                        onSetRule(
                            AppRule(
                                kind = AppRuleKind.AUTO,
                                quality = quality,
                                allowDirect = defaultAllowDirect,
                                dnsOverride = existingDns,
                            ),
                        )
                    }
                    AppRuleKind.DIRECT_ONLY -> onSetRule(
                        AppRule(
                            kind = AppRuleKind.DIRECT_ONLY,
                            quality = quality,
                            allowDirect = true,
                            dnsOverride = existingDns,
                        ),
                    )
                    AppRuleKind.MANDATORY_TUNNEL -> onSetRule(
                        AppRule(
                            kind = AppRuleKind.MANDATORY_TUNNEL,
                            quality = quality,
                            allowDirect = false,
                            dnsOverride = existingDns,
                        ),
                    )
                    AppRuleKind.MANDATORY_NODE -> onSetRule(
                        AppRule(
                            kind = AppRuleKind.MANDATORY_NODE,
                            quality = quality,
                            allowDirect = false,
                            allowedNodes = listOfNotNull(rule?.allowedNodes?.firstOrNull() ?: externalNodes.firstOrNull()?.id),
                            dnsOverride = existingDns,
                        ),
                    )
                    AppRuleKind.BLOCKED -> onSetRule(
                        AppRule(
                            kind = AppRuleKind.BLOCKED,
                            allowDirect = false,
                            dnsOverride = existingDns,
                        ),
                    )
                }
            },
        )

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
                            val base = rule ?: AppRule(allowDirect = defaultAllowDirect)
                            onSetRule(base.copy(quality = qp))
                        },
                    )
                }
            }

            QuietSectionHeader(title = stringResource(R.string.apps_dns_override_title), showTopDivider = true)
            var customDoh by remember(rule?.dnsOverride) {
                mutableStateOf((rule?.dnsOverride as? DnsConfig.DoH)?.url.orEmpty())
            }
            val currentDns = rule?.dnsOverride
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QuietChip(
                    label = stringResource(R.string.apps_dns_inherit),
                    selected = currentDns == null,
                    onClick = { onSetDnsOverride(null) },
                )
                QuietChip(
                    label = stringResource(R.string.apps_dns_system),
                    selected = currentDns is DnsConfig.SystemTunnel,
                    onClick = { onSetDnsOverride(DnsConfig.SystemTunnel) },
                )
                QuietChip(
                    label = "Quad9 DoH",
                    selected = (currentDns as? DnsConfig.DoH)?.url == "https://dns.quad9.net/dns-query",
                    onClick = {
                        onSetDnsOverride(DnsConfig.DoH(url = "https://dns.quad9.net/dns-query"))
                    },
                )
                QuietChip(
                    label = "AdGuard DoH",
                    selected = (currentDns as? DnsConfig.DoH)?.url == "https://dns.adguard-dns.com/dns-query",
                    onClick = {
                        onSetDnsOverride(DnsConfig.DoH(url = "https://dns.adguard-dns.com/dns-query"))
                    },
                )
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BootfiTextField(
                    value = customDoh,
                    onValueChange = { customDoh = it },
                    label = stringResource(R.string.apps_dns_custom_doh),
                    placeholder = "https://dns.quad9.net/dns-query",
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                val trimmedDoh = customDoh.trim()
                val validCustomDoh = runCatching {
                    val uri = java.net.URI(trimmedDoh)
                    uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrBlank()
                }.getOrDefault(false)
                BootfiTonalButton(
                    text = stringResource(R.string.action_save),
                    onClick = {
                        if (validCustomDoh) {
                            onSetDnsOverride(DnsConfig.DoH(url = "https://" + trimmedDoh.substring(8)))
                        }
                    },
                    enabled = validCustomDoh,
                    compact = true,
                )
            }
        }

        if (!capturedByVpn && rule != null) {
            QuietAlertStrip(
                title = stringResource(R.string.apps_badge_outside_vpn),
                body = stringResource(R.string.apps_rule_inactive_outside_vpn),
                tone = SemanticTone.DEGRADED,
            )
        }
        if (pinnedNodeMissing) {
            QuietAlertStrip(
                title = stringResource(R.string.banner_validation_title),
                body = stringResource(R.string.apps_rule_missing_node),
                tone = SemanticTone.BLOCKED,
            )
        }

        QuietSectionHeader(title = stringResource(R.string.apps_what_happens), showTopDivider = true)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            QuietChip("Internet", previewDest == PreviewDestinationKindDto.PUBLIC_V4) {
                previewDest = PreviewDestinationKindDto.PUBLIC_V4
                onPreviewRoute(PreviewDestinationKindDto.PUBLIC_V4, previewUseActive)
            }
            QuietChip("LAN", previewDest == PreviewDestinationKindDto.LAN_V4) {
                previewDest = PreviewDestinationKindDto.LAN_V4
                onPreviewRoute(PreviewDestinationKindDto.LAN_V4, previewUseActive)
            }
            if (sessionActive) {
                QuietChip(stringResource(R.string.apps_preview_source_active), previewUseActive) {
                    previewUseActive = true
                    onPreviewRoute(previewDest, true)
                }
            }
            QuietChip(stringResource(R.string.apps_preview_source_saved), !previewUseActive) {
                previewUseActive = false
                onPreviewRoute(previewDest, false)
            }
        }
        BootfiTonalButton(
            text = stringResource(R.string.dev_dry_run_btn),
            onClick = { onPreviewRoute(previewDest, previewUseActive) },
            modifier = Modifier.fillMaxWidth(),
        )
        when (routePreview) {
            RoutePreviewState.Idle -> Unit
            is RoutePreviewState.Unavailable -> {
                QuietAlertStrip(
                    title = stringResource(R.string.apps_preview_unavailable, routePreview.reasonCode),
                    body = routePreview.detail ?: routePreview.reasonCode,
                    tone = SemanticTone.DEGRADED,
                )
            }
            is RoutePreviewState.Ready -> {
                val r = routePreview.response
                val previewTone = when (r.policyDecision) {
                    "block", "invalid_scope" -> SemanticTone.BLOCKED
                    "bypass_outside_vpn" -> SemanticTone.DIRECT
                    "allow" -> if (r.selectedNodeId != null && r.selectedNodeId != "direct" && !r.selectedNodeId.startsWith("compat_")) {
                        SemanticTone.PROTECTED
                    } else {
                        SemanticTone.DIRECT
                    }
                    else -> SemanticTone.NEUTRAL
                }
                QuietAlertStrip(
                    title = buildString {
                        append(r.policyDecision.uppercase())
                        r.selectedNodeId?.let { append(" -> $it") }
                        append(" [${r.reasonCode}]")
                    },
                    body = buildString {
                        append("${r.scopeStatus.name.lowercase()} · ${r.evidence}")
                        if (r.limitations.isNotEmpty()) {
                            append(" (${r.limitations.joinToString(", ")})")
                        }
                    },
                    tone = previewTone,
                )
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
