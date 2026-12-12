package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.HomeSkeleton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.components.toneForeground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
fun HomeScreen(
    state: MainUiState,
    onToggleVpn: () -> Unit,
    onProbeAllNodes: () -> Unit,
    onRetryNetworkCheck: () -> Unit,
    onNavigateApps: () -> Unit,
    onNavigateConnections: () -> Unit,
    onNavigateProtection: () -> Unit,
    onNavigateProfiles: () -> Unit,
    onGrantCaptiveBypass: () -> Unit,
    onRestoreCaptiveBlock: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    val bypassPolicy = state.profile.captivePortalPolicy as? CaptivePortalPolicy.TemporaryBypass
    LaunchedEffect(bypassPolicy?.expiresAtMs) {
        while (bypassPolicy != null && System.currentTimeMillis() < bypassPolicy.expiresAtMs) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
        nowMs = System.currentTimeMillis()
    }

    if (state.isSkeletonForced) {
        HomeSkeleton(
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
        return
    }

    val isStarting = state.service.runState == VpnRunState.STARTING
    val isActive = state.service.runState == VpnRunState.RUNNING ||
        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
        isStarting
    val isOffline = state.dev.simulateOffline || state.service.networkState.transport == "none"

    val (statusLabel, tone) = when {
        isOffline -> stringResource(R.string.offline_title) to SemanticTone.BLOCKED
        state.service.runState == VpnRunState.RUNNING -> stringResource(R.string.status_running) to SemanticTone.PROTECTED
        state.service.runState == VpnRunState.DEGRADED_BLOCKING -> stringResource(R.string.status_degraded) to SemanticTone.WARNING
        isStarting -> stringResource(R.string.status_starting) to SemanticTone.DIRECT
        state.service.runState == VpnRunState.ERROR -> stringResource(R.string.status_error) to SemanticTone.BLOCKED
        else -> stringResource(R.string.status_stopped) to SemanticTone.NEUTRAL
    }

    val primaryNode = state.profile.nodes
        .sortedBy { it.priority }
        .firstOrNull { it.enabled && it.kind !is NodeKind.Direct }
    val primaryDiag = primaryNode?.let { state.service.diagnostics.nodes[it.id] }
    val degradedReason = state.service.recentEvents
        .firstOrNull { it.isBlockAction || it.reason != null }
        ?.reason

    val heroSubtitle = when {
        isOffline -> stringResource(R.string.offline_body)
        isStarting -> stringResource(R.string.notif_starting)
        state.service.runState == VpnRunState.DEGRADED_BLOCKING && !degradedReason.isNullOrBlank() -> degradedReason
        state.service.runState == VpnRunState.ERROR && !state.service.lastError.isNullOrBlank() -> state.service.lastError.orEmpty()
        isActive && primaryNode != null -> buildString {
            append(primaryNode.name)
            primaryDiag?.lastRttMs?.let { append(" · $it ms") }
        }
        isActive -> stringResource(R.string.home_sub_running)
        else -> stringResource(R.string.home_sub_stopped)
    }

    val scopeLabel = when (val s = state.profile.scope) {
        ScopeConfig.AllApps -> stringResource(R.string.scope_all_short)
        is ScopeConfig.DenyList -> "${stringResource(R.string.scope_deny_short)} (${s.packages.size})"
        is ScopeConfig.AllowList -> "${stringResource(R.string.scope_allow_short)} (${s.packages.size})"
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isWide = maxWidth >= 600.dp

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 18.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            if (isOffline) {
                QuietAlertStrip(
                    title = stringResource(R.string.offline_title),
                    body = stringResource(R.string.offline_body),
                    tone = SemanticTone.BLOCKED,
                    actionLabel = stringResource(R.string.action_retry_check),
                    onAction = onRetryNetworkCheck,
                )
            }

            if (state.service.networkState.captivePortal) {
                val remainingSecs = bypassPolicy?.let { ((it.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L) } ?: 0L
                val isBypassActive = remainingSecs > 0L
                QuietAlertStrip(
                    title = stringResource(R.string.captive_title),
                    body = if (isBypassActive) {
                        stringResource(R.string.captive_bypass_active, remainingSecs)
                    } else {
                        stringResource(R.string.captive_body)
                    },
                    tone = SemanticTone.DEGRADED,
                    actionLabel = if (isBypassActive) {
                        stringResource(R.string.captive_restore_block)
                    } else {
                        stringResource(R.string.captive_temp_allow)
                    },
                    onAction = if (isBypassActive) onRestoreCaptiveBlock else onGrantCaptiveBypass,
                    progress = if (isBypassActive) (remainingSecs.toFloat() / 300f) else null,
                    reducedMotion = state.dev.reducedMotion,
                )
            }

            if (state.service.networkState.privateDnsMode == "strict") {
                QuietAlertStrip(
                    title = stringResource(R.string.pdns_conflict_title, state.service.networkState.privateDnsServer.orEmpty()),
                    body = stringResource(R.string.pdns_conflict_body),
                    tone = SemanticTone.DEGRADED,
                    actionLabel = stringResource(R.string.prot_open_network_settings),
                    onAction = { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) },
                )
            }

            @Composable
            fun leftPane(modifier: Modifier = Modifier) {
                Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(20.dp)) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        BootfiLogo(size = 84.dp, tint = toneForeground(tone))
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = statusLabel,
                                style = MaterialTheme.typography.headlineMedium,
                                color = colors.fg,
                                textAlign = TextAlign.Center,
                            )
                            Text(
                                text = heroSubtitle,
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.fgMuted,
                                textAlign = TextAlign.Center,
                            )
                        }

                        if (isActive) {
                            OutlinedButton(
                                onClick = onToggleVpn,
                                enabled = !isStarting,
                                shape = RoundedCornerShape(999.dp),
                                border = BorderStroke(colors.borderWidth, colors.errFg),
                                modifier = Modifier
                                    .widthIn(max = 300.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            ) {
                                if (isStarting) {
                                    QuietSpinner(color = colors.errFg, reducedMotion = state.dev.reducedMotion)
                                } else {
                                    Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, tint = colors.errFg, modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = if (isStarting) stringResource(R.string.status_starting) else stringResource(R.string.action_stop),
                                    color = colors.errFg,
                                )
                            }
                        } else {
                            Button(
                                onClick = onToggleVpn,
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier
                                    .widthIn(max = 300.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            ) {
                                Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(stringResource(R.string.action_start))
                            }
                        }

                        if (state.service.runState == VpnRunState.DEGRADED_BLOCKING) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = onProbeAllNodes, modifier = Modifier.heightIn(min = 44.dp)) {
                                    Text(stringResource(R.string.action_probe_all), color = colors.accentFg)
                                }
                                TextButton(onClick = onNavigateConnections, modifier = Modifier.heightIn(min = 44.dp)) {
                                    Text(stringResource(R.string.action_nodes), color = colors.accentFg)
                                }
                            }
                        }
                    }

                    QuietSectionHeader(title = stringResource(R.string.home_state_title), showTopDivider = true)
                    Column {
                        QuietRow(
                            title = stringResource(R.string.home_flows_summary, state.service.diagnostics.activeFlows, state.service.diagnostics.blockedFlows),
                            trailing = null,
                        )
                        QuietRow(
                            title = stringResource(R.string.home_traffic_row),
                            trailing = {
                                Text(
                                    text = "${formatBytesHuman(state.service.diagnostics.totalUpBytes)} / ${formatBytesHuman(state.service.diagnostics.totalDownBytes)}",
                                    style = BootfiMonoStyle,
                                    color = colors.fgMuted,
                                )
                            },
                        )
                        QuietRow(
                            title = stringResource(R.string.apps_scope_title),
                            onClick = onNavigateApps,
                            trailing = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(scopeLabel, style = MaterialTheme.typography.labelMedium, color = colors.fg)
                                    Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
                                }
                            },
                        )
                        QuietRow(
                            title = "Always-on / Lockdown",
                            onClick = onNavigateProtection,
                            trailing = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = "${if (state.service.isAlwaysOn) stringResource(R.string.yes) else stringResource(R.string.no)} / ${if (state.service.isLockdownEnabled) stringResource(R.string.yes) else stringResource(R.string.no)}",
                                        style = BootfiMonoStyle,
                                        color = colors.fg,
                                    )
                                    Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
                                }
                            },
                        )
                        QuietRow(
                            title = stringResource(R.string.home_profile_row),
                            showDivider = false,
                            onClick = onNavigateProfiles,
                            trailing = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("${state.profile.name} · r${state.profile.revision}", style = MaterialTheme.typography.labelMedium, color = colors.fg)
                                    Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
                                }
                            },
                        )
                    }
                }
            }

            @Composable
            fun rightPane(modifier: Modifier = Modifier, showTopDivider: Boolean) {
                Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    QuietSectionHeader(
                        title = stringResource(R.string.home_nodes_card),
                        showTopDivider = showTopDivider,
                        trailing = {
                            TextButton(onClick = onNavigateConnections, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.home_routes_all), color = colors.accentFg)
                            }
                        },
                    )
                    val sortedNodes = state.profile.nodes.sortedBy { it.priority }
                    Column {
                        sortedNodes.forEachIndexed { idx, node ->
                            val diag = state.service.diagnostics.nodes[node.id]
                            val health = diag?.parsedHealth()?.first ?: NodeHealthBadge.UNKNOWN
                            val (label, nodeTone) = when {
                                !node.enabled -> stringResource(R.string.disabled) to SemanticTone.NEUTRAL
                                health == NodeHealthBadge.HEALTHY -> {
                                    val rtt = diag?.lastRttMs?.let { "$it ms" } ?: stringResource(R.string.health_healthy)
                                    rtt to SemanticTone.PROTECTED
                                }
                                health == NodeHealthBadge.COOLDOWN -> stringResource(R.string.health_cooldown) to SemanticTone.WARNING
                                health == NodeHealthBadge.NEEDS_FIX -> stringResource(R.string.health_needs_fix) to SemanticTone.BLOCKED
                                else -> stringResource(R.string.enabled) to SemanticTone.DIRECT
                            }
                            QuietRow(
                                title = node.name,
                                subtitle = stringResource(R.string.node_stats_line, diag?.successCount ?: 0, diag?.failureCount ?: 0),
                                monoSubtitle = true,
                                showDivider = idx < sortedNodes.lastIndex,
                                onClick = onNavigateConnections,
                                trailing = { InlineStatusTag(text = label, tone = nodeTone, mono = true) },
                            )
                        }
                    }
                }
            }

            if (isWide) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(28.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    leftPane(Modifier.weight(1f))
                    rightPane(Modifier.weight(1f), showTopDivider = false)
                }
            } else {
                leftPane(Modifier.fillMaxWidth())
                rightPane(Modifier.fillMaxWidth(), showTopDivider = true)
            }
        }
    }
}
