package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.LockdownStopDialog
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import org.bootfi.android.ui.components.WarningBanner
import org.bootfi.android.ui.theme.StateBlocked

@Composable
fun HomeScreen(
    state: MainUiState,
    onToggleVpn: () -> Unit,
    onConfirmLockdownStop: () -> Unit,
    onDismissLockdownStop: () -> Unit,
    onNavigateConnections: () -> Unit,
    onNavigateDiagnostics: () -> Unit,
    onGrantCaptiveBypass: () -> Unit,
    onRestoreCaptiveBlock: () -> Unit,
) {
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

    if (state.showLockdownStopDialog) {
        LockdownStopDialog(
            onConfirmStop = onConfirmLockdownStop,
            onDismiss = onDismissLockdownStop,
        )
    }

    val (statusLabel, tone) = when (state.service.runState) {
        VpnRunState.RUNNING -> stringResource(R.string.status_running) to SemanticTone.PROTECTED
        VpnRunState.DEGRADED_BLOCKING -> stringResource(R.string.status_degraded) to SemanticTone.WARNING
        VpnRunState.STARTING -> stringResource(R.string.status_starting) to SemanticTone.DIRECT
        VpnRunState.ERROR -> stringResource(R.string.status_error) to SemanticTone.BLOCKED
        VpnRunState.STOPPED -> stringResource(R.string.status_stopped) to SemanticTone.NEUTRAL
    }

    val isActive = state.service.runState == VpnRunState.RUNNING ||
        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
        state.service.runState == VpnRunState.STARTING

    val scopeLabel = when (val s = state.profile.scope) {
        ScopeConfig.AllApps -> stringResource(R.string.scope_all_short)
        is ScopeConfig.DenyList -> "${stringResource(R.string.scope_deny_short)} (${s.packages.size})"
        is ScopeConfig.AllowList -> "${stringResource(R.string.scope_allow_short)} (${s.packages.size})"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (state.service.networkState.captivePortal) {
            val bypassRemainingSecs = bypassPolicy?.let { ((it.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L) } ?: 0L
            val isBypassActive = bypassRemainingSecs > 0L
            WarningBanner(
                title = stringResource(R.string.captive_title),
                body = if (isBypassActive) {
                    stringResource(R.string.captive_bypass_active, bypassRemainingSecs)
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
            )
        }

        if (state.service.networkState.privateDnsMode == "strict") {
            WarningBanner(
                title = stringResource(
                    R.string.pdns_conflict_title,
                    state.service.networkState.privateDnsServer.orEmpty(),
                ),
                body = stringResource(R.string.pdns_conflict_body),
                tone = SemanticTone.DEGRADED,
                actionLabel = stringResource(R.string.prot_open_network_settings),
                onAction = {
                    context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                },
            )
        }

        SectionCard(
            title = stringResource(R.string.home_service_card),
            badge = { StatusBadge(text = statusLabel, tone = tone) },
        ) {
            state.service.lastError?.let { err ->
                Text(text = err, color = StateBlocked, style = MaterialTheme.typography.bodyMedium)
            }
            if (state.service.runState == VpnRunState.DEGRADED_BLOCKING) {
                val latestReason = state.service.recentEvents
                    .firstOrNull { it.isBlockAction || it.reason != null }
                    ?.reason
                if (latestReason != null) {
                    Text(
                        text = stringResource(R.string.home_degraded_reason, latestReason),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            Text(
                text = stringResource(
                    R.string.home_flows_summary,
                    state.service.diagnostics.activeFlows,
                    state.service.diagnostics.blockedFlows,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = stringResource(R.string.home_scope_line, scopeLabel),
                style = MaterialTheme.typography.labelMedium,
            )
            Text(
                text = stringResource(
                    R.string.home_lockdown_line,
                    if (state.service.isAlwaysOn) stringResource(R.string.yes) else stringResource(R.string.no),
                    if (state.service.isLockdownEnabled) stringResource(R.string.yes) else stringResource(R.string.no),
                ),
                style = MaterialTheme.typography.labelMedium,
            )
            Button(
                onClick = onToggleVpn,
                modifier = Modifier.fillMaxWidth(),
                colors = if (isActive) {
                    ButtonDefaults.buttonColors(containerColor = StateBlocked)
                } else {
                    ButtonDefaults.buttonColors()
                },
            ) {
                Text(
                    if (isActive) {
                        stringResource(R.string.action_stop)
                    } else {
                        stringResource(R.string.action_start)
                    },
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onNavigateConnections,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_nodes))
                }
                OutlinedButton(
                    onClick = onNavigateDiagnostics,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_diagnostics))
                }
            }
        }

        SectionCard(title = stringResource(R.string.home_nodes_card)) {
            state.profile.nodes.sortedBy { it.priority }.forEach { node ->
                val diag = state.service.diagnostics.nodes[node.id]
                val health = diag?.parsedHealth()?.first ?: NodeHealthBadge.UNKNOWN
                val (badgeLabel, badgeTone) = when {
                    !node.enabled -> stringResource(R.string.disabled) to SemanticTone.NEUTRAL
                    health == NodeHealthBadge.HEALTHY -> {
                        val rtt = diag?.lastRttMs?.let { " · ${it}ms" }.orEmpty()
                        "${stringResource(R.string.health_healthy)}$rtt" to SemanticTone.PROTECTED
                    }
                    health == NodeHealthBadge.COOLDOWN ->
                        stringResource(R.string.health_cooldown) to SemanticTone.WARNING
                    health == NodeHealthBadge.NEEDS_FIX ->
                        stringResource(R.string.health_needs_fix) to SemanticTone.BLOCKED
                    else -> stringResource(R.string.enabled) to SemanticTone.DIRECT
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(node.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = if (node.enabled) {
                                stringResource(
                                    R.string.node_stats_line,
                                    diag?.successCount ?: 0,
                                    diag?.failureCount ?: 0,
                                )
                            } else {
                                stringResource(R.string.node_disabled)
                            },
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                    StatusBadge(text = badgeLabel, tone = badgeTone)
                }
            }
        }
    }
}
