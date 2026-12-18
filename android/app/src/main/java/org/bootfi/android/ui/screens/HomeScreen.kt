package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.service.ApplyPhase
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.SurfacePrimaryAction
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
import org.bootfi.android.ui.components.ServiceDetailSheet
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.components.toneForeground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
fun HomeScreen(
    state: MainUiState,
    hasVpnConsent: Boolean = true,
    onToggleVpn: () -> Unit,
    onOpenRecovery: () -> Unit = {},
    onProbeAllNodes: () -> Unit,
    onRetryNetworkCheck: () -> Unit,
    onRetuneStrategiesNow: () -> Unit,
    onCancelAutoTune: () -> Unit,
    onRestoreAutonomousMode: () -> Unit,
    onNavigateApps: () -> Unit,
    onNavigateConnections: () -> Unit,
    onNavigateProtection: () -> Unit,
    onNavigateProfiles: () -> Unit,
    onNavigateNetworkSettings: () -> Unit,
    onApplyBuiltinPreset: (String) -> Unit,
    onGrantCaptiveBypass: () -> Unit,
    onRestoreCaptiveBlock: () -> Unit,
    onRevertAutoTuneOverride: () -> Unit = {},
    onPromoteAutoTuneOverride: () -> Unit = {},
    onEnableCfProxyAndRetune: () -> Unit = {},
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

    val projection = BootfiSurfaceProjection.project(
        service = state.service,
        profileLoadResult = state.profileLoadResult,
        hasVpnConsent = hasVpnConsent,
    )
    val isStarting = state.service.runState == VpnRunState.STARTING
    val isBusyTransition = state.service.runState == VpnRunState.STARTING ||
        state.service.runState == VpnRunState.RECONFIGURING ||
        state.service.runState == VpnRunState.STOPPING
    val isActive = state.service.runState == VpnRunState.RUNNING ||
        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
        isBusyTransition
    val isOffline = state.dev.simulateOffline || state.service.networkState.transport == "none"

    val (statusLabel, tone) = when {
        projection.primaryAction == SurfacePrimaryAction.OPEN_RECOVERY ->
            stringResource(R.string.recovery_title) to SemanticTone.BLOCKED
        isOffline -> stringResource(R.string.offline_title) to SemanticTone.BLOCKED
        state.service.runState == VpnRunState.RUNNING -> stringResource(R.string.status_running) to SemanticTone.PROTECTED
        state.service.runState == VpnRunState.DEGRADED_BLOCKING -> stringResource(R.string.status_degraded) to SemanticTone.WARNING
        state.service.runState == VpnRunState.RECONFIGURING -> stringResource(R.string.status_reconfiguring) to SemanticTone.DIRECT
        state.service.runState == VpnRunState.STOPPING -> stringResource(R.string.status_stopping) to SemanticTone.NEUTRAL
        state.service.runState == VpnRunState.AWAITING_PERMISSION -> stringResource(R.string.status_awaiting_permission) to SemanticTone.WARNING
        isStarting -> stringResource(R.string.status_starting) to SemanticTone.DIRECT
        state.service.runState == VpnRunState.ERROR -> stringResource(R.string.status_error) to SemanticTone.BLOCKED
        else -> stringResource(R.string.status_stopped) to SemanticTone.NEUTRAL
    }

    val scopeLabel = when (val s = state.profile.scope) {
        ScopeConfig.AllApps -> stringResource(R.string.scope_all_short)
        is ScopeConfig.DenyList -> "${stringResource(R.string.scope_deny_short)} (${pluralStringResource(R.plurals.apps_selected_plurals, s.packages.size, s.packages.size)})"
        is ScopeConfig.AllowList -> "${stringResource(R.string.scope_allow_short)} (${pluralStringResource(R.plurals.apps_selected_plurals, s.packages.size, s.packages.size)})"
    }

    val heroSubtitle = when {
        projection.primaryAction == SurfacePrimaryAction.OPEN_RECOVERY ->
            stringResource(R.string.error_recovery_required)
        isOffline -> stringResource(R.string.offline_body)
        state.service.runState == VpnRunState.RECONFIGURING -> stringResource(R.string.notif_reconfiguring)
        state.service.runState == VpnRunState.STOPPING -> stringResource(R.string.notif_stopping)
        state.service.runState == VpnRunState.AWAITING_PERMISSION -> stringResource(R.string.error_vpn_revoked)
        isStarting -> stringResource(R.string.notif_starting)
        state.service.runState == VpnRunState.DEGRADED_BLOCKING && !state.service.lastError.isNullOrBlank() -> state.service.lastError.orEmpty()
        state.service.runState == VpnRunState.ERROR && !state.service.lastError.isNullOrBlank() -> state.service.lastError.orEmpty()
        isActive -> stringResource(R.string.home_scope_active_fmt, scopeLabel)
        else -> stringResource(R.string.home_sub_stopped)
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
            if (projection.hasPendingUnappliedRevision) {
                QuietAlertStrip(
                    title = stringResource(R.string.apply_pending_title),
                    body = stringResource(
                        R.string.apply_pending_body_fmt,
                        projection.appliedRevision ?: 0L,
                        projection.desiredRevision,
                    ),
                    tone = SemanticTone.WARNING,
                    actionLabel = stringResource(R.string.action_compare),
                    onAction = onNavigateProfiles,
                )
            }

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

            if (state.profile.nodes.none { it.enabled && it.kind !is NodeKind.Direct }) {
                QuietAlertStrip(
                    title = stringResource(R.string.home_apply_preset_title),
                    body = stringResource(R.string.home_apply_preset_body),
                    tone = SemanticTone.DIRECT,
                    actionLabel = stringResource(R.string.home_apply_preset_action),
                    onAction = { onApplyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) },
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

                        if (projection.primaryAction == SurfacePrimaryAction.OPEN_RECOVERY) {
                            Button(
                                onClick = onOpenRecovery,
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = colors.bg),
                                modifier = Modifier
                                    .widthIn(max = 300.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            ) {
                                Text(stringResource(R.string.action_open_recovery))
                            }
                        } else if (isActive) {
                            val stopVpnLabel = stringResource(R.string.action_stop)
                            OutlinedButton(
                                onClick = onToggleVpn,
                                enabled = !isBusyTransition,
                                shape = RoundedCornerShape(999.dp),
                                border = BorderStroke(colors.borderWidth, colors.errFg),
                                modifier = Modifier
                                    .widthIn(max = 300.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .semantics { contentDescription = stopVpnLabel }
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            ) {
                                if (isBusyTransition) {
                                    QuietSpinner(color = colors.errFg, reducedMotion = state.dev.reducedMotion)
                                } else {
                                    Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, tint = colors.errFg, modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = when (state.service.runState) {
                                        VpnRunState.STARTING -> stringResource(R.string.status_starting)
                                        VpnRunState.RECONFIGURING -> stringResource(R.string.status_reconfiguring)
                                        VpnRunState.STOPPING -> stringResource(R.string.status_stopping)
                                        else -> stringResource(R.string.action_stop)
                                    },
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
                                Text(
                                    text = if (projection.primaryAction == SurfacePrimaryAction.REQUEST_VPN_CONSENT) {
                                        stringResource(R.string.action_allow_vpn)
                                    } else {
                                        stringResource(R.string.action_start)
                                    },
                                )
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

                    QuietSectionHeader(title = stringResource(R.string.home_autotune_title), showTopDivider = true)
                    HomeAutoTuneSection(
                        state = state,
                        onRetuneStrategiesNow = onRetuneStrategiesNow,
                        onCancelAutoTune = onCancelAutoTune,
                        onRestoreAutonomousMode = onRestoreAutonomousMode,
                        onNavigateNetworkSettings = onNavigateNetworkSettings,
                        onNavigateProfiles = onNavigateProfiles,
                        onRevertAutoTuneOverride = onRevertAutoTuneOverride,
                        onPromoteAutoTuneOverride = onPromoteAutoTuneOverride,
                        onEnableCfProxyAndRetune = onEnableCfProxyAndRetune,
                    )

                    val trafficShare = TrafficShareCalculator.compute(state.service.diagnostics)
                    val dnsObs = state.service.diagnostics.dnsStatus
                    QuietSectionHeader(title = stringResource(R.string.home_traffic_flow_title), showTopDivider = true)
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (!trafficShare.hasByteData && !trafficShare.hasFlowData &&
                            trafficShare.blockedFlows == 0L && trafficShare.cancelledFlows == 0L
                        ) {
                            Text(
                                text = stringResource(R.string.home_traffic_no_obs),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        } else {
                            if (trafficShare.hasByteData) {
                                Text(
                                    text = stringResource(
                                        R.string.home_traffic_share_bytes_fmt,
                                        trafficShare.directBytePct,
                                        formatBytesHuman(trafficShare.directBytes),
                                        trafficShare.tunnelBytePct,
                                        formatBytesHuman(trafficShare.tunnelBytes),
                                    ),
                                    style = BootfiMonoStyle,
                                    color = colors.fg,
                                )
                            }
                            Text(
                                text = stringResource(
                                    R.string.home_traffic_share_flows_fmt,
                                    trafficShare.directFlows,
                                    trafficShare.tunnelFlows,
                                    trafficShare.blockedFlows,
                                    trafficShare.cancelledFlows,
                                ),
                                style = BootfiMonoStyle,
                                color = colors.fgMuted,
                            )
                            if (trafficShare.queueDropsFull > 0L || trafficShare.queueDropsClosed > 0L || trafficShare.dnsFailedFlows > 0L) {
                                Text(
                                    text = stringResource(
                                        R.string.home_traffic_drops_fmt,
                                        trafficShare.queueDropsFull,
                                        trafficShare.queueDropsClosed,
                                        trafficShare.dnsFailedFlows,
                                    ),
                                    style = BootfiMonoStyle,
                                    color = colors.warnFg,
                                )
                            }
                        }
                        QuietRow(
                            title = stringResource(R.string.home_dns_row_title),
                            subtitle = dnsObs?.let {
                                if (it.usingFallback) {
                                    "${it.providerLabel} (${it.transport} · ${it.fallbackReason ?: "backup"})"
                                } else {
                                    "${it.providerLabel} (${it.transport})"
                                }
                            } ?: stringResource(R.string.home_dns_no_obs),
                            showDivider = false,
                            onClick = onNavigateProtection,
                            trailing = {
                                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
                            },
                        )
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
                        val applyLabel = when (state.service.applyStatus.phase) {
                            ApplyPhase.SAVED_STOPPED -> stringResource(R.string.apply_phase_saved_stopped)
                            ApplyPhase.APPLYING -> stringResource(R.string.apply_phase_applying)
                            ApplyPhase.APPLIED_UNVERIFIED -> stringResource(R.string.apply_phase_unverified)
                            ApplyPhase.OBSERVING -> stringResource(R.string.apply_phase_observing)
                            ApplyPhase.CONFIRMED -> stringResource(R.string.apply_phase_confirmed)
                            ApplyPhase.APPLY_FAILED -> stringResource(R.string.apply_phase_failed)
                            ApplyPhase.RECOVERY_REQUIRED -> stringResource(R.string.error_recovery_required)
                        }
                        QuietRow(
                            title = stringResource(R.string.home_profile_row),
                            subtitle = applyLabel,
                            showDivider = false,
                            onClick = onNavigateProfiles,
                            trailing = {
                                Row(
                                    modifier = Modifier.widthIn(max = 210.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = "${state.profile.name} · r${state.profile.revision}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = colors.fg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false),
                                    )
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HomeAutoTuneSection(
    state: MainUiState,
    onRetuneStrategiesNow: () -> Unit,
    onCancelAutoTune: () -> Unit,
    onRestoreAutonomousMode: () -> Unit,
    onNavigateNetworkSettings: () -> Unit,
    onNavigateProfiles: () -> Unit,
    onRevertAutoTuneOverride: () -> Unit,
    onPromoteAutoTuneOverride: () -> Unit,
    onEnableCfProxyAndRetune: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val auto = state.service.autoTune
    val isManual = state.strategyControlMode == StrategyControlMode.MANUAL
    var sheetBadge by remember { mutableStateOf<AutoTuneServiceBadge?>(null) }

    val transportLabel = when (state.service.networkState.transport.lowercase()) {
        "wifi" -> stringResource(R.string.net_transport_wifi)
        "cellular" -> stringResource(R.string.net_transport_cellular)
        "ethernet" -> stringResource(R.string.net_transport_ethernet)
        else -> stringResource(R.string.net_transport_other)
    }
    val primaryCompat = state.profile.nodes
        .sortedBy { it.priority }
        .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
        ?.kind as? NodeKind.LocalCompat
    val activeStrategyName = (auto.activeGlobalMode.takeIf { auto.services.isNotEmpty() }
        ?: primaryCompat?.desyncMode
        ?: TcpDesyncMode.AUTO).name

    val services: List<AutoTuneServiceBadge> = if (auto.services.isNotEmpty()) {
        auto.services
    } else {
        AutonomousStrategyPlanner.buildServiceBadges(
            report = state.availabilityDiagReport,
            learned = null,
            profile = state.profile,
        )
    }
    val allServicesIpBlocked = services.isNotEmpty() && services.all { it.status == "ip_block" }

    val isProbingNow = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null
    val effectivePhase = when {
        isManual -> AutoTunePhase.MANUAL_OVERRIDE
        isProbingNow -> AutoTunePhase.PROBING
        else -> auto.phase
    }
    val (badgeLabel, badgeTone) = when (effectivePhase) {
        AutoTunePhase.MANUAL_OVERRIDE -> stringResource(R.string.autotune_badge_manual) to SemanticTone.WARNING
        AutoTunePhase.PROBING -> stringResource(R.string.autotune_badge_probing) to SemanticTone.DIRECT
        AutoTunePhase.APPLIED, AutoTunePhase.RESTORED_CACHE -> stringResource(R.string.autotune_badge_auto) to SemanticTone.PROTECTED
        AutoTunePhase.PARTIAL -> if (allServicesIpBlocked) {
            stringResource(R.string.autotune_badge_ip_block) to SemanticTone.BLOCKED
        } else {
            stringResource(R.string.autotune_badge_partial) to SemanticTone.WARNING
        }
        AutoTunePhase.DEGRADED_RETRY -> stringResource(R.string.autotune_badge_retry) to SemanticTone.WARNING
        AutoTunePhase.OFFLINE -> stringResource(R.string.autotune_badge_offline) to SemanticTone.BLOCKED
        else -> stringResource(R.string.autotune_badge_auto) to SemanticTone.NEUTRAL
    }
    val headline = when (effectivePhase) {
        AutoTunePhase.MANUAL_OVERRIDE -> stringResource(R.string.autotune_phase_manual)
        AutoTunePhase.PROBING -> stringResource(R.string.autotune_phase_probing_fmt, transportLabel)
        AutoTunePhase.APPLIED -> stringResource(R.string.autotune_phase_applied_fmt, transportLabel, activeStrategyName)
        AutoTunePhase.PARTIAL -> if (allServicesIpBlocked) {
            stringResource(R.string.autotune_phase_ip_block_fmt, transportLabel)
        } else {
            stringResource(R.string.autotune_phase_partial_fmt, transportLabel, activeStrategyName)
        }
        AutoTunePhase.RESTORED_CACHE -> stringResource(R.string.autotune_phase_cached_fmt, transportLabel, activeStrategyName)
        AutoTunePhase.DEGRADED_RETRY -> stringResource(R.string.autotune_phase_degraded_fmt, transportLabel)
        AutoTunePhase.OFFLINE -> stringResource(R.string.autotune_phase_offline)
        AutoTunePhase.EXTERNAL_PROXY -> stringResource(R.string.autotune_phase_external, transportLabel)
        AutoTunePhase.IDLE -> if (
            state.service.runState == VpnRunState.RUNNING ||
            state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
            state.service.runState == VpnRunState.RECONFIGURING
        ) {
            stringResource(R.string.autotune_phase_idle_running, transportLabel)
        } else {
            stringResource(R.string.autotune_phase_idle, transportLabel)
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        val activeDomainProfiles = state.profile.domainProfiles
            .filter { it.enabled }
        if (state.profile.domainProfiles.isNotEmpty()) {
            val precedenceTag = when (state.profile.rulePrecedence) {
                RulePrecedenceMode.APP_RULES_FIRST -> stringResource(R.string.home_precedence_apps_short)
                RulePrecedenceMode.DOMAIN_PROFILES_FIRST -> stringResource(R.string.home_precedence_domains_short)
            }
            val namesSummary = if (activeDomainProfiles.isEmpty()) {
                stringResource(R.string.home_profiles_none_active)
            } else {
                activeDomainProfiles.joinToString(" · ") { it.name }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.surface)
                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                    .clickable(onClick = onNavigateProfiles)
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(
                            R.string.home_profiles_summary_fmt,
                            activeDomainProfiles.size,
                            state.profile.domainProfiles.size,
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.fg,
                    )
                    Text(
                        text = "$namesSummary · $precedenceTag",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                    contentDescription = null,
                    tint = colors.fgMuted,
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth().padding(end = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isProbingNow) {
                    QuietSpinner(color = colors.accentFg, reducedMotion = state.dev.reducedMotion)
                } else {
                    StatusDot(tone = badgeTone)
                }
                Text(
                    text = headline,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fg,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
            }
            InlineStatusTag(text = badgeLabel, tone = badgeTone)
        }

        if (isProbingNow) {
            val stageLabel = when (auto.currentStage) {
                "doh" -> stringResource(R.string.autotune_stage_doh)
                "direct" -> stringResource(R.string.autotune_stage_direct)
                "wave0", "wave1" -> stringResource(R.string.autotune_stage_wave1)
                "wave2" -> stringResource(R.string.autotune_stage_wave2)
                "verify_only" -> stringResource(R.string.autotune_stage_verify)
                "external_nodes", "proxy_relay" -> stringResource(R.string.autotune_stage_external_nodes)
                "cf_proxy" -> stringResource(R.string.autotune_stage_cf_proxy)
                "done" -> stringResource(R.string.autotune_stage_done)
                "cancelled" -> stringResource(R.string.autotune_stage_cancelled)
                else -> stringResource(R.string.autotune_stage_direct)
            }
            val pct = auto.progressPct.coerceIn(4, 100)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stageLabel,
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.fgMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "$pct% · ${(auto.probingElapsedMs / 1000.0).let { "%.1fs".format(it) }}",
                        style = BootfiMonoStyle,
                        color = colors.accentFg,
                    )
                }
                LinearProgressIndicator(
                    progress = { pct / 100f },
                    color = colors.accent,
                    trackColor = colors.border,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp)
                        .clip(RoundedCornerShape(999.dp)),
                )
            }
        }

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            services.forEach { svc ->
                val svcOutage = svc.status == "outage" || svc.rootCause == BlockRootCause.SERVICE_OUTAGE
                val svcBlocked = !svcOutage && (
                    svc.status.contains("block") ||
                        svc.status.startsWith("dpi_") ||
                        svc.status == "dns_poison" ||
                        svc.status == "mitm" ||
                        svc.status == "offline"
                    )
                val svcRuntimeDegraded = !svc.isProbing && !svcOutage && !svcBlocked && svc.runtimeDegraded
                val svcPassing = !svc.isProbing && !svcOutage && !svcBlocked && !svcRuntimeDegraded && (
                    svc.status == "ok" ||
                        svc.status == "ws" ||
                        svc.status == "proxy" ||
                        svc.status == "wss_relay" ||
                        svc.strategy != null ||
                        (svc.status != "probing" && svc.status != "cancelled")
                    )
                val svcTone = when {
                    svc.isProbing -> SemanticTone.DIRECT
                    svcOutage || svcRuntimeDegraded -> SemanticTone.WARNING
                    svcBlocked -> SemanticTone.BLOCKED
                    svcPassing -> SemanticTone.PROTECTED
                    else -> SemanticTone.NEUTRAL
                }
                val isSelected = sheetBadge?.category == svc.category
                val causeSuffix = svc.rootCause
                    ?.takeIf { it != BlockRootCause.NONE }
                    ?.let { cause ->
                        when (cause) {
                            BlockRootCause.NONE -> ""
                            BlockRootCause.DNS_POISONED -> " · dns"
                            BlockRootCause.PATH_DPI_TLS -> " · dpi"
                            BlockRootCause.PATH_DPI_16K_THROTTLE -> " · 16k"
                            BlockRootCause.PATH_IP_BLOCKED -> " · ip"
                            BlockRootCause.PATH_CERT_MITM -> " · mitm"
                            BlockRootCause.SERVICE_GEO_BLOCKED -> " · geo"
                            BlockRootCause.SERVICE_WAF_CHALLENGE -> " · waf"
                            BlockRootCause.BOTH_PATH_AND_SERVICE -> " · dpi+geo"
                            BlockRootCause.SERVICE_OUTAGE -> " · 5xx"
                            BlockRootCause.NETWORK_OFFLINE -> " · offline"
                        }
                    }
                    .orEmpty()
                val chipText = when {
                    svc.isProbing -> "${svc.label}: ${stringResource(R.string.autotune_svc_probing)}"
                    svcRuntimeDegraded -> "${svc.label} ⚠ ${stringResource(R.string.autotune_badge_runtime_degraded)}"
                    svcOutage -> "${svc.label} ! ${stringResource(R.string.avail_status_outage)}"
                    svc.rttMs != null && svcPassing -> "${svc.label} ✓ ${svc.status} · ${svc.rttMs}ms"
                    svcPassing && svc.status != "auto" && svc.status != "ws+auto" -> "${svc.label} ✓ ${svc.status}"
                    svcBlocked -> "${svc.label} ✗ ${svc.status}$causeSuffix"
                    else -> "${svc.label}: ${svc.status}"
                }
                Row(
                    modifier = Modifier
                        .heightIn(min = 38.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(
                            when {
                                isSelected -> colors.accentSoft
                                svcRuntimeDegraded -> colors.warnBg
                                else -> colors.surface
                            },
                        )
                        .border(
                            colors.borderWidth,
                            when {
                                isSelected -> colors.accentBorder
                                svcRuntimeDegraded -> colors.warnFg.copy(alpha = 0.45f)
                                else -> colors.border
                            },
                            RoundedCornerShape(8.dp),
                        )
                        .clickable {
                            sheetBadge = svc
                        }
                        .padding(horizontal = 9.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (svc.isProbing) {
                        QuietSpinner(color = colors.accentFg, size = 11.dp, reducedMotion = state.dev.reducedMotion)
                    } else {
                        StatusDot(tone = svcTone)
                    }
                    Text(
                        text = chipText,
                        style = BootfiMonoStyle,
                        color = when {
                            isSelected -> colors.accentFg
                            svcRuntimeDegraded -> colors.warnFg
                            else -> colors.fg
                        },
                    )
                }
            }
        }

        sheetBadge?.let { activeBadge ->
            ServiceDetailSheet(
                badge = activeBadge,
                configuredMode = primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
                lastReport = auto.lastReport ?: state.availabilityDiagReport,
                lastUpdatedMs = auto.lastUpdatedMs,
                onRunCheckOnce = onRetuneStrategiesNow,
                onOpenNetworkSettings = onNavigateNetworkSettings,
                onDismiss = { sheetBadge = null },
            )
        }

        state.activeAutoOverride?.let { ov ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.surface, RoundedCornerShape(8.dp))
                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = stringResource(R.string.home_override_title),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fg,
                )
                Text(
                    text = stringResource(R.string.home_override_body_fmt, ov.desyncMode.name.lowercase()),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = onRevertAutoTuneOverride, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text(stringResource(R.string.home_override_revert), color = colors.warnFg)
                    }
                    TextButton(onClick = onPromoteAutoTuneOverride, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text(stringResource(R.string.home_override_promote), color = colors.accentFg)
                    }
                }
            }
        }

        if (!isProbingNow && allServicesIpBlocked) {
            val canOneTapCf = !state.privacyConsents.allowExternalCfProxyRelay
            QuietAlertStrip(
                title = stringResource(R.string.home_all_ip_block_title),
                body = stringResource(R.string.home_all_ip_block_body),
                tone = SemanticTone.BLOCKED,
                actionLabel = stringResource(
                    if (canOneTapCf) R.string.home_cf_proxy_enable_action else R.string.home_tg_ip_block_action,
                ),
                onAction = if (canOneTapCf) onEnableCfProxyAndRetune else onNavigateNetworkSettings,
            )
        } else if (!isProbingNow &&
            services.any { it.category == "telegram" && it.status == "ip_block" } &&
            primaryCompat?.telegramWsRelayUrl.isNullOrBlank()
        ) {
            val canOneTapCf = !state.privacyConsents.allowExternalCfProxyRelay
            QuietAlertStrip(
                title = stringResource(if (canOneTapCf) R.string.home_tg_cf_proxy_title else R.string.home_tg_ip_block_title),
                body = stringResource(if (canOneTapCf) R.string.home_tg_cf_proxy_body else R.string.home_tg_ip_block_body),
                tone = SemanticTone.WARNING,
                actionLabel = stringResource(
                    if (canOneTapCf) R.string.home_cf_proxy_enable_action else R.string.home_tg_ip_block_action,
                ),
                onAction = if (canOneTapCf) onEnableCfProxyAndRetune else onNavigateNetworkSettings,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (isProbingNow) {
                val stopCheckDesc = stringResource(R.string.autotune_action_stop)
                TextButton(
                    onClick = onCancelAutoTune,
                    modifier = Modifier
                        .heightIn(min = 44.dp)
                        .semantics { contentDescription = stopCheckDesc },
                ) {
                    Text(stopCheckDesc, color = colors.errFg)
                }
            } else if (isManual) {
                TextButton(
                    onClick = onRestoreAutonomousMode,
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.autotune_action_restore_auto), color = colors.accentFg)
                }
            } else {
                TextButton(
                    onClick = onRetuneStrategiesNow,
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.autotune_action_retune), color = colors.accentFg)
                }
            }
            TextButton(
                onClick = onNavigateNetworkSettings,
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.autotune_action_configure), color = colors.fgMuted)
            }
            Spacer(Modifier.weight(1f))
            auto.lastRunElapsedMs?.let { ms ->
                Text("${ms}ms", style = BootfiMonoStyle, color = colors.fgMuted)
            }
        }
    }
}
