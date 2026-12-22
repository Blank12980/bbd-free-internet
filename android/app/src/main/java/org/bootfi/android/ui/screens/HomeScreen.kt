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
import org.bootfi.android.ui.components.serviceLabel
import org.bootfi.android.ui.components.serviceMessage
import org.bootfi.android.ui.components.serviceTone
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.service.ProbeLimits
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.service.ApplyPhase
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AutoTuneRadarCanvas
import org.bootfi.android.ui.components.BandwidthScopeCanvas
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.HeroOrbCanvas
import org.bootfi.android.ui.components.HomeSkeleton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ServiceAvailabilityCanvas
import org.bootfi.android.ui.components.ServiceDetailSheet
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.TrafficRiverCanvas
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.components.toneForeground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    state: MainUiState,
    hasVpnConsent: Boolean = true,
    onToggleVpn: () -> Unit,
    onOpenRecovery: () -> Unit = {},
    onProbeAllNodes: () -> Unit,
    onRetryNetworkCheck: () -> Unit,
    onRetuneStrategiesNow: () -> Unit,
    onCheckService: (String, String?) -> Unit,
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
    onOpenAutoTuneCenter: () -> Unit = {},
    onOpenConnectionWizard: () -> Unit = {},
    onOpenCalendar: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var selectedTrafficLane by remember { mutableStateOf<Int?>(null) }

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
            if (state.calendar.themeId != SeasonalThemeId.NONE) {
                val holidayTitle = "${state.calendar.themeId.emoji} ${state.calendar.themeId.displayName(isRussian)}"
                val holidayBody = buildString {
                    append(state.calendar.themeId.greeting(isRussian))
                    if (state.calendar.isPeakDay && state.calendar.holidayFact.isNotBlank()) {
                        append("\n")
                        append(stringResource(R.string.v2_cal_fact_of_day))
                        append(": ")
                        append(state.calendar.holidayFact)
                    }
                }
                QuietAlertStrip(
                    title = holidayTitle,
                    body = holidayBody,
                    tone = SemanticTone.DIRECT,
                    actionLabel = stringResource(R.string.v2_appearance_open_calendar),
                    onAction = onOpenCalendar,
                )
            } else if (state.calendar.todayEvents.isNotEmpty()) {
                val ev = state.calendar.todayEvents.first()
                QuietAlertStrip(
                    title = "${ev.year} · ${ev.title(isRussian)}",
                    body = ev.fact(isRussian),
                    tone = SemanticTone.NEUTRAL,
                    actionLabel = stringResource(R.string.v2_appearance_open_calendar),
                    onAction = onOpenCalendar,
                )
            }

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
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        HeroOrbCanvas(
                            tint = toneForeground(tone),
                            isActive = isActive,
                            isProbing = state.service.autoTune.phase == AutoTunePhase.PROBING,
                            holiday = state.calendar.themeId,
                            reducedMotion = state.dev.reducedMotion,
                            slowMotion = state.dev.slowMotion,
                            density = state.dev.motionDensity,
                            onClick = onToggleVpn,
                        )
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

                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            QuietChip(stringResource(R.string.v2_quick_tune), false) { onOpenAutoTuneCenter() }
                            QuietChip(stringResource(R.string.v2_quick_add), false) { onOpenConnectionWizard() }
                            QuietChip(stringResource(R.string.v2_quick_nodes), false) { onNavigateConnections() }
                            QuietChip(stringResource(R.string.v2_quick_apps), false) { onNavigateApps() }
                        }
                    }

                    QuietSectionHeader(
                        title = stringResource(R.string.home_autotune_title),
                        showTopDivider = true,
                        trailing = {
                            TextButton(onClick = onOpenAutoTuneCenter, modifier = Modifier.heightIn(min = 44.dp)) {
                                Text(stringResource(R.string.v2_autotune_center_short), color = colors.accentFg)
                            }
                        },
                    )
                    HomeAutoTuneSection(
                        state = state,
                        onRetuneStrategiesNow = onRetuneStrategiesNow,
                        onCheckService = onCheckService,
                        onCancelAutoTune = onCancelAutoTune,
                        onRestoreAutonomousMode = onRestoreAutonomousMode,
                        onNavigateNetworkSettings = onNavigateNetworkSettings,
                        onNavigateProfiles = onNavigateProfiles,
                        onRevertAutoTuneOverride = onRevertAutoTuneOverride,
                        onPromoteAutoTuneOverride = onPromoteAutoTuneOverride,
                        onEnableCfProxyAndRetune = onEnableCfProxyAndRetune,
                        onOpenAutoTuneCenter = onOpenAutoTuneCenter,
                    )

                    val trafficShare = TrafficShareCalculator.compute(state.service.diagnostics)
                    val dnsObs = state.service.diagnostics.dnsStatus
                    val totalFlowCnt = (trafficShare.directFlows + trafficShare.tunnelFlows + trafficShare.blockedFlows).coerceAtLeast(1L)
                    val directSharePct = ((trafficShare.directFlows * 100L) / totalFlowCnt).toInt().coerceIn(0, 100)
                    val blockedSharePct = ((trafficShare.blockedFlows * 100L) / totalFlowCnt).toInt().coerceIn(0, 100)
                    val tunnelAllPct = (100 - directSharePct - blockedSharePct).coerceIn(0, 100)
                    val bypassSplitPct = if (trafficShare.tunnelFlows > 0) (tunnelAllPct / 2) else 0
                    val proxySplitPct = (tunnelAllPct - bypassSplitPct).coerceAtLeast(0)
                    val downMbpsEst = (state.service.diagnostics.totalDownBytes / (1024f * 1024f)).coerceIn(0f, 999f)
                    val upMbpsEst = (state.service.diagnostics.totalUpBytes / (1024f * 1024f)).coerceIn(0f, 999f)
                    QuietSectionHeader(title = stringResource(R.string.home_traffic_flow_title), showTopDivider = true)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        TrafficRiverCanvas(
                            tunnelPct = proxySplitPct,
                            bypassPct = bypassSplitPct,
                            directPct = directSharePct,
                            blockedPct = blockedSharePct,
                            selectedLane = selectedTrafficLane,
                            downMbpsLabel = if (isActive) "${"%.1f".format(downMbpsEst)} MB" else "idle",
                            reducedMotion = state.dev.reducedMotion,
                            slowMotion = state.dev.slowMotion,
                            onSelectLane = { lane -> selectedTrafficLane = if (selectedTrafficLane == lane) null else lane },
                            modifier = Modifier.fillMaxWidth().height(186.dp),
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("Tunnel $proxySplitPct%", "DPI $bypassSplitPct%", "Direct $directSharePct%", "Block $blockedSharePct%").forEachIndexed { idx, lbl ->
                                QuietChip(lbl, selectedTrafficLane == idx) {
                                    selectedTrafficLane = if (selectedTrafficLane == idx) null else idx
                                }
                            }
                        }
                        BandwidthScopeCanvas(
                            downMbps = if (isActive) (downMbpsEst.coerceAtLeast(1.8f)) else 0f,
                            upMbps = if (isActive) (upMbpsEst.coerceAtLeast(0.4f)) else 0f,
                            isActive = isActive,
                            reducedMotion = state.dev.reducedMotion,
                            slowMotion = state.dev.slowMotion,
                            modifier = Modifier.fillMaxWidth().height(84.dp),
                        )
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
internal fun HomeAutoTuneSection(
    onCheckService: (String, String?) -> Unit,
    state: MainUiState,
    onRetuneStrategiesNow: () -> Unit,
    onCancelAutoTune: () -> Unit,
    onRestoreAutonomousMode: () -> Unit,
    onNavigateNetworkSettings: () -> Unit,
    onNavigateProfiles: () -> Unit,
    onRevertAutoTuneOverride: () -> Unit,
    onPromoteAutoTuneOverride: () -> Unit,
    onEnableCfProxyAndRetune: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val auto = state.service.autoTune
    val isManual = state.strategyControlMode == StrategyControlMode.MANUAL
    var sheetKey by remember { mutableStateOf<Pair<String?, String>?>(null) }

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
    val services: List<AutoTuneServiceBadge> = if (auto.services.isNotEmpty()) {
        auto.services
    } else {
        AutonomousStrategyPlanner.buildServiceBadges(
            report = state.availabilityDiagReport,
            learned = null,
            profile = state.profile,
        )
    }
    val sheetBadge = services.firstOrNull { sheetKey == (it.profileId to it.category) }
    val retryBadge = services.firstOrNull { it.category == auto.retryService && it.profileId == auto.retryProfile }
    val retryName = retryBadge?.let { serviceLabel(it, auto.retryRole) }
    val isProbingNow = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null || auto.pendingApply
    val deadline = auto.retryDeadlineMonoMs
    val portal = state.service.networkState.captivePortal
    val waiting = !isProbingNow && deadline != null
    val paused = auto.pauseReason in setOf("user", "reverted", "revert_failed")
    val context = LocalContext.current
    val (badgeLabel, badgeTone) = when {
        isProbingNow -> R.string.autotune_badge_probing to SemanticTone.DIRECT
        isManual -> R.string.autotune_badge_manual to SemanticTone.NEUTRAL
        paused -> R.string.tune_pause to SemanticTone.NEUTRAL
        waiting -> R.string.autotune_badge_retry to SemanticTone.WARNING
        portal || auto.phase == AutoTunePhase.OFFLINE -> R.string.autotune_badge_offline to SemanticTone.WARNING
        auto.phase == AutoTunePhase.PARTIAL || services.any { it.runtimeDegraded } ->
            R.string.autotune_badge_partial to SemanticTone.WARNING
        auto.phase == AutoTunePhase.APPLIED -> R.string.autotune_badge_auto to SemanticTone.PROTECTED
        else -> R.string.autotune_badge_auto to SemanticTone.NEUTRAL
    }
    val nonConfirmed = services.filter { !it.confirmed || it.runtimeDegraded }
    val singleCauseHeadline = if (auto.phase == AutoTunePhase.PARTIAL && auto.retryHttpCode == null && nonConfirmed.isNotEmpty()) {
        when {
            nonConfirmed.all { it.status == "proxy_auth" } -> R.string.tune_proxy_auth
            nonConfirmed.all { it.status == "auth" } -> R.string.tune_auth
            nonConfirmed.all { it.status == "denied" } -> R.string.tune_denied
            nonConfirmed.all { it.status == "rate_limit" } -> R.string.tune_rate
            nonConfirmed.all { it.status == "outage" } -> R.string.tune_server
            nonConfirmed.all { it.status == "mitm" } -> R.string.tune_cert
            else -> null
        }
    } else null
    val headline = when {
        portal -> stringResource(R.string.tune_portal)
        auto.pendingApply -> stringResource(R.string.tune_apply)
        auto.pauseReason == "network" -> stringResource(R.string.tune_new_network)
        isProbingNow && retryName != null -> stringResource(R.string.tune_service_retry, retryName)
        isProbingNow -> stringResource(R.string.tune_checking)
        auto.pauseReason == "revert_failed" || auto.currentStage == "policy_apply_failed" ->
            stringResource(R.string.tune_failed_apply)
        auto.pauseReason == "reverted" -> stringResource(R.string.tune_reverted)
        paused -> stringResource(R.string.tune_paused)
        auto.pauseReason == "budget" -> stringResource(R.string.tune_budget)
        auto.pauseReason == "power" -> stringResource(R.string.tune_power)
        auto.pauseReason == "disabled" -> stringResource(R.string.tune_background)
        auto.currentStage == "no_selected_targets" -> stringResource(R.string.tune_limit_later)
        auto.pauseReason == "demand" -> stringResource(R.string.tune_demand)
        auto.pauseReason == "exhausted" -> stringResource(R.string.tune_exhausted)
        auto.retryHttpCode == 429 -> stringResource(R.string.tune_rate)
        auto.retryHttpCode in 500..599 -> stringResource(R.string.tune_server)
        waiting && retryName != null -> retryName + " · " + stringResource(R.string.tune_problem)
        waiting -> stringResource(R.string.tune_wait_retry)
        isManual -> stringResource(R.string.autotune_phase_manual)
        auto.currentStage == "rollback" -> stringResource(R.string.tune_rollback)
        auto.phase == AutoTunePhase.OFFLINE -> stringResource(R.string.tune_wait_network)
        auto.phase == AutoTunePhase.EXTERNAL_PROXY -> stringResource(R.string.autotune_phase_external, transportLabel)
        auto.phase == AutoTunePhase.RESTORED_CACHE -> stringResource(R.string.tune_cached)
        singleCauseHeadline != null -> stringResource(singleCauseHeadline)
        auto.lastReport?.summary?.whitelistActive == true && auto.phase == AutoTunePhase.PARTIAL ->
            stringResource(R.string.tune_restricted)
        auto.phase == AutoTunePhase.PARTIAL -> stringResource(R.string.tune_partial)
        auto.phase == AutoTunePhase.APPLIED -> stringResource(R.string.tune_checked)
        auto.phase == AutoTunePhase.IDLE && auto.currentStage.isNotBlank() && auto.currentStage != "cancelled" ->
            stringResource(R.string.tune_incomplete)
        state.service.sessionId != null -> stringResource(R.string.autotune_phase_idle_running, transportLabel)
        else -> stringResource(R.string.autotune_phase_idle, transportLabel)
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
                    modifier = Modifier.weight(1f, fill = false).semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            InlineStatusTag(text = stringResource(badgeLabel), tone = badgeTone)
        }

        if (waiting) {
            val lifecycle = LocalLifecycleOwner.current.lifecycle
            var now by remember(deadline) { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
            LaunchedEffect(deadline, lifecycle) {
                lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                    do {
                        now = android.os.SystemClock.elapsedRealtime()
                        if (now < deadline) delay(minOf(1_000L, deadline - now))
                    } while (now < deadline)
                }
            }
            val seconds = (deadline - now + 999L).coerceAtLeast(0L) / 1_000L
            val remaining = if (seconds >= 60) android.text.format.DateUtils.formatElapsedTime(seconds)
                else stringResource(R.string.tune_probe_seconds, seconds)
            val caption = when {
                seconds <= 0 -> stringResource(R.string.tune_pending)
                auto.retryAttempt > 0 -> stringResource(R.string.tune_attempt, auto.retryAttempt, auto.retryLimit, remaining)
                else -> stringResource(R.string.tune_retry, remaining)
            }
            Text(listOfNotNull(retryName?.takeIf { auto.retryHttpCode != null }, caption).joinToString(" · "),
                color = colors.fgMuted, style = MaterialTheme.typography.bodyMedium)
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
                "done" -> stringResource(R.string.tune_checking)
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

        AutoTuneRadarCanvas(
            services = services,
            isRunning = isProbingNow,
            waveLabel = auto.currentStage.ifBlank { "ready" }.uppercase(),
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(136.dp),
        )

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            services.forEach { svc ->
                val svcRuntimeDegraded = svc.runtimeDegraded
                val svcTone = serviceTone(svc)
                val avail = ServiceAvailabilityCalculator.compute(svc, auto.lastReport ?: state.availabilityDiagReport)
                val isSelected = sheetBadge == svc
                val chipText = serviceLabel(svc) + " · " + serviceMessage(svc)
                val availColor = when {
                    svc.isProbing -> colors.cyanFg
                    svcRuntimeDegraded -> colors.warnFg
                    avail.percent >= 80 -> colors.okFg
                    avail.percent >= 50 -> colors.warnFg
                    else -> colors.fgMuted
                }
                Column(
                    modifier = Modifier
                        .widthIn(min = 144.dp)
                        .clip(RoundedCornerShape(12.dp))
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
                            RoundedCornerShape(12.dp),
                        )
                        .clickable {
                            sheetKey = svc.profileId to svc.category
                        }
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Row(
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
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        Text(
                            text = "${avail.percent}%",
                            style = BootfiMonoStyle,
                            color = availColor,
                        )
                    }
                    ServiceAvailabilityCanvas(
                        percent = avail.percent,
                        toneColor = availColor,
                        isProbing = svc.isProbing,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(20.dp),
                    )
                }
            }
        }

        sheetBadge?.let { activeBadge ->
            val matchingRule = state.profile.domainProfiles
                .firstOrNull { it.id == activeBadge.profileId }
                ?.rules
                ?.firstOrNull { it.id == activeBadge.category }
            val routeLabel = when (val action = matchingRule?.action) {
                is DomainRouteAction.Node -> state.profile.nodes.firstOrNull { it.id == action.nodeId }?.name ?: action.nodeId
                is DomainRouteAction.Direct -> "direct"
                is DomainRouteAction.Block -> "block"
                is DomainRouteAction.DpiDesync -> action.mode.name.lowercase()
                is DomainRouteAction.SmartDns -> "smart_dns"
                else -> (auto.activeCategoryModes[activeBadge.category] ?: primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO).name.lowercase()
            }
            val probeHosts = matchingRule?.probes?.map { it.host }.orEmpty()
            val reportHosts = (auto.lastReport ?: state.availabilityDiagReport)?.targets.orEmpty()
                .filter { (it.serviceId ?: it.category) == activeBadge.category && (it.profileId == null || it.profileId == activeBadge.profileId) }
                .map { it.host }
            val hostLimited = ProbeLimits.shared.hasActiveDeadline(
                (probeHosts + reportHosts).distinct(),
                android.os.SystemClock.elapsedRealtime(),
            )
            ServiceDetailSheet(
                badge = activeBadge,
                configuredMode = auto.activeCategoryModes[activeBadge.category] ?: primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
                configuredRouteLabel = routeLabel,
                lastReport = auto.lastReport ?: state.availabilityDiagReport,
                lastUpdatedMs = auto.lastUpdatedMs,
                onRunCheckOnce = { onCheckService(activeBadge.role ?: activeBadge.category, activeBadge.profileId) },
                checkEnabled = !isProbingNow && !portal && !hostLimited &&
                    !(waiting && auto.retryHttpCode == 429 && retryBadge == activeBadge),
                onOpenNetworkSettings = onNavigateNetworkSettings,
                onDismiss = { sheetKey = null },
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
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

        if (!isProbingNow &&
            services.any { it.category == "telegram" && it.rootCause == BlockRootCause.PATH_IP_BLOCKED } &&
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

        FlowRow(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            when {
                portal -> TextButton(onClick = {
                    runCatching {
                        val intent = Intent(Settings.ACTION_WIFI_SETTINGS).apply {
                            if (context !is android.app.Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        context.startActivity(intent)
                    }
                }) { Text(stringResource(R.string.tune_sign_in)) }
                isProbingNow -> TextButton(onClick = onCancelAutoTune) { Text(stringResource(R.string.autotune_action_stop)) }
                isManual -> TextButton(onClick = onRestoreAutonomousMode) {
                    Text(stringResource(R.string.autotune_action_restore_auto))
                }
                else -> {
                    if (!waiting || auto.retryHttpCode == null) {
                        TextButton(onClick = {
                            val role = auto.retryRole
                            if (role != null && (waiting || paused)) onCheckService(role, auto.retryProfile)
                            else onRetuneStrategiesNow()
                        }) {
                            Text(stringResource(when {
                                paused -> R.string.tune_resume
                                waiting -> R.string.tune_try
                                else -> R.string.tune_all
                            }))
                        }
                    }
                    if (waiting) TextButton(onClick = onCancelAutoTune) { Text(stringResource(R.string.tune_pause)) }
                }
            }
            TextButton(onClick = onNavigateNetworkSettings) {
                Text(stringResource(R.string.autotune_action_configure), color = colors.fgMuted)
            }
        }
    }
}
