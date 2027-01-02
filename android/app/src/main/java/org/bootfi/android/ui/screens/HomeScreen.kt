package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ExperimentalLayoutApi
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.AutoFixHigh
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.HoldToStopButton
import org.bootfi.android.ui.components.HomeSkeleton
import org.bootfi.android.ui.components.MinimalHeroLogo
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ServiceDetailSheet
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.components.toneForeground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
@OptIn(ExperimentalLayoutApi::class)
fun HomeScreen(
    state: MainUiState,
    hasVpnConsent: Boolean = true,
    onToggleVpn: () -> Unit,
    onPauseVpn: () -> Unit = {},
    onResumeVpn: () -> Unit = {},
    onConfirmLockdownStop: () -> Unit = onToggleVpn,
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
    onNavigateDpiLab: () -> Unit = onNavigateNetworkSettings,
    onDisableResearchTelemetry: () -> Unit = {},
    onEnableResearchTelemetry: () -> Unit = {},
    onOpenWellbeing: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    val fontScale = LocalDensity.current.fontScale
    var selectedTrafficLane by remember { mutableStateOf<Int?>(null) }
    var holdProgress by remember { mutableFloatStateOf(0f) }

    if (state.isSkeletonForced) {
        HomeSkeleton(
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
        return
    }

    val projection = remember(state.service, state.profileLoadResult, hasVpnConsent) {
        BootfiSurfaceProjection.project(
            service = state.service,
            profileLoadResult = state.profileLoadResult,
            hasVpnConsent = hasVpnConsent,
        )
    }
    val sortedNodes = remember(state.profile.nodes) { state.profile.nodes.sortedBy { it.priority } }
    val serviceBadges = remember(state.service.autoTune.services, state.availabilityDiagReport, state.profile) {
        if (state.service.autoTune.services.isNotEmpty()) {
            state.service.autoTune.services
        } else {
            AutonomousStrategyPlanner.buildServiceBadges(
                report = state.availabilityDiagReport,
                learned = null,
                profile = state.profile,
            )
        }
    }
    val trafficShare = remember(state.service.diagnostics) {
        TrafficShareCalculator.compute(state.service.diagnostics)
    }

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
        state.service.isPaused -> stringResource(R.string.status_paused) to SemanticTone.WARNING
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
        state.service.isPaused ->
            if (state.service.pauseReason?.startsWith("bank_app:") == true) {
                stringResource(R.string.notif_paused_bank)
            } else {
                stringResource(R.string.notif_paused_5m)
            }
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

    var sheetKey by remember { mutableStateOf<Pair<String?, String>?>(null) }
    val sheetBadge = serviceBadges.firstOrNull { sheetKey == (it.profileId to it.category) }

    sheetBadge?.let { activeBadge ->
        val primaryCompat = sortedNodes
            .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
            ?.kind as? NodeKind.LocalCompat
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
            else -> (state.service.autoTune.activeCategoryModes[activeBadge.category] ?: primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO).name.lowercase()
        }
        val probeHosts = matchingRule?.probes?.map { it.host }.orEmpty()
        val report = state.service.autoTune.lastReport ?: state.availabilityDiagReport
        val reportHosts = report?.targets.orEmpty()
            .filter { (it.serviceId ?: it.category) == activeBadge.category && (it.profileId == null || it.profileId == activeBadge.profileId) }
            .map { it.host }
        val hostLimited = ProbeLimits.shared.hasActiveDeadline(
            (probeHosts + reportHosts).distinct(),
            android.os.SystemClock.elapsedRealtime(),
        )
        val isProbingNow = state.service.autoTune.phase == AutoTunePhase.PROBING ||
            state.availabilityDiagRunning != null ||
            state.service.autoTune.pendingApply
        val waiting = !isProbingNow && state.service.autoTune.retryDeadlineMonoMs != null
        val retryBadge = serviceBadges.firstOrNull {
            it.category == state.service.autoTune.retryService && it.profileId == state.service.autoTune.retryProfile
        }
        ServiceDetailSheet(
            badge = activeBadge,
            configuredMode = state.service.autoTune.activeCategoryModes[activeBadge.category] ?: primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
            configuredRouteLabel = routeLabel,
            lastReport = report,
            lastUpdatedMs = state.service.autoTune.lastUpdatedMs,
            onRunCheckOnce = { onCheckService(activeBadge.role ?: activeBadge.category, activeBadge.profileId) },
            checkEnabled = !isProbingNow && !state.service.networkState.captivePortal && !hostLimited &&
                !(waiting && state.service.autoTune.retryHttpCode == 429 && retryBadge == activeBadge),
            onOpenNetworkSettings = onNavigateNetworkSettings,
            onDismiss = { sheetKey = null },
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
        )
    }

    @Composable
    fun HeroCard() {
        BootfiElevatedCard(radius = 28.dp, contentPadding = 18.dp) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                MinimalHeroLogo(
                    tint = toneForeground(tone),
                    holdProgress = holdProgress,
                    accessibilityLabel = statusLabel,
                    onClick = { if (!isBusyTransition) onToggleVpn() },
                )
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontSize = 25.sp,
                            fontWeight = FontWeight.Bold,
                        ),
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = heroSubtitle,
                        style = MaterialTheme.typography.bodyMedium.copy(fontSize = 14.sp),
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }

                when {
                    projection.primaryAction == SurfacePrimaryAction.OPEN_RECOVERY -> {
                        Button(
                            onClick = onOpenRecovery,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = colors.bg),
                            modifier = Modifier
                                .widthIn(max = 280.dp)
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .devTouchTargetBorder(state.dev.debugTouchTargets),
                        ) {
                            Text(stringResource(R.string.action_open_recovery))
                        }
                    }
                    state.service.isPaused -> {
                        Button(
                            onClick = onResumeVpn,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier
                                .widthIn(max = 280.dp)
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .devTouchTargetBorder(state.dev.debugTouchTargets),
                        ) {
                            Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(stringResource(R.string.action_resume))
                        }
                    }
                    state.service.isLockdownEnabled && isActive && !isBusyTransition -> {
                        HoldToStopButton(
                            label = if (isRussian) "Удерживайте, чтобы остановить" else "Hold to stop (Lockdown)",
                            onConfirmed = onConfirmLockdownStop,
                            onProgressChanged = { holdProgress = it },
                            modifier = Modifier.widthIn(max = 280.dp),
                        )
                    }
                    isActive -> {
                        val stopVpnLabel = stringResource(R.string.action_stop)
                        val stopText = when (state.service.runState) {
                            VpnRunState.STARTING -> stringResource(R.string.status_starting)
                            VpnRunState.RECONFIGURING -> stringResource(R.string.status_reconfiguring)
                            VpnRunState.STOPPING -> stringResource(R.string.status_stopping)
                            else -> stopVpnLabel
                        }
                        if (isBusyTransition) {
                            OutlinedButton(
                                onClick = { if (!isBusyTransition) onToggleVpn() },
                                enabled = false,
                                shape = RoundedCornerShape(999.dp),
                                border = BorderStroke(colors.borderWidth, colors.errFg.copy(alpha = 0.65f)),
                                modifier = Modifier
                                    .widthIn(max = 280.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .semantics { contentDescription = stopVpnLabel }
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            ) {
                                QuietSpinner(color = colors.errFg, reducedMotion = state.dev.reducedMotion)
                                Spacer(Modifier.width(8.dp))
                                Text(stopText, color = colors.errFg)
                            }
                        } else {
                            BootfiDangerOutlineButton(
                                text = stopText,
                                icon = Icons.Outlined.PowerSettingsNew,
                                onClick = { if (!isBusyTransition) onToggleVpn() },
                                modifier = Modifier
                                    .widthIn(max = 280.dp)
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .semantics { contentDescription = stopVpnLabel }
                                    .devTouchTargetBorder(state.dev.debugTouchTargets),
                            )
                            TextButton(
                                onClick = onPauseVpn,
                                modifier = Modifier.heightIn(min = 44.dp),
                            ) {
                                Text(stringResource(R.string.action_pause_bank_5m), color = colors.accentFg)
                            }
                        }
                    }
                    else -> {
                        Button(
                            onClick = { if (!isBusyTransition) onToggleVpn() },
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier
                                .widthIn(max = 280.dp)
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
                    QuietChip(
                        label = stringResource(R.string.v2_quick_tune),
                        selected = false,
                        leadingIcon = Icons.Outlined.AutoFixHigh,
                        onClick = onOpenAutoTuneCenter,
                    )
                    QuietChip(
                        label = stringResource(R.string.v2_quick_add),
                        selected = false,
                        leadingIcon = Icons.Outlined.Add,
                        onClick = onOpenConnectionWizard,
                    )
                    QuietChip(
                        label = "${stringResource(R.string.v2_quick_nodes)} (${sortedNodes.count { it.enabled }})",
                        selected = false,
                        leadingIcon = Icons.Outlined.Hub,
                        onClick = onNavigateConnections,
                    )
                    QuietChip(
                        label = stringResource(R.string.v2_quick_apps),
                        selected = false,
                        leadingIcon = Icons.Outlined.Apps,
                        onClick = onNavigateApps,
                    )
                }
            }
        }
    }

    @Composable
    fun PacksBanner() {
        val activeDomainProfiles = state.profile.domainProfiles.filter { it.enabled }
        val totalPacks = state.profile.domainProfiles.size
        val precedenceTag = when (state.profile.rulePrecedence) {
            RulePrecedenceMode.APP_RULES_FIRST -> stringResource(R.string.home_precedence_apps_short)
            RulePrecedenceMode.DOMAIN_PROFILES_FIRST -> stringResource(R.string.home_precedence_domains_short)
        }
        val activeNames = activeDomainProfiles
            .joinToString(" · ") { it.name }
            .ifBlank { stringResource(R.string.home_profiles_none_active) }

        BootfiCompactCard(
            onClick = onNavigateProfiles,
            contentPadding = 12.dp,
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Outlined.Layers,
                    contentDescription = null,
                    tint = colors.accentFg,
                    modifier = Modifier.size(19.dp),
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = if (isRussian) {
                            "Пакеты: ${activeDomainProfiles.size} из $totalPacks активны"
                        } else {
                            "Packs: ${activeDomainProfiles.size} of $totalPacks active"
                        },
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = colors.fg,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "$activeNames · $precedenceTag",
                        style = BootfiMonoStyle.copy(fontSize = 11.sp),
                        color = colors.fgMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                    contentDescription = null,
                    tint = colors.fgMuted,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }

    @Composable
    fun ServicesCard() {
        HomeServicesCard(
            state = state,
            isRussian = isRussian,
            fontScale = fontScale,
            serviceBadges = serviceBadges,
            sheetBadge = sheetBadge,
            onSelectSheetKey = { sheetKey = it },
        )
    }

    @Composable
    fun TrafficCard() {
        HomeTrafficCard(
            state = state,
            isActive = isActive,
            isRussian = isRussian,
            fontScale = fontScale,
            selectedTrafficLane = selectedTrafficLane,
            onSelectTrafficLane = { selectedTrafficLane = it },
            onNavigateApps = onNavigateApps,
            onNavigateConnections = onNavigateConnections,
            onNavigateDpiLab = onNavigateDpiLab,
            onNavigateProfiles = onNavigateProfiles,
            onNavigateProtection = onNavigateProtection,
        )
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isWide = maxWidth >= 720.dp

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (BuildConfig.BUILD_CHANNEL == "research") {
                item(key = "research_channel_banner") {
                    val telOn = state.privacyConsents.allowAnonymousTelemetry
                    QuietAlertStrip(
                        title = stringResource(R.string.v2_research_banner_title),
                        body = if (telOn) {
                            stringResource(
                                R.string.v2_research_banner_on_fmt,
                                state.telemetryBufferedCount,
                            )
                        } else {
                            stringResource(R.string.v2_research_banner_off)
                        },
                        tone = if (telOn) SemanticTone.WARNING else SemanticTone.NEUTRAL,
                        actionLabel = if (telOn) {
                            stringResource(R.string.v2_research_disable_wipe)
                        } else {
                            stringResource(R.string.v2_research_reenable)
                        },
                        onAction = {
                            if (telOn) onDisableResearchTelemetry() else onEnableResearchTelemetry()
                        },
                    )
                }
            }
            if (projection.hasPendingUnappliedRevision) {
                item(key = "apply_pending") {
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
            }

            if (isOffline) {
                item(key = "offline") {
                    QuietAlertStrip(
                        title = stringResource(R.string.offline_title),
                        body = stringResource(R.string.offline_body),
                        tone = SemanticTone.BLOCKED,
                        actionLabel = stringResource(R.string.action_retry_check),
                        onAction = onRetryNetworkCheck,
                    )
                }
            }

            if (state.service.networkState.captivePortal) {
                item(key = "captive") {
                    CaptivePortalCountdownBanner(
                        bypassPolicy = state.profile.captivePortalPolicy as? CaptivePortalPolicy.TemporaryBypass,
                        onRestoreCaptiveBlock = onRestoreCaptiveBlock,
                        onGrantCaptiveBypass = onGrantCaptiveBypass,
                        reducedMotion = state.dev.reducedMotion,
                    )
                }
            }

            if (state.service.networkState.privateDnsMode == "strict") {
                item(key = "pdns") {
                    QuietAlertStrip(
                        title = stringResource(R.string.pdns_conflict_title, state.service.networkState.privateDnsServer.orEmpty()),
                        body = stringResource(R.string.pdns_conflict_body),
                        tone = SemanticTone.DEGRADED,
                        actionLabel = stringResource(R.string.prot_open_network_settings),
                        onAction = { safeStartActivity(context, Intent(Settings.ACTION_WIRELESS_SETTINGS)) },
                    )
                }
            }

            if ((isActive || state.service.lastExitSummary != null) && !isIgnoringBatteryOptimizationsSafe(context)) {
                item(key = "battery_opt") {
                    QuietAlertStrip(
                        title = stringResource(R.string.home_battery_banner_title),
                        body = stringResource(R.string.home_battery_banner_body),
                        tone = SemanticTone.WARNING,
                        actionLabel = stringResource(R.string.home_battery_banner_action),
                        onAction = { openBatteryOptimizationSettings(context) },
                    )
                }
            }

            if (state.profile.nodes.none { it.enabled && it.kind !is NodeKind.Direct }) {
                item(key = "no_nodes") {
                    QuietAlertStrip(
                        title = stringResource(R.string.home_apply_preset_title),
                        body = stringResource(R.string.home_apply_preset_body),
                        tone = SemanticTone.DIRECT,
                        actionLabel = stringResource(R.string.home_apply_preset_action),
                        onAction = { onApplyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) },
                    )
                }
            }

            if (isWide) {
                item(key = "wide_panes") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(16.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Column(
                            modifier = Modifier.weight(1.05f),
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                        ) {
                            HeroCard()
                            PacksBanner()
                            HomeAutoTuneSection(
                                state = state,
                                services = serviceBadges,
                                onRetuneStrategiesNow = onRetuneStrategiesNow,
                                onCheckService = onCheckService,
                                onCancelAutoTune = onCancelAutoTune,
                                onRestoreAutonomousMode = onRestoreAutonomousMode,
                                onNavigateNetworkSettings = onNavigateNetworkSettings,
                                onRevertAutoTuneOverride = onRevertAutoTuneOverride,
                                onPromoteAutoTuneOverride = onPromoteAutoTuneOverride,
                                onEnableCfProxyAndRetune = onEnableCfProxyAndRetune,
                                onOpenAutoTuneCenter = onOpenAutoTuneCenter,
                            )
                        }
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                        ) {
                            ServicesCard()
                            if (state.privacyConsents.allowDeviceActivityTracking && state.wellbeing.settings.showHomeCard) {
                                WellbeingHomeSummaryCard(
                                    snapshot = state.wellbeing.snapshot,
                                    onOpenWellbeing = onOpenWellbeing,
                                )
                            }
                            TrafficCard()
                        }
                    }
                }
            } else {
                item(key = "hero") { HeroCard() }
                item(key = "packs_banner") { PacksBanner() }
                if (state.privacyConsents.allowDeviceActivityTracking && state.wellbeing.settings.showHomeCard) {
                    item(key = "wellbeing_home_card") {
                        WellbeingHomeSummaryCard(
                            snapshot = state.wellbeing.snapshot,
                            onOpenWellbeing = onOpenWellbeing,
                        )
                    }
                }
                item(key = "services") { ServicesCard() }
                item(key = "autotune") {
                    HomeAutoTuneSection(
                        state = state,
                        services = serviceBadges,
                        onRetuneStrategiesNow = onRetuneStrategiesNow,
                        onCheckService = onCheckService,
                        onCancelAutoTune = onCancelAutoTune,
                        onRestoreAutonomousMode = onRestoreAutonomousMode,
                        onNavigateNetworkSettings = onNavigateNetworkSettings,
                        onRevertAutoTuneOverride = onRevertAutoTuneOverride,
                        onPromoteAutoTuneOverride = onPromoteAutoTuneOverride,
                        onEnableCfProxyAndRetune = onEnableCfProxyAndRetune,
                        onOpenAutoTuneCenter = onOpenAutoTuneCenter,
                    )
                }
                item(key = "traffic") { TrafficCard() }
            }
        }
    }
}

