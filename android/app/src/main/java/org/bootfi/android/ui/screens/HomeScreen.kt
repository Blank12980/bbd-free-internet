package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.AutoFixHigh
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Layers
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.SeasonalThemeId
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.ProbeLimits
import org.bootfi.android.service.SurfacePrimaryAction
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AdaptiveHeadRow
import org.bootfi.android.ui.components.AutoTuneRadarCanvas
import org.bootfi.android.ui.components.BandwidthScopeCanvas
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiGhostButton
import org.bootfi.android.ui.components.BootfiStatTile
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.HeroOrbCanvas
import org.bootfi.android.ui.components.HoldToStopButton
import org.bootfi.android.ui.components.HomeSkeleton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ServiceAvailabilityCanvas
import org.bootfi.android.ui.components.ServiceBrandIcon
import org.bootfi.android.ui.components.ServiceDetailSheet
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.TrafficRiverCanvas
import org.bootfi.android.ui.components.devTouchTargetBorder
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.components.serviceLabel
import org.bootfi.android.ui.components.serviceMessage
import org.bootfi.android.ui.components.toneBackground
import org.bootfi.android.ui.components.toneForeground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale

@Composable
private fun CaptivePortalCountdownBanner(
    bypassPolicy: CaptivePortalPolicy.TemporaryBypass?,
    onRestoreCaptiveBlock: () -> Unit,
    onGrantCaptiveBypass: () -> Unit,
    reducedMotion: Boolean,
) {
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(bypassPolicy?.expiresAtMs) {
        while (bypassPolicy != null && System.currentTimeMillis() < bypassPolicy.expiresAtMs) {
            nowMs = System.currentTimeMillis()
            delay(1_000L)
        }
        nowMs = System.currentTimeMillis()
    }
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
        reducedMotion = reducedMotion,
    )
}

@Composable
private fun AutoTuneRetryCountdownText(
    deadlineMonoMs: Long,
    retryAttempt: Int,
    retryLimit: Int,
    retryName: String?,
    retryHttpCode: Int?,
) {
    val colors = LocalBootfiColors.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var now by remember(deadlineMonoMs) { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    LaunchedEffect(deadlineMonoMs, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            do {
                now = android.os.SystemClock.elapsedRealtime()
                if (now < deadlineMonoMs) delay(minOf(1_000L, deadlineMonoMs - now))
            } while (now < deadlineMonoMs)
        }
    }
    val seconds = (deadlineMonoMs - now + 999L).coerceAtLeast(0L) / 1_000L
    val remaining = if (seconds >= 60) {
        android.text.format.DateUtils.formatElapsedTime(seconds)
    } else {
        stringResource(R.string.tune_probe_seconds, seconds)
    }
    val caption = when {
        seconds <= 0 -> stringResource(R.string.tune_pending)
        retryAttempt > 0 -> stringResource(R.string.tune_attempt, retryAttempt, retryLimit, remaining)
        else -> stringResource(R.string.tune_retry, remaining)
    }
    Text(
        text = listOfNotNull(retryName?.takeIf { retryHttpCode != null }, caption).joinToString(" · "),
        color = colors.fgMuted,
        style = MaterialTheme.typography.bodySmall,
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HolidayBanner(
    themeId: SeasonalThemeId,
    holidayFact: String,
    isRussian: Boolean,
    onOpenCalendar: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(16.dp)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = shape,
        color = colors.accentSoft,
        border = BorderStroke(
            width = if (colors.isHighContrast) colors.borderWidth else 1.dp,
            color = if (colors.isHighContrast) colors.borderStrong else colors.accent.copy(alpha = 0.45f),
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = themeId.emoji,
                    fontSize = 24.sp,
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = themeId.displayName(isRussian),
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.fg,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        InlineStatusTag(
                            text = if (isRussian) {
                                "Авто · ${themeId.windowLabel(true)}"
                            } else {
                                "Auto · ${themeId.windowLabel(false)}"
                            },
                            tone = SemanticTone.DIRECT,
                        )
                    }
                    Text(
                        text = themeId.greeting(isRussian),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                }
                TextButton(
                    onClick = onOpenCalendar,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(
                        text = if (isRussian) "Календарь" else "Calendar",
                        color = colors.accentFg,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                }
            }
            if (holidayFact.isNotBlank()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer.copy(alpha = if (colors.isDark) 0.72f else 0.88f),
                    border = BorderStroke(colors.borderWidth, colors.border),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "${stringResource(R.string.v2_cal_fact_of_day)}:",
                            style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.fg,
                        )
                        Text(
                            text = holidayFact,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ItHistoryBanner(
    year: Int,
    category: String,
    title: String,
    fact: String,
    isRussian: Boolean,
    onOpenCalendar: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val shape = RoundedCornerShape(14.dp)
    val tagTone = when {
        category.equals("Open Source", ignoreCase = true) -> SemanticTone.PROTECTED
        category.equals("Интернет", ignoreCase = true) || category.equals("Internet", ignoreCase = true) -> SemanticTone.DIRECT
        else -> SemanticTone.WARNING
    }
    @OptIn(ExperimentalLayoutApi::class)
    @Composable
    fun ItHistoryBannerBody() {
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                InlineStatusTag(
                    text = "$year · $category",
                    tone = tagTone,
                    mono = true,
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = colors.fg,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = fact,
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(colors.surfaceContainer)
            .border(colors.borderWidth, if (colors.isHighContrast) colors.cyanFg else colors.border, shape)
            .drawBehind {
                drawRect(
                    color = colors.cyanFg,
                    topLeft = Offset.Zero,
                    size = size.copy(width = 4.dp.toPx()),
                )
            }
            .clickable(onClick = onOpenCalendar)
            .padding(start = 16.dp, end = 12.dp, top = 11.dp, bottom = 11.dp),
    ) {
        AdaptiveHeadRow(
            gap = 10.dp,
            titleContent = { ItHistoryBannerBody() },
            trailingContent = {
                Text(
                    text = if (isRussian) "Хроника IT →" else "IT History →",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.accentFg,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            },
        )
    }
}

private data class TrafficLaneUi(
    val id: Int,
    val label: String,
    val pct: Int,
    val tone: SemanticTone,
    val color: Color,
    val appsDesc: String,
    val viaDesc: String,
    val encLabel: String,
    val ctaLabel: String,
    val flowCount: Long,
    val onCta: () -> Unit,
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    state: MainUiState,
    hasVpnConsent: Boolean = true,
    onToggleVpn: () -> Unit,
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
    onOpenCalendar: () -> Unit = {},
    onNavigateDpiLab: () -> Unit = onNavigateNetworkSettings,
    onDisableResearchTelemetry: () -> Unit = {},
    onEnableResearchTelemetry: () -> Unit = {},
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
                HeroOrbCanvas(
                    tint = toneForeground(tone),
                    isActive = isActive,
                    isProbing = state.service.autoTune.phase == AutoTunePhase.PROBING,
                    holiday = state.calendar.themeId,
                    reducedMotion = state.dev.reducedMotion,
                    slowMotion = state.dev.slowMotion,
                    density = state.dev.motionDensity,
                    holdProgress = holdProgress,
                    onClick = { if (!isBusyTransition) onToggleVpn() },
                    modifier = Modifier.size(width = 256.dp, height = 248.dp),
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
        val report = state.service.autoTune.lastReport ?: state.availabilityDiagReport
        val summaries = remember(serviceBadges, report) {
            serviceBadges.map { svc -> svc to ServiceAvailabilityCalculator.compute(svc, report) }
        }
        val avgPct = remember(summaries) {
            if (summaries.isEmpty()) 0 else summaries.map { it.second.percent }.average().toInt()
        }

        BootfiCard(
            kicker = if (isRussian) "Доступность сервисов" else "Service Availability",
            title = if (isRussian) "Нажмите для подробностей" else "Tap for details",
            trailing = {
                InlineStatusTag(
                    text = if (isRussian) "Среднее $avgPct%" else "Avg $avgPct%",
                    tone = when {
                        avgPct >= 90 -> SemanticTone.PROTECTED
                        avgPct >= 50 -> SemanticTone.WARNING
                        else -> SemanticTone.BLOCKED
                    },
                    mono = true,
                )
            },
        ) {
            if (summaries.isEmpty()) {
                Text(
                    text = if (isRussian) "Нет данных проверок. Запустите автоподбор." else "No check data yet. Start AutoTune.",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
            } else {
                BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                    val columns = when {
                        fontScale >= 1.5f -> 1
                        maxWidth >= 560.dp -> 3
                        else -> 2
                    }
                    val rows = summaries.chunked(columns)
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        rows.forEach { rowItems ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                rowItems.forEach { (svc, avail) ->
                                    val availColor = when {
                                        svc.isProbing -> colors.cyanFg
                                        svc.runtimeDegraded -> colors.warnFg
                                        avail.percent >= 80 -> colors.okFg
                                        avail.percent >= 50 -> colors.warnFg
                                        else -> colors.fgMuted
                                    }
                                    val hostStatuses = remember(avail.hostChecks) {
                                        avail.hostChecks.map { it.status }
                                    }
                                    BootfiCompactCard(
                                        selected = sheetBadge == svc,
                                        onClick = { sheetKey = svc.profileId to svc.category },
                                        contentPadding = 12.dp,
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            ServiceBrandIcon(category = svc.category, size = 32.dp)
                                            Text(
                                                text = "${avail.percent}%",
                                                style = BootfiMonoStyle.copy(
                                                    fontSize = 15.5.sp,
                                                    fontWeight = FontWeight.Bold,
                                                ),
                                                color = availColor,
                                            )
                                        }
                                        Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                            Text(
                                                text = svc.label,
                                                style = MaterialTheme.typography.titleSmall.copy(
                                                    fontSize = 14.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                ),
                                                color = colors.fg,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                text = buildString {
                                                    append(svc.strategy ?: serviceMessage(svc))
                                                    append(" · ")
                                                    append(svc.rttMs?.let { "${it}ms" } ?: "—")
                                                },
                                                style = BootfiMonoStyle.copy(fontSize = 11.5.sp),
                                                color = colors.fgMuted,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                        Box(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(40.dp)
                                                .clip(RoundedCornerShape(8.dp))
                                                .background(colors.surfaceLow)
                                                .padding(horizontal = 6.dp, vertical = 4.dp),
                                        ) {
                                            ServiceAvailabilityCanvas(
                                                percent = avail.percent,
                                                toneColor = availColor,
                                                isProbing = svc.isProbing,
                                                hostStatuses = hostStatuses,
                                                reducedMotion = state.dev.reducedMotion,
                                                slowMotion = state.dev.slowMotion,
                                                modifier = Modifier.fillMaxSize(),
                                            )
                                        }
                                    }
                                }
                                repeat(columns - rowItems.size) {
                                    Spacer(Modifier.weight(1f))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    fun TrafficCard() {
        val dnsObs = state.service.diagnostics.dnsStatus
        val rawTotalFlows = trafficShare.directFlows + trafficShare.tunnelFlows + trafficShare.blockedFlows
        val directSharePct: Int
        val blockedSharePct: Int
        val bypassSplitPct: Int
        val proxySplitPct: Int
        if (rawTotalFlows <= 0L) {
            directSharePct = 0
            blockedSharePct = 0
            bypassSplitPct = 0
            proxySplitPct = 0
        } else {
            directSharePct = ((trafficShare.directFlows * 100L) / rawTotalFlows).toInt().coerceIn(0, 100)
            blockedSharePct = ((trafficShare.blockedFlows * 100L) / rawTotalFlows).toInt().coerceIn(0, 100)
            if (trafficShare.tunnelFlows <= 0L) {
                bypassSplitPct = 0
                proxySplitPct = 0
            } else {
                val tunnelAllPct = (100 - directSharePct - blockedSharePct).coerceIn(0, 100)
                bypassSplitPct = tunnelAllPct / 2
                proxySplitPct = (tunnelAllPct - bypassSplitPct).coerceAtLeast(0)
            }
        }
        val precedenceShort = when (state.profile.rulePrecedence) {
            RulePrecedenceMode.APP_RULES_FIRST -> "Apps > Dom"
            RulePrecedenceMode.DOMAIN_PROFILES_FIRST -> "Dom > Apps"
        }
        val primaryTunnelNode = sortedNodes.firstOrNull {
            it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat
        }
        val activeTunnelLabel = primaryTunnelNode?.name?.take(12) ?: "E2E"
        val primaryCompat = sortedNodes
            .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
            ?.kind as? NodeKind.LocalCompat
        val activeDpiLabel = (primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO).name.uppercase(Locale.ROOT).take(10)

        val lanes = listOf(
            TrafficLaneUi(
                id = 0,
                label = if (isRussian) "Туннель" else "Tunnel",
                pct = proxySplitPct,
                tone = SemanticTone.PROTECTED,
                color = colors.okFg,
                appsDesc = "ChatGPT, Claude, Instagram, X",
                viaDesc = primaryTunnelNode?.name ?: (if (isRussian) "Внешний узел не выбран" else "No external node selected"),
                encLabel = if (isRussian) "E2E шифрование" else "E2E encrypted",
                ctaLabel = if (isRussian) "Узлы →" else "Nodes →",
                flowCount = trafficShare.tunnelFlows,
                onCta = onNavigateConnections,
            ),
            TrafficLaneUi(
                id = 1,
                label = if (isRussian) "Обход DPI" else "DPI Bypass",
                pct = bypassSplitPct,
                tone = SemanticTone.DIRECT,
                color = colors.accentFg,
                appsDesc = "YouTube, Telegram WS, Discord, WhatsApp",
                viaDesc = "Base Pack · $activeDpiLabel",
                encLabel = if (isRussian) "Десинк / WS Relay" else "Desync / WS Relay",
                ctaLabel = if (isRussian) "DPI-лаб →" else "DPI Lab →",
                flowCount = trafficShare.tunnelFlows,
                onCta = onNavigateDpiLab,
            ),
            TrafficLaneUi(
                id = 2,
                label = if (isRussian) "Прямой" else "Direct",
                pct = directSharePct,
                tone = SemanticTone.DIRECT,
                color = colors.cyanFg,
                appsDesc = if (isRussian) "СберБанк, Т-Банк, Госуслуги, LAN" else "Banks, Gov, LAN exceptions",
                viaDesc = if (isRussian) "Direct egress (исключения)" else "Direct egress (exceptions)",
                encLabel = if (isRussian) "Без прокси" else "No proxy",
                ctaLabel = if (isRussian) "Приложения →" else "Apps →",
                flowCount = trafficShare.directFlows,
                onCta = onNavigateApps,
            ),
            TrafficLaneUi(
                id = 3,
                label = if (isRussian) "Блок" else "Blocked",
                pct = blockedSharePct,
                tone = SemanticTone.BLOCKED,
                color = colors.errFg,
                appsDesc = if (isRussian) "Утечки plain UDP :53, правила block" else "Plain UDP :53 leaks, block rules",
                viaDesc = "Fail-Closed",
                encLabel = if (isRussian) "Сброшено локально" else "Dropped locally",
                ctaLabel = if (isRussian) "Защита →" else "Protection →",
                flowCount = trafficShare.blockedFlows,
                onCta = onNavigateProtection,
            ),
        )

        BootfiCard(
            kicker = if (isRussian) "Схема направления трафика" else "Traffic routing diagram",
            title = if (isRussian) "Потоки: Источник → TUN → Выход" else "Flows: Source → TUN → Exit",
            trailing = {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(toneBackground(if (dnsObs?.usingFallback == true) SemanticTone.WARNING else SemanticTone.PROTECTED))
                        .clickable(onClick = onNavigateProtection)
                        .padding(horizontal = 9.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Lock,
                        contentDescription = null,
                        tint = if (dnsObs?.usingFallback == true) colors.warnFg else colors.okFg,
                        modifier = Modifier.size(12.dp),
                    )
                    Text(
                        text = dnsObs?.transport?.uppercase(Locale.ROOT) ?: "DNS",
                        style = BootfiMonoStyle.copy(fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold),
                        color = if (dnsObs?.usingFallback == true) colors.warnFg else colors.okFg,
                        maxLines = 1,
                    )
                }
            },
        ) {
            TrafficRiverCanvas(
                tunnelPct = proxySplitPct,
                bypassPct = bypassSplitPct,
                directPct = directSharePct,
                blockedPct = blockedSharePct,
                selectedLane = selectedTrafficLane,
                precedenceLabel = precedenceShort,
                isActive = isActive,
                downMbpsLabel = if (isActive) String.format(Locale.US, "%.1f Mbps", state.liveDownMbps) else "idle",
                upMbpsLabel = if (isActive) String.format(Locale.US, "%.1f", state.liveUpMbps) else null,
                activeTunnelName = activeTunnelLabel,
                activeDpiName = activeDpiLabel,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                onSelectLane = { lane -> selectedTrafficLane = if (selectedTrafficLane == lane) null else lane },
                modifier = Modifier.fillMaxWidth().height(244.dp),
            )

            // Responsive 4-in-row (>=480.dp) or 2x2 lane chips with tinted active state
            BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                val useFourInRow = maxWidth >= 480.dp && fontScale < 1.3f
                val rows = if (useFourInRow) listOf(lanes) else lanes.chunked(2)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    rows.forEach { rowItems ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            rowItems.forEach { lane ->
                                val isSel = selectedTrafficLane == lane.id
                                val chipShape = RoundedCornerShape(12.dp)
                                Surface(
                                    shape = chipShape,
                                    color = if (isSel) lane.color.copy(alpha = 0.14f) else colors.surfaceContainer,
                                    border = BorderStroke(
                                        width = if (isSel || colors.isHighContrast) colors.borderWidth else 1.dp,
                                        color = if (isSel) lane.color else colors.border,
                                    ),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 44.dp)
                                        .clip(chipShape)
                                        .clickable { selectedTrafficLane = if (isSel) null else lane.id },
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Box(
                                                modifier = Modifier
                                                    .size(8.dp)
                                                    .clip(CircleShape)
                                                    .background(lane.color),
                                            )
                                            Text(
                                                text = lane.label,
                                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Medium),
                                                color = if (isSel) lane.color else colors.fg,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                        Text(
                                            text = "${lane.pct}%",
                                            style = BootfiMonoStyle.copy(fontSize = 12.sp, fontWeight = FontWeight.Bold),
                                            color = lane.color,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Reactive Lane Inspector Detail Card (.lane-detail-card with 4.dp left bar)
            val activeLane = selectedTrafficLane?.let { lanes.getOrNull(it) }
            if (activeLane != null) {
                val detShape = RoundedCornerShape(14.dp)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(detShape)
                        .background(activeLane.color.copy(alpha = 0.09f))
                        .border(colors.borderWidth, activeLane.color.copy(alpha = 0.35f), detShape)
                        .drawBehind {
                            drawRect(
                                color = activeLane.color,
                                topLeft = Offset.Zero,
                                size = size.copy(width = 4.dp.toPx()),
                            )
                        }
                        .padding(start = 16.dp, end = 12.dp, top = 11.dp, bottom = 11.dp),
                ) {
                    AdaptiveHeadRow(
                        gap = 10.dp,
                        titleContent = {
                            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = "${activeLane.label} · ${activeLane.pct}%",
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = colors.fg,
                                    )
                                    InlineStatusTag(
                                        text = activeLane.encLabel,
                                        tone = activeLane.tone,
                                    )
                                }
                                Text(
                                    text = if (isRussian) "Трафик: ${activeLane.appsDesc}" else "Traffic: ${activeLane.appsDesc}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fgMuted,
                                )
                                Text(
                                    text = "${activeLane.viaDesc} · ${activeLane.flowCount}",
                                    style = BootfiMonoStyle.copy(fontSize = 11.sp),
                                    color = colors.fgMuted,
                                )
                            }
                        },
                        trailingContent = {
                            BootfiTonalButton(
                                text = activeLane.ctaLabel,
                                onClick = activeLane.onCta,
                                compact = true,
                            )
                        },
                    )
                }
            } else {
                Text(
                    text = if (isRussian) {
                        "Нажмите на поток или чип ниже, чтобы увидеть, какие приложения идут этим путём"
                    } else {
                        "Tap a stream or chip above to see which apps use that path"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                )
            }

            BandwidthScopeCanvas(
                downMbps = state.liveDownMbps,
                upMbps = state.liveUpMbps,
                downSamples = state.downMbpsHistory,
                upSamples = state.upMbpsHistory,
                isActive = isActive,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                modifier = Modifier.fillMaxWidth().height(118.dp),
            )

            // 2 BootfiStatTiles matching design_v2
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                BootfiStatTile(
                    label = if (isRussian) "Потоки (актив / блок)" else "Flows (active / blocked)",
                    value = "${state.service.diagnostics.activeFlows} / ${state.service.diagnostics.blockedFlows}",
                    valueColor = if (state.service.diagnostics.blockedFlows > 0) colors.warnFg else colors.fg,
                    modifier = Modifier.weight(1f),
                )
                BootfiStatTile(
                    label = if (isRussian) "Профиль · Always-on" else "Profile · Always-on",
                    value = "r${state.profile.revision} · ${if (state.service.isAlwaysOn) "ON" else "OFF"}",
                    modifier = Modifier.weight(1f),
                    onClick = onNavigateProfiles,
                )
            }

            // Compact ↑/↓ totals line
            Text(
                text = "↑ ${formatBytesHuman(state.service.diagnostics.totalUpBytes)} · ↓ ${formatBytesHuman(state.service.diagnostics.totalDownBytes)}",
                style = BootfiMonoStyle.copy(fontSize = 11.5.sp),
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
                    style = BootfiMonoStyle.copy(fontSize = 11.5.sp),
                    color = colors.warnFg,
                )
            }
        }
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
            // Holiday Banner (.holiday-banner)
            if (state.calendar.themeId != SeasonalThemeId.NONE) {
                item(key = "holiday_banner") {
                    HolidayBanner(
                        themeId = state.calendar.themeId,
                        holidayFact = state.calendar.holidayFact,
                        isRussian = isRussian,
                        onOpenCalendar = onOpenCalendar,
                    )
                }
            }

            // Separate IT History Banner (.history-banner)
            if (state.calendar.todayEvents.isNotEmpty() && !state.calendar.isPeakDay) {
                item(key = "it_event_banner") {
                    val ev = state.calendar.todayEvents.first()
                    ItHistoryBanner(
                        year = ev.year,
                        category = ev.category.label(isRussian),
                        title = ev.title(isRussian),
                        fact = ev.fact(isRussian),
                        isRussian = isRussian,
                        onOpenCalendar = onOpenCalendar,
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
                            TrafficCard()
                        }
                    }
                }
            } else {
                item(key = "hero") { HeroCard() }
                item(key = "packs_banner") { PacksBanner() }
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

@Composable
internal fun HomeAutoTuneSection(
    onCheckService: (String, String?) -> Unit,
    state: MainUiState,
    services: List<AutoTuneServiceBadge> = emptyList(),
    onRetuneStrategiesNow: () -> Unit,
    onCancelAutoTune: () -> Unit,
    onRestoreAutonomousMode: () -> Unit,
    onNavigateNetworkSettings: () -> Unit,
    onRevertAutoTuneOverride: () -> Unit,
    onPromoteAutoTuneOverride: () -> Unit,
    onEnableCfProxyAndRetune: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val auto = state.service.autoTune
    val isManual = state.strategyControlMode == StrategyControlMode.MANUAL
    val isRussian = isRussianLocale()
    val context = LocalContext.current

    val resolvedServices = services.ifEmpty {
        if (auto.services.isNotEmpty()) {
            auto.services
        } else {
            AutonomousStrategyPlanner.buildServiceBadges(
                report = state.availabilityDiagReport,
                learned = null,
                profile = state.profile,
            )
        }
    }
    val primaryCompat = state.profile.nodes
        .sortedBy { it.priority }
        .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
        ?.kind as? NodeKind.LocalCompat
    val retryBadge = resolvedServices.firstOrNull { it.category == auto.retryService && it.profileId == auto.retryProfile }
    val retryName = retryBadge?.let { serviceLabel(it, auto.retryRole) }
    val isProbingNow = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null || auto.pendingApply
    val deadline = auto.retryDeadlineMonoMs
    val portal = state.service.networkState.captivePortal
    val waiting = !isProbingNow && deadline != null
    val paused = auto.pauseReason in setOf("user", "reverted", "revert_failed")
    val activeWave = when {
        auto.currentStage.contains("2") -> 2
        auto.currentStage.contains("3") || auto.currentStage.contains("cf") || auto.currentStage.contains("relay") -> 3
        isProbingNow -> 1
        else -> 0
    }

    val statusTitle = when {
        isProbingNow -> if (isRussian) "Сканирование…" else "Scanning…"
        isManual -> stringResource(R.string.autotune_badge_manual)
        paused -> stringResource(R.string.tune_paused)
        waiting -> stringResource(R.string.tune_wait_retry)
        portal || auto.phase == AutoTunePhase.OFFLINE -> stringResource(R.string.autotune_badge_offline)
        auto.phase == AutoTunePhase.PARTIAL || resolvedServices.any { it.runtimeDegraded } ->
            stringResource(R.string.autotune_badge_partial)
        else -> if (isRussian) "Синхронизировано" else "Synchronized"
    }
    val progressFrac = if (isProbingNow) (auto.progressPct.coerceIn(4, 100) / 100f) else if (auto.phase == AutoTunePhase.APPLIED) 1f else 0f
    val progressTone = if (isProbingNow) SemanticTone.DIRECT else if (auto.phase == AutoTunePhase.PARTIAL) SemanticTone.WARNING else SemanticTone.PROTECTED
    val kickerMode = state.strategyControlMode.name.uppercase(Locale.ROOT)

    BootfiCard(
        kicker = if (isRussian) "АВТОПОДБОР · $kickerMode · UCB1" else "AUTOTUNE · $kickerMode · UCB1",
        title = statusTitle,
        trailing = {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BootfiGhostButton(
                    text = stringResource(R.string.v2_autotune_center_short),
                    icon = Icons.Outlined.Tune,
                    onClick = onOpenAutoTuneCenter,
                    compact = true,
                )
                if (isProbingNow) {
                    BootfiDangerOutlineButton(
                        text = stringResource(R.string.autotune_action_stop),
                        onClick = onCancelAutoTune,
                        compact = true,
                    )
                } else if (!portal) {
                    BootfiTonalButton(
                        text = if (isRussian) "Запуск" else "Run",
                        onClick = onRetuneStrategiesNow,
                        compact = true,
                    )
                }
            }
        },
    ) {
        if (isProbingNow || paused || waiting || portal || isManual || auto.phase == AutoTunePhase.PARTIAL) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isProbingNow) {
                    QuietSpinner(color = colors.accentFg, reducedMotion = state.dev.reducedMotion)
                } else {
                    StatusDot(tone = progressTone)
                }
                Text(
                    text = when {
                        portal -> stringResource(R.string.tune_portal)
                        isProbingNow && retryName != null -> stringResource(R.string.tune_service_retry, retryName)
                        isProbingNow -> auto.currentStage.ifBlank { stringResource(R.string.tune_checking) }
                        isManual -> stringResource(R.string.autotune_phase_manual)
                        paused -> stringResource(R.string.tune_paused)
                        waiting && retryName != null -> retryName + " · " + stringResource(R.string.tune_problem)
                        waiting -> stringResource(R.string.tune_wait_retry)
                        else -> stringResource(R.string.tune_partial)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                    modifier = Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite },
                )
                if (isProbingNow) {
                    Text(
                        text = "${auto.progressPct.coerceIn(4, 100)}%",
                        style = BootfiMonoStyle.copy(fontSize = 11.5.sp, fontWeight = FontWeight.Bold),
                        color = colors.accentFg,
                    )
                }
            }
        }

        if (deadline != null && !isProbingNow) {
            AutoTuneRetryCountdownText(
                deadlineMonoMs = deadline,
                retryAttempt = auto.retryAttempt,
                retryLimit = auto.retryLimit,
                retryName = retryName,
                retryHttpCode = auto.retryHttpCode,
            )
        }

        AutoTuneRadarCanvas(
            services = resolvedServices,
            isRunning = isProbingNow,
            waveLabel = auto.currentStage.ifBlank { "ready" }.uppercase(),
            activeWave = activeWave,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(196.dp),
        )

        QuietProgressBar(
            progress = progressFrac,
            tone = progressTone,
            reducedMotion = state.dev.reducedMotion,
            modifier = Modifier.fillMaxWidth().height(6.dp),
        )

        state.activeAutoOverride?.let { ov ->
            QuietAlertStrip(
                title = stringResource(R.string.home_override_title),
                body = stringResource(R.string.home_override_body_fmt, ov.desyncMode.name.lowercase()),
                tone = SemanticTone.DIRECT,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onPromoteAutoTuneOverride,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.home_override_promote), style = MaterialTheme.typography.labelMedium)
                }
                BootfiGhostButton(
                    text = stringResource(R.string.home_override_revert),
                    onClick = onRevertAutoTuneOverride,
                    compact = true,
                )
            }
        }

        if (!isProbingNow &&
            resolvedServices.any { it.category == "telegram" && it.rootCause == BlockRootCause.PATH_IP_BLOCKED } &&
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

        // Conditional recovery actions only (no bloated default bottom button row)
        when {
            portal -> BootfiGhostButton(
                text = stringResource(R.string.tune_sign_in),
                onClick = { safeStartActivity(context, Intent(Settings.ACTION_WIFI_SETTINGS)) },
                compact = true,
            )
            isManual -> BootfiTonalButton(
                text = stringResource(R.string.autotune_action_restore_auto),
                onClick = onRestoreAutonomousMode,
                compact = true,
            )
            waiting && auto.retryHttpCode == null -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BootfiTonalButton(
                    text = stringResource(R.string.tune_try),
                    onClick = {
                        val role = auto.retryRole
                        if (role != null) onCheckService(role, auto.retryProfile)
                        else onRetuneStrategiesNow()
                    },
                    compact = true,
                )
                BootfiGhostButton(
                    text = stringResource(R.string.tune_pause),
                    onClick = onCancelAutoTune,
                    compact = true,
                )
            }
            paused -> BootfiTonalButton(
                text = stringResource(R.string.tune_resume),
                onClick = {
                    val role = auto.retryRole
                    if (role != null) onCheckService(role, auto.retryProfile)
                    else onRetuneStrategiesNow()
                },
                compact = true,
            )
        }
    }
}
