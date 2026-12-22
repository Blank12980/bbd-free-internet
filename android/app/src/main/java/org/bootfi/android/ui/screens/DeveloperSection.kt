package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.DryRunDestination
import org.bootfi.android.data.DryRunProtocol
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.DiagnosticExportState
import org.bootfi.android.model.DiagnosticReportLevel
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.service.BootfiSurfaceProjection
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.DevUiSettings
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.MotionDensity
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeveloperSection(
    state: MainUiState,
    hasVpnConsent: Boolean,
    onSetDevModeEnabled: (Boolean) -> Unit,
    onUpdateDev: ((DevUiSettings) -> DevUiSettings) -> Unit,
    onTriggerTimedSkeleton: () -> Unit,
    onReopenOnboarding: () -> Unit,
    onOpenLockdownDialog: () -> Unit,
    onToggleVpn: () -> Unit,
    onProbeAllNodes: () -> Unit,
    onReloadPolicy: () -> Unit,
    onValidateProfile: () -> Unit,
    onClearProbes: () -> Unit,
    onPushToast: (title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?) -> Unit,
    onBuildDiagnosticsReport: (DiagnosticReportLevel) -> Unit,
    onPreviewRoute: (String?, String, PreviewDestinationKindDto, Boolean) -> Unit,
    onSetMotionDensity: (MotionDensity) -> Unit = {},
    onEnsureAppsLoaded: () -> Unit = {},
) {
    LaunchedEffect(Unit) { onEnsureAppsLoaded() }
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    val d = state.dev

    var dryPkg by remember { mutableStateOf<String?>(state.installedApps.firstOrNull()?.packageName) }
    var dryProto by remember { mutableStateOf(DryRunProtocol.TCP) }
    var dryDest by remember { mutableStateOf(DryRunDestination.PUBLIC) }
    var appMenuOpen by remember { mutableStateOf(false) }
    var shadePrivate by remember { mutableStateOf(false) }

    val wcagRatio = remember(colors.accentFg, colors.bg) {
        BootfiContrastSolver.contrastRatio(colors.accentFg.toArgb(), colors.bg.toArgb())
    }
    val wcagTier = when {
        wcagRatio >= 7.0 -> "AAA"
        wcagRatio >= 4.5 -> "AA"
        else -> "LOW"
    }
    val tunSig = remember(state.profile) { TunSignatureHash.compute(state.profile) }
    val unhealthyNodes = remember(state.service.diagnostics.nodes) {
        state.service.diagnostics.nodes.values.count {
            val h = it.parsedHealth().first
            h == NodeHealthBadge.COOLDOWN || h == NodeHealthBadge.NEEDS_FIX
        }
    }

    val projection = remember(state.service, state.profileLoadResult, hasVpnConsent) {
        BootfiSurfaceProjection.project(
            service = state.service,
            profileLoadResult = state.profileLoadResult,
            hasVpnConsent = hasVpnConsent,
        )
    }
    val isRun = projection.isActiveOrTransitioning
    val tileDecision = remember(projection.tileActive, hasVpnConsent, state.service.isLockdownEnabled, state.service.runState) {
        QuickTilePolicy.decide(
            isRunning = projection.tileActive,
            hasVpnConsent = hasVpnConsent,
            isLockdownEnabled = state.service.isLockdownEnabled,
            runState = state.service.runState,
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // Card 1: Motion & Canvas Lab (MotionDensity segmented control at top!)
        BootfiCard(
            kicker = stringResource(R.string.dev_sec_general),
            title = "Motion & Canvas Lab",
            trailing = {
                InlineStatusTag(
                    text = "${BuildConfig.VERSION_NAME} (${BuildConfig.BUILD_TYPE})",
                    tone = SemanticTone.DIRECT,
                    mono = true,
                )
            },
        ) {
            Text(
                text = stringResource(R.string.v2_dev_motion_density),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )
            QuietSegmentedRow(
                items = listOf(
                    MotionDensity.MAX to if (isRussian) "МАКС" else "MAX",
                    MotionDensity.BALANCED to if (isRussian) "БАЛ" else "BAL",
                    MotionDensity.ECO to if (isRussian) "ЭКО" else "ECO",
                    MotionDensity.REDUCED to if (isRussian) "ВЫКЛ" else "OFF",
                ),
                selected = d.motionDensity,
                onSelect = { md ->
                    onSetMotionDensity(md)
                    if (md == MotionDensity.REDUCED) {
                        onUpdateDev { it.copy(reducedMotion = true, slowMotion = false, motionDensity = md) }
                    } else if (d.reducedMotion) {
                        onUpdateDev { it.copy(reducedMotion = false, motionDensity = md) }
                    }
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_enable_switch),
                subtitle = stringResource(R.string.dev_enable_sub),
                checked = d.devModeEnabled,
                onCheckedChange = onSetDevModeEnabled,
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_slow_mo),
                checked = d.slowMotion,
                onCheckedChange = { v ->
                    onUpdateDev { it.copy(slowMotion = v, reducedMotion = if (v) false else it.reducedMotion) }
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_reduced_motion),
                checked = d.reducedMotion,
                onCheckedChange = { v ->
                    val nextDensity = if (v) MotionDensity.REDUCED else if (d.motionDensity == MotionDensity.REDUCED) MotionDensity.MAX else d.motionDensity
                    onUpdateDev { it.copy(reducedMotion = v, slowMotion = if (v) false else it.slowMotion, motionDensity = nextDensity) }
                    onSetMotionDensity(nextDensity)
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_touch_targets),
                checked = d.debugTouchTargets,
                onCheckedChange = { v -> onUpdateDev { it.copy(debugTouchTargets = v) } },
            )
            Text(stringResource(R.string.dev_delay_label), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
            QuietSegmentedRow(
                items = listOf(0L to "0 ms", 600L to "600 ms", 2000L to "2000 ms"),
                selected = d.artificialDelayMs,
                onSelect = { ms -> onUpdateDev { it.copy(artificialDelayMs = ms) } },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_force_skeleton),
                checked = d.forceSkeleton,
                onCheckedChange = { v -> onUpdateDev { it.copy(forceSkeleton = v) } },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_force_top_loader),
                checked = d.forceTopLoader,
                onCheckedChange = { v -> onUpdateDev { it.copy(forceTopLoader = v) } },
            )
            QuietSwitchRow(
                title = stringResource(R.string.dev_simulate_offline),
                checked = d.simulateOffline,
                onCheckedChange = { v -> onUpdateDev { it.copy(simulateOffline = v) } },
            )
            QuietRow(
                title = "Theme / WCAG",
                showDivider = false,
                trailing = {
                    Text(
                        text = String.format(Locale.US, "%s · %.2f:1 %s", state.themeMode.id, wcagRatio, wcagTier),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                },
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QuietChip(stringResource(R.string.dev_btn_skeleton_3s), d.timedSkeleton) { onTriggerTimedSkeleton() }
                QuietChip(stringResource(R.string.dev_btn_onboarding), false) { onReopenOnboarding() }
                QuietChip(stringResource(R.string.dev_btn_lockdown_dlg), false) { onOpenLockdownDialog() }
            }
            Text(stringResource(R.string.dev_toast_test_label), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QuietChip("Info", false) {
                    onPushToast("Policy synced", "Policy v${state.service.diagnostics.policyVersion}", ToastTone.NEUTRAL, null, null)
                }
                QuietChip("OK", false) {
                    onPushToast(context.getString(R.string.health_healthy), "WireGuard · 38 ms", ToastTone.OK, null, null)
                }
                QuietChip("Warn", false) {
                    onPushToast("UDP Cooldown", "30s hysteresis", ToastTone.WARN, null, null)
                }
                QuietChip("Err", false) {
                    onPushToast("407 Proxy Auth", "Keystore credentials", ToastTone.ERR, null, null)
                }
                QuietChip("Undo", false) {
                    onPushToast(
                        context.getString(R.string.toast_node_deleted),
                        "Test Undo callback",
                        ToastTone.WARN,
                        context.getString(R.string.action_undo),
                    ) {
                        onPushToast(context.getString(R.string.toast_node_saved), null, ToastTone.OK, null, null)
                    }
                }
                QuietChip("Stack (3)", false) {
                    onPushToast("1/3 · NET_CHANGE", "gen ${state.service.diagnostics.networkGeneration}", ToastTone.NEUTRAL, null, null)
                    onPushToast("2/3 · TUN fd active", null, ToastTone.WARN, null, null)
                    onPushToast("3/3 · Tunnels ready", null, ToastTone.OK, null, null)
                }
            }
        }

        // Card 2: Policy Dry-Run & Engine
        BootfiCard(
            kicker = stringResource(R.string.dev_sec_engine),
            title = "Policy Dry-Run",
        ) {
            QuietRow(
                title = "Session / Active",
                trailing = {
                    Text(
                        text = "${state.service.sessionId ?: "null"} · ${state.service.runState.name}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                },
            )
            QuietRow(
                title = "TunSignature",
                trailing = { Text(tunSig, style = BootfiMonoStyle, color = colors.fgMuted) },
            )
            QuietRow(
                title = "NetworkGen / PolicyVer",
                trailing = {
                    Text(
                        text = "gen ${state.service.diagnostics.networkGeneration} · v${state.service.diagnostics.policyVersion}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                },
            )
            QuietRow(
                title = "RouteEngine unhealthy",
                showDivider = false,
                trailing = {
                    Text("$unhealthyNodes · ≥16 KiB/10s", style = BootfiMonoStyle, color = colors.fgMuted)
                },
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                QuietChip(stringResource(R.string.dev_action_reload), false) { onReloadPolicy() }
                QuietChip(stringResource(R.string.dev_action_validate), false) { onValidateProfile() }
                QuietChip(stringResource(R.string.dev_action_clear_probes), false) { onClearProbes() }
            }

            val appLabel = dryPkg?.let { pkg ->
                state.installedApps.firstOrNull { it.packageName == pkg }?.label ?: pkg
            } ?: stringResource(R.string.dev_unknown_uid_label)

            Box {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(colors.borderWidth, colors.border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { appMenuOpen = true },
                ) {
                    Text(
                        text = appLabel,
                        color = colors.fg,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp),
                    )
                }
                DropdownMenu(expanded = appMenuOpen, onDismissRequest = { appMenuOpen = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.dev_unknown_uid_label)) },
                        onClick = { dryPkg = null; appMenuOpen = false },
                    )
                    state.installedApps.forEach { app ->
                        DropdownMenuItem(
                            text = { Text("${app.label} (${app.packageName})") },
                            onClick = { dryPkg = app.packageName; appMenuOpen = false },
                        )
                    }
                }
            }

            QuietSegmentedRow(
                items = DryRunProtocol.entries.map { it to it.name },
                selected = dryProto,
                onSelect = { dryProto = it },
            )
            QuietSegmentedRow(
                items = listOf(
                    DryRunDestination.PUBLIC to "1.1.1.1:443",
                    DryRunDestination.LAN to "192.168.1.1",
                    DryRunDestination.IPV6 to "IPv6",
                ),
                selected = dryDest,
                onSelect = { dryDest = it },
            )
            if (dryProto == DryRunProtocol.DNS) {
                Text(
                    text = if (isRussian) "DNS использует VIRTUAL_DNS (перехват :53)" else "DNS uses VIRTUAL_DNS (:53 capture override)",
                    style = BootfiMonoStyle,
                    color = colors.cyanFg,
                )
            }
            Button(
                onClick = {
                    val destDto = when (dryDest) {
                        DryRunDestination.PUBLIC -> PreviewDestinationKindDto.PUBLIC_V4
                        DryRunDestination.LAN -> PreviewDestinationKindDto.LAN_V4
                        DryRunDestination.IPV6 -> PreviewDestinationKindDto.PUBLIC_V6
                    }
                    val protoDto = if (dryProto == DryRunProtocol.UDP || dryProto == DryRunProtocol.DNS) "udp" else "tcp"
                    val finalDest = if (dryProto == DryRunProtocol.DNS) {
                        PreviewDestinationKindDto.VIRTUAL_DNS
                    } else {
                        destDto
                    }
                    onPreviewRoute(dryPkg, protoDto, finalDest, isRun)
                },
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.dev_dry_run_btn)) }

            when (val preview = state.routePreview) {
                RoutePreviewState.Idle -> Unit
                is RoutePreviewState.Unavailable -> {
                    QuietAlertStrip(
                        title = stringResource(R.string.apps_preview_unavailable, preview.reasonCode),
                        body = preview.detail ?: preview.reasonCode,
                        tone = SemanticTone.DEGRADED,
                    )
                }
                is RoutePreviewState.Ready -> {
                    val r = preview.response
                    val tone = when (r.policyDecision) {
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
                            append("scope=${r.scopeStatus.name.lowercase()} · evidence=${r.evidence} · rev=${r.profileRevision} · pol=${r.policyVersion}")
                            if (r.limitations.isNotEmpty()) {
                                append("\n")
                                append(r.limitations.joinToString(", "))
                            }
                        },
                        tone = tone,
                    )
                }
            }

            val readyArtifact = (state.diagnosticExport as? DiagnosticExportState.Ready)?.artifact
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { onBuildDiagnosticsReport(state.selectedDiagLevel) },
                    enabled = state.diagnosticExport !is DiagnosticExportState.Building,
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.diag_generate_preview), color = colors.fg) }
                OutlinedButton(
                    onClick = {
                        val artifact = readyArtifact ?: return@OutlinedButton
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("BootFI Diagnostics", artifact.contentJson))
                        onPushToast(
                            context.getString(R.string.feedback_copied),
                            context.getString(R.string.diag_report_clipboard_note),
                            ToastTone.OK,
                            null,
                            null,
                        )
                    },
                    enabled = readyArtifact != null,
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) {
                    Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_copy), color = colors.fg)
                }
            }
            val diagExport = state.diagnosticExport
            if (diagExport is DiagnosticExportState.Failed) {
                QuietAlertStrip(
                    title = stringResource(R.string.diag_report_failed),
                    body = diagExport.reasonCode,
                    tone = SemanticTone.BLOCKED,
                )
            }
        }

        // Card 3: Android Notification & Quick Tile
        BootfiCard(
            kicker = stringResource(R.string.dev_sec_shade),
            title = "Android Notification & Quick Tile",
            trailing = {
                InlineStatusTag(
                    text = if (shadePrivate) "PRIVATE" else "PUBLIC",
                    tone = if (shadePrivate) SemanticTone.WARNING else SemanticTone.PROTECTED,
                    mono = true,
                    modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable { shadePrivate = !shadePrivate },
                )
            },
        ) {
            QuietSwitchRow(
                title = stringResource(R.string.dev_pin_shade),
                checked = d.pinAndroidShade,
                onCheckedChange = { v -> onUpdateDev { it.copy(pinAndroidShade = v) } },
                showDivider = false,
            )
            AndroidShadePreviewCard(
                state = state,
                shadePrivate = shadePrivate,
                tileDecision = tileDecision,
                onToggleVpn = onToggleVpn,
                onProbeAllNodes = onProbeAllNodes,
            )
        }
    }
}

@Composable
private fun AndroidShadePreviewCard(
    state: MainUiState,
    shadePrivate: Boolean,
    tileDecision: QuickTilePolicy.TileDecision,
    onToggleVpn: () -> Unit,
    onProbeAllNodes: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isActive = state.service.runState == VpnRunState.RUNNING ||
        state.service.runState == VpnRunState.DEGRADED_BLOCKING ||
        state.service.runState == VpnRunState.STARTING

    val notifLine = if (shadePrivate) {
        when (state.service.runState) {
            VpnRunState.STARTING -> stringResource(R.string.notif_starting)
            VpnRunState.RECONFIGURING -> stringResource(R.string.notif_reconfiguring)
            VpnRunState.STOPPING -> stringResource(R.string.notif_stopping)
            VpnRunState.AWAITING_PERMISSION -> stringResource(R.string.status_awaiting_permission)
            VpnRunState.RUNNING -> if (isRussianLocale()) "BootFI · Подключено" else "BootFI · Connected"
            VpnRunState.DEGRADED_BLOCKING -> if (isRussianLocale()) "BootFI · Ограничено" else "BootFI · Degraded"
            else -> stringResource(R.string.status_stopped)
        }
    } else when (state.service.runState) {
        VpnRunState.STARTING -> stringResource(R.string.notif_starting)
        VpnRunState.RECONFIGURING -> stringResource(R.string.notif_reconfiguring)
        VpnRunState.STOPPING -> stringResource(R.string.notif_stopping)
        VpnRunState.AWAITING_PERMISSION -> stringResource(R.string.status_awaiting_permission)
        VpnRunState.RUNNING -> "${state.profile.name} · ↓ ${String.format(Locale.US, "%.1f", state.liveDownMbps)} Mbps · ${stringResource(R.string.notif_running_flows_fmt, state.service.diagnostics.activeFlows)}"
        VpnRunState.DEGRADED_BLOCKING -> stringResource(R.string.notif_degraded_fmt, state.service.diagnostics.blockedFlows)
        else -> stringResource(R.string.status_stopped)
    }

    val tileSub = when (state.service.runState) {
        VpnRunState.RUNNING -> stringResource(R.string.status_running)
        VpnRunState.DEGRADED_BLOCKING -> stringResource(R.string.status_degraded)
        VpnRunState.STARTING -> stringResource(R.string.status_starting)
        VpnRunState.RECONFIGURING -> stringResource(R.string.status_reconfiguring)
        VpnRunState.STOPPING -> stringResource(R.string.status_stopping)
        VpnRunState.AWAITING_PERMISSION -> stringResource(R.string.status_awaiting_permission)
        VpnRunState.ERROR -> stringResource(R.string.status_error)
        VpnRunState.STOPPED -> stringResource(R.string.status_stopped)
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(colors.surfaceContainer)
                .border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(14.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    BootfiLogo(size = 16.dp, tint = colors.fg)
                    Text("BootFI", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                }
                Text("bootfi_vpn_status · ${if (shadePrivate) "PRIVATE" else "PUBLIC"}", style = BootfiMonoStyle, color = colors.fgMuted)
            }
            Text(notifLine, style = MaterialTheme.typography.bodyMedium, color = colors.fg)
            if (isActive) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onToggleVpn,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(colors.borderWidth, colors.border),
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) { Text(stringResource(R.string.action_stop), color = colors.accentFg) }
                    OutlinedButton(
                        onClick = onProbeAllNodes,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(colors.borderWidth, colors.border),
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) { Text(stringResource(R.string.action_probe_all), color = colors.accentFg) }
                }
            }
        }

        val tileBg = when (state.service.runState) {
            VpnRunState.RUNNING, VpnRunState.STARTING -> colors.accent
            VpnRunState.DEGRADED_BLOCKING -> colors.warnBg
            else -> colors.surfaceContainer
        }
        val tileFg = when (state.service.runState) {
            VpnRunState.RUNNING, VpnRunState.STARTING -> colors.onAccent
            else -> colors.fg
        }
        val tileBorder: Color = when (state.service.runState) {
            VpnRunState.RUNNING, VpnRunState.STARTING -> colors.accentBorder
            VpnRunState.DEGRADED_BLOCKING -> colors.warnFg
            else -> colors.borderStrong
        }

        Surface(
            shape = RoundedCornerShape(18.dp),
            color = tileBg,
            border = BorderStroke(colors.borderWidth, tileBorder),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 64.dp)
                .clip(RoundedCornerShape(18.dp))
                .clickable(onClick = onToggleVpn),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BootfiLogo(size = 22.dp, tint = tileFg)
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.tile_label), color = tileFg, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                    Text(tileSub, color = tileFg.copy(alpha = 0.85f), style = MaterialTheme.typography.labelMedium)
                }
                Text(tileDecision.name, color = tileFg.copy(alpha = 0.85f), style = BootfiMonoStyle)
            }
        }
    }
}
