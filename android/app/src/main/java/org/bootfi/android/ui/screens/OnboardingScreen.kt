package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PhysicalNetworkKind
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OnboardingScreen(
    state: MainUiState,
    onOpenConnectionsAfterSkip: () -> Unit,
    onSkip: () -> Unit,
    onRunCalibration: (AvailabilityDiagMode, ProfileConfig, PrivacyConsentState, (Boolean) -> Unit) -> Unit,
    onCancelAutoTune: () -> Unit = {},
    onCompleteDraft: (draftProfile: ProfileConfig, draftConsents: PrivacyConsentState, startVpn: Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var step by remember { mutableIntStateOf(0) }

    val basePackProfile = remember(state.profile.domainProfiles) {
        val list = state.profile.domainProfiles.ifEmpty { DomainProfileDefaults.defaultDomainProfiles() }
        list.firstOrNull { it.id == DomainProfileDefaults.PACK_BASE_ID } ?: DomainProfileDefaults.basePackProfile()
    }
    var basePackEnabled by remember(basePackProfile.id) { mutableStateOf(true) }
    var rememberNetworks by remember { mutableStateOf(true) }
    var backgroundAutoTune by remember { mutableStateOf(true) }
    var autoUpdates by remember { mutableStateOf(state.privacyConsents.autoCheckUpdates) }

    val buildDraftProfile: () -> ProfileConfig = {
        val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(state.profile)
        val updated = seeded.copy(
            domainProfiles = seeded.domainProfiles.map { dp ->
                if (dp.id == DomainProfileDefaults.PACK_BASE_ID) {
                    dp.copy(enabled = basePackEnabled)
                } else {
                    dp
                }
            },
        )
        DomainProfileDefaults.enforceExternalNodeGate(updated)
    }

    val buildDraftConsents: () -> PrivacyConsentState = {
        state.privacyConsents.copy(
            autoCheckUpdates = autoUpdates,
            backgroundAutoTuneProbes = backgroundAutoTune,
            allowSmartDnsRelay = false,
            rememberNetworkStrategies = rememberNetworks,
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "0${step + 1} / 03",
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
            TextButton(
                onClick = {
                    if (state.calibration.inProgress) onCancelAutoTune()
                    if (step == 2) {
                        onCompleteDraft(buildDraftProfile(), buildDraftConsents(), true)
                    } else {
                        onSkip()
                    }
                },
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(
                    text = if (step == 2) stringResource(R.string.onb_skip_calibration) else stringResource(R.string.onb_skip),
                    color = colors.accentFg,
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for (i in 0 until 3) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(3.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (i <= step) colors.accent else colors.border),
                )
            }
        }

        when (step) {
            // Step 1: Out-of-the-box Base Pack only + explanation for Social & AI packs
            0 -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    BootfiLogo(size = 72.dp, tint = colors.accentFg)
                    Text(
                        text = stringResource(R.string.onb_step1_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.onb_profiles_subtitle),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }

                QuietSectionHeader(title = stringResource(R.string.onb_select_profiles_title))

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, if (basePackEnabled) colors.accentBorder else colors.border),
                    onClick = { basePackEnabled = !basePackEnabled },
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = basePackEnabled,
                            onCheckedChange = { basePackEnabled = it },
                            colors = CheckboxDefaults.colors(checkedColor = colors.accentFg),
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = basePackProfile.name,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.fg,
                            )
                            Text(
                                text = basePackProfile.description,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                        InlineStatusTag(
                            text = "${basePackProfile.rules.size}",
                            tone = if (basePackEnabled) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            showDot = false,
                        )
                    }
                }

                QuietAlertStrip(
                    title = stringResource(R.string.onb_step1_extra_packs_title),
                    body = stringResource(R.string.onb_step1_extra_packs_body),
                    tone = SemanticTone.NEUTRAL,
                    actionLabel = stringResource(R.string.profiles_open_nodes_action),
                    onAction = onOpenConnectionsAfterSkip,
                )
            }

            // Step 2: Out-of-the-box architecture & autonomy controls (no Smart DNS bypass)
            1 -> {
                QuietSectionHeader(title = stringResource(R.string.onb_defaults_title))
                Column {
                    QuietRow(
                        title = stringResource(R.string.onb_rule_precedence_title),
                        subtitle = stringResource(R.string.onb_rule_precedence_sub),
                        trailing = { Text("Apps > Domains", style = BootfiMonoStyle, color = colors.accentFg) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar1_title),
                        subtitle = stringResource(R.string.onb_pillar1_sub),
                        trailing = { Text("6h check", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar2_title),
                        subtitle = stringResource(R.string.onb_pillar2_sub),
                        trailing = { Text("0 logs", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
                QuietSwitchRow(
                    title = stringResource(R.string.privacy_toggle_bg_probes),
                    checked = backgroundAutoTune,
                    onCheckedChange = { backgroundAutoTune = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.onb_consent_remember),
                    checked = rememberNetworks,
                    onCheckedChange = { rememberNetworks = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.onb_consent_updates),
                    checked = autoUpdates,
                    onCheckedChange = { autoUpdates = it },
                    showDivider = false,
                )
            }

            // Step 3 (final): Interactive live Strategy Auto-Tune for Wi-Fi / Mobile
            2 -> {
                val phys = state.livePhysicalNetwork
                val cal = state.calibration

                Text(
                    text = stringResource(R.string.onb_cal_title),
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.fg,
                )
                Text(
                    text = stringResource(R.string.onb_cal_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )

                // Live detected physical transport indicator
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.onb_cal_current_net),
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.fg,
                            modifier = Modifier.weight(1f),
                        )
                        InlineStatusTag(
                            text = when (phys.kind) {
                                PhysicalNetworkKind.WIFI -> stringResource(R.string.calibration_net_wifi)
                                PhysicalNetworkKind.CELLULAR -> stringResource(R.string.calibration_net_cellular)
                                PhysicalNetworkKind.OTHER -> stringResource(R.string.calibration_net_other)
                                PhysicalNetworkKind.NONE -> stringResource(R.string.calibration_net_none)
                            },
                            tone = when (phys.kind) {
                                PhysicalNetworkKind.WIFI, PhysicalNetworkKind.CELLULAR -> SemanticTone.PROTECTED
                                PhysicalNetworkKind.OTHER -> SemanticTone.DIRECT
                                PhysicalNetworkKind.NONE -> SemanticTone.BLOCKED
                            },
                        )
                    }
                }

                // Stacked Wi-Fi & Cellular status cards (never cramped side-by-side)
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(
                        1.dp,
                        if (phys.kind == PhysicalNetworkKind.WIFI) colors.accentBorder else colors.border,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusDot(
                            tone = when {
                                cal.wifiSummary != null -> SemanticTone.PROTECTED
                                phys.kind == PhysicalNetworkKind.WIFI -> SemanticTone.DIRECT
                                else -> SemanticTone.NEUTRAL
                            },
                        )
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = stringResource(R.string.onb_autotune_wifi_card),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                color = colors.fg,
                            )
                            Text(
                                text = cal.wifiSummary ?: stringResource(R.string.onb_autotune_not_done),
                                style = BootfiMonoStyle,
                                color = if (cal.wifiSummary != null) colors.okFg else colors.fgMuted,
                            )
                        }
                    }
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(
                        1.dp,
                        if (phys.kind == PhysicalNetworkKind.CELLULAR) colors.accentBorder else colors.border,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusDot(
                            tone = when {
                                cal.cellularSummary != null -> SemanticTone.PROTECTED
                                phys.kind == PhysicalNetworkKind.CELLULAR -> SemanticTone.DIRECT
                                else -> SemanticTone.NEUTRAL
                            },
                        )
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = stringResource(R.string.onb_autotune_cell_card),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                color = colors.fg,
                            )
                            Text(
                                text = cal.cellularSummary ?: stringResource(R.string.onb_autotune_not_done),
                                style = BootfiMonoStyle,
                                color = if (cal.cellularSummary != null) colors.okFg else colors.fgMuted,
                            )
                        }
                    }
                }

                // Single clear interactive Run / Stop CTA
                if (cal.inProgress) {
                    OutlinedButton(
                        onClick = onCancelAutoTune,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.errFg),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        QuietSpinner(color = colors.errFg, reducedMotion = state.dev.reducedMotion)
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.onb_autotune_stop), color = colors.errFg)
                    }
                } else {
                    Button(
                        onClick = {
                            onRunCalibration(AvailabilityDiagMode.QUICK, buildDraftProfile(), buildDraftConsents()) {}
                        },
                        enabled = phys.kind != PhysicalNetworkKind.NONE,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.onb_autotune_run))
                    }
                }

                if (cal.inProgress) {
                    val stageLabel = when (cal.stage) {
                        "doh" -> stringResource(R.string.autotune_stage_doh)
                        "direct" -> stringResource(R.string.autotune_stage_direct)
                        "wave0", "wave1" -> stringResource(R.string.autotune_stage_wave1)
                        "wave2" -> stringResource(R.string.autotune_stage_wave2)
                        "verify_only" -> stringResource(R.string.autotune_stage_verify)
                        "external_nodes", "proxy_relay" -> stringResource(R.string.autotune_stage_external_nodes)
                        "cf_proxy" -> stringResource(R.string.autotune_stage_cf_proxy)
                        else -> stringResource(R.string.autotune_stage_direct)
                    }
                    val pct = cal.progressPct.coerceIn(4, 100)
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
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
                            Text("$pct%", style = BootfiMonoStyle, color = colors.accentFg)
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

                cal.errorMessage?.let { err ->
                    QuietAlertStrip(
                        title = stringResource(R.string.calibration_failed_title),
                        body = err,
                        tone = SemanticTone.BLOCKED,
                    )
                }

                // Live interactive per-service status chips
                if (cal.services.isNotEmpty()) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        cal.services.forEach { svc ->
                            val svcOutage = svc.status == "outage" || svc.rootCause == BlockRootCause.SERVICE_OUTAGE
                            val svcBlocked = !svcOutage && (
                                svc.status.contains("block") ||
                                    svc.status.startsWith("dpi_") ||
                                    svc.status == "dns_poison" ||
                                    svc.status == "mitm" ||
                                    svc.status == "offline"
                                )
                            val svcPassing = !svc.isProbing && !svcOutage && !svcBlocked && (
                                svc.status == "ok" ||
                                    svc.status == "ws" ||
                                    svc.status == "proxy" ||
                                    svc.status == "wss_relay" ||
                                    svc.strategy != null ||
                                    (svc.status != "probing" && svc.status != "cancelled")
                                )
                            val svcTone = when {
                                svc.isProbing -> SemanticTone.DIRECT
                                svcOutage -> SemanticTone.WARNING
                                svcBlocked -> SemanticTone.BLOCKED
                                svcPassing -> SemanticTone.PROTECTED
                                else -> SemanticTone.NEUTRAL
                            }
                            val text = when {
                                svc.isProbing -> "${svc.label}: ${stringResource(R.string.autotune_svc_probing)}"
                                svcOutage -> "${svc.label} ! ${stringResource(R.string.avail_status_outage)}"
                                svc.rttMs != null && svcPassing -> "${svc.label} ✓ ${svc.status} · ${svc.rttMs}ms"
                                svcPassing && svc.status != "auto" && svc.status != "ws+auto" -> "${svc.label} ✓ ${svc.status}"
                                svcBlocked -> "${svc.label} ✗ ${svc.status}"
                                else -> "${svc.label}: ${svc.status}"
                            }
                            Row(
                                modifier = Modifier
                                    .heightIn(min = 36.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.surface)
                                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                                    .padding(horizontal = 9.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (svc.isProbing) {
                                    QuietSpinner(color = colors.accentFg, size = 11.dp, reducedMotion = state.dev.reducedMotion)
                                } else {
                                    StatusDot(tone = svcTone)
                                }
                                Text(text = text, style = BootfiMonoStyle, color = colors.fg)
                            }
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        if (step < 2) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (step > 0) {
                    OutlinedButton(
                        onClick = { step -= 1 },
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_back), color = colors.fg)
                    }
                }
                Button(
                    onClick = { step += 1 },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(
                        if (step == 0) {
                            stringResource(R.string.action_next)
                        } else {
                            stringResource(R.string.onb_to_calibration)
                        },
                    )
                }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { onCompleteDraft(buildDraftProfile(), buildDraftConsents(), true) },
                    enabled = !state.calibration.inProgress,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.onb_save_and_start))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = { step -= 1 },
                        enabled = !state.calibration.inProgress,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_back), color = colors.fg)
                    }
                    OutlinedButton(
                        onClick = { onCompleteDraft(buildDraftProfile(), buildDraftConsents(), false) },
                        enabled = !state.calibration.inProgress,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.onb_save_without_start), color = colors.fg)
                    }
                }
            }
        }
    }
}
