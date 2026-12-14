package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PhysicalNetworkKind
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

private enum class CalibrationStage { WIFI_WAIT_OR_RUN, CELLULAR_WAIT_OR_RUN, FINISHED }

@Composable
fun OnboardingScreen(
    state: MainUiState,
    onOpenConnectionsAfterSkip: () -> Unit,
    onSkip: () -> Unit,
    onRunCalibration: (AvailabilityDiagMode, ProfileConfig, PrivacyConsentState, (Boolean) -> Unit) -> Unit,
    onCompleteDraft: (draftProfile: ProfileConfig, draftConsents: PrivacyConsentState, startVpn: Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var step by remember { mutableIntStateOf(0) }

    // Default all 3 built-in domain packs ON out of the box.
    val initialProfiles = remember(state.profile.domainProfiles) {
        state.profile.domainProfiles.ifEmpty { DomainProfileDefaults.defaultDomainProfiles() }
    }
    var enabledProfileIds by remember(initialProfiles) {
        mutableStateOf(initialProfiles.filter { it.enabled }.map { it.id }.ifEmpty { initialProfiles.map { it.id } }.toSet())
    }
    var allowSmartDns by remember { mutableStateOf(state.privacyConsents.allowSmartDnsRelay) }
    var rememberNetworks by remember { mutableStateOf(true) }
    var autoUpdates by remember { mutableStateOf(state.privacyConsents.autoCheckUpdates) }
    var calStage by remember { mutableStateOf(CalibrationStage.WIFI_WAIT_OR_RUN) }

    val buildDraftProfile: () -> ProfileConfig = {
        val base = if (state.profile.domainProfiles.isEmpty()) {
            DomainProfileDefaults.seedDefaultsIfEmpty(state.profile)
        } else {
            state.profile
        }
        base.copy(
            domainProfiles = base.domainProfiles.map { dp ->
                dp.copy(enabled = dp.id in enabledProfileIds)
            },
        )
    }

    val buildDraftConsents: () -> PrivacyConsentState = {
        state.privacyConsents.copy(
            autoCheckUpdates = autoUpdates,
            allowSmartDnsRelay = allowSmartDns,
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
            // Step 1: Out-of-the-box 3 domain profiles ALL checked ON by default + Smart DNS consent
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

                initialProfiles.forEach { dp ->
                    val checked = dp.id in enabledProfileIds
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surface,
                        border = BorderStroke(1.dp, if (checked) colors.accentBorder else colors.border),
                        onClick = {
                            enabledProfileIds = if (checked) enabledProfileIds - dp.id else enabledProfileIds + dp.id
                        },
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { next ->
                                    enabledProfileIds = if (next) enabledProfileIds + dp.id else enabledProfileIds - dp.id
                                },
                                colors = CheckboxDefaults.colors(checkedColor = colors.accentFg),
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dp.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                                Text(dp.description, style = MaterialTheme.typography.bodySmall, color = colors.fgMuted)
                            }
                            InlineStatusTag(
                                text = "${dp.rules.size}",
                                tone = if (checked) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                showDot = false,
                            )
                        }
                    }
                }

                QuietSwitchRow(
                    title = stringResource(R.string.onb_smart_dns_title),
                    subtitle = stringResource(R.string.onb_smart_dns_sub),
                    checked = allowSmartDns,
                    onCheckedChange = { allowSmartDns = it },
                )
            }

            // Step 2: Out-of-the-box architecture & manual rules overview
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
                        trailing = { Text("DPI + DNS", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar2_title),
                        subtitle = stringResource(R.string.onb_pillar2_sub),
                        trailing = { Text("0 logs", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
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

            // Step 3 (final): Optional live calibration in real time (Home Wi-Fi -> Mobile Cellular)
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
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(R.string.onb_cal_current_net), style = MaterialTheme.typography.bodyMedium, color = colors.fg)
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

                when (calStage) {
                    CalibrationStage.WIFI_WAIT_OR_RUN -> {
                        QuietAlertStrip(
                            title = stringResource(R.string.onb_cal_wifi_title),
                            body = stringResource(R.string.onb_cal_wifi_body),
                            tone = if (phys.kind == PhysicalNetworkKind.WIFI) SemanticTone.PROTECTED else SemanticTone.WARNING,
                        )
                        if (cal.inProgress) {
                            QuietProgressBar(progress = cal.progressPct / 100f, tone = SemanticTone.DIRECT)
                            Text("${cal.progressPct}% · ${cal.stage}", style = BootfiMonoStyle, color = colors.accentFg)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedButton(
                                onClick = { calStage = CalibrationStage.CELLULAR_WAIT_OR_RUN },
                                enabled = !cal.inProgress,
                                modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                            ) {
                                Text(stringResource(R.string.onb_cal_skip_wifi))
                            }
                            Button(
                                onClick = {
                                    // Apply current checked profile selection before running calibration
                                    onRunCalibration(AvailabilityDiagMode.QUICK, buildDraftProfile(), buildDraftConsents()) {
                                        calStage = CalibrationStage.CELLULAR_WAIT_OR_RUN
                                    }
                                },
                                enabled = !cal.inProgress && phys.kind != PhysicalNetworkKind.NONE,
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
                                modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                            ) {
                                Text(stringResource(R.string.onb_cal_run_wifi))
                            }
                        }
                    }
                    CalibrationStage.CELLULAR_WAIT_OR_RUN -> {
                        QuietAlertStrip(
                            title = stringResource(R.string.onb_cal_cell_title),
                            body = stringResource(R.string.onb_cal_cell_body),
                            tone = if (phys.kind == PhysicalNetworkKind.CELLULAR) SemanticTone.PROTECTED else SemanticTone.WARNING,
                        )
                        if (cal.inProgress) {
                            QuietProgressBar(progress = cal.progressPct / 100f, tone = SemanticTone.DIRECT)
                            Text("${cal.progressPct}% · ${cal.stage}", style = BootfiMonoStyle, color = colors.accentFg)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedButton(
                                onClick = { calStage = CalibrationStage.FINISHED },
                                enabled = !cal.inProgress,
                                modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                            ) {
                                Text(stringResource(R.string.onb_cal_skip_cell))
                            }
                            Button(
                                onClick = {
                                    onRunCalibration(AvailabilityDiagMode.QUICK, buildDraftProfile(), buildDraftConsents()) {
                                        calStage = CalibrationStage.FINISHED
                                    }
                                },
                                enabled = !cal.inProgress && phys.kind != PhysicalNetworkKind.NONE,
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accentFg, contentColor = colors.onAccent),
                                modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                            ) {
                                Text(stringResource(R.string.onb_cal_run_cell))
                            }
                        }
                    }
                    CalibrationStage.FINISHED -> {
                        QuietAlertStrip(
                            title = stringResource(R.string.onb_cal_ready_title),
                            body = stringResource(R.string.onb_cal_ready_body),
                            tone = SemanticTone.PROTECTED,
                        )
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
