package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import org.bootfi.android.ui.components.serviceMessage
import org.bootfi.android.ui.components.serviceTone
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PhysicalNetworkKind
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun OnboardingAutoTuneStep(
    state: MainUiState,
    onRunCalibration: (AvailabilityDiagMode, ProfileConfig, PrivacyConsentState, (Boolean) -> Unit) -> Unit,
    onCancelAutoTune: () -> Unit,
    buildDraftProfile: () -> ProfileConfig,
    buildDraftConsents: () -> PrivacyConsentState,
) {
    val colors = LocalBootfiColors.current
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
                    cal.wifiHealthy -> SemanticTone.PROTECTED
                    cal.wifiSummary != null -> SemanticTone.WARNING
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
                    color = if (cal.wifiHealthy) colors.okFg else if (cal.wifiSummary != null) colors.warnFg else colors.fgMuted,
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
                    cal.cellularHealthy -> SemanticTone.PROTECTED
                    cal.cellularSummary != null -> SemanticTone.WARNING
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
                    color = if (cal.cellularHealthy) colors.okFg else if (cal.cellularSummary != null) colors.warnFg else colors.fgMuted,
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

    if (!cal.inProgress && cal.partialPendingLabels.isNotEmpty()) {
        QuietAlertStrip(
            title = stringResource(R.string.onb_partial_title),
            body = stringResource(R.string.onb_partial_ok_note) + " " + stringResource(
                R.string.onb_partial_body_fmt,
                cal.partialPendingLabels.joinToString(", "),
            ),
            tone = SemanticTone.WARNING,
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
                val svcTone = serviceTone(svc)
                val text = svc.label + " · " + serviceMessage(svc)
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

    val context = androidx.compose.ui.platform.LocalContext.current
    if (!isIgnoringBatteryOptimizationsSafe(context)) {
        QuietAlertStrip(
            title = stringResource(R.string.home_battery_banner_title),
            body = stringResource(R.string.home_battery_banner_body),
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.home_battery_banner_action),
            onAction = { openBatteryOptimizationSettings(context) },
        )
    }
}
