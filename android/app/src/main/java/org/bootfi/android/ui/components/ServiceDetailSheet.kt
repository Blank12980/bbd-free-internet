package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ServiceDetailSheet(
    badge: AutoTuneServiceBadge,
    configuredMode: TcpDesyncMode,
    lastReport: AvailabilityDiagReportDto?,
    lastUpdatedMs: Long?,
    onRunCheckOnce: () -> Unit,
    onOpenNetworkSettings: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)

    val targets = lastReport?.targets?.filter { it.category == badge.category }.orEmpty()
    val passedTargets = targets.count {
        it.status == ServiceCheckStatus.OK_DIRECT ||
            it.status == ServiceCheckStatus.OK_WITH_DESYNC ||
            it.status == ServiceCheckStatus.OK_VIA_SMART_DNS ||
            it.status == ServiceCheckStatus.OK_VIA_PROXY ||
            it.status == ServiceCheckStatus.OK_VIA_RELAY
    }
    val updatedLabel = lastUpdatedMs?.let {
        DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(it))
    } ?: stringResource(R.string.privacy_last_unknown)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.bg,
        contentColor = colors.fg,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "${badge.label} · ${badge.status}",
                style = MaterialTheme.typography.titleMedium,
                color = colors.fg,
            )
            Text(
                text = stringResource(R.string.privacy_last_observed_fmt, updatedLabel),
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
            HorizontalDivider(thickness = colors.borderWidth, color = colors.border)

            if (targets.isEmpty()) {
                Text(
                    text = stringResource(R.string.svc_detail_no_data),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fgMuted,
                )
            } else {
                Text(
                    text = stringResource(R.string.svc_detail_checked_fmt, passedTargets, targets.size),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.fg,
                )
                targets.take(4).forEach { target ->
                    val dnsHint = target.smartDnsId?.let { " · dns=$it" }.orEmpty()
                    val causeHint = target.rootCause.takeIf { it != BlockRootCause.NONE }
                        ?.let { " · cause=${it.name.lowercase()}" }.orEmpty()
                    val codeHint = target.httpStatus?.let { " · HTTP $it" }.orEmpty()
                    Text(
                        text = "• ${target.label}: ${target.status.name.lowercase()}$dnsHint$causeHint$codeHint",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
            }

            if (badge.rootCause != BlockRootCause.NONE) {
                Text(
                    text = stringResource(R.string.svc_detail_root_cause_fmt, badge.rootCause.name.lowercase()),
                    style = BootfiMonoStyle,
                    color = colors.warnFg,
                )
            }
            badge.smartDnsHost?.let { dnsHost ->
                Text(
                    text = stringResource(R.string.svc_detail_smart_dns_fmt, dnsHost),
                    style = BootfiMonoStyle,
                    color = colors.accentFg,
                )
            }

            Text(
                text = stringResource(
                    R.string.svc_detail_configured_fmt,
                    configuredMode.name.lowercase(),
                    badge.strategy ?: badge.status,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )

            badge.detail?.let { raw ->
                Text(
                    text = BootfiErrorTranslator.translateError(raw, isRussian),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                )
            }

            QuietAlertStrip(
                title = badge.label,
                body = stringResource(R.string.svc_detail_tech_note),
                tone = SemanticTone.NEUTRAL,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Button(
                    onClick = {
                        onDismiss()
                        onRunCheckOnce()
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.svc_detail_check_once))
                }
                OutlinedButton(
                    onClick = {
                        onDismiss()
                        onOpenNetworkSettings()
                    },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.svc_detail_open_net), color = colors.fg)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}
