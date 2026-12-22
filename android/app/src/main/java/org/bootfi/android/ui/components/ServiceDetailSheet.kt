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
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

@Composable
internal fun serviceLabel(badge: AutoTuneServiceBadge, role: String? = badge.role): String {
    val part = when (role?.substringAfterLast('.')) {
        "video" -> R.string.tune_role_video
        "thumbnail" -> R.string.tune_role_thumb
        "media" -> R.string.tune_role_media
        "chat" -> R.string.tune_role_chat
        "voice" -> R.string.tune_role_voice
        "api", "gateway" -> R.string.tune_role_api
        else -> return badge.label
    }
    return badge.label + " · " + stringResource(part)
}

internal fun serviceTone(badge: AutoTuneServiceBadge): SemanticTone = when {
    badge.isProbing -> SemanticTone.DIRECT
    badge.runtimeDegraded -> SemanticTone.WARNING
    badge.confirmed -> SemanticTone.PROTECTED
    badge.status in setOf("outage", "rate_limit", "auth", "proxy_auth", "denied", "mitm", "offline") ||
        badge.status.contains("block") ||
        badge.status.startsWith("dpi_") -> SemanticTone.WARNING
    else -> SemanticTone.NEUTRAL
}

@Composable
internal fun serviceMessage(badge: AutoTuneServiceBadge): String = stringResource(
    when {
        badge.isProbing -> R.string.autotune_svc_probing
        badge.runtimeDegraded -> R.string.tune_problem
        badge.usingReserve -> R.string.tune_reserve
        badge.status == "working" && badge.confirmed -> R.string.tune_confirmed
        badge.confirmed -> R.string.tune_checked
        badge.status == "rate_limit" || badge.httpCode == 429 -> R.string.tune_rate
        badge.status == "auth" -> R.string.tune_auth
        badge.status == "proxy_auth" -> R.string.tune_proxy_auth
        badge.status == "denied" -> R.string.tune_denied
        badge.status == "outage" -> R.string.tune_server
        badge.status == "route_checked" -> R.string.tune_wait_confirm
        badge.status == "mitm" -> R.string.tune_cert
        badge.status == "offline" -> R.string.tune_wait_network
        badge.rootCause == BlockRootCause.INCONCLUSIVE -> R.string.tune_unknown
        badge.status.contains("block") || badge.status.startsWith("dpi_") -> R.string.tune_problem
        else -> R.string.tune_unchecked
    },
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ServiceDetailSheet(
    badge: AutoTuneServiceBadge,
    configuredMode: TcpDesyncMode,
    lastReport: AvailabilityDiagReportDto?,
    lastUpdatedMs: Long?,
    onRunCheckOnce: () -> Unit,
    checkEnabled: Boolean = true,
    configuredRouteLabel: String? = null,
    onOpenNetworkSettings: () -> Unit,
    onDismiss: () -> Unit,
    reducedMotion: Boolean = false,
    slowMotion: Boolean = false,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    val measurer = rememberTextMeasurer()
    val availability = ServiceAvailabilityCalculator.compute(badge, lastReport)
    val availColor = when {
        badge.isProbing -> colors.cyanFg
        badge.runtimeDegraded -> colors.warnFg
        availability.percent >= 80 -> colors.okFg
        availability.percent >= 50 -> colors.warnFg
        else -> colors.fgMuted
    }

    val targets = lastReport?.targets.orEmpty().filter {
        (it.serviceId ?: it.category) == badge.category &&
            (it.profileId == null || badge.profileId == null || it.profileId == badge.profileId)
    }.sortedBy { org.bootfi.android.service.AutonomousStrategyPlanner.isBlockedStatus(it.status).not() &&
        it.status != ServiceCheckStatus.SERVICE_UNAVAILABLE }
    val passedTargets = targets.count {
        it.status == ServiceCheckStatus.OK_DIRECT ||
            it.status == ServiceCheckStatus.OK_WITH_DESYNC ||
            it.status == ServiceCheckStatus.OK_VIA_SMART_DNS ||
            it.status == ServiceCheckStatus.OK_VIA_PROXY ||
            it.status == ServiceCheckStatus.OK_VIA_RELAY
    }
    val updatedLabel = (badge.checkedAtMs ?: lastUpdatedMs)?.takeIf { it > 0 }?.let {
        DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(it))
    } ?: stringResource(R.string.tune_unchecked)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.bg,
        contentColor = colors.fg,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = serviceLabel(badge) + " · " + serviceMessage(badge),
                style = MaterialTheme.typography.titleMedium,
                color = colors.fg,
            )
            Text(
                text = stringResource(R.string.privacy_last_observed_fmt, updatedLabel),
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
            ServiceBreakdownCanvas(
                summary = availability,
                toneColor = availColor,
                reducedMotion = reducedMotion,
                slowMotion = slowMotion,
                measurer = measurer,
                modifier = Modifier.fillMaxWidth().height(152.dp),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                val l1Bad = availability.layers.whitelist == "active" || availability.layers.whitelist == "blocked"
                val l2Ok = availability.layers.tspu == "unlocked" || availability.layers.tspu == "reserve" || availability.layers.tspu == "clear"
                val l3Ok = availability.layers.target == "clear" || availability.layers.target == "unlocked"
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l1)}: ${availability.layers.whitelist.uppercase()}",
                    tone = if (l1Bad) SemanticTone.WARNING else SemanticTone.PROTECTED,
                    mono = true,
                )
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l2)}: ${availability.layers.tspu.uppercase()}",
                    tone = if (l2Ok) SemanticTone.PROTECTED else SemanticTone.WARNING,
                    mono = true,
                )
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l3)}: ${availability.layers.target.uppercase()}",
                    tone = if (l3Ok) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                    mono = true,
                )
            }
            DpiPacketCanvas(
                strategyLabel = configuredRouteLabel ?: configuredMode.name.lowercase(),
                splitPos = 4,
                fakeTtl = 6,
                isBlockedDirect = false,
                paused = false,
                speedFactor = 1f,
                reducedMotion = reducedMotion,
                slowMotion = slowMotion,
                modifier = Modifier.fillMaxWidth().height(132.dp),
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
                targets.forEach { target ->
                    val statusText = when (target.status) {
                        ServiceCheckStatus.OK_DIRECT -> stringResource(R.string.avail_status_direct)
                        ServiceCheckStatus.OK_WITH_DESYNC -> target.bestDesync ?: "bypass"
                        ServiceCheckStatus.OK_VIA_SMART_DNS -> target.smartDnsId ?: "smart_dns"
                        ServiceCheckStatus.OK_VIA_PROXY -> "proxy"
                        ServiceCheckStatus.OK_VIA_RELAY -> "relay"
                        ServiceCheckStatus.SERVICE_UNAVAILABLE -> when (target.httpStatus) {
                            429 -> stringResource(R.string.tune_rate)
                            407 -> stringResource(R.string.tune_proxy_auth)
                            401 -> stringResource(R.string.tune_auth)
                            in 400..499 -> stringResource(R.string.tune_denied)
                            else -> stringResource(R.string.avail_status_outage)
                        }
                        ServiceCheckStatus.CERT_MITM -> stringResource(R.string.tune_cert)
                        ServiceCheckStatus.NETWORK_OFFLINE -> stringResource(R.string.tune_wait_network)
                        else -> target.status.name.lowercase()
                    }
                    val meta = buildList {
                        add(statusText)
                        target.resolvedIp?.let { add(it) }
                        (target.tlsRttMs ?: target.tcpRttMs)?.let { add("${it}ms") }
                        target.httpStatus?.let { add("HTTP $it") }
                        target.retryAfter?.takeIf { it.isNotBlank() }?.let {
                            add(stringResource(R.string.tune_retry_after_fmt, it))
                        }
                        target.rootCause.takeIf { it != BlockRootCause.NONE }?.let {
                            add(it.name.lowercase())
                        }
                    }.joinToString(" · ")
                    Text(
                        text = "• ${target.label}: $meta",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
            }

            if (badge.rootCause != BlockRootCause.NONE) {
                Text(
                    text = serviceMessage(badge),
                    style = BootfiMonoStyle,
                    color = colors.warnFg,
                )
            }

            Text(
                text = stringResource(
                    R.string.svc_detail_configured_fmt,
                    configuredRouteLabel ?: configuredMode.name.lowercase(),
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
                    enabled = checkEnabled && !badge.isProbing,
                    onClick = {
                        onDismiss()
                        onRunCheckOnce()
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.tune_check_service_fmt, serviceLabel(badge)))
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
                    Text(stringResource(R.string.v2_dpi_open_lab), color = colors.fg)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}
