package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

private val WarningBadgeStatuses = setOf(
    "outage",
    "rate_limit",
    "auth",
    "proxy_auth",
    "denied",
    "mitm",
    "offline",
)

private val SimulatorModes = listOf(
    "auto" to "AUTO",
    "direct" to "DIRECT",
    "split" to "SPLIT",
    "disorder" to "DISORDER",
    "fake_ttl" to "FAKE TTL",
    "multisplit" to "MULTISPLIT",
    "oob" to "OOB",
)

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
    badge.status in WarningBadgeStatuses ||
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
    val isRussian = isRussianLocale()
    val measurer = rememberSharedTextMeasurer()

    var simPaused by remember { mutableStateOf(false) }
    var simSpeed by remember { mutableFloatStateOf(1f) }
    var simMode by remember(configuredRouteLabel, configuredMode) {
        val raw = (configuredRouteLabel ?: configuredMode.name).lowercase()
        mutableStateOf(
            when {
                raw.contains("oob") -> "oob"
                raw.contains("multisplit") || raw.contains("micro") -> "multisplit"
                raw.contains("disorder") -> "disorder"
                raw.contains("fake") || raw.contains("ttl") -> "fake_ttl"
                raw.contains("split") -> "split"
                raw == "direct" -> "direct"
                else -> "auto"
            },
        )
    }

    val availability = remember(badge, lastReport) {
        ServiceAvailabilityCalculator.compute(badge, lastReport)
    }
    val availColor = when {
        badge.isProbing -> colors.cyanFg
        badge.runtimeDegraded -> colors.warnFg
        availability.percent >= 80 -> colors.okFg
        availability.percent >= 50 -> colors.warnFg
        else -> colors.fgMuted
    }

    val targets = remember(badge.category, badge.profileId, lastReport) {
        lastReport?.targets.orEmpty().filter {
            (it.serviceId ?: it.category) == badge.category &&
                (it.profileId == null || badge.profileId == null || it.profileId == badge.profileId)
        }.sortedBy {
            AutonomousStrategyPlanner.isBlockedStatus(it.status).not() &&
                it.status != ServiceCheckStatus.SERVICE_UNAVAILABLE
        }
    }
    val passedTargets = remember(targets) {
        targets.count {
            it.status == ServiceCheckStatus.OK_DIRECT ||
                it.status == ServiceCheckStatus.OK_WITH_DESYNC ||
                it.status == ServiceCheckStatus.OK_VIA_SMART_DNS ||
                it.status == ServiceCheckStatus.OK_VIA_PROXY ||
                it.status == ServiceCheckStatus.OK_VIA_RELAY
        }
    }
    val updatedMs = (badge.checkedAtMs ?: lastUpdatedMs)?.takeIf { it > 0 }
    val updatedLabel = remember(updatedMs) {
        updatedMs?.let { DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(it)) }
    } ?: stringResource(R.string.tune_unchecked)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        scrimColor = colors.scrim,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
    ) {
        BootfiSheetHeader(
            title = serviceLabel(badge),
            onDismiss = onDismiss,
            trailing = {
                InlineStatusTag(
                    text = "${availability.percent}%",
                    tone = serviceTone(badge),
                    mono = true,
                )
            },
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "${serviceMessage(badge)} · ${stringResource(R.string.privacy_last_observed_fmt, updatedLabel)}",
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )

            ServiceBreakdownCanvas(
                summary = availability,
                toneColor = availColor,
                isProbing = badge.isProbing,
                reducedMotion = reducedMotion,
                slowMotion = slowMotion,
                measurer = measurer,
                modifier = Modifier.fillMaxWidth().height(176.dp),
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val l1Bad = availability.layers.whitelist == "active" || availability.layers.whitelist == "blocked"
                val l2Reserve = availability.layers.tspu == "reserve"
                val l2Ok = availability.layers.tspu == "unlocked" || availability.layers.tspu == "clear"
                val l3Ok = availability.layers.target == "clear" || availability.layers.target == "unlocked"
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l1)}: ${availability.layers.whitelist.uppercase()}",
                    tone = if (l1Bad) SemanticTone.WARNING else SemanticTone.PROTECTED,
                    mono = true,
                )
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l2)}: ${availability.layers.tspu.uppercase()}",
                    tone = if (l2Reserve) SemanticTone.CYAN else if (l2Ok) SemanticTone.PROTECTED else SemanticTone.WARNING,
                    mono = true,
                )
                InlineStatusTag(
                    text = "${stringResource(R.string.v2_lock_l3)}: ${availability.layers.target.uppercase()}",
                    tone = if (l3Ok) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                    mono = true,
                )
            }

            // Interactive DPI Packet Simulator
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (isRussian) "Интерактивный симулятор DPI" else "Interactive DPI Simulator",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip(
                            label = if (simPaused) (if (isRussian) "Пуск" else "Play") else (if (isRussian) "Пауза" else "Pause"),
                            selected = simPaused,
                            onClick = { simPaused = !simPaused },
                        )
                        QuietChip(
                            label = if (simSpeed < 0.8f) "0.4×" else "1×",
                            selected = simSpeed < 0.8f,
                            onClick = { simSpeed = if (simSpeed < 0.8f) 1f else 0.4f },
                        )
                    }
                }
                DpiPacketCanvas(
                    strategyLabel = simMode,
                    splitPos = when (simMode) {
                        "multisplit" -> 2
                        "oob" -> 3
                        else -> 4
                    },
                    fakeTtl = if (simMode == "fake_ttl") 5 else 6,
                    isBlockedDirect = simMode == "direct",
                    paused = simPaused,
                    speedFactor = simSpeed,
                    reducedMotion = reducedMotion,
                    slowMotion = slowMotion,
                    modifier = Modifier.fillMaxWidth().height(230.dp),
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    SimulatorModes.forEach { (id, lbl) ->
                        QuietChip(label = lbl, selected = simMode == id) { simMode = id }
                    }
                }
            }

            // QUIC v1 / v2 diagnostic probes (only when present in report)
            val quicTargets = remember(targets) { targets.filter { it.quicProbes.isNotEmpty() } }
            if (quicTargets.isNotEmpty()) {
                BootfiCompactCard(contentPadding = 12.dp) {
                    Text(
                        text = if (isRussian) "Диагностика QUIC v1 / v2" else "QUIC v1 / v2 Diagnostics",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    quicTargets.forEach { qt ->
                        Text(
                            text = qt.host,
                            style = BootfiMonoStyle,
                            color = colors.fg,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        qt.quicProbes.forEach { qp ->
                            val vLabel = if (qp.version == 1) "QUIC v1" else "QUIC v2"
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                InlineStatusTag(text = vLabel, tone = SemanticTone.DIRECT, mono = true)
                                InlineStatusTag(
                                    text = if (qp.udpReply) "UDP ✓" else "UDP —",
                                    tone = if (qp.udpReply) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
                                    mono = true,
                                )
                                InlineStatusTag(
                                    text = if (qp.versionNegotiation) "VN ✓" else "VN —",
                                    tone = if (qp.versionNegotiation) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                    mono = true,
                                )
                                InlineStatusTag(
                                    text = if (qp.verifiedMs != null) "TLS ✓" else "TLS ?",
                                    tone = if (qp.verifiedMs != null) SemanticTone.PROTECTED else SemanticTone.WARNING,
                                    mono = true,
                                )
                                InlineStatusTag(
                                    text = when {
                                        qp.httpStatus in 200..399 -> "H3 ${qp.httpStatus} ✓"
                                        qp.httpStatus != null -> "H3 ${qp.httpStatus}"
                                        else -> "H3 —"
                                    },
                                    tone = if (qp.httpStatus in 200..399) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                    mono = true,
                                )
                                if (qp.oooCryptoOk == true) {
                                    InlineStatusTag(
                                        text = "OOO ✓",
                                        tone = SemanticTone.PROTECTED,
                                        mono = true,
                                    )
                                }
                            }
                        }
                    }
                }
            }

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
                    style = MaterialTheme.typography.titleSmall,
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
                        target.httpStatus?.let { add("HTTP $it") }
                        target.retryAfter?.takeIf { it.isNotBlank() }?.let {
                            add(stringResource(R.string.tune_retry_after_fmt, it))
                        }
                        target.rootCause.takeIf { it != BlockRootCause.NONE }?.let {
                            add(it.name.lowercase())
                        }
                    }.joinToString(" · ")
                    val rttMs = target.tlsRttMs ?: target.tcpRttMs
                    val isOk = target.status == ServiceCheckStatus.OK_DIRECT ||
                        target.status == ServiceCheckStatus.OK_WITH_DESYNC ||
                        target.status == ServiceCheckStatus.OK_VIA_SMART_DNS ||
                        target.status == ServiceCheckStatus.OK_VIA_PROXY ||
                        target.status == ServiceCheckStatus.OK_VIA_RELAY
                    val rttTone = when {
                        !isOk -> SemanticTone.BLOCKED
                        rttMs == null -> SemanticTone.PROTECTED
                        rttMs < 200 -> SemanticTone.PROTECTED
                        rttMs < 500 -> SemanticTone.WARNING
                        else -> SemanticTone.BLOCKED
                    }
                    BootfiCompactCard(contentPadding = 10.dp) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = "${target.label} · ${target.host}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.fg,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = meta,
                                    style = BootfiMonoStyle,
                                    color = colors.fgMuted,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            InlineStatusTag(
                                text = rttMs?.let { "${it}ms" } ?: if (isOk) "OK" else "FAIL",
                                tone = rttTone,
                                mono = true,
                            )
                        }
                    }
                }
            }

            if (badge.rootCause != BlockRootCause.NONE) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(colors.warnBg)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = serviceMessage(badge),
                        style = BootfiMonoStyle,
                        color = colors.warnFg,
                    )
                }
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
                    onClick = onRunCheckOnce,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.tune_check_service_fmt, serviceLabel(badge)), maxLines = 1, overflow = TextOverflow.Ellipsis)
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
                    Text("${stringResource(R.string.v2_dpi_open_lab)} →", color = colors.fg, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}
