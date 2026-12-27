package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

internal fun formatEventHuman(
    ev: EngineEventDto,
    timeFmt: DateFormat = DateFormat.getTimeInstance(DateFormat.SHORT),
): String {
    val time = timeFmt.format(Date(ev.timestampMs))
    val details = buildList {
        ev.appId?.let { add(it) }
        ev.reason?.let { add(it) }
    }.joinToString(" · ")
    return if (details.isNotEmpty()) "$time · $details" else "$time · ${ev.eventType}"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AvailabilityDiagnosticsCard(
    runningMode: AvailabilityDiagMode?,
    report: AvailabilityDiagReportDto?,
    reducedMotion: Boolean,
    onRunQuick: () -> Unit,
    onRunFull: () -> Unit,
    onApplyRecommendedDesync: (TcpDesyncMode, Map<String, TcpDesyncMode>) -> Unit,
    onCopyReport: (String) -> Unit,
) {
    val colors = LocalBootfiColors.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        QuietSectionHeader(title = stringResource(R.string.avail_diag_title))
        Text(
            text = stringResource(R.string.avail_diag_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.fgMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = onRunQuick,
                enabled = runningMode == null,
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (runningMode == AvailabilityDiagMode.QUICK) {
                    QuietSpinner(color = colors.onAccent, reducedMotion = reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.avail_diag_quick_btn))
            }
            OutlinedButton(
                onClick = onRunFull,
                enabled = runningMode == null,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                if (runningMode == AvailabilityDiagMode.FULL) {
                    QuietSpinner(color = colors.fg, reducedMotion = reducedMotion)
                    Spacer(Modifier.width(6.dp))
                }
                Text(stringResource(R.string.avail_diag_full_btn), color = colors.fg)
            }
        }

        if (runningMode != null) {
            Text(
                text = if (runningMode == AvailabilityDiagMode.QUICK) {
                    stringResource(R.string.avail_diag_running_quick)
                } else {
                    stringResource(R.string.avail_diag_running_full)
                },
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
        }

        if (report != null) {
            val s = report.summary
            val verdictTitle = when (s.verdict_codeForUi()) {
                "network_offline" -> stringResource(R.string.avail_verdict_offline_fmt, report.elapsedMs)
                "desync_recommended" -> stringResource(
                    R.string.avail_verdict_desync_fmt,
                    s.recommendedStrategyLabel ?: "split",
                    report.elapsedMs,
                )
                "telegram_ip_blocked" -> stringResource(R.string.avail_verdict_tg_ip_fmt, report.elapsedMs)
                "dpi_or_ip_blocked" -> stringResource(R.string.avail_verdict_blocked_fmt, report.elapsedMs)
                else -> stringResource(R.string.avail_verdict_ok_fmt, report.elapsedMs)
            }
            val verdictTone = when {
                !s.baseInternetOk -> SemanticTone.BLOCKED
                s.blockedCount == 0 && s.bypassOkCount == 0 -> SemanticTone.PROTECTED
                s.bypassOkCount > 0 -> SemanticTone.WARNING
                else -> SemanticTone.BLOCKED
            }
            val summaryLines = buildList {
                add(stringResource(R.string.avail_diag_counts_fmt, s.directOkCount, s.bypassOkCount, s.blockedCount))
                if (s.recommendedCategoryModes.isNotEmpty()) {
                    val catList = s.recommendedCategoryModes.entries
                        .sortedBy { it.key }
                        .joinToString(", ") { "${it.key}→${it.value.name.lowercase()}" }
                    add(stringResource(R.string.avail_diag_cat_modes_fmt, catList))
                }
                if (s.workingDohServers.isNotEmpty()) {
                    add("DoH OK: ${s.workingDohServers.joinToString(", ")}")
                } else {
                    add(stringResource(R.string.avail_diag_no_doh))
                }
                if (s.quicBlocked) add(stringResource(R.string.avail_diag_quic_blocked))
                if (s.telegramIpBlocked) add(stringResource(R.string.avail_diag_tg_ip_blocked))
            }.joinToString("\n")

            QuietAlertStrip(
                title = verdictTitle,
                body = summaryLines,
                tone = verdictTone,
                actionLabel = s.recommendedDesyncMode?.let { mode ->
                    stringResource(R.string.avail_diag_apply_fmt, mode.name)
                },
                onAction = s.recommendedDesyncMode?.let { mode ->
                    { onApplyRecommendedDesync(mode, s.recommendedCategoryModes) }
                },
            )

            Column {
                report.targets.forEachIndexed { idx, target ->
                    AvailabilityTargetRow(
                        target = target,
                        showDivider = idx < report.targets.lastIndex,
                    )
                }
            }

            OutlinedButton(
                onClick = { onCopyReport(BootfiJson.encodeToString(AvailabilityDiagReportDto.serializer(), report)) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.avail_diag_copy_report), color = colors.fg)
            }
        }
    }
}

internal const val TELEGRAM_CF_WORKER_SCRIPT = """const ALLOWED_DST_RE = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org${'$'}/i;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname !== '/apiws') {
      return new Response('Not found', { status: 404 });
    }
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }
    const rawDst = (url.searchParams.get('dst') || request.headers.get('X-Target-Host') || 'kws2.web.telegram.org').trim();
    if (!ALLOWED_DST_RE.test(rawDst)) {
      return new Response('Forbidden target', { status: 403 });
    }
    const targetUrl = `https://${'$'}{rawDst}/apiws`;
    const headers = new Headers(request.headers);
    headers.set('Host', rawDst);
    headers.set('Origin', 'https://web.telegram.org');
    headers.delete('X-Target-Host');
    return fetch(targetUrl, {
      method: request.method,
      headers,
    });
  },
};"""

internal fun org.bootfi.android.model.AvailabilityDiagSummaryDto.verdict_codeForUi(): String =
    verdictCode.ifBlank { "unknown" }

@Composable
internal fun AvailabilityTargetRow(
    target: ServiceTargetReportDto,
    showDivider: Boolean,
) {
    val isRussian = isRussianLocale()
    val (statusText, tone) = when (target.status) {
        ServiceCheckStatus.OK_DIRECT -> stringResource(R.string.avail_status_direct) to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_WITH_DESYNC -> (target.bestDesync ?: "bypass") to SemanticTone.DIRECT
        ServiceCheckStatus.OK_VIA_SMART_DNS -> (target.smartDnsId ?: "smart_dns") to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_VIA_PROXY -> "proxy" to SemanticTone.PROTECTED
        ServiceCheckStatus.OK_VIA_RELAY -> "relay" to SemanticTone.PROTECTED
        ServiceCheckStatus.DPI_TLS_BLOCK -> stringResource(R.string.avail_status_dpi_tls) to SemanticTone.BLOCKED
        ServiceCheckStatus.DPI_THROTTLE_16K -> stringResource(R.string.avail_status_dpi_16k) to SemanticTone.WARNING
        ServiceCheckStatus.IP_TCP_BLOCKED -> stringResource(R.string.avail_status_ip_block) to SemanticTone.BLOCKED
        ServiceCheckStatus.DNS_BLOCKED -> stringResource(R.string.avail_status_dns_block) to SemanticTone.BLOCKED
        ServiceCheckStatus.CERT_MITM -> stringResource(R.string.avail_status_mitm) to SemanticTone.BLOCKED
        ServiceCheckStatus.GEO_BLOCKED -> "geo_block" to SemanticTone.WARNING
        ServiceCheckStatus.WAF_BLOCKED -> "waf_block" to SemanticTone.WARNING
        ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED -> "dpi+geo" to SemanticTone.BLOCKED
        ServiceCheckStatus.SERVICE_UNAVAILABLE -> when (target.httpStatus) {
            429 -> stringResource(R.string.tune_rate)
            407 -> stringResource(R.string.tune_proxy_auth)
            401 -> stringResource(R.string.tune_auth)
            in 400..499 -> stringResource(R.string.tune_denied)
            else -> stringResource(R.string.avail_status_outage)
        } to SemanticTone.WARNING
        ServiceCheckStatus.NETWORK_OFFLINE -> stringResource(R.string.avail_status_offline) to SemanticTone.NEUTRAL
    }

    val layers = buildList {
        target.dnsMs?.let { add("DNS ${it}ms") }
        if (target.dnsHijacked) add("DNS!")
        if (target.tcpOk) {
            add("TCP ${target.tcpRttMs ?: 0}ms")
        } else {
            add("TCP ✗")
        }
        target.tlsOk?.let { ok ->
            add(if (ok) "TLS ${target.tlsRttMs ?: 0}ms" else "TLS ✗")
        }
        target.httpStatus?.let { code ->
            add(if (target.httpDpiRedirect) "HTTP $code!" else "HTTP $code")
        }
        target.retryAfter?.takeIf { it.isNotBlank() }?.let { ra ->
            add("Retry-After: $ra")
        }
        target.bodyProbeKb?.let { kb -> add("${kb}KB") }
        for (probe in target.quicProbes) {
            val outcome = when {
                probe.httpStatus != null -> "HTTP/3 ${probe.httpStatus}"
                probe.verifiedMs != null -> "TLS ✓ ${probe.verifiedMs}ms"
                probe.versionNegotiation -> "VN"
                probe.udpReply -> "UDP · TLS ?"
                else -> "?"
            }
            add("QUIC v${probe.version} $outcome")
        }
        if (target.quicProbes.isEmpty()) target.quicOk?.let { q ->
            add(if (q) "QUIC ${target.quicRttMs ?: 0}ms" else "QUIC ✗")
        }
    }.joinToString(" · ")

    val stratLine = if (target.strategies.isNotEmpty()) {
        "\n" + target.strategies.joinToString("  ") { st ->
            if (st.ok) "${st.strategy} ✓ ${st.tlsRttMs ?: 0}ms" else "${st.strategy} ✗"
        }
    } else {
        ""
    }

    val detailSuffix = target.detail?.let { raw ->
        "\n" + BootfiErrorTranslator.translateError(raw, isRussian)
    }.orEmpty()

    QuietRow(
        title = "${target.label} (${target.host})",
        subtitle = layers + stratLine + detailSuffix,
        monoSubtitle = true,
        showDivider = showDivider,
        trailing = {
            InlineStatusTag(text = statusText, tone = tone, mono = true)
        },
    )
}
