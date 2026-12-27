package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.R
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.TrafficShareCalculator
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AdaptiveHeadRow
import org.bootfi.android.ui.components.BandwidthScopeCanvas
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiStatTile
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.TrafficDistributionBar
import org.bootfi.android.ui.components.toneBackground
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale
import androidx.compose.foundation.layout.Spacer
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.ServiceAvailabilityCalculator
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.ServiceBrandIcon
import org.bootfi.android.ui.components.ServiceStatusSegmentsBar
import org.bootfi.android.ui.components.serviceMessage

@Composable
@OptIn(ExperimentalLayoutApi::class)
internal fun HomeTrafficCard(
    state: MainUiState,
    isActive: Boolean,
    isRussian: Boolean,
    fontScale: Float,
    selectedTrafficLane: Int?,
    onSelectTrafficLane: (Int?) -> Unit,
    onNavigateApps: () -> Unit,
    onNavigateConnections: () -> Unit,
    onNavigateDpiLab: () -> Unit,
    onNavigateProfiles: () -> Unit,
    onNavigateProtection: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sortedNodes = remember(state.profile.nodes) { state.profile.nodes.sortedBy { it.priority } }
    val trafficShare = remember(state.service.diagnostics) {
        TrafficShareCalculator.compute(state.service.diagnostics)
    }
    val dnsObs = state.service.diagnostics.dnsStatus
    val diagSnap = state.service.diagnostics
    val localCompatFlows = diagSnap.localCompatEstablishedFlows.coerceAtLeast(0L)
    val extTunnelFlows = diagSnap.tunnelEstablishedFlows.coerceAtLeast(0L)
    val rawTotalFlows = trafficShare.directFlows + localCompatFlows + extTunnelFlows + trafficShare.blockedFlows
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
        val combinedTunnel = localCompatFlows + extTunnelFlows
        if (combinedTunnel <= 0L) {
            bypassSplitPct = 0
            proxySplitPct = 0
        } else {
            val tunnelAllPct = (100 - directSharePct - blockedSharePct).coerceIn(0, 100)
            bypassSplitPct = ((tunnelAllPct.toLong() * localCompatFlows) / combinedTunnel).toInt().coerceIn(0, tunnelAllPct)
            proxySplitPct = (tunnelAllPct - bypassSplitPct).coerceAtLeast(0)
        }
    }
    val primaryTunnelNode = sortedNodes.firstOrNull {
        it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat
    }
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
            flowCount = extTunnelFlows,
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
            flowCount = localCompatFlows,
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
        kicker = if (isRussian) "Трафик" else "Traffic",
        title = if (isRussian) "Распределение потоков" else "Traffic distribution",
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
        TrafficDistributionBar(
            segments = lanes.map { it.pct to it.color },
            selectedIndex = selectedTrafficLane,
            onSegmentClick = { idx -> onSelectTrafficLane(if (selectedTrafficLane == idx) null else idx) },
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
                                    .clickable { onSelectTrafficLane(if (isSel) null else lane.id) }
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
                    "Нажмите на канал выше, чтобы увидеть, какие приложения идут этим путём"
                } else {
                    "Tap a channel above to see which apps use that path"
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

@Composable
internal fun HomeServicesCard(
    state: MainUiState,
    isRussian: Boolean,
    fontScale: Float,
    serviceBadges: List<AutoTuneServiceBadge>,
    sheetBadge: AutoTuneServiceBadge?,
    onSelectSheetKey: (Pair<String?, String>?) -> Unit,
) {
    val colors = LocalBootfiColors.current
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
                                    onClick = { onSelectSheetKey(svc.profileId to svc.category) },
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
                                    ServiceStatusSegmentsBar(
                                        percent = avail.percent,
                                        toneColor = availColor,
                                        isProbing = svc.isProbing,
                                        hostStatuses = hostStatuses,
                                        modifier = Modifier.padding(top = 4.dp),
                                    )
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
