package org.bootfi.android.ui.components

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
private fun AutoTuneCenterCountdown(deadlineMonoMs: Long) {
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
    val secs = ((deadlineMonoMs - now + 999L).coerceAtLeast(0L)) / 1_000L
    Text(
        text = if (secs >= 60) android.text.format.DateUtils.formatElapsedTime(secs) else "${secs}s",
        style = BootfiMonoStyle,
        fontWeight = FontWeight.Bold,
        color = colors.warnFg,
    )
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AutoTuneCenterSheet(
    state: MainUiState,
    learnedNetworks: List<NetworkKnowledgeEntryV2>,
    onStartMode: (AvailabilityDiagMode, String?) -> Unit,
    onStop: () -> Unit,
    onPromoteOverlay: () -> Unit,
    onRevertOverlay: () -> Unit,
    onForgetNetwork: (String) -> Unit,
    onResetPenalties: () -> Unit = {},
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedMode by remember { mutableStateOf(AvailabilityDiagMode.QUICK) }
    var targetScope by remember { mutableStateOf<String?>(null) }

    val auto = state.service.autoTune
    val isRunning = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null
    val rateLimit = if (state.service.networkState.isMetered) "3/min" else "6/min"
    val activeWave = when {
        auto.currentStage.contains("2") -> 2
        auto.currentStage.contains("3") || auto.currentStage.contains("cf") || auto.currentStage.contains("relay") -> 3
        isRunning -> 1
        else -> 0
    }

    val modes = listOf(
        AvailabilityDiagMode.VERIFY_ONLY to "VERIFY · 8s",
        AvailabilityDiagMode.QUICK to "QUICK · 16s",
        AvailabilityDiagMode.FULL to "FULL · 26s",
    )

    val targets = listOf(
        null to stringResource(R.string.v2_autotune_target_all),
        "youtube" to "YouTube",
        "telegram" to "Telegram",
        "discord" to "Discord",
        "whatsapp" to "WhatsApp",
    )
    val selectedTargetLabel = targets.firstOrNull { it.first == targetScope }?.second
        ?: stringResource(R.string.v2_autotune_target_all)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        scrimColor = colors.scrim,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
    ) {
        BootfiSheetHeader(
            title = stringResource(R.string.v2_autotune_center_title),
            onDismiss = onDismiss,
            trailing = {
                InlineStatusTag(
                    text = if (isRunning) "PROBING" else "UCB1",
                    tone = if (isRunning) SemanticTone.DIRECT else SemanticTone.PROTECTED,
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

            AutoTuneRadarCanvas(
                services = auto.services,
                isRunning = isRunning,
                waveLabel = auto.currentStage.ifBlank { selectedMode.name }.uppercase(),
                activeWave = activeWave,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                isOverlayCanvas = true,
                modifier = Modifier.fillMaxWidth().height(196.dp),
            )

            // 2 Stat Cards: Network type + rate limit / Next countdown or power-save
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BootfiCompactCard(modifier = Modifier.weight(1f), contentPadding = 10.dp) {
                    Text(
                        text = stringResource(R.string.v2_autotune_rate_label),
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = "${state.service.networkState.transport.uppercase()} · $rateLimit",
                        style = BootfiMonoStyle,
                        fontWeight = FontWeight.Bold,
                        color = colors.fg,
                        maxLines = 1,
                    )
                }
                BootfiCompactCard(modifier = Modifier.weight(1f), contentPadding = 10.dp) {
                    Text(
                        text = stringResource(R.string.v2_autotune_bg_label),
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.fgMuted,
                    )
                    val dl = auto.retryDeadlineMonoMs
                    when {
                        dl != null && !isRunning -> AutoTuneCenterCountdown(dl)
                        auto.pauseReason == "power" -> Text(
                            text = if (isRussian) "Энергосбережение" else "Power save",
                            style = BootfiMonoStyle,
                            fontWeight = FontWeight.Bold,
                            color = colors.warnFg,
                            maxLines = 1,
                        )
                        else -> Text(
                            text = if (state.privacyConsents.backgroundAutoTuneProbes) "6h ON" else "OFF",
                            style = BootfiMonoStyle,
                            fontWeight = FontWeight.Bold,
                            color = if (state.privacyConsents.backgroundAutoTuneProbes) colors.okFg else colors.fgMuted,
                        )
                    }
                }
            }

            QuietSegmentedRow(
                items = modes,
                selected = selectedMode,
                onSelect = { selectedMode = it },
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                targets.forEach { (key, label) ->
                    QuietChip(label = label, selected = targetScope == key) { targetScope = key }
                }
            }

            Button(
                onClick = {
                    if (isRunning) onStop() else onStartMode(selectedMode, targetScope)
                },
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isRunning) colors.errFg else colors.accent,
                    contentColor = if (isRunning) colors.bg else colors.onAccent,
                ),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) {
                Text(
                    text = if (isRunning) {
                        stringResource(R.string.autotune_action_stop)
                    } else {
                        stringResource(R.string.v2_autotune_start_fmt, selectedMode.name, selectedTargetLabel)
                    },
                )
            }

            // Live Candidate & Wave Feed
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (isRussian) "Лента кандидатов и волн" else "Live Candidate & Wave Feed",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    Text(
                        text = "${auto.progressPct.coerceIn(0, 100)}% · ${String.format(java.util.Locale.US, "%.1fs", auto.probingElapsedMs / 1000.0)}",
                        style = BootfiMonoStyle,
                        color = colors.accentFg,
                    )
                }
                if (isRunning) {
                    LinearProgressIndicator(
                        progress = { auto.progressPct.coerceIn(4, 100) / 100f },
                        color = colors.accent,
                        trackColor = colors.surfaceHighest,
                        modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(999.dp)),
                    )
                }
                if (auto.services.isEmpty()) {
                    Text(
                        text = if (isRussian) "Нет активных проб. Запустите проверку выше." else "No active probes. Run a scan above.",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                } else {
                    auto.services.take(6).forEach { svc ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f),
                            ) {
                                StatusDot(tone = serviceTone(svc))
                                Text(
                                    text = "${svc.label} · ${svc.strategy ?: svc.status}",
                                    style = BootfiMonoStyle,
                                    color = colors.fg,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Text(
                                text = svc.rttMs?.let { "${it}ms" } ?: if (svc.isProbing) "..." else serviceMessage(svc),
                                style = BootfiMonoStyle,
                                color = if (svc.confirmed) colors.okFg else colors.fgMuted,
                            )
                        }
                    }
                }
            }

            // Runtime Overlay Diff (RouteTrials without TUN restart)
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.v2_autotune_overlay_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.accentFg,
                        modifier = Modifier.weight(1f),
                    )
                    InlineStatusTag(
                        text = if (isRussian) "Без перезапуска TUN" else "No TUN restart",
                        tone = SemanticTone.DIRECT,
                    )
                }
                if (state.effectiveDiffs.isEmpty() && state.activeAutoOverride == null) {
                    Text(
                        text = if (isRussian) "Профиль синхронизирован — активных оверлеев нет." else "Profile synced — no active overlays.",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                } else {
                    state.effectiveDiffs.take(6).forEach { diff ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(diff.fieldKey, style = BootfiMonoStyle, color = colors.fgMuted, modifier = Modifier.weight(1f))
                            Text("${diff.userValue} → ${diff.effectiveValue}", style = BootfiMonoStyle, color = colors.okFg)
                        }
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onPromoteOverlay,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                        ) {
                            Text(stringResource(R.string.home_override_promote))
                        }
                        OutlinedButton(
                            onClick = onRevertOverlay,
                            shape = RoundedCornerShape(999.dp),
                            modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                        ) {
                            Text(stringResource(R.string.home_override_revert), color = colors.fg)
                        }
                    }
                }
            }

            // UCB1 Strategy Panel with penalty pills & reset
            val strategyStats = remember(auto.lastReport, state.availabilityDiagReport) {
                val rep = auto.lastReport ?: state.availabilityDiagReport
                val buckets = linkedMapOf<String, Pair<Int, Int>>()
                rep?.targets.orEmpty().forEach { t ->
                    t.strategies.forEach { s ->
                        val prev = buckets[s.strategy] ?: (0 to 0)
                        buckets[s.strategy] = if (s.ok) (prev.first + 1) to prev.second else prev.first to (prev.second + 1)
                    }
                }
                buckets.entries.map { (name, counts) ->
                    val total = (counts.first + counts.second).coerceAtLeast(1)
                    Triple(name, counts, counts.first.toFloat() / total.toFloat())
                }.sortedByDescending { it.third }.take(6)
            }
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.v2_autotune_ucb_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        onClick = onResetPenalties,
                        modifier = Modifier.heightIn(min = 40.dp),
                    ) {
                        Text(
                            text = if (isRussian) "Сбросить штрафы" else "Reset penalties",
                            color = colors.warnFg,
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                }
                if (strategyStats.isEmpty()) {
                    Text(
                        text = if (isRussian) "Статистика появится после первого полного скана." else "Stats appear after the first scan.",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                } else {
                    strategyStats.forEach { (name, counts, score) ->
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(name, style = BootfiMonoStyle, color = colors.fg, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                if (counts.second > 0) {
                                    InlineStatusTag(
                                        text = "−${counts.second}",
                                        tone = SemanticTone.BLOCKED,
                                        mono = true,
                                    )
                                    Spacer(Modifier.padding(horizontal = 2.dp))
                                }
                                Text(
                                    text = "✓${counts.first} · ${(score * 100).toInt()}%",
                                    style = BootfiMonoStyle,
                                    color = if (score >= 0.7f) colors.okFg else colors.warnFg,
                                )
                            }
                            LinearProgressIndicator(
                                progress = { score.coerceIn(0.05f, 1f) },
                                color = if (score >= 0.7f) colors.okFg else colors.warnFg,
                                trackColor = colors.surfaceHighest,
                                modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(999.dp)),
                            )
                        }
                    }
                }
            }

            // Network Memory with active marker + TTL 7d
            BootfiCompactCard(contentPadding = 12.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.v2_autotune_networks_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    InlineStatusTag(text = "TTL 7d", tone = SemanticTone.NEUTRAL, mono = true)
                }
                if (learnedNetworks.isEmpty()) {
                    Text(
                        text = stringResource(R.string.v2_autotune_networks_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                } else {
                    val activeKey = auto.networkKey
                    learnedNetworks.forEach { entry ->
                        val isCurrent = activeKey != null && entry.networkKey == activeKey
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = buildString {
                                        append(entry.networkKey.take(22))
                                        if (isCurrent) append(if (isRussian) " · текущая" else " · current")
                                    },
                                    style = BootfiMonoStyle,
                                    color = if (isCurrent) colors.accentFg else colors.fg,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${entry.desyncMode.name.lowercase()} · ${entry.confidence.name.lowercase()}",
                                    style = BootfiMonoStyle,
                                    color = colors.fgMuted,
                                )
                            }
                            TextButton(
                                onClick = { onForgetNetwork(entry.networkKey) },
                                modifier = Modifier.heightIn(min = 44.dp),
                            ) {
                                Text(stringResource(R.string.v2_action_forget), color = colors.warnFg)
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}
