package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.width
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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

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
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedMode by remember { mutableStateOf(AvailabilityDiagMode.QUICK) }
    var targetScope by remember { mutableStateOf<String?>(null) }

    val auto = state.service.autoTune
    val isRunning = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null
    val rateLimit = if (state.service.networkState.isMetered) "3/min" else "6/min"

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
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = stringResource(R.string.v2_autotune_center_title),
                style = MaterialTheme.typography.titleLarge,
                color = colors.fg,
            )

            AutoTuneRadarCanvas(
                services = auto.services,
                isRunning = isRunning,
                waveLabel = selectedMode.name,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                modifier = Modifier.fillMaxWidth().height(186.dp),
            )

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(colors.borderWidth, colors.border),
                    modifier = Modifier.weight(1f),
                ) {
                    Column(Modifier.padding(10.dp)) {
                        Text(stringResource(R.string.v2_autotune_rate_label), style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                        Text(rateLimit, style = BootfiMonoStyle, fontWeight = FontWeight.Bold, color = colors.fg)
                    }
                }
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(colors.borderWidth, colors.border),
                    modifier = Modifier.weight(1f),
                ) {
                    Column(Modifier.padding(10.dp)) {
                        Text(stringResource(R.string.v2_autotune_bg_label), style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                        Text(
                            text = if (state.privacyConsents.backgroundAutoTuneProbes) "6h ON" else "OFF",
                            style = BootfiMonoStyle,
                            fontWeight = FontWeight.Bold,
                            color = colors.fg,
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
                        stringResource(
                            R.string.v2_autotune_start_fmt,
                            selectedMode.name,
                            targetScope ?: stringResource(R.string.v2_autotune_target_all),
                        )
                    },
                )
            }

            // Runtime Overlay Diff (RouteTrials without TUN restart)
            if (state.effectiveDiffs.isNotEmpty() || state.activeAutoOverride != null) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(colors.borderWidth, colors.accentBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = stringResource(R.string.v2_autotune_overlay_title),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.accentFg,
                            fontWeight = FontWeight.SemiBold,
                        )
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
                                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                            ) {
                                Text(stringResource(R.string.home_override_revert), color = colors.fg)
                            }
                        }
                    }
                }
            }

            // Strategy family summary derived from real report/services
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
            if (strategyStats.isNotEmpty()) {
                QuietSectionHeader(title = stringResource(R.string.v2_autotune_ucb_title), showTopDivider = true)
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    strategyStats.forEach { (name, counts, score) ->
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(name, style = BootfiMonoStyle, color = colors.fg, fontWeight = FontWeight.SemiBold)
                                Text("✓${counts.first} / ✕${counts.second} · ${(score * 100).toInt()}%", style = BootfiMonoStyle, color = if (score >= 0.7f) colors.okFg else colors.warnFg)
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

            // Real NetworkKnowledgeStore entries with per-network forget
            QuietSectionHeader(title = stringResource(R.string.v2_autotune_networks_title), showTopDivider = true)
            if (learnedNetworks.isEmpty()) {
                Text(stringResource(R.string.v2_autotune_networks_empty), style = MaterialTheme.typography.bodySmall, color = colors.fgMuted)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    learnedNetworks.forEach { entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(colors.surfaceContainer)
                                .border(colors.borderWidth, colors.border, RoundedCornerShape(10.dp))
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(entry.networkKey.take(24), style = BootfiMonoStyle, color = colors.fg, fontWeight = FontWeight.SemiBold)
                                Text("${entry.desyncMode.name.lowercase()} · ${entry.confidence.name.lowercase()}", style = BootfiMonoStyle, color = colors.fgMuted)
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
