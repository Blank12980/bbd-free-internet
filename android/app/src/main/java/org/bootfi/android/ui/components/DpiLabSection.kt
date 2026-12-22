package org.bootfi.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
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
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.TelemetryManifestStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import kotlin.math.sin
import kotlin.random.Random

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DpiLabSection(
    state: MainUiState,
    currentDesyncMode: TcpDesyncMode,
    splitPos: Int,
    fakeTtl: Int,
    onSelectDesyncMode: (TcpDesyncMode) -> Unit,
    onUpdateMutator: (splitPos: Int, fakeTtl: Int) -> Unit,
    onOpenAutoTuneCenter: () -> Unit,
    onToggleTelemetryConsent: (Boolean) -> Unit,
    onSetTelemetryManifestUrl: (String) -> Unit,
    onRefreshTelemetryManifest: () -> Unit,
    onSetTelemetryCustomUrl: (String) -> Unit,
    onRecordTelemetrySample: (censor: String, mode: String, splitPos: Int, fakeTtl: Int, entropy: Double, auc: Double, passChance: Int) -> Unit,
    onFlushTelemetryNow: () -> Unit,
    onClearTelemetryQueue: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    var censorProfile by remember { mutableStateOf("ThreeLockGauntlet") }
    var dpiPaused by remember { mutableStateOf(false) }
    var slowSpeed by remember { mutableStateOf(false) }
    var mutSplitPos by remember(splitPos) { mutableIntStateOf(splitPos.coerceIn(1, 32)) }
    var mutFakeTtl by remember(fakeTtl) { mutableIntStateOf(fakeTtl.coerceIn(1, 12)) }
    var showManifestJson by remember { mutableStateOf(false) }
    var showBatchJson by remember { mutableStateOf(false) }
    var useCustomEndpoint by remember(state.privacyConsents.telemetryEndpointUrl) {
        mutableStateOf(state.privacyConsents.telemetryEndpointUrl.isNotBlank())
    }
    var customUrlDraft by remember(state.privacyConsents.telemetryEndpointUrl) {
        mutableStateOf(state.privacyConsents.telemetryEndpointUrl)
    }
    var manifestUrlDraft by remember(state.privacyConsents.telemetryManifestUrl) {
        mutableStateOf(state.privacyConsents.telemetryManifestUrl)
    }

    val isBlockedDirect = currentDesyncMode == TcpDesyncMode.RAW_SPLIT && mutSplitPos <= 1
    val entropy = remember(currentDesyncMode, mutSplitPos) {
        if (isBlockedDirect) 6.12 else (7.48 + (mutSplitPos.coerceAtMost(12) * 0.032)).coerceAtMost(7.98)
    }
    val auc = remember(currentDesyncMode, censorProfile, mutFakeTtl) {
        val base = when {
            isBlockedDirect -> 0.94
            currentDesyncMode == TcpDesyncMode.RAW_SPLIT -> 0.68
            currentDesyncMode == TcpDesyncMode.OOB -> 0.56
            else -> 0.54
        }
        val adj = if (censorProfile == "StrictWhitelist") 0.08 else if (censorProfile == "SignatureDpi") -0.03 else 0.0
        (base + adj).coerceIn(0.50, 0.99)
    }
    val passChance = ((1.0 - auc) * 145.0).toInt().coerceIn(5, 99)
    val histogram = remember(entropy, mutSplitPos) {
        List(12) { i ->
            if (isBlockedDirect) {
                if (i == 2 || i == 6 || i == 9) 0.92f else 0.28f
            } else {
                (0.62f + (sin(i * 1.3 + mutSplitPos * 0.4) * 0.2f).toFloat()).coerceIn(0.2f, 0.96f)
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        QuietSectionHeader(
            title = "DPI_LAB · bootfi-bench",
            trailing = {
                TextButton(onClick = onOpenAutoTuneCenter, modifier = Modifier.heightIn(min = 44.dp)) {
                    Text(stringResource(R.string.v2_autotune_center_short), color = colors.accentFg)
                }
            },
        )

        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("SignatureDpi", "BehavioralDpi", "ThreeLockGauntlet", "StrictWhitelist", "LossyUdpPipe").forEach { c ->
                QuietChip(label = c.removeSuffix("Dpi").removeSuffix("Gauntlet"), selected = censorProfile == c) {
                    censorProfile = c
                }
            }
        }

        DpiPacketCanvas(
            strategyLabel = currentDesyncMode.name.lowercase(),
            splitPos = mutSplitPos,
            fakeTtl = mutFakeTtl,
            isBlockedDirect = isBlockedDirect,
            paused = dpiPaused,
            speedFactor = if (slowSpeed) 0.4f else 1f,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(180.dp),
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            QuietChip(if (dpiPaused) "Play" else "Pause", dpiPaused) { dpiPaused = !dpiPaused }
            QuietChip(if (slowSpeed) "0.4×" else "1×", slowSpeed) { slowSpeed = !slowSpeed }
            QuietChip(stringResource(R.string.v2_dpi_mutate_btn), false) {
                val newPos = 1 + Random.nextInt(14)
                val newTtl = 3 + Random.nextInt(6)
                mutSplitPos = newPos
                mutFakeTtl = newTtl
                onUpdateMutator(newPos, newTtl)
            }
        }

        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf(
                TcpDesyncMode.AUTO,
                TcpDesyncMode.RAW_SPLIT,
                TcpDesyncMode.OOB,
                TcpDesyncMode.FAKE_TTL_OOB,
                TcpDesyncMode.HYBRID_TLSREC_OOB,
                TcpDesyncMode.SPLIT,
            ).forEach { mode ->
                QuietChip(mode.name.lowercase(), currentDesyncMode == mode) { onSelectDesyncMode(mode) }
            }
        }

        DpiStealthCanvas(
            entropy = entropy,
            auc = auc,
            histogram = histogram,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(172.dp),
        )

        // Mutator sliders
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("TCP Split Pos: ${mutSplitPos} B", style = BootfiMonoStyle, color = colors.fgMuted)
            Slider(
                value = mutSplitPos.toFloat(),
                onValueChange = { mutSplitPos = it.toInt() },
                onValueChangeFinished = { onUpdateMutator(mutSplitPos, mutFakeTtl) },
                valueRange = 1f..32f,
                colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
            )
            Text("Fake TTL: $mutFakeTtl", style = BootfiMonoStyle, color = colors.fgMuted)
            Slider(
                value = mutFakeTtl.toFloat(),
                onValueChange = { mutFakeTtl = it.toInt() },
                onValueChangeFinished = { onUpdateMutator(mutSplitPos, mutFakeTtl) },
                valueRange = 1f..12f,
                colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
            )
        }

        // Functional Anonymous DPI_LAB Telemetry Pipeline (Public Manifest TBD -> CF Worker -> R2)
        QuietSectionHeader(title = stringResource(R.string.v2_tel_title), showTopDivider = true)
        val telEnabled = state.privacyConsents.allowAnonymousTelemetry
        val manifest = state.telemetryManifest
        QuietSwitchRow(
            title = stringResource(R.string.privacy_toggle_telemetry),
            subtitle = stringResource(R.string.v2_tel_sub),
            checked = telEnabled,
            onCheckedChange = onToggleTelemetryConsent,
            showDivider = false,
        )

        TelemetryPipeCanvas(
            enabled = telEnabled,
            isManifestMode = !useCustomEndpoint,
            manifestStatusLabel = when (manifest.status) {
                TelemetryManifestStatus.UNCONFIGURED_TBD -> "TBD"
                TelemetryManifestStatus.LOADING -> "Loading…"
                TelemetryManifestStatus.LOADED -> "Loaded"
                TelemetryManifestStatus.CACHE_FALLBACK -> "Cache"
                TelemetryManifestStatus.FAILED -> "Error"
            },
            queuedEvents = state.telemetryBufferedCount,
            sentBatches = state.telemetrySentBatches,
            sending = state.telemetrySending,
            reducedMotion = state.dev.reducedMotion,
            slowMotion = state.dev.slowMotion,
            modifier = Modifier.fillMaxWidth().height(176.dp),
        )

        QuietSegmentedRow(
            items = listOf(false to stringResource(R.string.v2_tel_mode_manifest), true to stringResource(R.string.v2_tel_mode_custom)),
            selected = useCustomEndpoint,
            onSelect = { useCustomEndpoint = it },
        )

        if (!useCustomEndpoint) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.cyanBg,
                border = BorderStroke(colors.borderWidth, colors.border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = stringResource(R.string.v2_tel_manifest_badge),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.cyanFg,
                            fontWeight = FontWeight.SemiBold,
                        )
                        TextButton(onClick = onRefreshTelemetryManifest, modifier = Modifier.heightIn(min = 44.dp)) {
                            Text(stringResource(R.string.action_retry_check), color = colors.cyanFg)
                        }
                    }
                    OutlinedTextField(
                        value = manifestUrlDraft,
                        onValueChange = { manifestUrlDraft = it },
                        label = { Text(stringResource(R.string.v2_tel_manifest_url_label)) },
                        placeholder = { Text("https://.../telemetry-manifest.json") },
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = { onSetTelemetryManifestUrl(manifestUrlDraft) },
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_save), color = colors.cyanFg)
                    }
                    Text(
                        text = if (manifest.resolvedWorkerUrl.isNotBlank()) {
                            "Worker: ${manifest.resolvedWorkerUrl}"
                        } else {
                            stringResource(R.string.v2_tel_manifest_unconfigured)
                        },
                        style = BootfiMonoStyle,
                        color = colors.fg,
                    )
                    TextButton(onClick = { showManifestJson = !showManifestJson }, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text(
                            text = stringResource(if (showManifestJson) R.string.v2_tel_hide_json else R.string.v2_tel_show_manifest),
                            color = colors.cyanFg,
                        )
                    }
                    if (showManifestJson) {
                        Text(
                            text = manifest.schemaPreviewJson,
                            style = BootfiMonoStyle,
                            color = colors.fg,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(colors.surfaceContainer)
                                .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                                .padding(10.dp),
                        )
                    }
                }
            }
        } else {
            OutlinedTextField(
                value = customUrlDraft,
                onValueChange = { customUrlDraft = it },
                label = { Text(stringResource(R.string.privacy_telemetry_endpoint_label)) },
                placeholder = { Text(stringResource(R.string.privacy_telemetry_endpoint_hint)) },
                textStyle = BootfiMonoStyle,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = { onSetTelemetryCustomUrl(customUrlDraft) },
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.action_save), color = colors.fg)
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.surfaceContainer,
                border = BorderStroke(colors.borderWidth, colors.border),
                modifier = Modifier.weight(1f),
            ) {
                Column(Modifier.padding(10.dp)) {
                    Text(stringResource(R.string.v2_tel_buffer_label), style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                    Text("${state.telemetryBufferedCount}", style = BootfiMonoStyle, fontWeight = FontWeight.Bold, color = colors.fg)
                }
            }
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.surfaceContainer,
                border = BorderStroke(colors.borderWidth, colors.border),
                modifier = Modifier.weight(1f),
            ) {
                Column(Modifier.padding(10.dp)) {
                    Text(stringResource(R.string.v2_tel_sent_label), style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                    Text("${state.telemetrySentBatches} (${state.telemetryTotalSent})", style = BootfiMonoStyle, fontWeight = FontWeight.Bold, color = colors.fg)
                }
            }
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = {
                    onRecordTelemetrySample(censorProfile, currentDesyncMode.name, mutSplitPos, mutFakeTtl, entropy, auc, passChance)
                },
                enabled = telEnabled,
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.v2_tel_record_btn), color = colors.fg)
            }
            Button(
                onClick = onFlushTelemetryNow,
                enabled = telEnabled && state.telemetryBufferedCount > 0 && !state.telemetrySending,
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(if (state.telemetrySending) "POST…" else stringResource(R.string.v2_tel_send_btn))
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { showBatchJson = !showBatchJson }, modifier = Modifier.heightIn(min = 44.dp)) {
                Text(stringResource(if (showBatchJson) R.string.v2_tel_hide_json else R.string.v2_tel_show_batch), color = colors.accentFg)
            }
            TextButton(onClick = onClearTelemetryQueue, enabled = state.telemetryBufferedCount > 0, modifier = Modifier.heightIn(min = 44.dp)) {
                Text(stringResource(R.string.action_delete), color = colors.fgMuted)
            }
        }
        if (showBatchJson) {
            Text(
                text = state.telemetryBatchPreviewJson,
                style = BootfiMonoStyle,
                color = colors.fg,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.surfaceContainer)
                    .border(colors.borderWidth, colors.border, RoundedCornerShape(8.dp))
                    .padding(10.dp),
            )
        }
    }
}
