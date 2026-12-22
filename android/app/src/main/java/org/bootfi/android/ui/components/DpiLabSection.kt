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
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.TelemetryManifestStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.sin
import kotlin.random.Random

private data class CensorProfileMeta(
    val id: String,
    val label: String,
    val level: String,
    val descRu: String,
    val descEn: String,
    val aucPenalty: Double,
)

private val CensorProfiles = listOf(
    CensorProfileMeta(
        "SignatureDpi", "Signature", "L1",
        "Сигнатурный ТСПУ: ищет SNI и HTTP Host в первом пакете",
        "Signature DPI: matches SNI & HTTP Host in initial packet",
        -0.03,
    ),
    CensorProfileMeta(
        "BehavioralDpi", "Behavioral", "L2",
        "Поведенческий анализ: энтропия, размеры, тайминги и ML ROC-AUC",
        "Behavioral analysis: entropy, packet lengths, timing & ML ROC-AUC",
        0.02,
    ),
    CensorProfileMeta(
        "ThreeLockGauntlet", "3-Lock", "L3",
        "Комбинированный барьер: whitelist + ТСПУ + target/QUIC drop",
        "Combined barrier: whitelist + TSPU + target/QUIC drop",
        0.0,
    ),
    CensorProfileMeta(
        "StrictWhitelist", "Whitelist", "L1",
        "Строгий белый список: пропускает только доверенные CDN/edge",
        "Strict whitelist: only allows trusted CDN/edge endpoints",
        0.08,
    ),
    CensorProfileMeta(
        "LossyUdpPipe", "Lossy UDP", "L2",
        "Шейпинг и потеря пакетов UDP/QUIC с обрывом после 16 КБ",
        "UDP/QUIC shaping & loss with 16 KB stall threshold",
        0.04,
    ),
)

private val LabModeChips: List<Pair<TcpDesyncMode?, String>> = listOf(
    null to "DIRECT",
    TcpDesyncMode.AUTO to "AUTO",
    TcpDesyncMode.RAW_SPLIT to "RAW_SPLIT",
    TcpDesyncMode.SPLIT to "SPLIT",
    TcpDesyncMode.OOB to "OOB",
    TcpDesyncMode.OOB_POS1 to "OOB_POS1",
    TcpDesyncMode.DISORDER to "DISORDER",
    TcpDesyncMode.DIS_OOB to "DIS_OOB",
    TcpDesyncMode.FAKE_TTL_OOB to "FAKE_TTL_OOB",
    TcpDesyncMode.FAKE_TTL_TLSREC to "FAKE_TTL_REC",
    TcpDesyncMode.HYBRID_TLSREC_OOB to "HYBRID_REC",
    TcpDesyncMode.RAW_MULTI_SPLIT to "MULTI_SPLIT",
    TcpDesyncMode.TLSREC_MICRO_16 to "MICRO_16",
    TcpDesyncMode.HOST_FAKE_SPLIT to "HOST_FAKE",
    TcpDesyncMode.MSS_SPLIT to "MSS_88",
)

private data class ScorecardEntry(
    val mode: TcpDesyncMode,
    val label: String,
    val score: Int,
    val note: String,
)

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
    splitDelayMs: Int = 0,
    udpDecoyCount: Int = 1,
    udpPadding: Int = 0,
    onUpdateFullMutator: (splitPos: Int, splitDelayMs: Int, fakeTtl: Int, udpDecoyCount: Int, udpPadding: Int) -> Unit = { s, _, t, _, _ ->
        onUpdateMutator(s, t)
    },
    onOpenCfWorkerWizard: () -> Unit = {},
    onOpenTelegramCfWizard: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()
    var censorProfileId by remember { mutableStateOf("ThreeLockGauntlet") }
    var simulateDirect by remember { mutableStateOf(false) }
    var dpiPaused by remember { mutableStateOf(false) }
    var slowSpeed by remember { mutableStateOf(false) }

    var mutSplitPos by remember(splitPos) { mutableIntStateOf(splitPos.coerceIn(1, 32)) }
    var mutSplitDelay by remember(splitDelayMs) { mutableIntStateOf(splitDelayMs.coerceIn(0, 50)) }
    var mutFakeTtl by remember(fakeTtl) { mutableIntStateOf(fakeTtl.coerceIn(1, 12)) }
    var mutUdpDecoys by remember(udpDecoyCount) { mutableIntStateOf(udpDecoyCount.coerceIn(0, 8)) }
    var mutUdpPad by remember(udpPadding) { mutableIntStateOf(udpPadding.coerceIn(0, 128)) }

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

    val activeCensor = remember(censorProfileId) {
        CensorProfiles.firstOrNull { it.id == censorProfileId } ?: CensorProfiles[2]
    }
    val effectiveLabel = if (simulateDirect) "direct" else currentDesyncMode.name.lowercase()
    val isBlockedDirect = simulateDirect || (currentDesyncMode == TcpDesyncMode.RAW_SPLIT && mutSplitPos <= 1)

    val entropy = remember(simulateDirect, currentDesyncMode, mutSplitPos, mutUdpPad) {
        if (isBlockedDirect) 6.12
        else (7.44 + (mutSplitPos.coerceAtMost(12) * 0.028) + (mutUdpPad.coerceAtMost(64) * 0.002)).coerceAtMost(7.98)
    }
    val auc = remember(simulateDirect, currentDesyncMode, activeCensor, mutFakeTtl, mutUdpDecoys) {
        val base = when {
            isBlockedDirect -> 0.94
            currentDesyncMode == TcpDesyncMode.RAW_SPLIT -> 0.68
            currentDesyncMode == TcpDesyncMode.FAKE_TTL_OOB -> 0.52
            currentDesyncMode == TcpDesyncMode.HYBRID_TLSREC_OOB -> 0.53
            currentDesyncMode == TcpDesyncMode.OOB -> 0.55
            currentDesyncMode == TcpDesyncMode.DISORDER -> 0.57
            else -> 0.56
        }
        val decoyBonus = (mutUdpDecoys.coerceAtMost(4) * -0.008)
        (base + activeCensor.aucPenalty + decoyBonus).coerceIn(0.50, 0.99)
    }
    val passChance = ((1.0 - auc) * 145.0).toInt().coerceIn(5, 99)
    val histogram = remember(entropy, mutSplitPos, isBlockedDirect) {
        List(12) { i ->
            if (isBlockedDirect) {
                if (i == 2 || i == 6 || i == 9) 0.92f else 0.28f
            } else {
                (0.62f + (sin(i * 1.3 + mutSplitPos * 0.4) * 0.2f).toFloat()).coerceIn(0.2f, 0.96f)
            }
        }
    }

    val scorecard = remember(activeCensor, mutFakeTtl, mutSplitPos) {
        val baseShift = when (activeCensor.id) {
            "StrictWhitelist" -> -18
            "LossyUdpPipe" -> -8
            "SignatureDpi" -> 6
            else -> 0
        }
        listOf(
            ScorecardEntry(TcpDesyncMode.FAKE_TTL_OOB, "FAKE_TTL_OOB", (92 + baseShift + (if (mutFakeTtl in 3..7) 3 else -4)).coerceIn(22, 99), "TCP TTL+OOB"),
            ScorecardEntry(TcpDesyncMode.HYBRID_TLSREC_OOB, "HYBRID_REC+OOB", (89 + baseShift).coerceIn(20, 97), "TLSRec + OOB"),
            ScorecardEntry(TcpDesyncMode.DIS_OOB, "DIS_OOB", (85 + baseShift).coerceIn(18, 95), "Disorder + OOB"),
            ScorecardEntry(TcpDesyncMode.RAW_MULTI_SPLIT, "MULTI_SPLIT", (81 + baseShift + (if (mutSplitPos >= 2) 4 else -6)).coerceIn(16, 93), "Multi-segment"),
            ScorecardEntry(TcpDesyncMode.TLSREC_MICRO_16, "MICRO_REC_16", (78 + baseShift).coerceIn(15, 91), "16B chunks"),
            ScorecardEntry(TcpDesyncMode.OOB, "OOB", (74 + baseShift).coerceIn(14, 88), "Urgent byte"),
            ScorecardEntry(TcpDesyncMode.MSS_SPLIT, "MSS_88", (69 + baseShift).coerceIn(12, 84), "Small MSS"),
            ScorecardEntry(TcpDesyncMode.RAW_SPLIT, "RAW_SPLIT", (62 + baseShift).coerceIn(10, 80), "Basic split"),
        ).sortedByDescending { it.score }
    }
    val leader = scorecard.first()

    val lastSentLabel = remember(state.privacyConsents.lastTelemetryUploadMs) {
        state.privacyConsents.lastTelemetryUploadMs?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // Card 1: Interactive DPI Lab Simulator
        BootfiCard(
            kicker = "bootfi-bench",
            title = "DPI_LAB · ${if (isRussian) "Симулятор ТСПУ" else "DPI Simulator"}",
            trailing = {
                TextButton(onClick = onOpenAutoTuneCenter, modifier = Modifier.heightIn(min = 40.dp)) {
                    Text(stringResource(R.string.v2_autotune_center_short), color = colors.accentFg)
                }
            },
        ) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                CensorProfiles.forEach { c ->
                    QuietChip(
                        label = "${c.level} · ${c.label}",
                        selected = censorProfileId == c.id,
                    ) { censorProfileId = c.id }
                }
            }
            Text(
                text = if (isRussian) activeCensor.descRu else activeCensor.descEn,
                style = MaterialTheme.typography.bodySmall,
                color = colors.fgMuted,
            )

            DpiPacketCanvas(
                strategyLabel = effectiveLabel,
                splitPos = mutSplitPos,
                fakeTtl = mutFakeTtl,
                isBlockedDirect = isBlockedDirect,
                paused = dpiPaused,
                speedFactor = if (slowSpeed) 0.4f else 1f,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                censorProfileId = activeCensor.id,
                modifier = Modifier.fillMaxWidth().height(230.dp),
            )

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                QuietChip(if (dpiPaused) "Play" else "Pause", dpiPaused) { dpiPaused = !dpiPaused }
                QuietChip(if (slowSpeed) "0.4×" else "1×", slowSpeed) { slowSpeed = !slowSpeed }
                QuietChip(stringResource(R.string.v2_dpi_mutate_btn), false) {
                    val np = 1 + Random.nextInt(14)
                    val nd = Random.nextInt(18)
                    val nt = 3 + Random.nextInt(6)
                    val ny = Random.nextInt(5)
                    val nyPad = Random.nextInt(64)
                    mutSplitPos = np
                    mutSplitDelay = nd
                    mutFakeTtl = nt
                    mutUdpDecoys = ny
                    mutUdpPad = nyPad
                    simulateDirect = false
                    onUpdateFullMutator(np, nd, nt, ny, nyPad)
                }
            }

            // 15 DPI mode chips (incl. DIRECT simulation)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                LabModeChips.forEach { (mode, label) ->
                    val selected = if (mode == null) simulateDirect else (!simulateDirect && currentDesyncMode == mode)
                    QuietChip(label = label, selected = selected) {
                        if (mode == null) {
                            simulateDirect = true
                        } else {
                            simulateDirect = false
                            onSelectDesyncMode(mode)
                        }
                    }
                }
            }

            // All 5 mutator sliders + Reset
            BootfiCompactCard(contentPadding = 10.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (isRussian) "Мутатор параметров (5)" else "Parameter Mutator (5)",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.fg,
                    )
                    TextButton(
                        onClick = {
                            mutSplitPos = 2
                            mutSplitDelay = 0
                            mutFakeTtl = 6
                            mutUdpDecoys = 1
                            mutUdpPad = 0
                            simulateDirect = false
                            onUpdateFullMutator(2, 0, 6, 1, 0)
                        },
                        modifier = Modifier.heightIn(min = 36.dp),
                    ) {
                        Text(if (isRussian) "Сброс" else "Reset", color = colors.warnFg)
                    }
                }
                Text("TCP Split Pos: $mutSplitPos B", style = BootfiMonoStyle, color = colors.fgMuted)
                Slider(
                    value = mutSplitPos.toFloat(),
                    onValueChange = { mutSplitPos = it.toInt() },
                    onValueChangeFinished = { onUpdateFullMutator(mutSplitPos, mutSplitDelay, mutFakeTtl, mutUdpDecoys, mutUdpPad) },
                    valueRange = 1f..32f,
                    colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
                )
                Text("Split Delay: $mutSplitDelay ms", style = BootfiMonoStyle, color = colors.fgMuted)
                Slider(
                    value = mutSplitDelay.toFloat(),
                    onValueChange = { mutSplitDelay = it.toInt() },
                    onValueChangeFinished = { onUpdateFullMutator(mutSplitPos, mutSplitDelay, mutFakeTtl, mutUdpDecoys, mutUdpPad) },
                    valueRange = 0f..50f,
                    colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
                )
                Text("Fake TTL: $mutFakeTtl", style = BootfiMonoStyle, color = colors.fgMuted)
                Slider(
                    value = mutFakeTtl.toFloat(),
                    onValueChange = { mutFakeTtl = it.toInt() },
                    onValueChangeFinished = { onUpdateFullMutator(mutSplitPos, mutSplitDelay, mutFakeTtl, mutUdpDecoys, mutUdpPad) },
                    valueRange = 1f..12f,
                    colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
                )
                Text("UDP Decoys: $mutUdpDecoys", style = BootfiMonoStyle, color = colors.fgMuted)
                Slider(
                    value = mutUdpDecoys.toFloat(),
                    onValueChange = { mutUdpDecoys = it.toInt() },
                    onValueChangeFinished = { onUpdateFullMutator(mutSplitPos, mutSplitDelay, mutFakeTtl, mutUdpDecoys, mutUdpPad) },
                    valueRange = 0f..8f,
                    colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
                )
                Text("UDP Padding: $mutUdpPad B", style = BootfiMonoStyle, color = colors.fgMuted)
                Slider(
                    value = mutUdpPad.toFloat(),
                    onValueChange = { mutUdpPad = it.toInt() },
                    onValueChangeFinished = { onUpdateFullMutator(mutSplitPos, mutSplitDelay, mutFakeTtl, mutUdpDecoys, mutUdpPad) },
                    valueRange = 0f..128f,
                    colors = SliderDefaults.colors(thumbColor = colors.accent, activeTrackColor = colors.accent),
                )
            }
        }

        // Card 2: 8-Strategy TransportScorecard Benchmark
        BootfiCard(
            kicker = "TransportScorecard",
            title = if (isRussian) "Бенчмарк 8 стратегий" else "8-Strategy Benchmark",
            trailing = {
                BootfiTonalButton(
                    text = if (isRussian) "Применить лидера" else "Apply leader",
                    onClick = {
                        simulateDirect = false
                        onSelectDesyncMode(leader.mode)
                    },
                    compact = true,
                )
            },
        ) {
            scorecard.forEachIndexed { idx, entry ->
                val barColor = when {
                    entry.score >= 80 -> colors.okFg
                    entry.score >= 60 -> colors.warnFg
                    else -> colors.errFg
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(
                        width = if (currentDesyncMode == entry.mode && !simulateDirect) colors.borderWidth else 1.dp,
                        color = if (currentDesyncMode == entry.mode && !simulateDirect) colors.accent else colors.border,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "#${idx + 1} ${entry.label} · ${entry.note}",
                                style = BootfiMonoStyle,
                                color = if (currentDesyncMode == entry.mode && !simulateDirect) colors.accentFg else colors.fg,
                                fontWeight = if (idx == 0) FontWeight.Bold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Text("${entry.score}%", style = BootfiMonoStyle, fontWeight = FontWeight.Bold, color = barColor)
                        }
                        LinearProgressIndicator(
                            progress = { entry.score / 100f },
                            color = barColor,
                            trackColor = colors.surfaceHighest,
                            modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(999.dp)),
                        )
                    }
                }
            }
        }

        // Card 3: Stealth & Entropy Analysis
        BootfiCard(
            kicker = if (isRussian) "Анти-детекция" else "Stealth",
            title = if (isRussian) "Энтропия и ML ROC-AUC" else "Entropy & ML ROC-AUC",
            trailing = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    InlineStatusTag(
                        text = String.format(Locale.US, "AUC %.2f", auc),
                        tone = if (auc <= 0.62) SemanticTone.PROTECTED else SemanticTone.WARNING,
                        mono = true,
                    )
                    InlineStatusTag(
                        text = "$passChance%",
                        tone = if (passChance >= 60) SemanticTone.PROTECTED else SemanticTone.WARNING,
                        mono = true,
                    )
                }
            },
        ) {
            DpiStealthCanvas(
                entropy = entropy,
                auc = auc,
                histogram = histogram,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
                passChancePct = passChance,
                popcount = entropy * 0.5,
                modifier = Modifier.fillMaxWidth().height(186.dp),
            )
        }

        // Card 4: Functional Anonymous Telemetry Pipeline
        val telEnabled = state.privacyConsents.allowAnonymousTelemetry
        val manifest = state.telemetryManifest
        BootfiCard(
            kicker = "Opt-In · R2",
            title = stringResource(R.string.v2_tel_title),
            trailing = {
                InlineStatusTag(
                    text = if (telEnabled) (if (isRussian) "Вкл" else "ON") else (if (isRussian) "Выкл" else "OFF"),
                    tone = if (telEnabled) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                )
            },
        ) {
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
                modifier = Modifier.fillMaxWidth().height(196.dp),
            )

            QuietSegmentedRow(
                items = listOf(false to stringResource(R.string.v2_tel_mode_manifest), true to stringResource(R.string.v2_tel_mode_custom)),
                selected = useCustomEndpoint,
                onSelect = { custom ->
                    useCustomEndpoint = custom
                    if (!custom && state.privacyConsents.telemetryEndpointUrl.isNotBlank()) {
                        onSetTelemetryCustomUrl("")
                    }
                },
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
                            TextButton(onClick = onRefreshTelemetryManifest, modifier = Modifier.heightIn(min = 40.dp)) {
                                Text(stringResource(R.string.action_retry_check), color = colors.cyanFg)
                            }
                        }
                        BootfiTextField(
                            value = manifestUrlDraft,
                            onValueChange = { manifestUrlDraft = it },
                            label = stringResource(R.string.v2_tel_manifest_url_label),
                            placeholder = "https://.../telemetry-manifest.json",
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            BootfiTonalButton(
                                text = stringResource(R.string.action_save),
                                onClick = { onSetTelemetryManifestUrl(manifestUrlDraft) },
                                compact = true,
                            )
                            BootfiGhostButton(
                                text = if (isRussian) "Настроить Worker (R2)" else "Setup Worker (R2)",
                                onClick = onOpenCfWorkerWizard,
                                compact = true,
                            )
                            BootfiGhostButton(
                                text = "TG WS",
                                onClick = onOpenTelegramCfWizard,
                                compact = true,
                            )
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
                        TextButton(onClick = { showManifestJson = !showManifestJson }, modifier = Modifier.heightIn(min = 38.dp)) {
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
                BootfiTextField(
                    value = customUrlDraft,
                    onValueChange = { customUrlDraft = it },
                    label = stringResource(R.string.privacy_telemetry_endpoint_label),
                    placeholder = stringResource(R.string.privacy_telemetry_endpoint_hint),
                    textStyle = BootfiMonoStyle,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BootfiTonalButton(
                        text = stringResource(R.string.action_save),
                        onClick = { onSetTelemetryCustomUrl(customUrlDraft) },
                        compact = true,
                    )
                    BootfiGhostButton(
                        text = if (isRussian) "Настроить Worker (R2)" else "Setup Worker (R2)",
                        onClick = onOpenCfWorkerWizard,
                        compact = true,
                    )
                }
            }

            // Last R2 object & counters
            QuietRow(
                title = if (isRussian) "Последний объект R2" else "Last R2 object",
                subtitle = lastSentLabel ?: (if (isRussian) "ещё не отправлялся" else "not uploaded yet"),
                monoSubtitle = true,
                showDivider = false,
                trailing = {
                    Text(
                        text = "${state.telemetrySentBatches} batch · ${state.telemetryTotalSent} ev",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                },
            )

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BootfiStatTile(
                    label = stringResource(R.string.v2_tel_buffer_label),
                    value = "${state.telemetryBufferedCount}",
                    modifier = Modifier.weight(1f),
                )
                BootfiStatTile(
                    label = stringResource(R.string.v2_tel_sent_label),
                    value = "${state.telemetrySentBatches} (${state.telemetryTotalSent})",
                    modifier = Modifier.weight(1f),
                )
            }

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BootfiGhostButton(
                    text = stringResource(R.string.v2_tel_record_btn),
                    enabled = telEnabled,
                    onClick = {
                        onRecordTelemetrySample(activeCensor.id, effectiveLabel.uppercase(), mutSplitPos, mutFakeTtl, entropy, auc, passChance)
                    },
                    compact = true,
                    modifier = Modifier.weight(1f),
                )
                Button(
                    onClick = onFlushTelemetryNow,
                    enabled = telEnabled && state.telemetryBufferedCount > 0 && !state.telemetrySending,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                ) {
                    Text(if (state.telemetrySending) "POST…" else stringResource(R.string.v2_tel_send_btn), maxLines = 1)
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { showBatchJson = !showBatchJson }, modifier = Modifier.heightIn(min = 40.dp)) {
                    Text(stringResource(if (showBatchJson) R.string.v2_tel_hide_json else R.string.v2_tel_show_batch), color = colors.accentFg)
                }
                TextButton(onClick = onClearTelemetryQueue, enabled = state.telemetryBufferedCount > 0, modifier = Modifier.heightIn(min = 40.dp)) {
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
}
