package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.DpiLabSection
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun NetworkSubSection(
    state: MainUiState,
    onSetAutoRouting: (Boolean) -> Unit,
    onUpdateMtu: (Int, Int) -> Unit,
    onUpdateLocalCompat: (Boolean, NodeKind.LocalCompat) -> Unit,
    onUpdateTelegramWsRelayUrl: (String) -> Unit,
    onUpdateTelegramCfProxy: (Boolean, Boolean, String) -> Unit,
    onRefreshTelegramCfProxyDomains: () -> Unit,
    onApplyCfProxyDraft: (Boolean) -> Unit,
    onDismissCfProxyDraft: () -> Unit,
    onClearSniStrategyMap: () -> Unit,
    onSetStrategyControlMode: (StrategyControlMode) -> Unit,
    onRetuneStrategiesNow: () -> Unit,
    onClearLearnedNetworks: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit = {},
    onSetAllowAnonymousTelemetry: (Boolean) -> Unit = {},
    onSetTelemetryManifestUrl: (String) -> Unit = {},
    onRefreshTelemetryManifest: () -> Unit = {},
    onSetTelemetryEndpointUrl: (String) -> Unit = {},
    onRecordDpiLabSample: (String, String, Int, Int, Double, Double, Int) -> Unit = { _, _, _, _, _, _, _ -> },
    onFlushTelemetryNow: () -> Unit = {},
    onClearTelemetryQueue: () -> Unit = {},
    onOpenCfWorkerWizard: () -> Unit = {},
    onOpenTelegramCfWizard: () -> Unit = {},
    onOpenPersonalWorkerSettings: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isManualMode = state.strategyControlMode == StrategyControlMode.MANUAL
    var showManualRiskDialog by remember { mutableStateOf(false) }
    var relayScriptCopied by remember { mutableStateOf(false) }

    if (showManualRiskDialog) {
        AlertDialog(
            onDismissRequest = { showManualRiskDialog = false },
            containerColor = colors.surface,
            titleContentColor = colors.fg,
            textContentColor = colors.fgMuted,
            title = {
                Text(
                    text = stringResource(R.string.net_manual_warn_dialog_title),
                    style = MaterialTheme.typography.titleLarge,
                )
            },
            text = {
                Text(
                    text = stringResource(R.string.net_manual_warn_dialog_body),
                    style = MaterialTheme.typography.bodyMedium,
                )
            },
            dismissButton = {
                TextButton(
                    onClick = { showManualRiskDialog = false },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.net_manual_warn_keep_auto), color = colors.accentFg)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showManualRiskDialog = false
                        onSetStrategyControlMode(StrategyControlMode.MANUAL)
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.net_manual_warn_confirm))
                }
            },
        )
    }

    var tunMtuText by remember(state.profile.mtu.tunMtu) { mutableStateOf(state.profile.mtu.tunMtu.toString()) }
    var wgMtuText by remember(state.profile.mtu.wireguardMtu) { mutableStateOf(state.profile.mtu.wireguardMtu.toString()) }

    val compatNode = state.profile.nodes.firstOrNull { it.kind is NodeKind.LocalCompat }
    val compat = (compatNode?.kind as? NodeKind.LocalCompat) ?: NodeKind.LocalCompat()
    var compatEnabled by remember(compatNode?.enabled) { mutableStateOf(compatNode?.enabled ?: false) }
    var tlsSplit by remember(compat.tlsRecordSplit) { mutableStateOf(compat.tlsRecordSplit) }
    var quicV2 by remember(compat.quicUpgradeV2) { mutableStateOf(compat.quicUpgradeV2) }
    var preferIpv4 by remember(compat.preferIpv4) { mutableStateOf(compat.preferIpv4) }
    var blockQuic443 by remember(compat.blockQuic443) { mutableStateOf(compat.blockQuic443) }
    var udpVoiceCompat by remember(compat.udpVoiceCompat) { mutableStateOf(compat.udpVoiceCompat) }
    var httpHostMix by remember(compat.httpHostMix) { mutableStateOf(compat.httpHostMix) }
    var telegramWsBridge by remember(compat.telegramWsBridge) { mutableStateOf(compat.telegramWsBridge) }
    var desyncMode by remember(compat.desyncMode) { mutableStateOf(compat.desyncMode) }
    var tcpSplitText by remember(compat.tcpSplitPos) { mutableStateOf((compat.tcpSplitPos ?: 2).toString()) }
    var splitDelayText by remember(compat.splitDelayMs) { mutableStateOf(compat.splitDelayMs.toString()) }
    var udpDecoyText by remember(compat.udpDecoyCount) { mutableStateOf(compat.udpDecoyCount.toString()) }
    var udplenText by remember(compat.udplenPadding) { mutableStateOf(compat.udplenPadding.toString()) }
    var fakeTtlText by remember(compat.fakeTtl) { mutableStateOf(compat.fakeTtl.toString()) }
    var tcpMssText by remember(compat.tcpMss) { mutableStateOf(compat.tcpMss?.toString().orEmpty()) }
    var telegramDcIpsText by remember(compat.telegramDcIps) {
        mutableStateOf(LocalCompatFormatters.formatTelegramDcIps(compat.telegramDcIps))
    }
    var telegramRelayUrlText by remember(compat.telegramWsRelayUrl) {
        mutableStateOf(compat.telegramWsRelayUrl.orEmpty())
    }
    var cfProxyEnabled by remember(compat.telegramCfProxyEnabled) {
        mutableStateOf(compat.telegramCfProxyEnabled)
    }
    var cfProxyWs80 by remember(compat.telegramCfProxyWs80) {
        mutableStateOf(compat.telegramCfProxyWs80)
    }
    var cfProxyDomainsText by remember(compat.telegramCfProxyDomains) {
        mutableStateOf(LocalCompatFormatters.formatCfProxyDomains(compat.telegramCfProxyDomains))
    }

    val autoTune = state.service.autoTune
    val transportLabel = when (state.service.networkState.transport.lowercase()) {
        "wifi" -> stringResource(R.string.net_transport_wifi)
        "cellular" -> stringResource(R.string.net_transport_cellular)
        "ethernet" -> stringResource(R.string.net_transport_ethernet)
        else -> stringResource(R.string.net_transport_other)
    }

    val isRuNet = isRussianLocale()
    // Always render DPI_LAB at the top of NetworkSubSection in BOTH Autonomous and Manual modes!
    DpiLabSection(
        state = state,
        currentDesyncMode = desyncMode,
        splitPos = tcpSplitText.toIntOrNull()?.coerceIn(1, 32) ?: 2,
        splitDelayMs = splitDelayText.toIntOrNull()?.coerceIn(0, 50) ?: 0,
        fakeTtl = fakeTtlText.toIntOrNull()?.coerceIn(1, 12) ?: 6,
        udpDecoyCount = udpDecoyText.toIntOrNull()?.coerceIn(0, 8) ?: 1,
        udpPadding = udplenText.toIntOrNull()?.coerceIn(0, 128) ?: 0,
        onSelectDesyncMode = { newMode ->
            desyncMode = newMode
            onUpdateLocalCompat(compatEnabled, compat.copy(desyncMode = newMode))
        },
        onUpdateMutator = { newSplit, newTtl ->
            tcpSplitText = newSplit.toString()
            fakeTtlText = newTtl.toString()
            onUpdateLocalCompat(
                compatEnabled,
                compat.copy(tcpSplitPos = newSplit, fakeTtl = newTtl),
            )
        },
        onUpdateFullMutator = { newSplit, newDelay, newTtl, newDecoys, newPad ->
            tcpSplitText = newSplit.toString()
            splitDelayText = newDelay.toString()
            fakeTtlText = newTtl.toString()
            udpDecoyText = newDecoys.toString()
            udplenText = newPad.toString()
            onUpdateLocalCompat(
                compatEnabled,
                compat.copy(
                    tcpSplitPos = newSplit,
                    splitDelayMs = newDelay,
                    fakeTtl = newTtl,
                    udpDecoyCount = newDecoys,
                    udplenPadding = newPad,
                ),
            )
        },
        onOpenAutoTuneCenter = onOpenAutoTuneCenter,
        onToggleTelemetryConsent = onSetAllowAnonymousTelemetry,
        onSetTelemetryManifestUrl = onSetTelemetryManifestUrl,
        onRefreshTelemetryManifest = onRefreshTelemetryManifest,
        onSetTelemetryCustomUrl = onSetTelemetryEndpointUrl,
        onRecordTelemetrySample = onRecordDpiLabSample,
        onFlushTelemetryNow = onFlushTelemetryNow,
        onClearTelemetryQueue = onClearTelemetryQueue,
        onOpenCfWorkerWizard = onOpenCfWorkerWizard,
        onOpenTelegramCfWizard = onOpenTelegramCfWizard,
        onSwitchToManualMode = { onSetStrategyControlMode(StrategyControlMode.MANUAL) },
    )

    QuietSectionHeader(title = stringResource(R.string.net_strategy_section), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.net_strategy_auto_switch),
        subtitle = stringResource(R.string.net_strategy_auto_sub),
        checked = !isManualMode,
        onCheckedChange = { wantAuto ->
            if (wantAuto) {
                onSetStrategyControlMode(StrategyControlMode.AUTONOMOUS)
            } else {
                showManualRiskDialog = true
            }
        },
    )
    QuietRow(
        title = "$transportLabel · ${compat.desyncMode.name}",
        subtitle = stringResource(R.string.net_learned_networks_fmt, maxOf(state.learnedNetworksCount, autoTune.learnedNetworksCount)),
        monoSubtitle = true,
        showDivider = false,
        trailing = {
            InlineStatusTag(
                text = if (isManualMode) stringResource(R.string.autotune_badge_manual) else stringResource(R.string.autotune_badge_auto),
                tone = if (isManualMode) SemanticTone.WARNING else SemanticTone.PROTECTED,
            )
        },
    )
    QuietRow(
        title = stringResource(R.string.pw_title),
        subtitle = if (state.personalWorker.config.isConfigured()) {
            state.personalWorker.config.baseUrl.removePrefix("https://")
        } else {
            stringResource(R.string.pw_card_setup_sub)
        },
        monoSubtitle = state.personalWorker.config.isConfigured(),
        showDivider = false,
        onClick = {
            if (state.personalWorker.config.isConfigured()) {
                onOpenPersonalWorkerSettings()
            } else {
                onOpenCfWorkerWizard()
            }
        },
        trailing = {
            InlineStatusTag(
                text = if (state.personalWorker.config.isConfigured()) {
                    stringResource(R.string.pw_card_roles_fmt, state.personalWorker.config.activeRoleCount())
                } else {
                    stringResource(R.string.pw_card_setup_btn)
                },
                tone = if (state.personalWorker.config.enabled && state.personalWorker.config.isConfigured()) {
                    SemanticTone.PROTECTED
                } else {
                    SemanticTone.NEUTRAL
                },
            )
        },
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = onRetuneStrategiesNow,
            enabled = !isManualMode && state.availabilityDiagRunning == null,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.autotune_action_retune))
        }
        OutlinedButton(
            onClick = onClearLearnedNetworks,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.net_clear_learned_btn), color = colors.fg)
        }
    }

    QuietSectionHeader(title = stringResource(R.string.net_tg_cf_proxy_title), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.net_tg_cf_proxy_enable),
        subtitle = stringResource(R.string.net_tg_cf_proxy_enable_sub),
        checked = cfProxyEnabled,
        onCheckedChange = { checked ->
            cfProxyEnabled = checked
            onUpdateTelegramCfProxy(checked, cfProxyWs80, cfProxyDomainsText)
        },
        showDivider = true,
    )
    OutlinedButton(
        onClick = onRefreshTelegramCfProxyDomains,
        enabled = !state.cfProxyDomainsRefreshing,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(
            text = if (state.cfProxyDomainsRefreshing) {
                stringResource(R.string.net_tg_cf_proxy_refreshing)
            } else {
                stringResource(R.string.net_tg_cf_proxy_refresh)
            },
            color = colors.fg,
        )
    }
    state.cfProxyDraft?.let { draft ->
        QuietAlertStrip(
            title = stringResource(R.string.cf_draft_title),
            body = stringResource(
                R.string.cf_draft_body_fmt,
                draft.fetchedDomains.size,
                draft.addedDomains.size,
                draft.removedDomains.size,
            ),
            tone = SemanticTone.DIRECT,
            actionLabel = stringResource(R.string.cf_draft_apply),
            onAction = { onApplyCfProxyDraft(true) },
        )
        TextButton(
            onClick = onDismissCfProxyDraft,
            modifier = Modifier.heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
        }
    }
    if (cfProxyEnabled) {
        QuietSwitchRow(
            title = stringResource(R.string.net_tg_cf_proxy_ws80),
            subtitle = stringResource(R.string.net_tg_cf_proxy_ws80_sub),
            checked = cfProxyWs80,
            onCheckedChange = { checked ->
                cfProxyWs80 = checked
                onUpdateTelegramCfProxy(cfProxyEnabled, checked, cfProxyDomainsText)
            },
            showDivider = false,
        )
        OutlinedTextField(
            value = cfProxyDomainsText,
            onValueChange = { cfProxyDomainsText = it },
            label = { Text(stringResource(R.string.net_tg_cf_proxy_domains_label)) },
            placeholder = { Text(stringResource(R.string.net_tg_cf_proxy_domains_hint), style = BootfiMonoStyle) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            maxLines = 3,
        )
        OutlinedButton(
            onClick = { onUpdateTelegramCfProxy(cfProxyEnabled, cfProxyWs80, cfProxyDomainsText) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save), color = colors.fg)
        }
    }

    QuietSectionHeader(title = stringResource(R.string.net_tg_relay_title), showTopDivider = true)
    Text(
        text = stringResource(R.string.net_tg_relay_hint),
        style = MaterialTheme.typography.bodyMedium,
        color = colors.fgMuted,
    )
    Text(
        text = stringResource(R.string.net_tg_relay_steps),
        style = MaterialTheme.typography.bodySmall,
        color = colors.fgMuted,
    )
    OutlinedButton(
        onClick = onOpenTelegramCfWizard,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.accentBorder),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(
            text = if (isRuNet) "Мастер Telegram CF Worker (3 шага)" else "Telegram CF Worker Wizard (3 steps)",
            color = colors.accentFg,
        )
    }
    OutlinedTextField(
        value = telegramRelayUrlText,
        onValueChange = { telegramRelayUrlText = it },
        label = { Text(stringResource(R.string.net_tg_relay_label)) },
        placeholder = { Text("https://tg-relay.example.workers.dev", style = BootfiMonoStyle) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(
            onClick = { onUpdateTelegramWsRelayUrl(telegramRelayUrlText) },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save), color = colors.fg)
        }
        OutlinedButton(
            onClick = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("BootFI CF Worker", TELEGRAM_CF_WORKER_SCRIPT))
                relayScriptCopied = true
            },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, if (relayScriptCopied) colors.accentBorder else colors.borderStrong),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            Icon(
                if (relayScriptCopied) Icons.Outlined.Check else Icons.Outlined.ContentCopy,
                contentDescription = null,
                tint = if (relayScriptCopied) colors.accentFg else colors.fg,
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = if (relayScriptCopied) {
                    stringResource(R.string.net_tg_relay_script_copied)
                } else {
                    stringResource(R.string.net_tg_relay_copy_script)
                },
                color = if (relayScriptCopied) colors.accentFg else colors.fg,
            )
        }
    }

    QuietSectionHeader(title = stringResource(R.string.adv_routing_mtu_title), showTopDivider = true)
    QuietSwitchRow(
        title = stringResource(R.string.adv_auto_routing),
        checked = state.profile.autoRouting,
        onCheckedChange = onSetAutoRouting,
        showDivider = false,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = tunMtuText,
            onValueChange = { tunMtuText = it },
            label = { Text(stringResource(R.string.adv_tun_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        OutlinedTextField(
            value = wgMtuText,
            onValueChange = { wgMtuText = it },
            label = { Text(stringResource(R.string.adv_wg_mtu)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
    }
    OutlinedButton(
        onClick = { onUpdateMtu(tunMtuText.toIntOrNull() ?: 1420, wgMtuText.toIntOrNull() ?: 1280) },
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(colors.borderWidth, colors.borderStrong),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(stringResource(R.string.action_save), color = colors.fg)
    }

    QuietSectionHeader(title = stringResource(R.string.adv_local_compat_title), showTopDivider = true)
    if (!isManualMode) {
        Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
        Column {
            QuietRow(
                title = stringResource(R.string.adv_desync_mode),
                trailing = { Text(compat.desyncMode.name, style = BootfiMonoStyle, color = colors.accentFg) },
            )
            if (compat.sniStrategyMap.isNotEmpty()) {
                QuietRow(
                    title = stringResource(R.string.adv_sni_rules_title),
                    subtitle = compat.sniStrategyMap.entries
                        .sortedBy { it.key }
                        .joinToString(", ") { "${it.key}=${it.value.name.lowercase()}" },
                    monoSubtitle = true,
                )
            }
            QuietRow(
                title = stringResource(R.string.adv_telegram_ws_bridge),
                trailing = { Text(if (compat.telegramWsBridge) stringResource(R.string.yes) else stringResource(R.string.no), style = BootfiMonoStyle, color = colors.fgMuted) },
            )
            QuietRow(
                title = stringResource(R.string.adv_tcp_mss),
                showDivider = false,
                trailing = { Text(compat.tcpMss?.toString() ?: "auto", style = BootfiMonoStyle, color = colors.fgMuted) },
            )
        }
        OutlinedButton(
            onClick = { showManualRiskDialog = true },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.net_manual_unlock_btn), color = colors.fg)
        }
    } else {
        QuietAlertStrip(
            title = stringResource(R.string.net_manual_active_title),
            body = stringResource(R.string.net_manual_active_body),
            tone = SemanticTone.WARNING,
            actionLabel = stringResource(R.string.autotune_action_restore_auto),
            onAction = { onSetStrategyControlMode(StrategyControlMode.AUTONOMOUS) },
        )
        Text(stringResource(R.string.adv_local_compat_note), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
        Text(stringResource(R.string.desync_wave1_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            listOf(
                TcpDesyncMode.AUTO to "Auto",
                TcpDesyncMode.RAW_SPLIT to "SNI Split",
                TcpDesyncMode.SPLIT1_OOB_SNI to "Split1+OOB",
                TcpDesyncMode.SPLIT1_DISORDER_SNI to "Split1+Dis",
                TcpDesyncMode.DISORDER1_TLSREC_SNI to "Dis1+Rec",
                TcpDesyncMode.RAW_MULTI_SPLIT to "MultiSplit",
                TcpDesyncMode.MSS_SPLIT to "MSS 88",
                TcpDesyncMode.SPLIT to "Split (tlsrec)",
                TcpDesyncMode.OOB to "OOB",
                TcpDesyncMode.DISORDER to "Disorder",
                TcpDesyncMode.DIS_OOB to "DisOOB",
            ).forEach { (mode, label) ->
                QuietChip(
                    label = label,
                    selected = desyncMode == mode,
                    onClick = { desyncMode = mode },
                )
            }
        }
        Text(stringResource(R.string.desync_wave2_title), style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            listOf(
                TcpDesyncMode.HOST_FAKE_SPLIT to "HostFake",
                TcpDesyncMode.FAKE_TTL3_TLSREC_OOB to "Fake3+Rec+OOB",
                TcpDesyncMode.MULTI_DISORDER_SNI to "MultiDisorder",
                TcpDesyncMode.WINCLAMP_MSS_DISORDER to "WinClamp+MSS",
                TcpDesyncMode.EARLY_TWO to "TLS 2",
                TcpDesyncMode.EARLY_FOUR to "TLS 4",
                TcpDesyncMode.EARLY_NAME to "TLS 2+SNI",
                TcpDesyncMode.EARLY_TWO_PACED to "TLS 2 ×",
                TcpDesyncMode.EARLY_FOUR_PACED to "TLS 4 ×",
                TcpDesyncMode.EARLY_NAME_PACED to "TLS 2+SNI ×",
                TcpDesyncMode.EARLY_TWO_HOLD to "TLS 2+Hold",
                TcpDesyncMode.EARLY_NAME_HOLD to "TLS SNI+Hold",
                TcpDesyncMode.TLSREC_MICRO_16 to "MicroRec 16B",
                TcpDesyncMode.TLSREC_MICRO_SNI_OOB to "MicroSNI+OOB",
                TcpDesyncMode.DISORDER_SNI_HOLD to "Dis+SNI Hold",
                TcpDesyncMode.FAKE_TTL_EARLY_NAME to "Fake+EarlySNI",
                TcpDesyncMode.EARLY_TWO_OOB to "TLS 2+OOB",
                TcpDesyncMode.TLSREC_MICRO_8 to "MicroRec 8B",
                TcpDesyncMode.TLSREC_RAND_MICRO to "RandMicroRec",
                TcpDesyncMode.TLSREC_SNI_SPLIT_HOLD to "SNI Split+Hold",
                TcpDesyncMode.FAKE_TTL_MICRO_SNI to "Fake+MicroSNI",
                TcpDesyncMode.STMS_TINY_SPLIT to "STMS Tiny",
                TcpDesyncMode.DISORDER_EARLY_TWO_OOB to "Dis2+OOB",
                TcpDesyncMode.HTTP_HOST_MICRO_SPLIT to "HTTP MicroHost",
                TcpDesyncMode.FAKE_TTL_TLSREC to "Fake TTL+Rec",
                TcpDesyncMode.FAKE_TTL_OOB to "Fake TTL+OOB",
                TcpDesyncMode.OOB_POS1 to "OOB pos=1",
                TcpDesyncMode.HYBRID_MSS_OOB to "Hybrid MSS+OOB",
                TcpDesyncMode.HYBRID_TLSREC_OOB to "Hybrid tlsrec+OOB",
                TcpDesyncMode.TTL2_DISORDER_MSS to "TTL=2+MSS",
                TcpDesyncMode.OOB_MULTISPLIT to "OOB MultiSplit",
                TcpDesyncMode.SNI_MICRO_LADDER to "SNI Ladder",
                TcpDesyncMode.TLSREC_VER_FUZZ to "Ver Fuzz",
                TcpDesyncMode.TTL3_DISORDER_OOB to "TTL=3+OOB",
                TcpDesyncMode.HYBRID_DISORDER_TLSREC to "Disorder 3x",
                TcpDesyncMode.HYBRID_WINCLAMP_OOB to "WinClamp 1460",
            ).forEach { (mode, label) ->
                QuietChip(
                    label = label,
                    selected = desyncMode == mode,
                    onClick = { desyncMode = mode },
                )
            }
        }
        Column {
            QuietSwitchRow(stringResource(R.string.adv_local_compat_enable), checked = compatEnabled, onCheckedChange = { compatEnabled = it })
            QuietSwitchRow(stringResource(R.string.adv_tls_record_split), checked = tlsSplit, onCheckedChange = { tlsSplit = it })
            QuietSwitchRow(stringResource(R.string.adv_telegram_ws_bridge), checked = telegramWsBridge, onCheckedChange = { telegramWsBridge = it })
            QuietSwitchRow(stringResource(R.string.adv_block_quic_443), checked = blockQuic443, onCheckedChange = { blockQuic443 = it })
            QuietSwitchRow(stringResource(R.string.adv_udp_voice_compat), checked = udpVoiceCompat, onCheckedChange = { udpVoiceCompat = it })
            QuietSwitchRow(stringResource(R.string.adv_http_host_mix), checked = httpHostMix, onCheckedChange = { httpHostMix = it })
            QuietSwitchRow(stringResource(R.string.adv_quic_upgrade), checked = quicV2, onCheckedChange = { quicV2 = it })
            QuietSwitchRow(stringResource(R.string.adv_prefer_ipv4), checked = preferIpv4, onCheckedChange = { preferIpv4 = it }, showDivider = false)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = tcpSplitText,
                onValueChange = { tcpSplitText = it },
                label = { Text(stringResource(R.string.adv_tcp_split_pos)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = splitDelayText,
                onValueChange = { splitDelayText = it },
                label = { Text(stringResource(R.string.adv_split_delay_ms)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = udpDecoyText,
                onValueChange = { udpDecoyText = it },
                label = { Text(stringResource(R.string.adv_udp_decoy_count)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = udplenText,
                onValueChange = { udplenText = it },
                label = { Text(stringResource(R.string.adv_udplen_pad)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = fakeTtlText,
                onValueChange = { fakeTtlText = it },
                label = { Text(stringResource(R.string.adv_fake_ttl)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = tcpMssText,
                onValueChange = { tcpMssText = it },
                label = { Text(stringResource(R.string.adv_tcp_mss)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        OutlinedTextField(
            value = telegramDcIpsText,
            onValueChange = { telegramDcIpsText = it },
            label = { Text(stringResource(R.string.adv_telegram_dc_ips)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        if (compat.sniStrategyMap.isNotEmpty()) {
            QuietRow(
                title = stringResource(R.string.adv_sni_rules_title),
                subtitle = compat.sniStrategyMap.entries
                    .sortedBy { it.key }
                    .joinToString(", ") { "${it.key}=${it.value.name.lowercase()}" },
                monoSubtitle = true,
                showDivider = false,
                trailing = {
                    TextButton(
                        onClick = onClearSniStrategyMap,
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_clear_sni_map), color = colors.errFg)
                    }
                },
            )
        }
        Button(
            onClick = {
                onUpdateLocalCompat(
                    compatEnabled,
                    compat.copy(
                        tcpSplitPos = tcpSplitText.toIntOrNull()?.coerceIn(1, 64),
                        tlsRecordSplit = tlsSplit,
                        udpDecoyCount = udpDecoyText.toIntOrNull() ?: 1,
                        quicUpgradeV2 = quicV2,
                        udplenPadding = udplenText.toIntOrNull() ?: 0,
                        preferIpv4 = preferIpv4,
                        splitDelayMs = splitDelayText.toIntOrNull()?.coerceIn(0, 50) ?: 0,
                        blockQuic443 = blockQuic443,
                        udpVoiceCompat = udpVoiceCompat,
                        httpHostMix = httpHostMix,
                        desyncMode = desyncMode,
                        fakeTtl = fakeTtlText.toIntOrNull()?.coerceIn(0, 32) ?: 6,
                        telegramWsBridge = telegramWsBridge,
                        tcpMss = tcpMssText.trim().toIntOrNull()?.coerceIn(88, 1460),
                        telegramDcIps = LocalCompatFormatters.parseTelegramDcIps(telegramDcIpsText),
                        telegramWsRelayUrl = telegramRelayUrlText.trim().ifEmpty { null },
                        telegramCfProxyEnabled = cfProxyEnabled,
                        telegramCfProxyWs80 = cfProxyWs80,
                        telegramCfProxyDomains = LocalCompatFormatters.parseCfProxyDomains(cfProxyDomainsText),
                    ),
                )
            },
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save))
        }
    }
}
