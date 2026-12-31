package org.bootfi.android.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AsnStrategyPriorDto
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.PersonalWorkerTransportMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PersonalWorkerSettingsSheet(
    state: MainUiState,
    onGetStoredToken: () -> String,
    onToggleEnabled: (Boolean) -> Unit,
    onSaveConnection: (
        baseUrl: String,
        token: String?,
        clearToken: Boolean,
        proxyIpFallback: String?,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        allowIpv6: Boolean,
        useHttp2: Boolean,
        backupBaseUrls: List<String>,
    ) -> Boolean,
    onUpdateRoles: ((PersonalWorkerRoles) -> PersonalWorkerRoles) -> Unit,
    onProbeCapabilities: () -> Unit,
    onRunDiagBeacon: () -> Unit,
    onFetchAsnPriors: () -> Unit,
    onApplyPriorStrategy: (AsnStrategyPriorDto) -> Unit,
    onRefreshTurn: (peerAddr: String?) -> Unit,
    onPushSync: (passphrase: String) -> Unit,
    onPullSync: (passphrase: String) -> Unit,
    onDeleteWorker: () -> Unit,
    onOpenAutoUpdateWorker: () -> Unit = {},
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val pwState = state.personalWorker
    val cfg = pwState.config

    var baseUrlText by remember(cfg.baseUrl) { mutableStateOf(cfg.baseUrl) }
    var backupUrlsText by remember(cfg.backupBaseUrls) { mutableStateOf(cfg.backupBaseUrls.joinToString(", ")) }
    var tokenText by remember { mutableStateOf("") }
    var showToken by remember { mutableStateOf(false) }
    var clearTokenOnSave by remember { mutableStateOf(false) }
    var proxyIpText by remember(cfg.proxyIpFallback) { mutableStateOf(cfg.proxyIpFallback.orEmpty()) }
    var sniText by remember(cfg.sniOverride) { mutableStateOf(cfg.sniOverride.orEmpty()) }
    var desyncMode by remember(cfg.desyncMode) { mutableStateOf(cfg.desyncMode) }
    var allowIpv6 by remember(cfg.allowIpv6) { mutableStateOf(cfg.allowIpv6) }
    var useHttp2 by remember(cfg.useHttp2) { mutableStateOf(cfg.useHttp2) }
    var turnPeerText by remember(cfg.lastTurnPeerAddr) { mutableStateOf(cfg.lastTurnPeerAddr.orEmpty()) }
    var syncPassphrase by remember { mutableStateOf("") }
    var showCodeBlock by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            containerColor = colors.surfaceHigh,
            title = { Text(stringResource(R.string.pw_delete_confirm_title), color = colors.fg) },
            text = { Text(stringResource(R.string.pw_delete_confirm_body), color = colors.fgMuted) },
            confirmButton = {
                Button(
                    onClick = {
                        confirmDelete = false
                        onDeleteWorker()
                        onDismiss()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = colors.errFg, contentColor = MaterialTheme.colorScheme.onError),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.action_delete)) }
            },
            dismissButton = {
                TextButton(
                    onClick = { confirmDelete = false },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) { Text(stringResource(R.string.action_cancel), color = colors.fgMuted) }
            },
        )
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        scrimColor = colors.scrim,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
    ) {
        BootfiSheetHeader(
            title = stringResource(R.string.pw_title),
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 1. Master status card
            BootfiCard(
                kicker = stringResource(R.string.pw_kicker_status),
                title = cfg.baseUrl.ifBlank { stringResource(R.string.pw_not_configured) },
                trailing = {
                    BootfiSwitch(
                        checked = cfg.enabled,
                        onCheckedChange = onToggleEnabled,
                        enabled = cfg.isConfigured(),
                    )
                },
            ) {
                val caps = cfg.lastCapabilities
                if (caps != null && caps.ok) {
                    val edgeLine = listOfNotNull(
                        caps.edge.colo,
                        caps.edge.asn?.let { "AS$it" },
                        caps.edge.country,
                        caps.rttMs?.let { "${it} ms" },
                    ).joinToString(" · ")
                    if (edgeLine.isNotEmpty()) {
                        InlineStatusTag(edgeLine, SemanticTone.PROTECTED, mono = true)
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        InlineStatusTag("DO", if (caps.bindings.durableObject) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("R2", if (caps.bindings.r2) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("KV", if (caps.bindings.kv) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("TURN", if (caps.bindings.turn) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BootfiTonalButton(
                        text = if (pwState.probing) stringResource(R.string.probing) else stringResource(R.string.pw_btn_probe),
                        icon = Icons.Outlined.NetworkCheck,
                        enabled = cfg.isConfigured() && !pwState.probing,
                        onClick = onProbeCapabilities,
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                    BootfiTonalButton(
                        text = if (pwState.diagRunning) stringResource(R.string.probing) else stringResource(R.string.pw_btn_diag_20kb),
                        icon = Icons.Outlined.Speed,
                        enabled = cfg.isConfigured() && !pwState.diagRunning,
                        onClick = onRunDiagBeacon,
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                }
                pwState.lastDiagResult?.let { diag ->
                    val tone = when {
                        diag.ok -> SemanticTone.PROTECTED
                        diag.throttle16kDetected -> SemanticTone.WARNING
                        else -> SemanticTone.BLOCKED
                    }
                    val title = when {
                        diag.ok -> stringResource(R.string.pw_diag_ok)
                        diag.throttle16kDetected -> stringResource(R.string.pw_diag_throttle_16k)
                        else -> stringResource(R.string.pw_diag_failed)
                    }
                    val body = "${diag.bytesRead} / ${diag.expectedBytes} B · ${diag.rttMs ?: 0} ms" +
                        (diag.edgeColo?.let { " · $it" }.orEmpty())
                    QuietAlertStrip(title = title, body = body, tone = tone)
                }
                pwState.lastErrorMessage?.let { err ->
                    QuietAlertStrip(title = stringResource(R.string.pw_title), body = err, tone = SemanticTone.BLOCKED)
                }
            }

            // 2. Connection settings card
            BootfiCard(title = stringResource(R.string.pw_section_connection)) {
                BootfiTextField(
                    value = baseUrlText,
                    onValueChange = { baseUrlText = it },
                    label = stringResource(R.string.pw_field_base_url),
                    placeholder = "https://my-gateway.workers.dev",
                    textStyle = BootfiMonoStyle,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                BootfiTextField(
                    value = backupUrlsText,
                    onValueChange = { backupUrlsText = it },
                    label = stringResource(R.string.pw_field_backup_urls),
                    textStyle = BootfiMonoStyle,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                BootfiTextField(
                    value = tokenText,
                    onValueChange = {
                        tokenText = it
                        if (it.isNotBlank()) clearTokenOnSave = false
                    },
                    label = if (pwState.hasStoredToken) {
                        stringResource(R.string.pw_field_token_saved)
                    } else {
                        stringResource(R.string.pw_field_token_new)
                    },
                    placeholder = if (showToken && tokenText.isEmpty() && pwState.hasStoredToken) {
                        onGetStoredToken().ifBlank { "••••••••" }
                    } else {
                        "RELAY_TOKEN"
                    },
                    textStyle = BootfiMonoStyle,
                    visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showToken = !showToken }) {
                            Icon(
                                if (showToken) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = stringResource(if (showToken) R.string.action_hide_secret else R.string.action_show_secret),
                            )
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BootfiGhostButton(
                        text = stringResource(R.string.v2_wiz_gen_token),
                        onClick = {
                            tokenText = generateRelayToken()
                            showToken = true
                            clearTokenOnSave = false
                        },
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                    if (pwState.hasStoredToken) {
                        BootfiGhostButton(
                            text = stringResource(R.string.pw_btn_clear_token),
                            onClick = {
                                tokenText = ""
                                clearTokenOnSave = true
                            },
                            compact = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                BootfiTextField(
                    value = proxyIpText,
                    onValueChange = { proxyIpText = it },
                    label = stringResource(R.string.pw_proxyip_label),
                    placeholder = "proxyip.example:443",
                    textStyle = BootfiMonoStyle,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                BootfiTextField(
                    value = sniText,
                    onValueChange = { sniText = it },
                    label = "SNI Override",
                    textStyle = BootfiMonoStyle,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        TcpDesyncMode.AUTO,
                        TcpDesyncMode.OOB,
                        TcpDesyncMode.RAW_SPLIT,
                        TcpDesyncMode.FAKE_TTL_OOB,
                    ).forEach { mode ->
                        QuietChip(mode.name.lowercase(), desyncMode == mode) { desyncMode = mode }
                    }
                }
                QuietSwitchRow(
                    title = stringResource(R.string.pw_field_allow_ipv6),
                    checked = allowIpv6,
                    onCheckedChange = { allowIpv6 = it },
                    showDivider = false,
                )
                Button(
                    onClick = {
                        val backups = backupUrlsText
                            .split(',', '\n', ';')
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                        onSaveConnection(
                            baseUrlText.trim(),
                            tokenText.trim().ifBlank { null },
                            clearTokenOnSave,
                            proxyIpText.trim().ifBlank { null },
                            sniText.trim().ifBlank { null },
                            desyncMode,
                            allowIpv6,
                            useHttp2,
                            backups,
                        )
                        tokenText = ""
                        clearTokenOnSave = false
                    },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) { Text(stringResource(R.string.action_save)) }
            }

            // 3. Purpose toggles (all 8 roles)
            BootfiCard(title = stringResource(R.string.pw_section_roles)) {
                val roles = cfg.roles
                // Role 1: Traffic Relay
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_relay_title),
                    subtitle = stringResource(R.string.pw_role_relay_sub),
                    checked = roles.enableTrafficRelay,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableTrafficRelay = en) } },
                )
                if (roles.enableTrafficRelay) {
                    QuietSegmentedRow(
                        items = listOf(
                            PersonalWorkerTransportMode.WSS_RELAY to "WSS",
                            PersonalWorkerTransportMode.XHTTP_RELAY to "XHTTP",
                            PersonalWorkerTransportMode.XDRIVE_RELAY to "XDRIVE",
                            PersonalWorkerTransportMode.VLESS_WS to "VLESS",
                        ),
                        selected = roles.transportMode,
                        onSelect = { mode -> onUpdateRoles { it.copy(transportMode = mode) } },
                    )
                    if (roles.transportMode == PersonalWorkerTransportMode.XHTTP_RELAY) {
                        QuietSwitchRow(
                            title = stringResource(R.string.pw_role_http2_title),
                            checked = useHttp2,
                            onCheckedChange = { h2 ->
                                useHttp2 = h2
                                onSaveConnection(
                                    cfg.baseUrl, null, false, cfg.proxyIpFallback, cfg.sniOverride,
                                    cfg.desyncMode, cfg.allowIpv6, h2, cfg.backupBaseUrls,
                                )
                            },
                        )
                    }
                    QuietSwitchRow(
                        title = stringResource(R.string.pw_role_social_ai_title),
                        subtitle = stringResource(R.string.pw_role_social_ai_sub),
                        checked = roles.autoEnableSocialAndAiPacks,
                        onCheckedChange = { en -> onUpdateRoles { it.copy(autoEnableSocialAndAiPacks = en) } },
                    )
                }

                // Role 2: Telegram WS
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_tg_title),
                    subtitle = stringResource(R.string.pw_role_tg_sub),
                    checked = roles.enableTelegramWs,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableTelegramWs = en) } },
                )

                // Role 3: Private DoH
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_doh_title),
                    subtitle = stringResource(R.string.pw_role_doh_sub),
                    checked = roles.enablePrivateDoh,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enablePrivateDoh = en) } },
                )

                // Role 4: Telemetry & ASN Priors
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_telemetry_title),
                    subtitle = stringResource(R.string.pw_role_telemetry_sub),
                    checked = roles.enableTelemetryAndPriors,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableTelemetryAndPriors = en) } },
                )
                if (roles.enableTelemetryAndPriors) {
                    if (!state.privacyConsents.allowAnonymousTelemetry) {
                        Text(
                            text = stringResource(R.string.pw_telemetry_consent_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.warnFg,
                        )
                    }
                    BootfiTonalButton(
                        text = if (pwState.priorsLoading) stringResource(R.string.probing) else stringResource(R.string.pw_btn_load_priors),
                        icon = Icons.Outlined.Refresh,
                        enabled = cfg.isConfigured() && !pwState.priorsLoading,
                        onClick = onFetchAsnPriors,
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    pwState.lastPriors?.let { resp ->
                        val flat = resp.priors.entries.flatMap { (svc, list) ->
                            list.take(2).map { svc to it }
                        }
                        if (flat.isEmpty()) {
                            Text(
                                text = stringResource(R.string.pw_priors_empty),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        } else {
                            flat.forEach { (svc, prior) ->
                                QuietRow(
                                    title = "$svc · ${prior.legacyName ?: prior.strategyIr}",
                                    subtitle = "score=${prior.score} · ok=${prior.okCount}/fail=${prior.failCount}" +
                                        (prior.avgRttMs?.let { " · ${it} ms" }.orEmpty()),
                                    monoSubtitle = true,
                                    trailing = {
                                        BootfiGhostButton(
                                            text = stringResource(R.string.action_apply),
                                            onClick = { onApplyPriorStrategy(prior) },
                                            compact = true,
                                        )
                                    },
                                )
                            }
                        }
                    }
                }

                // Role 5: APK Update Mirror
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_updates_title),
                    subtitle = stringResource(R.string.pw_role_updates_sub),
                    checked = roles.enableUpdateMirror,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableUpdateMirror = en) } },
                )

                // Role 6: Diag Beacon
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_diag_title),
                    subtitle = stringResource(R.string.pw_role_diag_sub),
                    checked = roles.enableDiagBeacon,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableDiagBeacon = en) } },
                )

                // Role 7: Realtime TURN
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_turn_title),
                    subtitle = stringResource(R.string.pw_role_turn_sub),
                    checked = roles.enableTurn,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableTurn = en) } },
                )
                if (roles.enableTurn) {
                    BootfiTextField(
                        value = turnPeerText,
                        onValueChange = { turnPeerText = it },
                        label = stringResource(R.string.pw_turn_peer_label),
                        placeholder = "peer.example:3478",
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    BootfiTonalButton(
                        text = if (pwState.turnRefreshing) stringResource(R.string.probing) else stringResource(R.string.pw_btn_refresh_turn),
                        icon = Icons.Outlined.Refresh,
                        enabled = cfg.isConfigured() && !pwState.turnRefreshing,
                        onClick = { onRefreshTurn(turnPeerText.trim().ifBlank { null }) },
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                // Role 8: E2EE Profile Sync
                QuietSwitchRow(
                    title = stringResource(R.string.pw_role_sync_title),
                    subtitle = stringResource(R.string.pw_role_sync_sub),
                    checked = roles.enableProfileSync,
                    onCheckedChange = { en -> onUpdateRoles { it.copy(enableProfileSync = en) } },
                    showDivider = roles.enableProfileSync,
                )
                if (roles.enableProfileSync) {
                    BootfiTextField(
                        value = syncPassphrase,
                        onValueChange = { syncPassphrase = it },
                        label = stringResource(R.string.pw_sync_passphrase_label),
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        BootfiTonalButton(
                            text = stringResource(R.string.pw_btn_sync_push),
                            icon = Icons.Outlined.CloudUpload,
                            enabled = cfg.isConfigured() && !pwState.syncBusy && syncPassphrase.length >= 6,
                            onClick = { onPushSync(syncPassphrase) },
                            compact = true,
                            modifier = Modifier.weight(1f),
                        )
                        BootfiTonalButton(
                            text = stringResource(R.string.pw_btn_sync_pull),
                            icon = Icons.Outlined.CloudDownload,
                            enabled = cfg.isConfigured() && !pwState.syncBusy && syncPassphrase.length >= 6,
                            onClick = { onPullSync(syncPassphrase) },
                            compact = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            // 4. Footer: Worker code & delete
            BootfiCard {
                if (cfg.isConfigured()) {
                    BootfiTonalButton(
                        text = stringResource(R.string.cf_auto_footer_update_btn),
                        icon = Icons.Outlined.Refresh,
                        onClick = onOpenAutoUpdateWorker,
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                BootfiGhostButton(
                    text = stringResource(R.string.pw_btn_show_code),
                    icon = Icons.Outlined.Code,
                    onClick = { showCodeBlock = !showCodeBlock },
                    compact = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (showCodeBlock) {
                    val wranglerCmd = "cd workers/personal-gateway\nnpx wrangler secret put RELAY_TOKEN\nnpx wrangler deploy"
                    Text(
                        text = wranglerCmd,
                        style = BootfiMonoStyle,
                        color = colors.fg,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    )
                    BootfiTonalButton(
                        text = "Copy Wrangler CLI",
                        icon = Icons.Outlined.ContentCopy,
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("BootFI Wrangler", wranglerCmd))
                        },
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (cfg.isConfigured()) {
                    BootfiDangerOutlineButton(
                        text = stringResource(R.string.pw_btn_delete),
                        icon = Icons.Outlined.Delete,
                        onClick = { confirmDelete = true },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    )
                }
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}
