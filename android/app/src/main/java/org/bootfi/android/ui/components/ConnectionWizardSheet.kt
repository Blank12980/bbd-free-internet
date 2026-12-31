package org.bootfi.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.RssFeed
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ConnectionWizardSheet(
    state: MainUiState,
    initialView: WizardView = WizardView.HUB,
    initialCfKind: String = "universal",
    onSaveWssRelay: (
        existingId: String?,
        name: String,
        url: String,
        authToken: String?,
        clearToken: Boolean,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        allowIpv6: Boolean,
        backupUrls: List<String>?,
    ) -> Unit,
    onSaveTelegramRelayUrl: (String) -> Unit,
    onSaveTelemetryEndpointUrl: (String) -> Unit,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
    onImportNodeText: (String) -> Boolean,
    onOpenFileImport: () -> Unit,
    onOpenFullEditor: () -> Unit,
    onRegisterWarp: () -> Unit,
    onSavePersonalWorker: (
        baseUrl: String,
        token: String?,
        proxyIpFallback: String?,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        backupBaseUrls: List<String>,
        roles: org.bootfi.android.model.PersonalWorkerRoles,
    ) -> Boolean = { _, _, _, _, _, _, _ -> false },
    onProbePersonalWorker: (baseUrlOverride: String, tokenOverride: String?) -> Unit = { _, _ -> },
    onOpenPersonalWorkerSettings: () -> Unit = {},
    onOpenAutoDeploy: () -> Unit = {},
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    val ws = remember(initialView, initialCfKind) { WizardFormState(initialView, initialCfKind) }
    val warpEndpoints = remember {
        listOf(
            "consumer-masque.cloudflareclient.com:443",
            "engage.cloudflareclient.com:2408",
            "162.159.192.1:2408",
            "162.159.193.5:2408",
        )
    }

    // Subscriptions / ProxyPool state
    val hasClipboardHint = remember(ws.clipboardText) {
        ws.clipboardText.startsWith("vless://", ignoreCase = true) ||
            ws.clipboardText.startsWith("hy2://", ignoreCase = true) ||
            ws.clipboardText.startsWith("wg://", ignoreCase = true) ||
            ws.clipboardText.startsWith("wss://", ignoreCase = true) ||
            ws.clipboardText.contains(".workers.dev", ignoreCase = true) ||
            ws.clipboardText.contains("[Interface]")
    }

    val hubCards = remember(colors.accentFg, colors.cyanFg, colors.okFg, colors.violetFg, colors.warnFg) {
        listOf(
            HubCardSpec(WizardView.CF_WORKER, "Cloudflare Worker", "Cloudflare Worker", "WSS / TG / R2 / XHTTP", "WSS / TG / R2 / XHTTP", Icons.Outlined.Cloud, colors.cyanFg),
            HubCardSpec(WizardView.SMART_IMPORT, "Smart Import / QR", "Smart Import / QR", "URI, .conf, пакет", "URI, .conf, batch", Icons.Outlined.QrCodeScanner, colors.accentFg),
            HubCardSpec(WizardView.PROXY, "Прокси", "Proxy", "SOCKS5 / HTTPS / HTTP", "SOCKS5 / HTTPS / HTTP", Icons.Outlined.Router, colors.okFg),
            HubCardSpec(WizardView.VPN, "VPN (6 протоколов)", "VPN (6 protocols)", "WG, AWG, VLESS, Hy2…", "WG, AWG, VLESS, Hy2…", Icons.Outlined.VpnKey, colors.violetFg),
            HubCardSpec(WizardView.WARP, "WARP 1-tap", "WARP 1-tap", "MASQUE H3 / WG+AWG", "MASQUE H3 / WG+AWG", Icons.Outlined.Hub, colors.warnFg),
            HubCardSpec(WizardView.SUBSCRIPTIONS, "Подписки / Pool", "Subscriptions / Pool", "Автообновление 6–24ч", "Auto-refresh 6–24h", Icons.Outlined.RssFeed, colors.accentFg),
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
            title = when (ws.view) {
                WizardView.HUB -> stringResource(R.string.v2_wiz_hub_title)
                WizardView.CF_WORKER -> stringResource(R.string.v2_wiz_cf_title)
                WizardView.SMART_IMPORT -> stringResource(R.string.v2_wiz_import_title)
                WizardView.PROXY -> stringResource(R.string.v2_wiz_proxy_title)
                WizardView.VPN -> if (isRussian) "VPN (6 протоколов)" else "VPN (6 protocols)"
                WizardView.WARP -> stringResource(R.string.v2_wiz_warp_title)
                WizardView.SUBSCRIPTIONS -> if (isRussian) "Подписки / ProxyPool" else "Subscriptions / ProxyPool"
            },
            onBack = if (ws.view != WizardView.HUB) ({ ws.view = WizardView.HUB }) else null,
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {

            when (ws.view) {
                WizardView.HUB -> {
                    if (!hasClipboardHint && !ws.clipboardDismissed) {
                        BootfiGhostButton(
                            text = if (isRussian) "Вставить из буфера обмена" else "Check clipboard",
                            onClick = {
                                val text = runCatching {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                }.getOrDefault("")
                                ws.clipboardText = text
                            },
                            compact = true,
                        )
                    }
                    if (hasClipboardHint && !ws.clipboardDismissed) {
                        QuietAlertStrip(
                            title = stringResource(R.string.v2_wiz_clipboard_title),
                            body = ws.clipboardText.take(64),
                            tone = SemanticTone.DIRECT,
                            actionLabel = stringResource(R.string.v2_wiz_clipboard_use),
                            onAction = {
                                if (ws.clipboardText.contains(".workers.dev", ignoreCase = true)) {
                                    ws.cfUrl = ws.clipboardText
                                    ws.cfStep = 3
                                    ws.view = WizardView.CF_WORKER
                                } else {
                                    ws.importRaw = ws.clipboardText
                                    ws.view = WizardView.SMART_IMPORT
                                }
                            },
                        )
                        TextButton(
                            onClick = { ws.clipboardDismissed = true },
                            modifier = Modifier.heightIn(min = 36.dp),
                        ) {
                            Text(if (isRussian) "Скрыть подсказку" else "Dismiss hint", color = colors.fgMuted)
                        }
                    }

                    // 2-column 6-card grid
                    hubCards.chunked(2).forEach { pair ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            pair.forEach { card ->
                                BootfiCompactCard(
                                    onClick = { ws.view = card.view },
                                    contentPadding = 12.dp,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(34.dp)
                                            .clip(RoundedCornerShape(10.dp))
                                            .background(card.tint.copy(alpha = 0.18f)),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Icon(card.icon, contentDescription = null, tint = card.tint, modifier = Modifier.size(18.dp))
                                    }
                                    Text(
                                        text = if (isRussian) card.titleRu else card.titleEn,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.fg,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = if (isRussian) card.subRu else card.subEn,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.fgMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }

                    Text(
                        text = if (isRussian) "Секреты шифруются в Android Keystore (AES-GCM). Приватные адреса проверяются на SSRF." else "Secrets encrypted via Android Keystore (AES-GCM). Private endpoints checked for SSRF.",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )

                    OutlinedButton(
                        onClick = {
                            onDismiss()
                            onOpenFullEditor()
                        },
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.v2_wiz_full_editor_btn), color = colors.fg) }
                }

                WizardView.CF_WORKER -> ConnectionWizardCfWorkerView(
                    ws = ws,
                    state = state,
                    isRussian = isRussian,
                    onSaveWssRelay = onSaveWssRelay,
                    onSaveTelegramRelayUrl = onSaveTelegramRelayUrl,
                    onSaveTelemetryEndpointUrl = onSaveTelemetryEndpointUrl,
                    onSaveNode = onSaveNode,
                    onSavePersonalWorker = onSavePersonalWorker,
                    onProbePersonalWorker = onProbePersonalWorker,
                    onOpenPersonalWorkerSettings = onOpenPersonalWorkerSettings,
                    onOpenAutoDeploy = onOpenAutoDeploy,
                    onDismiss = onDismiss,
                )
                else -> ConnectionWizardProtocolViews(
                    ws = ws,
                    state = state,
                    isRussian = isRussian,
                    warpEndpoints = warpEndpoints,
                    onSaveNode = onSaveNode,
                    onImportNodeText = onImportNodeText,
                    onOpenFileImport = onOpenFileImport,
                    onOpenFullEditor = onOpenFullEditor,
                    onRegisterWarp = onRegisterWarp,
                    onDismiss = onDismiss,
                )
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}
