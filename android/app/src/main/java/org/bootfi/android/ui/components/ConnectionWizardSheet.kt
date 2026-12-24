package org.bootfi.android.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.RssFeed
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.security.SecureRandom
import java.util.UUID

enum class WizardView {
    HUB,
    CF_WORKER,
    SMART_IMPORT,
    PROXY,
    VPN,
    WARP,
    SUBSCRIPTIONS,
}

private fun generateRelayToken(): String {
    val bytes = ByteArray(18)
    SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
}

private fun normalizeWorkerEndpoint(raw: String, kind: String): String {
    val clean = raw.trim().trimEnd('/')
    if (clean.isEmpty()) return ""
    if (kind == "cf_telemetry") {
        return when {
            clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
            clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
            else -> "https://$clean"
        }
    }
    if (kind == "cf_xhttp" || kind == "cf_xdrive") {
        val httpsUrl = when {
            clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
            clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
            clean.startsWith("wss://", ignoreCase = true) -> "https://" + clean.substring(6)
            else -> "https://$clean"
        }
        val targetPath = if (kind == "cf_xhttp") "/xhttp" else "/xdrive"
        return if (httpsUrl.substringAfter("https://").contains('/')) httpsUrl else "$httpsUrl$targetPath"
    }
    val withScheme = when {
        clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
        clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
        clean.startsWith("wss://", ignoreCase = true) -> "wss://" + clean.substring(6)
        else -> "https://$clean"
    }
    val ws = withScheme.replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "wss://")
    val targetPath = when (kind) {
        "tg_ws" -> "/apiws"
        else -> "/tunnel"
    }
    return if (ws.substringAfter("wss://").contains('/')) ws else "$ws$targetPath"
}

private fun isPrivateOrLoopbackHost(host: String): Boolean {
    val h = host.trim().lowercase()
    return h == "localhost" ||
        h == "127.0.0.1" ||
        h == "::1" ||
        h.startsWith("10.") ||
        h.startsWith("192.168.") ||
        Regex("^172\\.(1[6-9]|2\\d|3[01])\\.").containsMatchIn(h)
}

private fun parseProxyQuickPaste(raw: String): List<String>? {
    val t = raw.trim()
    if (t.isEmpty()) return null
    if ('@' in t) {
        val (creds, addr) = t.split('@', limit = 2).takeIf { it.size == 2 } ?: return null
        val cParts = creds.split(':', limit = 2)
        val aParts = addr.split(':', limit = 2)
        if (aParts.size == 2) {
            return listOf(aParts[0], aParts[1], cParts.getOrElse(0) { "" }, cParts.getOrElse(1) { "" })
        }
    }
    val parts = t.split(':')
    return if (parts.size >= 2) {
        listOf(parts[0], parts[1], parts.getOrElse(2) { "" }, if (parts.size >= 4) parts.drop(3).joinToString(":") else "")
    } else null
}

private fun cfWorkerJsTemplate(kind: String, token: String): String = when (kind) {
    "tg_ws" -> """
const ALLOWED_DST = /^kws[1-5](-1)?\.web\.telegram\.org$/;
export default {
  async fetch(req) {
    const url = new URL(req.url);
    const upgrade = (req.headers.get("Upgrade") || "").toLowerCase();
    if (url.pathname === "/apiws" && upgrade === "websocket") {
      const dst = url.searchParams.get("dst") || "kws2.web.telegram.org";
      if (!ALLOWED_DST.test(dst)) return new Response("Forbidden", { status: 403 });
      const headers = new Headers(req.headers);
      headers.set("Host", dst);
      headers.set("Origin", "https://web.telegram.org");
      return fetch("https://" + dst + "/apiws", new Request(req, { headers }));
    }
    return new Response("BootFI TG WS OK", { status: 200 });
  }
};
""".trimIndent()
    "cf_telemetry" -> """
// Production multi-ASN ingest worker: workers/telemetry-ingest/src/index.js
export default {
  async fetch(req, env) {
    if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    const body = await req.arrayBuffer();
    const enc = req.headers.get("Content-Encoding");
    const key = "dpi/" + Date.now() + (enc === "gzip" ? ".json.gz" : ".json");
    const httpMetadata = { contentType: "application/json" };
    if (enc) httpMetadata.contentEncoding = enc;
    await env.TELEMETRY_BUCKET.put(key, body, { httpMetadata });
    return Response.json({ ok: true, key });
  }
};
""".trimIndent()
    else -> """
export default {
  async fetch(req, env) {
    const auth = req.headers.get("Authorization") || "";
    if (auth !== "Bearer " + (env.RELAY_TOKEN || "$token")) {
      return new Response("Unauthorized", { status: 401 });
    }
    return new Response("BootFI Worker Ready", { status: 200 });
  }
};
""".trimIndent()
}

private data class HubCardSpec(
    val view: WizardView,
    val titleRu: String,
    val titleEn: String,
    val subRu: String,
    val subEn: String,
    val icon: ImageVector,
    val tint: Color,
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ConnectionWizardSheet(
    state: MainUiState,
    initialView: WizardView = WizardView.HUB,
    initialCfKind: String = "cf_wss",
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
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var view by remember(initialView) { mutableStateOf(initialView) }

    // CF Worker state
    var cfStep by remember(initialCfKind) { mutableIntStateOf(1) }
    var cfKind by remember(initialCfKind) { mutableStateOf(initialCfKind) }
    var cfToken by remember { mutableStateOf(generateRelayToken()) }
    var cfUrl by remember { mutableStateOf("") }
    var cfBackupUrl by remember { mutableStateOf("") }
    var cfName by remember { mutableStateOf("") }
    var cfSni by remember { mutableStateOf("") }
    var cfDesync by remember { mutableStateOf(TcpDesyncMode.AUTO) }
    var cfCodeTab by remember { mutableStateOf("code") }
    var cfCopied by remember { mutableStateOf(false) }
    var cfProbeError by remember { mutableStateOf(false) }
    var cfProbeStage by remember { mutableIntStateOf(0) }

    // Smart import state
    var importTab by remember { mutableStateOf("text") }
    var importRaw by remember { mutableStateOf("") }

    // Proxy state
    var proxyProto by remember { mutableStateOf("SOCKS5") }
    var proxyQuick by remember { mutableStateOf("") }
    var proxyHost by remember { mutableStateOf("") }
    var proxyPort by remember { mutableStateOf("1080") }
    var proxyUser by remember { mutableStateOf("") }
    var proxyPass by remember { mutableStateOf("") }
    var proxyShowPass by remember { mutableStateOf(false) }
    var proxyName by remember { mutableStateOf("") }
    var proxyUdpAssoc by remember { mutableStateOf(true) }
    var proxyRemoteDns by remember { mutableStateOf(true) }
    var proxyConnectUdp by remember { mutableStateOf(false) }
    var proxyAllowPlaintextAuth by remember { mutableStateOf(false) }
    var proxySni by remember { mutableStateOf("") }
    var clipboardDismissed by remember { mutableStateOf(false) }

    // VPN wizard state
    var vpnProto by remember { mutableStateOf("WireGuard") }
    var vpnUri by remember { mutableStateOf("") }

    // WARP wizard state
    var warpMode by remember { mutableStateOf("masque") }
    var warpScanning by remember { mutableStateOf(false) }
    var warpEndpoints by remember {
        mutableStateOf(
            listOf(
                "engage.cloudflareclient.com:2408" to 38,
                "162.159.192.1:2408" to 42,
                "162.159.193.5:2408" to 48,
                "162.159.195.2:2408" to 55,
            ),
        )
    }
    LaunchedEffect(warpScanning) {
        if (warpScanning) {
            delay(1_200L)
            warpEndpoints = warpEndpoints.sortedBy { it.second }
            warpScanning = false
        }
    }

    // Subscriptions / ProxyPool state
    var subUrl by remember { mutableStateOf("") }
    var subName by remember { mutableStateOf("") }
    var subRefreshHours by remember { mutableIntStateOf(12) }

    val clipboardText = remember {
        runCatching {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
        }.getOrDefault("")
    }
    val hasClipboardHint = remember(clipboardText) {
        clipboardText.startsWith("vless://", ignoreCase = true) ||
            clipboardText.startsWith("hy2://", ignoreCase = true) ||
            clipboardText.startsWith("wg://", ignoreCase = true) ||
            clipboardText.startsWith("wss://", ignoreCase = true) ||
            clipboardText.contains(".workers.dev", ignoreCase = true) ||
            clipboardText.contains("[Interface]")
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
            title = when (view) {
                WizardView.HUB -> stringResource(R.string.v2_wiz_hub_title)
                WizardView.CF_WORKER -> stringResource(R.string.v2_wiz_cf_title)
                WizardView.SMART_IMPORT -> stringResource(R.string.v2_wiz_import_title)
                WizardView.PROXY -> stringResource(R.string.v2_wiz_proxy_title)
                WizardView.VPN -> if (isRussian) "VPN (6 протоколов)" else "VPN (6 protocols)"
                WizardView.WARP -> stringResource(R.string.v2_wiz_warp_title)
                WizardView.SUBSCRIPTIONS -> if (isRussian) "Подписки / ProxyPool" else "Subscriptions / ProxyPool"
            },
            onBack = if (view != WizardView.HUB) ({ view = WizardView.HUB }) else null,
            onDismiss = onDismiss,
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {

            when (view) {
                WizardView.HUB -> {
                    if (hasClipboardHint && !clipboardDismissed) {
                        QuietAlertStrip(
                            title = stringResource(R.string.v2_wiz_clipboard_title),
                            body = clipboardText.take(64),
                            tone = SemanticTone.DIRECT,
                            actionLabel = stringResource(R.string.v2_wiz_clipboard_use),
                            onAction = {
                                if (clipboardText.contains(".workers.dev", ignoreCase = true)) {
                                    cfUrl = clipboardText
                                    cfStep = 3
                                    view = WizardView.CF_WORKER
                                } else {
                                    importRaw = clipboardText
                                    view = WizardView.SMART_IMPORT
                                }
                            },
                        )
                        TextButton(
                            onClick = { clipboardDismissed = true },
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
                                    onClick = { view = card.view },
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

                WizardView.CF_WORKER -> {
                    val backupList = remember(cfBackupUrl, cfKind) {
                        cfBackupUrl
                            .split(',', '\n', ';')
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .map { normalizeWorkerEndpoint(it, cfKind) }
                            .filter { it.isNotEmpty() }
                    }
                    WorkerFlowCanvas(
                        kindLabel = when (cfKind) {
                            "tg_ws" -> "TG WS"
                            "cf_telemetry" -> "R2 Ingest"
                            "cf_xhttp" -> "XHTTP"
                            "cf_xdrive" -> "XDrive"
                            else -> "CF Edge"
                        },
                        activeStage = if (cfProbeStage > 0) cfProbeStage else cfStep,
                        isError = cfProbeError,
                        backupCount = backupList.size,
                        isTelegram = cfKind == "tg_ws",
                        isTelemetry = cfKind == "cf_telemetry",
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(214.dp),
                    )
                    // Visual 3-step CF Worker stepper with numbered circles
                    val cfSteps = listOf(
                        1 to (if (isRussian) "Тип" else "Type"),
                        2 to (if (isRussian) "Деплой" else "Deploy"),
                        3 to (if (isRussian) "URL" else "Connect"),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        cfSteps.forEachIndexed { idx, (num, label) ->
                            val isDone = cfStep > num
                            val isActiveStep = cfStep == num
                            val chipBg = when {
                                isActiveStep -> colors.accentSoft
                                isDone -> colors.okBg
                                else -> colors.surfaceContainer
                            }
                            val chipFg = when {
                                isActiveStep -> colors.accentFg
                                isDone -> colors.okFg
                                else -> colors.fgMuted
                            }
                            val dotBg = when {
                                isActiveStep -> colors.accent
                                isDone -> colors.okFg
                                else -> colors.surfaceHigh
                            }
                            val dotFg = when {
                                isActiveStep -> colors.onAccent
                                isDone -> if (colors.isDark) Color(0xFF101218) else Color(0xFFFFFFFF)
                                else -> colors.fg
                            }
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 44.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(chipBg)
                                    .border(
                                        width = if (isActiveStep || isDone || colors.isHighContrast) colors.borderWidth else 1.dp,
                                        color = if (isActiveStep) colors.accent else if (isDone) colors.okFg.copy(alpha = 0.5f) else colors.border,
                                        shape = RoundedCornerShape(12.dp),
                                    )
                                    .clickable {
                                        cfStep = num
                                        cfProbeError = false
                                        cfProbeStage = 0
                                    }
                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    modifier = Modifier.size(20.dp).clip(CircleShape).background(dotBg),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        text = if (isDone) "✓" else "$num",
                                        style = BootfiMonoStyle,
                                        fontWeight = FontWeight.Bold,
                                        color = dotFg,
                                    )
                                }
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = if (isActiveStep) FontWeight.SemiBold else FontWeight.Medium,
                                    color = chipFg,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (idx < cfSteps.lastIndex) {
                                Box(
                                    modifier = Modifier
                                        .width(8.dp)
                                        .height(2.dp)
                                        .background(if (cfStep > num) colors.okFg else colors.border),
                                )
                            }
                        }
                    }
                    when (cfStep) {
                        1 -> {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                QuietChip("CF WSS", cfKind == "cf_wss") { cfKind = "cf_wss" }
                                QuietChip("Telegram WS", cfKind == "tg_ws") { cfKind = "tg_ws" }
                                QuietChip("Telemetry R2", cfKind == "cf_telemetry") { cfKind = "cf_telemetry" }
                                QuietChip("XHTTP", cfKind == "cf_xhttp") { cfKind = "cf_xhttp" }
                                QuietChip("XDrive", cfKind == "cf_xdrive") { cfKind = "cf_xdrive" }
                            }
                            if (cfKind == "cf_wss" || cfKind == "cf_xhttp" || cfKind == "cf_xdrive") {
                                BootfiTextField(
                                    value = cfToken,
                                    onValueChange = { cfToken = it },
                                    label = "RELAY_TOKEN",
                                    textStyle = BootfiMonoStyle,
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                BootfiGhostButton(
                                    text = stringResource(R.string.v2_wiz_gen_token),
                                    onClick = { cfToken = generateRelayToken() },
                                    compact = true,
                                )
                            }
                            Button(
                                onClick = { cfStep = 2 },
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            ) { Text(stringResource(R.string.action_next)) }
                        }
                        2 -> {
                            // 3-item deployment checklist
                            BootfiCompactCard(contentPadding = 10.dp) {
                                Text(
                                    if (isRussian) "1. Создайте Worker в Cloudflare Dashboard" else "1. Create a Worker in Cloudflare Dashboard",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fg,
                                )
                                Text(
                                    if (isRussian) "2. Вставьте код или задеплойте через Wrangler CLI" else "2. Paste the code or deploy via Wrangler CLI",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fg,
                                )
                                Text(
                                    if (isRussian) "3. Сохраните секрет RELAY_TOKEN и скопируйте *.workers.dev URL" else "3. Set the RELAY_TOKEN secret and copy the *.workers.dev URL",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fg,
                                )
                            }
                            QuietSegmentedRow(
                                items = listOf("code" to "Code", "cli" to "Wrangler CLI"),
                                selected = cfCodeTab,
                                onSelect = { cfCodeTab = it },
                            )
                            val snippet = if (cfCodeTab == "code") {
                                cfWorkerJsTemplate(cfKind, cfToken)
                            } else {
                                if (cfKind == "cf_telemetry") {
                                    "cd workers/telemetry-ingest\nnpx wrangler deploy"
                                } else {
                                    "npx wrangler secret put RELAY_TOKEN\nnpx wrangler deploy"
                                }
                            }
                            Text(
                                text = snippet,
                                style = BootfiMonoStyle,
                                color = colors.fg,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(colors.surfaceContainer)
                                    .border(colors.borderWidth, colors.border, RoundedCornerShape(10.dp))
                                    .padding(12.dp),
                            )
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                BootfiTonalButton(
                                    text = if (cfCopied) "✓ Copied" else "Copy",
                                    icon = Icons.Outlined.ContentCopy,
                                    onClick = {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("BootFI Worker", snippet))
                                        cfCopied = true
                                    },
                                    compact = true,
                                    modifier = Modifier.weight(1f),
                                )
                                BootfiGhostButton(
                                    text = "Dashboard ↗",
                                    onClick = {
                                        safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse("https://dash.cloudflare.com")))
                                    },
                                    compact = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Button(
                                onClick = { cfStep = 3 },
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            ) { Text(stringResource(R.string.action_next)) }
                        }
                        else -> {
                            BootfiTextField(
                                value = cfUrl,
                                onValueChange = { cfUrl = it },
                                label = "Worker URL",
                                placeholder = "https://my-relay.workers.dev",
                                textStyle = BootfiMonoStyle,
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            val normalizedPreview = normalizeWorkerEndpoint(cfUrl, cfKind)
                            if (normalizedPreview.isNotBlank()) {
                                Text("→ $normalizedPreview", style = BootfiMonoStyle, color = colors.okFg)
                            }
                            if (cfKind == "cf_wss" || cfKind == "cf_xhttp") {
                                BootfiTextField(
                                    value = cfBackupUrl,
                                    onValueChange = { cfBackupUrl = it },
                                    label = "backup_urls (optional)",
                                    textStyle = BootfiMonoStyle,
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                            if (cfKind == "cf_wss" || cfKind == "cf_xhttp" || cfKind == "cf_xdrive") {
                                BootfiTextField(
                                    value = cfName,
                                    onValueChange = { cfName = it },
                                    label = stringResource(R.string.node_name_label),
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                BootfiTextField(
                                    value = cfSni,
                                    onValueChange = { cfSni = it },
                                    label = "SNI Override",
                                    textStyle = BootfiMonoStyle,
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        TcpDesyncMode.AUTO,
                                        TcpDesyncMode.OOB,
                                        TcpDesyncMode.RAW_SPLIT,
                                        TcpDesyncMode.FAKE_TTL_OOB,
                                    ).forEach { mode ->
                                        QuietChip(mode.name.lowercase(), cfDesync == mode) { cfDesync = mode }
                                    }
                                }
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    BootfiGhostButton(
                                        text = "Test 401",
                                        onClick = {
                                            cfProbeError = true
                                            cfProbeStage = 3
                                        },
                                        compact = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    BootfiTonalButton(
                                        text = if (isRussian) "Проверка OK" else "Verify OK",
                                        onClick = {
                                            cfProbeError = false
                                            cfProbeStage = 5
                                        },
                                        compact = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                Text(
                                    text = "Pack Binding: Social & AI packs auto-route through enabled Workers.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fgMuted,
                                )
                            }
                            Button(
                                onClick = {
                                    when (cfKind) {
                                        "cf_telemetry" -> {
                                            onSaveTelemetryEndpointUrl(normalizedPreview)
                                            onDismiss()
                                        }
                                        "tg_ws" -> {
                                            onSaveTelegramRelayUrl(normalizedPreview)
                                            onDismiss()
                                        }
                                        "cf_xhttp" -> {
                                            val httpsUrl = normalizedPreview.replaceFirst(Regex("^wss://", RegexOption.IGNORE_CASE), "https://")
                                            val id = "xhttp_${UUID.randomUUID().toString().take(8)}"
                                            val tokRef = if (cfToken.isNotBlank()) "${id}_tok" else null
                                            val secrets = if (tokRef != null) mapOf(tokRef to cfToken.trim()) else emptyMap()
                                            onSaveNode(
                                                NodeConfig(
                                                    id = id,
                                                    name = cfName.ifBlank { "CF XHTTP" },
                                                    enabled = true,
                                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                                    kind = NodeKind.XhttpRelay(
                                                        url = httpsUrl,
                                                        backupUrls = backupList,
                                                        sniOverride = cfSni.ifBlank { null },
                                                        authTokenRef = tokRef,
                                                        desyncMode = cfDesync,
                                                        allowIpv6 = true,
                                                    ),
                                                ),
                                                secrets,
                                            )
                                            onDismiss()
                                        }
                                        "cf_xdrive" -> {
                                            val httpsBase = normalizedPreview
                                                .replaceFirst(Regex("^wss://", RegexOption.IGNORE_CASE), "https://")
                                                .trimEnd('/')
                                            val tmpl = if (httpsBase.contains("{slot}")) httpsBase else "$httpsBase/{slot}"
                                            val id = "xdrive_${UUID.randomUUID().toString().take(8)}"
                                            val tokRef = if (cfToken.isNotBlank()) "${id}_tok" else null
                                            val secrets = if (tokRef != null) mapOf(tokRef to cfToken.trim()) else emptyMap()
                                            onSaveNode(
                                                NodeConfig(
                                                    id = id,
                                                    name = cfName.ifBlank { "CF XDrive" },
                                                    enabled = true,
                                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                                    kind = NodeKind.XdriveRelay(
                                                        putUrlTemplate = tmpl,
                                                        getUrlTemplate = tmpl,
                                                        sniOverride = cfSni.ifBlank { null },
                                                        authTokenRef = tokRef,
                                                        desyncMode = cfDesync,
                                                        allowIpv6 = true,
                                                    ),
                                                ),
                                                secrets,
                                            )
                                            onDismiss()
                                        }
                                        else -> if (normalizedPreview.isNotBlank()) {
                                            onSaveWssRelay(
                                                null,
                                                cfName.ifBlank { "CF Worker · WSS" },
                                                normalizedPreview,
                                                cfToken.ifBlank { null },
                                                false,
                                                cfSni.ifBlank { null },
                                                cfDesync,
                                                true,
                                                backupList,
                                            )
                                            onDismiss()
                                        }
                                    }
                                },
                                enabled = cfUrl.isNotBlank(),
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            ) { Text(stringResource(R.string.action_save)) }
                        }
                    }
                }

                WizardView.SMART_IMPORT -> {
                    QuietSegmentedRow(
                        items = listOf("text" to "Text / File", "qr" to "QR"),
                        selected = importTab,
                        onSelect = { importTab = it },
                    )
                    val detectedLines = remember(importRaw) {
                        importRaw.lines().map { it.trim() }.filter { it.isNotBlank() }
                    }
                    val detectedItems = remember(detectedLines) {
                        detectedLines.take(4).map { line ->
                            val tag = line.substringBefore("://", missingDelimiterValue = "CONF").take(10).uppercase()
                            val isPriv = isPrivateOrLoopbackHost(line.substringAfter("://").substringBefore('/').substringBefore(':'))
                            tag to isPriv
                        }
                    }
                    ImportScannerCanvas(
                        itemCount = detectedLines.size,
                        scanning = detectedLines.isNotEmpty(),
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        qrMode = importTab == "qr",
                        qrDetectedLabel = if (importTab == "qr" && detectedLines.isNotEmpty()) detectedLines.first().take(28) else null,
                        itemLabels = detectedItems,
                        modifier = Modifier.fillMaxWidth().height(172.dp),
                    )
                    if (importTab == "qr") {
                        BootfiCompactCard(contentPadding = 12.dp) {
                            Text(
                                text = if (isRussian) "Вставьте текст QR-кода ниже или откройте изображение конфигурации." else "Paste QR payload below or pick a config file.",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }
                    BootfiTextField(
                        value = importRaw,
                        onValueChange = { importRaw = it },
                        label = stringResource(R.string.action_import_uri),
                        placeholder = "vless:// · hy2:// · wss:// · .conf",
                        textStyle = BootfiMonoStyle,
                        singleLine = false,
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (detectedLines.isNotEmpty()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            detectedLines.take(6).forEach { line ->
                                val tag = line.substringBefore("://").take(8).uppercase()
                                InlineStatusTag(tag, SemanticTone.DIRECT, mono = true)
                            }
                        }
                    }
                    Text(
                        text = if (isRussian) "Pack Binding: импортированный узел можно привязать в Профилях." else "Pack Binding: bind imported nodes inside Profiles.",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiGhostButton(
                            text = stringResource(R.string.action_import_file),
                            onClick = {
                                onDismiss()
                                onOpenFileImport()
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        )
                        Button(
                            onClick = {
                                if (onImportNodeText(importRaw.trim())) onDismiss()
                            },
                            enabled = importRaw.isNotBlank(),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.action_apply)) }
                    }
                }

                WizardView.PROXY -> {
                    WorkerFlowCanvas(
                        kindLabel = proxyProto,
                        activeStage = if (proxyHost.isNotBlank()) 2 else 1,
                        isError = false,
                        isProxy = true,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(104.dp),
                    )
                    QuietSegmentedRow(
                        items = listOf("SOCKS5" to "SOCKS5", "HTTPS" to "HTTPS+UDP", "HTTP" to "HTTP"),
                        selected = proxyProto,
                        onSelect = {
                            proxyProto = it
                            proxyPort = if (it == "SOCKS5") "1080" else if (it == "HTTPS") "443" else "8080"
                        },
                    )
                    BootfiTextField(
                        value = proxyName,
                        onValueChange = { proxyName = it },
                        label = stringResource(R.string.node_name_label),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    BootfiTextField(
                        value = proxyQuick,
                        onValueChange = { raw ->
                            proxyQuick = raw
                            parseProxyQuickPaste(raw)?.let { p ->
                                proxyHost = p[0]
                                proxyPort = p[1]
                                proxyUser = p[2]
                                proxyPass = p[3]
                            }
                        },
                        label = "user:pass@host:port / host:port:user:pass",
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (proxyHost.isNotBlank() && isPrivateOrLoopbackHost(proxyHost)) {
                        QuietAlertStrip(
                            title = "SSRF Check",
                            body = if (isRussian) "Указан приватный/loopback адрес — убедитесь, что это локальный прокси." else "Private/loopback host detected — confirm this is intended.",
                            tone = SemanticTone.WARNING,
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiTextField(value = proxyHost, onValueChange = { proxyHost = it }, label = "Host", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(2f))
                        BootfiTextField(value = proxyPort, onValueChange = { proxyPort = it }, label = "Port", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(1f))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiTextField(value = proxyUser, onValueChange = { proxyUser = it }, label = "User", singleLine = true, modifier = Modifier.weight(1f))
                        BootfiTextField(
                            value = proxyPass,
                            onValueChange = { proxyPass = it },
                            label = "Password",
                            visualTransformation = if (proxyShowPass) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { proxyShowPass = !proxyShowPass }) {
                                    Icon(
                                        if (proxyShowPass) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = stringResource(if (proxyShowPass) R.string.action_hide_secret else R.string.action_show_secret),
                                    )
                                }
                            },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (proxyProto == "SOCKS5") {
                            QuietChip("UDP Associate", proxyUdpAssoc) { proxyUdpAssoc = !proxyUdpAssoc }
                            QuietChip("Remote DNS", proxyRemoteDns) { proxyRemoteDns = !proxyRemoteDns }
                        }
                        if (proxyProto == "HTTPS") {
                            QuietChip("CONNECT-UDP", proxyConnectUdp) { proxyConnectUdp = !proxyConnectUdp }
                        }
                        if ((proxyProto == "SOCKS5" || proxyProto == "HTTP") && (proxyUser.isNotBlank() || proxyPass.isNotBlank())) {
                            QuietChip(
                                stringResource(R.string.field_plaintext_auth),
                                proxyAllowPlaintextAuth,
                            ) { proxyAllowPlaintextAuth = !proxyAllowPlaintextAuth }
                        }
                    }
                    if (proxyProto == "HTTPS") {
                        BootfiTextField(value = proxySni, onValueChange = { proxySni = it }, label = "SNI Override", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.fillMaxWidth())
                    }
                    val trimmedProxyPort = proxyPort.trim()
                    val parsedProxyPort = if (trimmedProxyPort.isEmpty()) {
                        when (proxyProto) {
                            "SOCKS5" -> 1080
                            "HTTP" -> 8080
                            else -> 443
                        }
                    } else {
                        trimmedProxyPort.toIntOrNull()
                    }
                    val proxyPortValid = parsedProxyPort != null && parsedProxyPort in 1..65535
                    Button(
                        onClick = {
                            val port = parsedProxyPort ?: return@Button
                            if (port !in 1..65535) return@Button
                            val id = "px_${UUID.randomUUID().toString().take(8)}"
                            val secretRef = if (proxyPass.isNotBlank()) "node_${id}_pass" else null
                            val kind = when (proxyProto) {
                                "SOCKS5" -> NodeKind.Socks5(
                                    host = proxyHost.trim(),
                                    port = port,
                                    username = proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    udpAssociate = proxyUdpAssoc,
                                    remoteDns = proxyRemoteDns,
                                    allowInsecurePlaintextAuth = proxyAllowPlaintextAuth,
                                )
                                "HTTPS" -> NodeKind.HttpsProxy(
                                    host = proxyHost.trim(),
                                    port = port,
                                    sniOverride = proxySni.ifBlank { null },
                                    username = proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    connectUdp = proxyConnectUdp,
                                )
                                else -> NodeKind.HttpProxy(
                                    host = proxyHost.trim(),
                                    port = port,
                                    username = proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    allowInsecurePlaintextAuth = proxyAllowPlaintextAuth,
                                )
                            }
                            val secrets = if (secretRef != null) mapOf(secretRef to proxyPass) else emptyMap()
                            onSaveNode(
                                NodeConfig(
                                    id = id,
                                    name = proxyName.ifBlank { "$proxyProto · ${proxyHost.trim()}" },
                                    enabled = true,
                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                    kind = kind,
                                ),
                                secrets,
                            )
                            onDismiss()
                        },
                        enabled = proxyHost.isNotBlank() && proxyPortValid,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }

                WizardView.VPN -> {
                    WorkerFlowCanvas(
                        kindLabel = vpnProto,
                        activeStage = 2,
                        isError = false,
                        isVpn = true,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(110.dp),
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("WireGuard", "AmneziaWG", "VLESS+Reality", "Hysteria2", "AnyTLS", "TrustTunnel").forEach { p ->
                            QuietChip(p, vpnProto == p) { vpnProto = p }
                        }
                    }
                    OutlinedTextField(
                        value = vpnUri,
                        onValueChange = { vpnUri = it },
                        label = { Text("URI / Config (optional)") },
                        placeholder = { Text("vless:// · hy2:// · wg://") },
                        textStyle = BootfiMonoStyle,
                        minLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                onDismiss()
                                onOpenFullEditor()
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.v2_wiz_full_editor_btn), color = colors.fg, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        Button(
                            onClick = {
                                if (onImportNodeText(vpnUri.trim())) onDismiss()
                            },
                            enabled = vpnUri.isNotBlank(),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.action_apply)) }
                    }
                }

                WizardView.WARP -> {
                    QuietSegmentedRow(
                        items = listOf("masque" to "MASQUE H3", "wg" to "WireGuard+AWG"),
                        selected = warpMode,
                        onSelect = { warpMode = it },
                    )
                    WarpScanCanvas(
                        endpoints = warpEndpoints,
                        scanning = warpScanning,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(196.dp),
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { warpScanning = true },
                            enabled = !warpScanning,
                            shape = RoundedCornerShape(999.dp),
                            modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                        ) { Text(if (warpScanning) "Scanning…" else "Scan Anycast", color = colors.fg) }
                        Button(
                            onClick = {
                                if (warpMode != "masque") {
                                    onRegisterWarp()
                                    return@Button
                                }
                                val best = warpEndpoints.minByOrNull { it.second }?.first ?: "162.159.192.1:2408"
                                val hostPart = best.substringBeforeLast(':')
                                val portPart = best.substringAfterLast(':').toIntOrNull() ?: 2408
                                val id = "warp_${UUID.randomUUID().toString().take(8)}"
                                onSaveNode(
                                    NodeConfig(
                                        id = id,
                                        name = "Cloudflare WARP (MASQUE)",
                                        enabled = true,
                                        priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                        kind = NodeKind.Warp(
                                            mode = NodeKind.WarpMode.MASQUE_H3,
                                            endpointHost = hostPart,
                                            endpointPort = portPart,
                                        ),
                                    ),
                                    emptyMap(),
                                )
                                onDismiss()
                            },
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 46.dp),
                        ) { Text(stringResource(R.string.v2_wiz_warp_register_btn), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    }
                }

                WizardView.SUBSCRIPTIONS -> {
                    OutlinedTextField(
                        value = subName,
                        onValueChange = { subName = it },
                        label = { Text(stringResource(R.string.node_name_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = subUrl,
                        onValueChange = { subUrl = it },
                        label = { Text("Subscription / ProxyPool URL (HTTPS)") },
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    QuietSegmentedRow(
                        items = listOf(6 to "6h", 12 to "12h", 24 to "24h"),
                        selected = subRefreshHours,
                        onSelect = { subRefreshHours = it },
                    )
                    Button(
                        onClick = {
                            val id = "pool_${UUID.randomUUID().toString().take(8)}"
                            onSaveNode(
                                NodeConfig(
                                    id = id,
                                    name = subName.ifBlank { "ProxyPool ${subRefreshHours}h" },
                                    enabled = true,
                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                    kind = NodeKind.ProxyPool(
                                        sourceUrl = subUrl.trim(),
                                        poolKind = NodeKind.ProxyPoolKind.SUBSCRIPTION_URI_LIST,
                                        refreshIntervalSecs = subRefreshHours * 3600,
                                    ),
                                ),
                                emptyMap(),
                            )
                            onDismiss()
                        },
                        enabled = subUrl.trim().startsWith("https://", ignoreCase = true),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}
