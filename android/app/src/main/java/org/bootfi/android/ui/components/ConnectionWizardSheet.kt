package org.bootfi.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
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
    WARP,
}

private fun generateRelayToken(): String {
    val bytes = ByteArray(18)
    SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
}

private fun normalizeWorkerEndpoint(raw: String, isTelegram: Boolean): String {
    val clean = raw.trim().trimEnd('/')
    if (clean.isEmpty()) return ""
    val withScheme = if (clean.startsWith("http://") || clean.startsWith("https://") || clean.startsWith("wss://")) {
        clean
    } else {
        "https://$clean"
    }
    val ws = withScheme.replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "wss://")
    val targetPath = if (isTelegram) "/apiws" else "/tunnel"
    return if (ws.substringAfter("wss://").contains('/')) ws else "$ws$targetPath"
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ConnectionWizardSheet(
    state: MainUiState,
    initialView: WizardView = WizardView.HUB,
    onSaveWssRelay: (
        existingId: String?,
        name: String,
        url: String,
        authToken: String?,
        clearToken: Boolean,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        allowIpv6: Boolean,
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
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var view by remember(initialView) { mutableStateOf(initialView) }
    var cfStep by remember { mutableIntStateOf(1) }
    var cfKind by remember { mutableStateOf("cf_wss") } // cf_wss | tg_ws | cf_telemetry
    var cfToken by remember { mutableStateOf(generateRelayToken()) }
    var cfUrl by remember { mutableStateOf("") }
    var cfName by remember { mutableStateOf("") }
    var cfSni by remember { mutableStateOf("") }
    var cfDesync by remember { mutableStateOf(TcpDesyncMode.AUTO) }

    var importRaw by remember { mutableStateOf("") }

    var proxyProto by remember { mutableStateOf("SOCKS5") }
    var proxyQuick by remember { mutableStateOf("") }
    var proxyHost by remember { mutableStateOf("") }
    var proxyPort by remember { mutableStateOf("1080") }
    var proxyUser by remember { mutableStateOf("") }
    var proxyPass by remember { mutableStateOf("") }
    var proxyName by remember { mutableStateOf("") }

    val clipboardText = remember {
        runCatching {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
        }.getOrDefault("")
    }
    val hasClipboardHint = remember(clipboardText) {
        clipboardText.startsWith("vless://") ||
            clipboardText.startsWith("hy2://") ||
            clipboardText.startsWith("wg://") ||
            clipboardText.startsWith("wss://") ||
            clipboardText.contains(".workers.dev") ||
            clipboardText.contains("[Interface]")
    }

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
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (view != WizardView.HUB) {
                    TextButton(onClick = { view = WizardView.HUB }, modifier = Modifier.heightIn(min = 44.dp)) {
                        Text("← " + stringResource(R.string.action_back), color = colors.accentFg)
                    }
                }
                Text(
                    text = when (view) {
                        WizardView.HUB -> stringResource(R.string.v2_wiz_hub_title)
                        WizardView.CF_WORKER -> stringResource(R.string.v2_wiz_cf_title)
                        WizardView.SMART_IMPORT -> stringResource(R.string.v2_wiz_import_title)
                        WizardView.PROXY -> stringResource(R.string.v2_wiz_proxy_title)
                        WizardView.WARP -> stringResource(R.string.v2_wiz_warp_title)
                    },
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.fg,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
            }

            when (view) {
                WizardView.HUB -> {
                    if (hasClipboardHint) {
                        QuietAlertStrip(
                            title = stringResource(R.string.v2_wiz_clipboard_title),
                            body = clipboardText.take(64),
                            tone = SemanticTone.DIRECT,
                            actionLabel = stringResource(R.string.v2_wiz_clipboard_use),
                            onAction = {
                                if (clipboardText.contains(".workers.dev")) {
                                    cfUrl = clipboardText
                                    cfStep = 3
                                    view = WizardView.CF_WORKER
                                } else {
                                    importRaw = clipboardText
                                    view = WizardView.SMART_IMPORT
                                }
                            },
                        )
                    }

                    val goals = listOf(
                        Triple(WizardView.CF_WORKER, "Cloudflare Worker", stringResource(R.string.v2_wiz_cf_desc)),
                        Triple(WizardView.SMART_IMPORT, stringResource(R.string.v2_wiz_import_card), stringResource(R.string.v2_wiz_import_desc)),
                        Triple(WizardView.PROXY, stringResource(R.string.v2_wiz_proxy_card), stringResource(R.string.v2_wiz_proxy_desc)),
                        Triple(WizardView.WARP, "Cloudflare WARP", stringResource(R.string.v2_wiz_warp_desc)),
                    )
                    goals.forEach { (dest, title, desc) ->
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.surfaceContainer,
                            border = BorderStroke(colors.borderWidth, colors.border),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable { view = dest },
                        ) {
                            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = colors.fg)
                                Text(desc, style = MaterialTheme.typography.bodySmall, color = colors.fgMuted)
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            onDismiss()
                            onOpenFullEditor()
                        },
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.v2_wiz_full_editor_btn), color = colors.fg)
                    }
                }

                WizardView.CF_WORKER -> {
                    WorkerFlowCanvas(
                        kindLabel = if (cfKind == "tg_ws") "TG WS" else if (cfKind == "cf_telemetry") "R2 Ingest" else "CF Edge",
                        activeStage = cfStep,
                        isError = false,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(112.dp),
                    )
                    QuietSegmentedRow(
                        items = listOf(1 to "1. Type", 2 to "2. Deploy", 3 to "3. Connect"),
                        selected = cfStep,
                        onSelect = { cfStep = it },
                    )
                    when (cfStep) {
                        1 -> {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                QuietChip("CF WSS Relay", cfKind == "cf_wss") { cfKind = "cf_wss" }
                                QuietChip("Telegram WS", cfKind == "tg_ws") { cfKind = "tg_ws" }
                                QuietChip("Telemetry R2", cfKind == "cf_telemetry") { cfKind = "cf_telemetry" }
                            }
                            if (cfKind == "cf_wss") {
                                OutlinedTextField(
                                    value = cfToken,
                                    onValueChange = { cfToken = it },
                                    label = { Text("RELAY_TOKEN") },
                                    textStyle = BootfiMonoStyle,
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedButton(
                                    onClick = { cfToken = generateRelayToken() },
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.heightIn(min = 44.dp),
                                ) { Text(stringResource(R.string.v2_wiz_gen_token), color = colors.fg) }
                            }
                            Button(
                                onClick = { cfStep = 2 },
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            ) { Text(stringResource(R.string.action_next)) }
                        }
                        2 -> {
                            val snippet = if (cfKind == "tg_ws") {
                                "npx wrangler deploy // /apiws Telegram whitelist"
                            } else if (cfKind == "cf_telemetry") {
                                "cd workers/telemetry-ingest && npx wrangler deploy"
                            } else {
                                "export RELAY_TOKEN=\"$cfToken\"\nnpx wrangler secret put RELAY_TOKEN\nnpx wrangler deploy"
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
                                OutlinedButton(
                                    onClick = {
                                        runCatching {
                                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://dash.cloudflare.com")))
                                        }
                                    },
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                                ) { Text("Cloudflare ↗", color = colors.fg) }
                                Button(
                                    onClick = { cfStep = 3 },
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                                ) { Text(stringResource(R.string.action_next)) }
                            }
                        }
                        else -> {
                            OutlinedTextField(
                                value = cfUrl,
                                onValueChange = { cfUrl = it },
                                label = { Text("Worker URL") },
                                placeholder = { Text("https://my-relay.workers.dev") },
                                textStyle = BootfiMonoStyle,
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (cfKind == "cf_wss") {
                                OutlinedTextField(
                                    value = cfName,
                                    onValueChange = { cfName = it },
                                    label = { Text(stringResource(R.string.node_name_label)) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = cfSni,
                                    onValueChange = { cfSni = it },
                                    label = { Text("SNI Override") },
                                    textStyle = BootfiMonoStyle,
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(TcpDesyncMode.AUTO, TcpDesyncMode.OOB, TcpDesyncMode.RAW_SPLIT).forEach { mode ->
                                        QuietChip(mode.name.lowercase(), cfDesync == mode) { cfDesync = mode }
                                    }
                                }
                            }
                            Button(
                                onClick = {
                                    if (cfKind == "cf_telemetry") {
                                        onSaveTelemetryEndpointUrl(cfUrl.trim())
                                        onDismiss()
                                    } else if (cfKind == "tg_ws") {
                                        onSaveTelegramRelayUrl(normalizeWorkerEndpoint(cfUrl, isTelegram = true))
                                        onDismiss()
                                    } else {
                                        val norm = normalizeWorkerEndpoint(cfUrl, isTelegram = false)
                                        if (norm.isNotBlank()) {
                                            onSaveWssRelay(
                                                null,
                                                cfName.ifBlank { "CF Worker Relay" },
                                                norm,
                                                cfToken.ifBlank { null },
                                                false,
                                                cfSni.ifBlank { null },
                                                cfDesync,
                                                true,
                                            )
                                            onDismiss()
                                        }
                                    }
                                },
                                enabled = cfUrl.isNotBlank(),
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            ) {
                                Text(stringResource(R.string.action_save))
                            }
                        }
                    }
                }

                WizardView.SMART_IMPORT -> {
                    ImportScannerCanvas(
                        itemCount = importRaw.lines().count { it.isNotBlank() },
                        scanning = importRaw.isNotBlank(),
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(126.dp),
                    )
                    OutlinedTextField(
                        value = importRaw,
                        onValueChange = { importRaw = it },
                        label = { Text(stringResource(R.string.action_import_uri)) },
                        placeholder = { Text("vless:// · hy2:// · wss:// · .conf") },
                        textStyle = BootfiMonoStyle,
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                onDismiss()
                                onOpenFileImport()
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.action_import_file), color = colors.fg) }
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
                    OutlinedTextField(
                        value = proxyQuick,
                        onValueChange = { raw ->
                            proxyQuick = raw
                            val parts = raw.trim().split(':')
                            if (parts.size >= 2) {
                                proxyHost = parts[0]
                                proxyPort = parts[1]
                                if (parts.size >= 4) {
                                    proxyUser = parts[2]
                                    proxyPass = parts.drop(3).joinToString(":")
                                }
                            }
                        },
                        label = { Text("host:port:user:pass") },
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(value = proxyHost, onValueChange = { proxyHost = it }, label = { Text("Host") }, textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(2f))
                        OutlinedTextField(value = proxyPort, onValueChange = { proxyPort = it }, label = { Text("Port") }, textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(1f))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(value = proxyUser, onValueChange = { proxyUser = it }, label = { Text("User") }, singleLine = true, modifier = Modifier.weight(1f))
                        OutlinedTextField(value = proxyPass, onValueChange = { proxyPass = it }, label = { Text("Password") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.weight(1f))
                    }
                    Button(
                        onClick = {
                            val port = proxyPort.toIntOrNull() ?: if (proxyProto == "SOCKS5") 1080 else 443
                            val id = "px_${UUID.randomUUID().toString().take(8)}"
                            val secretRef = if (proxyPass.isNotBlank()) "node_${id}_pass" else null
                            val kind = when (proxyProto) {
                                "SOCKS5" -> NodeKind.Socks5(host = proxyHost.trim(), port = port, username = proxyUser.ifBlank { null }, passwordRef = secretRef)
                                "HTTPS" -> NodeKind.HttpsProxy(host = proxyHost.trim(), port = port, username = proxyUser.ifBlank { null }, passwordRef = secretRef, connectUdp = true)
                                else -> NodeKind.HttpProxy(host = proxyHost.trim(), port = port, username = proxyUser.ifBlank { null }, passwordRef = secretRef)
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
                        enabled = proxyHost.isNotBlank(),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }

                WizardView.WARP -> {
                    WarpScanCanvas(
                        endpoints = listOf(
                            "engage.cloudflareclient.com:2408" to 38,
                            "162.159.192.1:2408" to 42,
                            "162.159.193.5:2408" to 48,
                            "162.159.195.2:2408" to 55,
                        ),
                        scanning = false,
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                        modifier = Modifier.fillMaxWidth().height(152.dp),
                    )
                    Button(
                        onClick = {
                            onRegisterWarp()
                            onDismiss()
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.v2_wiz_warp_register_btn)) }
                }
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}
