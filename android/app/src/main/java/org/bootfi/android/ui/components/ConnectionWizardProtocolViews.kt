package org.bootfi.android.ui.components

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.ConnectionWizardProtocolViews(
    ws: WizardFormState,
    state: MainUiState,
    isRussian: Boolean,
    warpEndpoints: List<String>,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
    onImportNodeText: (String) -> Boolean,
    onOpenFileImport: () -> Unit,
    onOpenFullEditor: () -> Unit,
    onRegisterWarp: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    when (ws.view) {
                WizardView.SMART_IMPORT -> {
                    QuietSegmentedRow(
                        items = listOf("text" to "Text / File", "qr" to "QR"),
                        selected = ws.importTab,
                        onSelect = { ws.importTab = it },
                    )
                    val detectedLines = remember(ws.importRaw) {
                        ws.importRaw.lines().map { it.trim() }.filter { it.isNotBlank() }
                    }
                    if (ws.importTab == "qr") {
                        BootfiCompactCard(contentPadding = 12.dp) {
                            Text(
                                text = if (isRussian) "Вставьте текст QR-кода ниже или откройте изображение конфигурации." else "Paste QR payload below or pick a config file.",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }
                    BootfiTextField(
                        value = ws.importRaw,
                        onValueChange = { ws.importRaw = it },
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
                                if (onImportNodeText(ws.importRaw.trim())) onDismiss()
                            },
                            enabled = ws.importRaw.isNotBlank(),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.action_apply)) }
                    }
                }

                WizardView.PROXY -> {
                    QuietSegmentedRow(
                        items = listOf("SOCKS5" to "SOCKS5", "HTTPS" to "HTTPS+UDP", "HTTP" to "HTTP"),
                        selected = ws.proxyProto,
                        onSelect = {
                            ws.proxyProto = it
                            ws.proxyPort = if (it == "SOCKS5") "1080" else if (it == "HTTPS") "443" else "8080"
                        },
                    )
                    BootfiTextField(
                        value = ws.proxyName,
                        onValueChange = { ws.proxyName = it },
                        label = stringResource(R.string.node_name_label),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    BootfiTextField(
                        value = ws.proxyQuick,
                        onValueChange = { raw ->
                            ws.proxyQuick = raw
                            parseProxyQuickPaste(raw)?.let { p ->
                                ws.proxyHost = p[0]
                                ws.proxyPort = p[1]
                                ws.proxyUser = p[2]
                                ws.proxyPass = p[3]
                            }
                        },
                        label = "user:pass@host:port / host:port:user:pass",
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (ws.proxyHost.isNotBlank() && isPrivateOrLoopbackHost(ws.proxyHost)) {
                        QuietAlertStrip(
                            title = "SSRF Check",
                            body = if (isRussian) "Указан приватный/loopback адрес — убедитесь, что это локальный прокси." else "Private/loopback host detected — confirm this is intended.",
                            tone = SemanticTone.WARNING,
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiTextField(value = ws.proxyHost, onValueChange = { ws.proxyHost = it }, label = "Host", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(2f))
                        BootfiTextField(value = ws.proxyPort, onValueChange = { ws.proxyPort = it }, label = "Port", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.weight(1f))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiTextField(value = ws.proxyUser, onValueChange = { ws.proxyUser = it }, label = "User", singleLine = true, modifier = Modifier.weight(1f))
                        BootfiTextField(
                            value = ws.proxyPass,
                            onValueChange = { ws.proxyPass = it },
                            label = "Password",
                            visualTransformation = if (ws.proxyShowPass) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { ws.proxyShowPass = !ws.proxyShowPass }) {
                                    Icon(
                                        if (ws.proxyShowPass) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = stringResource(if (ws.proxyShowPass) R.string.action_hide_secret else R.string.action_show_secret),
                                    )
                                }
                            },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (ws.proxyProto == "SOCKS5") {
                            QuietChip("UDP Associate", ws.proxyUdpAssoc) { ws.proxyUdpAssoc = !ws.proxyUdpAssoc }
                            QuietChip("Remote DNS", ws.proxyRemoteDns) { ws.proxyRemoteDns = !ws.proxyRemoteDns }
                        }
                        if (ws.proxyProto == "HTTPS") {
                            QuietChip("CONNECT-UDP", ws.proxyConnectUdp) { ws.proxyConnectUdp = !ws.proxyConnectUdp }
                        }
                        if ((ws.proxyProto == "SOCKS5" || ws.proxyProto == "HTTP") && (ws.proxyUser.isNotBlank() || ws.proxyPass.isNotBlank())) {
                            QuietChip(
                                stringResource(R.string.field_plaintext_auth),
                                ws.proxyAllowPlaintextAuth,
                            ) { ws.proxyAllowPlaintextAuth = !ws.proxyAllowPlaintextAuth }
                        }
                    }
                    if (ws.proxyProto == "HTTPS") {
                        BootfiTextField(value = ws.proxySni, onValueChange = { ws.proxySni = it }, label = "SNI Override", textStyle = BootfiMonoStyle, singleLine = true, modifier = Modifier.fillMaxWidth())
                    }
                    val trimmedProxyPort = ws.proxyPort.trim()
                    val parsedProxyPort = if (trimmedProxyPort.isEmpty()) {
                        when (ws.proxyProto) {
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
                            val secretRef = if (ws.proxyPass.isNotBlank()) "node_${id}_pass" else null
                            val kind = when (ws.proxyProto) {
                                "SOCKS5" -> NodeKind.Socks5(
                                    host = ws.proxyHost.trim(),
                                    port = port,
                                    username = ws.proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    udpAssociate = ws.proxyUdpAssoc,
                                    remoteDns = ws.proxyRemoteDns,
                                    allowInsecurePlaintextAuth = ws.proxyAllowPlaintextAuth,
                                )
                                "HTTPS" -> NodeKind.HttpsProxy(
                                    host = ws.proxyHost.trim(),
                                    port = port,
                                    sniOverride = ws.proxySni.ifBlank { null },
                                    username = ws.proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    connectUdp = ws.proxyConnectUdp,
                                )
                                else -> NodeKind.HttpProxy(
                                    host = ws.proxyHost.trim(),
                                    port = port,
                                    username = ws.proxyUser.ifBlank { null },
                                    passwordRef = secretRef,
                                    allowInsecurePlaintextAuth = ws.proxyAllowPlaintextAuth,
                                )
                            }
                            val secrets = if (secretRef != null) mapOf(secretRef to ws.proxyPass) else emptyMap()
                            onSaveNode(
                                NodeConfig(
                                    id = id,
                                    name = ws.proxyName.ifBlank { "${ws.proxyProto} · ${ws.proxyHost.trim()}" },
                                    enabled = true,
                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                    kind = kind,
                                ),
                                secrets,
                            )
                            onDismiss()
                        },
                        enabled = ws.proxyHost.isNotBlank() && proxyPortValid,
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }

                WizardView.VPN -> {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("WireGuard", "AmneziaWG", "VLESS+Reality", "Hysteria2", "AnyTLS", "TrustTunnel").forEach { p ->
                            QuietChip(p, ws.vpnProto == p) { ws.vpnProto = p }
                        }
                    }
                    val vpnPlaceholder = when (ws.vpnProto) {
                        "WireGuard" -> "wg:// or [Interface]..."
                        "AmneziaWG" -> "awg:// or [Interface]..."
                        "VLESS+Reality" -> "vless://..."
                        "Hysteria2" -> "hy2://..."
                        "AnyTLS" -> "anytls://..."
                        else -> "tt://..."
                    }
                    OutlinedTextField(
                        value = ws.vpnUri,
                        onValueChange = { ws.vpnUri = it },
                        label = { Text("${ws.vpnProto} URI / Config") },
                        placeholder = { Text(vpnPlaceholder) },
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
                                if (onImportNodeText(ws.vpnUri.trim())) onDismiss()
                            },
                            enabled = ws.vpnUri.isNotBlank(),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) { Text(stringResource(R.string.action_apply)) }
                    }
                }

                WizardView.WARP -> {
                    QuietSegmentedRow(
                        items = listOf("masque" to "MASQUE H3", "wg" to "WireGuard+AWG"),
                        selected = ws.warpMode,
                        onSelect = { ws.warpMode = it },
                    )
                    BootfiCompactCard(contentPadding = 10.dp) {
                        warpEndpoints.forEachIndexed { idx, ep ->
                            val isPrimary = idx == 0
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = ep,
                                    style = BootfiMonoStyle.copy(
                                        fontWeight = if (isPrimary) FontWeight.Bold else FontWeight.Normal,
                                    ),
                                    color = if (isPrimary) colors.fg else colors.fgMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f).padding(end = 8.dp),
                                )
                                InlineStatusTag(
                                    text = if (isPrimary) "Default" else "Anycast",
                                    tone = if (isPrimary) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                    mono = true,
                                )
                            }
                        }
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                if (ws.warpMode != "masque") {
                                    onRegisterWarp()
                                    return@Button
                                }
                                val id = "warp_${UUID.randomUUID().toString().take(8)}"
                                onSaveNode(
                                    NodeConfig(
                                        id = id,
                                        name = "Cloudflare WARP (MASQUE)",
                                        enabled = true,
                                        priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                        kind = NodeKind.Warp(
                                            mode = NodeKind.WarpMode.MASQUE_H3,
                                            endpointHost = "consumer-masque.cloudflareclient.com",
                                            endpointPort = 443,
                                        ),
                                    ),
                                    emptyMap(),
                                )
                                onDismiss()
                            },
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp),
                        ) { Text(stringResource(R.string.v2_wiz_warp_register_btn), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    }
                }

                WizardView.SUBSCRIPTIONS -> {
                    OutlinedTextField(
                        value = ws.subName,
                        onValueChange = { ws.subName = it },
                        label = { Text(stringResource(R.string.node_name_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = ws.subUrl,
                        onValueChange = { ws.subUrl = it },
                        label = { Text("Subscription / ProxyPool URL (HTTPS)") },
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    QuietSegmentedRow(
                        items = listOf(6 to "6h", 12 to "12h", 24 to "24h"),
                        selected = ws.subRefreshHours,
                        onSelect = { ws.subRefreshHours = it },
                    )
                    Button(
                        onClick = {
                            val id = "pool_${UUID.randomUUID().toString().take(8)}"
                            onSaveNode(
                                NodeConfig(
                                    id = id,
                                    name = ws.subName.ifBlank { "ProxyPool ${ws.subRefreshHours}h" },
                                    enabled = true,
                                    priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                    kind = NodeKind.ProxyPool(
                                        sourceUrl = ws.subUrl.trim(),
                                        poolKind = NodeKind.ProxyPoolKind.SUBSCRIPTION_URI_LIST,
                                        refreshIntervalSecs = ws.subRefreshHours * 3600,
                                    ),
                                ),
                                emptyMap(),
                            )
                            onDismiss()
                        },
                        enabled = ws.subUrl.trim().startsWith("https://", ignoreCase = true),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }
        else -> Unit
    }
}
