package org.bootfi.android.ui.screens

import org.bootfi.android.data.SecretReadResult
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import org.bootfi.android.model.InstalledPluginRecord

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun NodeEditorSheetContent(
    initial: NodeConfig?,
    installedPlugins: List<InstalledPluginRecord> = emptyList(),
    onOpenPlugins: () -> Unit = {},
    onGetSecret: (String?) -> String,
    onGetSecretStatus: (String?) -> SecretReadResult,
    onLoadSecretStates: suspend (List<String>) -> Map<String, SecretReadResult> = { emptyMap() },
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
        priority: Int?,
    ) -> Unit = { _, _, _, _, _, _, _, _, _, _ -> },
    onSave: (NodeConfig, Map<String, String>) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    val errHostPort = stringResource(R.string.field_err_host_port)
    val errWgPub = stringResource(R.string.field_err_wg_pub)
    val errWssUrl = stringResource(R.string.field_err_wss_url)
    val invalidPluginIdMsg = stringResource(R.string.err_invalid_plugin_id)
    val es = rememberNodeEditorState(
        initial = initial,
        installedPlugins = installedPlugins,
        onGetSecretStatus = onGetSecretStatus,
        onLoadSecretStates = onLoadSecretStates,
    )
    with(es) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = stringResource(if (initial == null) R.string.action_add_node else R.string.action_edit),
            style = MaterialTheme.typography.titleMedium,
            color = colors.fg,
        )

        if (initial == null) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                NewNodeType.entries.forEach { t ->
                    val label = when (t) {
                        NewNodeType.WIREGUARD -> "WireGuard"
                        NewNodeType.SOCKS5 -> "SOCKS5"
                        NewNodeType.HTTPS -> "HTTPS"
                        NewNodeType.HTTP -> "HTTP"
                        NewNodeType.WSS_RELAY -> "WSS Relay"
                        NewNodeType.VLESS -> "VLESS"
                        NewNodeType.HYSTERIA2 -> "Hysteria2"
                        NewNodeType.WARP -> "WARP"
                        NewNodeType.TRUST_TUNNEL -> "TrustTunnel"
                        NewNodeType.ANY_TLS -> "AnyTLS"
                        NewNodeType.TURN_RELAY -> "TURN"
                        NewNodeType.WEBRTC_SFU -> "WebRTC SFU"
                        NewNodeType.XHTTP_RELAY -> "XHTTP"
                        NewNodeType.XDRIVE_RELAY -> "XDRIVE"
                        NewNodeType.WASM_TRANSPORT -> "W.A.T.E.R."
                        NewNodeType.PROXY_POOL -> "ProxyPool"
                        NewNodeType.DNS_TUNNEL -> "DNS Tunnel"
                        NewNodeType.PLUGIN -> "Plugin"
                    }
                    QuietChip(
                        label = label,
                        selected = type == t,
                        onClick = {
                            type = t
                            port = when (t) {
                                NewNodeType.WIREGUARD -> "51820"
                                NewNodeType.SOCKS5 -> "1080"
                                NewNodeType.HTTPS -> "443"
                                NewNodeType.HTTP -> "8080"
                                NewNodeType.WSS_RELAY,
                                NewNodeType.VLESS,
                                NewNodeType.HYSTERIA2,
                                NewNodeType.WARP,
                                NewNodeType.TRUST_TUNNEL,
                                NewNodeType.ANY_TLS,
                                NewNodeType.TURN_RELAY,
                                NewNodeType.WEBRTC_SFU,
                                NewNodeType.XHTTP_RELAY,
                                NewNodeType.XDRIVE_RELAY,
                                NewNodeType.WASM_TRANSPORT,
                                NewNodeType.PROXY_POOL,
                                NewNodeType.DNS_TUNNEL,
                                NewNodeType.PLUGIN,
                                -> "443"
                            }
                            validationError = null
                        },
                    )
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(stringResource(R.string.field_name)) },
                modifier = Modifier.weight(1.4f),
                singleLine = true,
            )
            OutlinedTextField(
                value = priority,
                onValueChange = { priority = it },
                label = { Text(stringResource(R.string.field_priority)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }

        if (type == NewNodeType.WSS_RELAY) {
            OutlinedTextField(
                value = wssUrl,
                onValueChange = { wssUrl = it },
                label = { Text(stringResource(R.string.field_wss_url)) },
                placeholder = { Text("wss://relay.example.com/tunnel") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
        } else if (type == NewNodeType.WIREGUARD || type == NewNodeType.SOCKS5 ||
            type == NewNodeType.HTTPS || type == NewNodeType.HTTP
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text(stringResource(R.string.field_host)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1.4f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it },
                    label = { Text(stringResource(R.string.field_port)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(0.8f),
                    singleLine = true,
                )
            }
        }
        when (type) {
            NewNodeType.WIREGUARD -> NodeEditorWireGuardFields(es, onGetSecret = onGetSecret)
            NewNodeType.WSS_RELAY,
            NewNodeType.VLESS,
            NewNodeType.HYSTERIA2,
            NewNodeType.WARP,
            NewNodeType.TRUST_TUNNEL,
            NewNodeType.ANY_TLS,
            NewNodeType.TURN_RELAY -> NodeEditorTunnelFields(es, onGetSecret = onGetSecret)
            NewNodeType.WEBRTC_SFU,
            NewNodeType.XHTTP_RELAY,
            NewNodeType.XDRIVE_RELAY,
            NewNodeType.WASM_TRANSPORT,
            NewNodeType.PROXY_POOL,
            NewNodeType.DNS_TUNNEL,
            NewNodeType.PLUGIN -> NodeEditorAdvancedFields(es, onGetSecret = onGetSecret, onOpenPlugins = onOpenPlugins)
            NewNodeType.SOCKS5,
            NewNodeType.HTTP,
            NewNodeType.HTTPS -> NodeEditorProxyOptionsFields(es, onGetSecret = onGetSecret)
        }

        validationError?.let {
            Text(text = it, color = colors.errFg, style = MaterialTheme.typography.labelMedium)
        }

        Button(
            onClick = {
                buildAndSaveEditedNode(
                    es = es,
                    context = context,
                    errHostPort = errHostPort,
                    errWgPub = errWgPub,
                    errWssUrl = errWssUrl,
                    invalidPluginIdMsg = invalidPluginIdMsg,
                    onSaveWssRelay = onSaveWssRelay,
                    onSave = onSave,
                )
            },
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save))
        }
        Spacer(modifier = Modifier.height(14.dp))
    }
    }
}
