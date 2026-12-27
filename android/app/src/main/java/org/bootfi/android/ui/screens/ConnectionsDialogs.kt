package org.bootfi.android.ui.screens

import androidx.compose.runtime.key
import org.bootfi.android.data.SecretReadResult
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ConnectionsDialogs(
    state: MainUiState,
    pendingDeleteNode: NodeConfig?,
    onDismissDelete: () -> Unit,
    onConfirmDelete: (String) -> Unit,
    showEditorSheet: Boolean,
    editingNode: NodeConfig?,
    onDismissEditor: () -> Unit,
    onOpenPlugins: () -> Unit,
    onGetSecret: (String?) -> String,
    onGetSecretStatus: (String?) -> SecretReadResult,
    onLoadSecretStates: suspend (List<String>) -> Map<String, SecretReadResult>,
    onSaveWssRelay: (existingId: String?, name: String, url: String, authToken: String?, clearToken: Boolean, sniOverride: String?, desyncMode: TcpDesyncMode, allowIpv6: Boolean, backupUrls: List<String>?, priority: Int?) -> Unit,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val onDeleteNode: (String) -> Unit = onConfirmDelete
    pendingDeleteNode?.let { target ->
        AlertDialog(
            onDismissRequest = { onDismissDelete() },
            containerColor = colors.surfaceElev,
            title = { Text("${stringResource(R.string.action_delete)}?", color = colors.fg) },
            text = { Text(target.name, color = colors.fgMuted) },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDismissDelete()
                        Unit
                        onDeleteNode(target.id)
                    },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_delete), color = colors.errFg, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { onDismissDelete() },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_cancel), color = colors.fgMuted)
                }
            },
        )
    }

    if (showEditorSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = {
                onDismissEditor()
                Unit
            },
            sheetState = sheetState,
            scrimColor = colors.scrim,
            containerColor = colors.surfaceLow,
            contentColor = colors.fg,
        ) {
            key(editingNode?.id) {
                NodeEditorSheetContent(
                    initial = editingNode,
                    installedPlugins = state.installedPlugins,
                    onOpenPlugins = {
                        onDismissEditor()
                        Unit
                        onOpenPlugins()
                    },
                    onGetSecret = onGetSecret,
                    onGetSecretStatus = onGetSecretStatus,
                    onLoadSecretStates = onLoadSecretStates,
                    onSaveWssRelay = { existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, priority ->
                        onSaveWssRelay(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, priority)
                        onDismissEditor()
                        Unit
                    },
                    onSave = { node, secretsMap ->
                        onSaveNode(node, secretsMap)
                        onDismissEditor()
                        Unit
                    },
                )
            }
        }
    }
}

internal fun buildCapSummary(tcp: Boolean, udp: Boolean, ipv6: Boolean, enc: Boolean): String =
    buildList {
        if (tcp) add("TCP")
        if (udp) add("UDP")
        add(if (ipv6) "IPv4/IPv6" else "IPv4")
        if (enc) add("Encrypted")
    }.joinToString(" · ")

internal fun describeNode(node: NodeConfig): String = when (val k = node.kind) {
    NodeKind.Direct -> "Direct egress"
    is NodeKind.LocalCompat -> buildList {
        add("split=${k.tcpSplitPos ?: 0}")
        if (k.tlsRecordSplit) add("tlsrec")
        if (k.blockQuic443) add("noQUIC443")
        if (k.udpVoiceCompat) add("voiceUDP")
        if (k.httpHostMix) add("httpMix")
        if (k.quicUpgradeV2) add("quicv2")
        if (k.splitDelayMs > 0) add("delay=${k.splitDelayMs}ms")
    }.joinToString(" · ")
    is NodeKind.WireGuard -> {
        val awg = k.obfuscation
        if (awg != null) {
            val ver = if (awg.s3 > 0 || awg.s4 > 0 || awg.h1Max != null || awg.i1 != null) "3.1" else "1.0"
            "AmneziaWG $ver ${k.endpointHost}:${k.endpointPort} · Jc=${awg.jc} S=${awg.s1}/${awg.s2}"
        } else {
            "WireGuard ${k.endpointHost}:${k.endpointPort} · ${k.localIpv4 ?: k.localIpv6.orEmpty()}"
        }
    }
    is NodeKind.Socks5 ->
        "SOCKS5 ${k.host}:${k.port} (UDP=${k.udpAssociate}, RemoteDNS=${k.remoteDns})"
    is NodeKind.HttpProxy -> "HTTP CONNECT ${k.host}:${k.port}"
    is NodeKind.HttpsProxy -> "HTTPS CONNECT ${k.host}:${k.port}" + if (k.connectUdp) " + UDP" else ""
    is NodeKind.WssRelay -> "WSS Relay · ${k.url}"
    is NodeKind.Vless -> {
        val sec = if (!k.realityPublicKeyB64.isNullOrBlank()) "REALITY" else if (k.tls) "TLS" else "plain"
        "VLESS ${k.transport.name}/$sec · ${k.host}:${k.port}"
    }
    is NodeKind.Hysteria2 -> "Hysteria2 · ${k.host}:${k.port}" + if (!k.salamanderPasswordRef.isNullOrBlank()) " (Salamander)" else ""
    is NodeKind.Warp -> "WARP (${k.mode.name}) · ${k.endpointHost}:${k.endpointPort}"
    is NodeKind.TrustTunnel -> "TrustTunnel (${k.protocol.name}) · ${k.host}:${k.port}"
    is NodeKind.AnyTls -> "AnyTLS v2 · ${k.host}:${k.port}"
    is NodeKind.TurnRelay -> "TURN (${k.transport.name}) · ${k.host}:${k.port}"
    is NodeKind.WebRtcSfu -> "WebRTC SFU (${k.mode.name}) · ${k.signalingUrl}"
    is NodeKind.XhttpRelay -> "XHTTP Relay · ${k.url}"
    is NodeKind.XdriveRelay -> "XDRIVE Relay · ${k.putUrlTemplate}"
    is NodeKind.WasmTransport -> "W.A.T.E.R. WASM · ${k.upstreamUrl}"
    is NodeKind.ProxyPool -> "ProxyPool (${k.poolKind.name}) · ${k.sourceUrl}"
    is NodeKind.DnsTunnel -> "DNS Tunnel (${k.transport.name}) · ${k.domain}"
    is NodeKind.Plugin -> "Plugin · ${k.pluginId}"
}
