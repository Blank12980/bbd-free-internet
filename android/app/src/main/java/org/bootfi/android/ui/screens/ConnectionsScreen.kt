package org.bootfi.android.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import java.util.UUID

private enum class NewNodeType { WIREGUARD, SOCKS5, HTTPS, HTTP }

@Composable
fun ConnectionsScreen(
    state: MainUiState,
    onToggleNode: (String) -> Unit,
    onMoveNodePriority: (String, Int) -> Unit,
    onDeleteNode: (String) -> Unit,
    onProbeNode: (NodeConfig) -> Unit,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
    onGetSecret: (String?) -> String,
    onImportNodeText: (String) -> Boolean,
) {
    val context = LocalContext.current
    var editingNode by remember { mutableStateOf<NodeConfig?>(null) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf("") }

    val openConfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val content = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (!content.isNullOrBlank()) {
                if (onImportNodeText(content)) {
                    showImportDialog = false
                    importText = ""
                } else {
                    importText = content
                    showImportDialog = true
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Button(
            onClick = {
                editingNode = null
                showAddDialog = true
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.action_add_node))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = { showImportDialog = true },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.action_import_uri))
            }
            OutlinedButton(
                onClick = { openConfLauncher.launch(arrayOf("*/*")) },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.action_import_file))
            }
        }

        state.profile.nodes.sortedBy { it.priority }.forEach { node ->
            val probe = state.probeResults[node.id]
            val probing = node.id in state.probingNodes
            val diag = state.service.diagnostics.nodes[node.id]
            val (healthBadge, _) = diag?.parsedHealth() ?: (NodeHealthBadge.UNKNOWN to null)

            SectionCard(
                title = "${node.name} (#${node.priority})",
                badge = {
                    Switch(checked = node.enabled, onCheckedChange = { onToggleNode(node.id) })
                },
            ) {
                Text(describeNode(node), style = MaterialTheme.typography.bodyMedium)

                val decl = diag?.capabilities?.declared
                val ver = diag?.capabilities?.verified
                if (decl != null) {
                    Text(
                        text = stringResource(
                            R.string.caps_declared,
                            buildCapSummary(decl.tcp, decl.udp, decl.ipv6, decl.encryptedToNode),
                        ),
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
                if (ver != null) {
                    Text(
                        text = stringResource(
                            R.string.caps_verified,
                            buildCapSummary(ver.tcp, ver.udp, ver.ipv6, ver.encryptedToNode),
                        ),
                        style = MaterialTheme.typography.labelMedium,
                    )
                }

                if (healthBadge != NodeHealthBadge.UNKNOWN) {
                    val (htext, htone) = when (healthBadge) {
                        NodeHealthBadge.HEALTHY -> stringResource(R.string.health_healthy) to SemanticTone.PROTECTED
                        NodeHealthBadge.COOLDOWN -> stringResource(R.string.health_cooldown) to SemanticTone.WARNING
                        NodeHealthBadge.NEEDS_FIX -> stringResource(R.string.health_needs_fix) to SemanticTone.BLOCKED
                        NodeHealthBadge.UNKNOWN -> stringResource(R.string.health_unknown) to SemanticTone.NEUTRAL
                    }
                    StatusBadge(text = htext, tone = htone)
                }

                if (probe != null) {
                    val summary = if (probe.ok) {
                        buildString {
                            append("RTT ${probe.rttMs ?: 0} ms")
                            if (probe.tcp) append(" · TCP")
                            if (probe.udp) append(" · UDP")
                            if (probe.ipv6) append(" · IPv6")
                            if (probe.encrypted) append(" · TLS/WG")
                        }
                    } else {
                        probe.error ?: stringResource(R.string.probe_failed)
                    }
                    StatusBadge(
                        text = summary,
                        tone = if (probe.ok) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { onProbeNode(node) },
                        enabled = !probing,
                    ) {
                        Text(if (probing) stringResource(R.string.probing) else stringResource(R.string.action_probe))
                    }
                    if (node.kind !is NodeKind.Direct && node.kind !is NodeKind.LocalCompat) {
                        OutlinedButton(onClick = {
                            editingNode = node
                            showAddDialog = true
                        }) {
                            Text(stringResource(R.string.action_edit))
                        }
                    }
                    OutlinedButton(onClick = { onMoveNodePriority(node.id, -1) }) {
                        Text("▲")
                    }
                    OutlinedButton(onClick = { onMoveNodePriority(node.id, 1) }) {
                        Text("▼")
                    }
                    if (node.id != "direct") {
                        TextButton(onClick = { onDeleteNode(node.id) }) {
                            Text(stringResource(R.string.action_delete))
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        NodeEditorDialog(
            initial = editingNode,
            onGetSecret = onGetSecret,
            onDismiss = {
                showAddDialog = false
                editingNode = null
            },
            onSave = { node, secretsMap ->
                onSaveNode(node, secretsMap)
                showAddDialog = false
                editingNode = null
            },
        )
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text(stringResource(R.string.import_node_title)) },
            text = {
                OutlinedTextField(
                    value = importText,
                    onValueChange = { importText = it },
                    label = { Text(stringResource(R.string.import_node_hint)) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 4,
                    maxLines = 8,
                )
            },
            confirmButton = {
                Button(onClick = {
                    if (onImportNodeText(importText)) {
                        importText = ""
                        showImportDialog = false
                    }
                }) {
                    Text(stringResource(R.string.action_apply))
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }
}

private fun buildCapSummary(tcp: Boolean, udp: Boolean, ipv6: Boolean, enc: Boolean): String =
    buildList {
        if (tcp) add("TCP")
        if (udp) add("UDP")
        add(if (ipv6) "IPv4/IPv6" else "IPv4")
        if (enc) add("Encrypted")
    }.joinToString(" · ")

@Composable
private fun NodeEditorDialog(
    initial: NodeConfig?,
    onGetSecret: (String?) -> String,
    onDismiss: () -> Unit,
    onSave: (NodeConfig, Map<String, String>) -> Unit,
) {
    val initType = when (initial?.kind) {
        is NodeKind.WireGuard -> NewNodeType.WIREGUARD
        is NodeKind.Socks5 -> NewNodeType.SOCKS5
        is NodeKind.HttpsProxy -> NewNodeType.HTTPS
        is NodeKind.HttpProxy -> NewNodeType.HTTP
        else -> NewNodeType.WIREGUARD
    }
    var type by remember { mutableStateOf(initType) }
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var priority by remember { mutableStateOf((initial?.priority ?: 20).toString()) }

    val initHost = when (val k = initial?.kind) {
        is NodeKind.WireGuard -> k.endpointHost
        is NodeKind.Socks5 -> k.host
        is NodeKind.HttpProxy -> k.host
        is NodeKind.HttpsProxy -> k.host
        else -> ""
    }
    val initPort = when (val k = initial?.kind) {
        is NodeKind.WireGuard -> k.endpointPort.toString()
        is NodeKind.Socks5 -> k.port.toString()
        is NodeKind.HttpProxy -> k.port.toString()
        is NodeKind.HttpsProxy -> k.port.toString()
        else -> "51820"
    }
    var host by remember { mutableStateOf(initHost) }
    var port by remember { mutableStateOf(initPort) }

    val initWg = initial?.kind as? NodeKind.WireGuard
    var wgPeerPub by remember { mutableStateOf(initWg?.peerPublicKeyB64.orEmpty()) }
    var wgPriv by remember { mutableStateOf(onGetSecret(initWg?.privateKeyRef)) }
    var wgPsk by remember { mutableStateOf(onGetSecret(initWg?.presharedKeyRef)) }
    var wgLocalV4 by remember { mutableStateOf(initWg?.localIpv4 ?: "10.0.0.2/32") }
    var wgLocalV6 by remember { mutableStateOf(initWg?.localIpv6.orEmpty()) }
    var wgAllowedIps by remember {
        mutableStateOf(initWg?.allowedIps?.joinToString(", ") ?: "0.0.0.0/0")
    }
    var wgKeepalive by remember { mutableStateOf((initWg?.keepaliveSecs ?: 25).toString()) }
    var wgMtu by remember { mutableStateOf((initWg?.mtu ?: 1280).toString()) }

    val initUser = when (val k = initial?.kind) {
        is NodeKind.Socks5 -> k.username.orEmpty()
        is NodeKind.HttpProxy -> k.username.orEmpty()
        is NodeKind.HttpsProxy -> k.username.orEmpty()
        else -> ""
    }
    val initPwRef = when (val k = initial?.kind) {
        is NodeKind.Socks5 -> k.passwordRef
        is NodeKind.HttpProxy -> k.passwordRef
        is NodeKind.HttpsProxy -> k.passwordRef
        else -> null
    }
    var username by remember { mutableStateOf(initUser) }
    var password by remember { mutableStateOf(onGetSecret(initPwRef)) }

    var sniOverride by remember {
        mutableStateOf((initial?.kind as? NodeKind.HttpsProxy)?.sniOverride.orEmpty())
    }
    var allowIpv6 by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.Socks5 -> k.allowIpv6
                is NodeKind.HttpProxy -> k.allowIpv6
                is NodeKind.HttpsProxy -> k.allowIpv6
                else -> false
            },
        )
    }
    var udpAssociate by remember {
        mutableStateOf((initial?.kind as? NodeKind.Socks5)?.udpAssociate ?: true)
    }
    var remoteDns by remember {
        mutableStateOf((initial?.kind as? NodeKind.Socks5)?.remoteDns ?: true)
    }
    var allowPlaintextAuth by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.Socks5 -> k.allowInsecurePlaintextAuth
                is NodeKind.HttpProxy -> k.allowInsecurePlaintextAuth
                else -> false
            },
        )
    }
    var allowClassicalCurves by remember {
        mutableStateOf((initial?.kind as? NodeKind.HttpsProxy)?.allowClassicalCurvesFallback ?: true)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                stringResource(if (initial == null) R.string.action_add_node else R.string.action_edit),
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (initial == null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        NewNodeType.entries.forEach { t ->
                            FilterChip(
                                selected = type == t,
                                onClick = {
                                    type = t
                                    port = when (t) {
                                        NewNodeType.WIREGUARD -> "51820"
                                        NewNodeType.SOCKS5 -> "1080"
                                        NewNodeType.HTTPS -> "443"
                                        NewNodeType.HTTP -> "8080"
                                    }
                                },
                                label = { Text(t.name) },
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.field_name)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = priority,
                    onValueChange = { priority = it },
                    label = { Text(stringResource(R.string.field_priority)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text(stringResource(R.string.field_host)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it },
                    label = { Text(stringResource(R.string.field_port)) },
                    singleLine = true,
                )

                if (type == NewNodeType.WIREGUARD) {
                    OutlinedTextField(
                        value = wgPeerPub,
                        onValueChange = { wgPeerPub = it },
                        label = { Text(stringResource(R.string.field_wg_peer_pub)) },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgPriv,
                        onValueChange = { wgPriv = it },
                        label = { Text(stringResource(R.string.field_wg_priv)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgPsk,
                        onValueChange = { wgPsk = it },
                        label = { Text(stringResource(R.string.field_wg_psk)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgLocalV4,
                        onValueChange = { wgLocalV4 = it },
                        label = { Text(stringResource(R.string.field_wg_local_v4)) },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgLocalV6,
                        onValueChange = { wgLocalV6 = it },
                        label = { Text(stringResource(R.string.field_wg_local_v6)) },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgAllowedIps,
                        onValueChange = { wgAllowedIps = it },
                        label = { Text(stringResource(R.string.field_wg_allowed_ips)) },
                        singleLine = true,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = wgKeepalive,
                            onValueChange = { wgKeepalive = it },
                            label = { Text(stringResource(R.string.field_wg_keepalive)) },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                        )
                        OutlinedTextField(
                            value = wgMtu,
                            onValueChange = { wgMtu = it },
                            label = { Text(stringResource(R.string.field_wg_mtu)) },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                        )
                    }
                } else {
                    if (type == NewNodeType.HTTPS) {
                        OutlinedTextField(
                            value = sniOverride,
                            onValueChange = { sniOverride = it },
                            label = { Text(stringResource(R.string.field_sni_override)) },
                            singleLine = true,
                        )
                    }
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text(stringResource(R.string.field_username_opt)) },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text(stringResource(R.string.field_password_opt)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = allowIpv6, onCheckedChange = { allowIpv6 = it })
                        Text(stringResource(R.string.field_allow_ipv6))
                    }
                    if (type == NewNodeType.SOCKS5) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = udpAssociate, onCheckedChange = { udpAssociate = it })
                            Text(stringResource(R.string.field_udp_associate))
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = remoteDns, onCheckedChange = { remoteDns = it })
                            Text(stringResource(R.string.field_remote_dns))
                        }
                    }
                    if (type == NewNodeType.SOCKS5 || type == NewNodeType.HTTP) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = allowPlaintextAuth,
                                onCheckedChange = { allowPlaintextAuth = it },
                            )
                            Text(stringResource(R.string.field_plaintext_auth))
                        }
                    }
                    if (type == NewNodeType.HTTPS) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = allowClassicalCurves,
                                onCheckedChange = { allowClassicalCurves = it },
                            )
                            Text(stringResource(R.string.field_classical_curves))
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val id = initial?.id ?: ("node_" + UUID.randomUUID().toString().take(8))
                    val portNum = port.toIntOrNull() ?: 443
                    val prioNum = priority.toIntOrNull()?.coerceIn(1, 10_000) ?: 20
                    val trimmedHost = host.trim()
                    val displayName = name.ifBlank { "${type.name} $trimmedHost" }
                    val secrets = linkedMapOf<String, String>()

                    val kind = when (type) {
                        NewNodeType.WIREGUARD -> {
                            val privRef = initWg?.privateKeyRef ?: "${id}_priv"
                            if (wgPriv.isNotBlank()) secrets[privRef] = wgPriv.trim()
                            val pskRef = if (wgPsk.isNotBlank()) {
                                (initWg?.presharedKeyRef ?: "${id}_psk").also {
                                    secrets[it] = wgPsk.trim()
                                }
                            } else {
                                null
                            }
                            val allowed = wgAllowedIps.split(',')
                                .map { it.trim() }
                                .filter { it.isNotEmpty() }
                                .ifEmpty { listOf("0.0.0.0/0") }
                            NodeKind.WireGuard(
                                endpointHost = trimmedHost,
                                endpointPort = portNum,
                                localIpv4 = wgLocalV4.trim().ifEmpty { null },
                                localIpv6 = wgLocalV6.trim().ifEmpty { null },
                                peerPublicKeyB64 = wgPeerPub.trim(),
                                privateKeyRef = privRef,
                                presharedKeyRef = pskRef,
                                allowedIps = allowed,
                                keepaliveSecs = wgKeepalive.toIntOrNull()?.takeIf { it > 0 },
                                mtu = wgMtu.toIntOrNull()?.coerceIn(1280, 1500) ?: 1280,
                            )
                        }
                        NewNodeType.SOCKS5 -> {
                            val pwRef = if (password.isNotBlank()) {
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            } else {
                                null
                            }
                            NodeKind.Socks5(
                                host = trimmedHost,
                                port = portNum,
                                username = username.takeIf { it.isNotBlank() },
                                passwordRef = pwRef,
                                udpAssociate = udpAssociate,
                                remoteDns = remoteDns,
                                allowIpv6 = allowIpv6,
                                allowInsecurePlaintextAuth = allowPlaintextAuth,
                            )
                        }
                        NewNodeType.HTTPS -> {
                            val pwRef = if (password.isNotBlank()) {
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            } else {
                                null
                            }
                            NodeKind.HttpsProxy(
                                host = trimmedHost,
                                port = portNum,
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                username = username.takeIf { it.isNotBlank() },
                                passwordRef = pwRef,
                                allowIpv6 = allowIpv6,
                                allowClassicalCurvesFallback = allowClassicalCurves,
                            )
                        }
                        NewNodeType.HTTP -> {
                            val pwRef = if (password.isNotBlank()) {
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            } else {
                                null
                            }
                            NodeKind.HttpProxy(
                                host = trimmedHost,
                                port = portNum,
                                username = username.takeIf { it.isNotBlank() },
                                passwordRef = pwRef,
                                allowIpv6 = allowIpv6,
                                allowInsecurePlaintextAuth = allowPlaintextAuth,
                            )
                        }
                    }

                    onSave(
                        NodeConfig(
                            id = id,
                            name = displayName,
                            enabled = initial?.enabled ?: true,
                            priority = prioNum,
                            kind = kind,
                        ),
                        secrets,
                    )
                },
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

private fun describeNode(node: NodeConfig): String = when (val k = node.kind) {
    NodeKind.Direct -> "Direct egress"
    is NodeKind.LocalCompat ->
        "Userspace split=${k.tcpSplitPos ?: 0}, tlsrec=${k.tlsRecordSplit}, quicv2=${k.quicUpgradeV2}"
    is NodeKind.WireGuard ->
        "WireGuard ${k.endpointHost}:${k.endpointPort} · ${k.localIpv4 ?: k.localIpv6.orEmpty()}"
    is NodeKind.Socks5 ->
        "SOCKS5 ${k.host}:${k.port} (UDP=${k.udpAssociate}, RemoteDNS=${k.remoteDns})"
    is NodeKind.HttpProxy -> "HTTP CONNECT ${k.host}:${k.port}"
    is NodeKind.HttpsProxy -> "HTTPS CONNECT ${k.host}:${k.port}"
}
