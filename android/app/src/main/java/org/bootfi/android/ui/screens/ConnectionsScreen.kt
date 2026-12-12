package org.bootfi.android.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.NodesSkeleton
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

private enum class NewNodeType { WIREGUARD, SOCKS5, HTTPS, HTTP }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionsScreen(
    state: MainUiState,
    onToggleNode: (String) -> Unit,
    onMoveNodePriority: (String, Int) -> Unit,
    onDeleteNode: (String) -> Unit,
    onProbeNode: (NodeConfig) -> Unit,
    onProbeAllNodes: () -> Unit,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
    onGetSecret: (String?) -> String,
    onImportNodeText: (String) -> Boolean,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current

    var detailNodeId by remember { mutableStateOf<String?>(null) }
    var editingNode by remember { mutableStateOf<NodeConfig?>(null) }
    var showEditorSheet by remember { mutableStateOf(false) }
    var showImportSheet by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf("") }
    var pendingDeleteNode by remember { mutableStateOf<NodeConfig?>(null) }

    val openConfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            val content = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            if (!content.isNullOrBlank()) {
                if (onImportNodeText(content)) {
                    showImportSheet = false
                    importText = ""
                } else {
                    importText = content
                    showImportSheet = true
                }
            }
        }
    }

    val sortedNodes = state.profile.nodes.sortedBy { it.priority }
    val pp = state.probeAllProgress

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        QuietSectionHeader(
            title = stringResource(R.string.home_nodes_card),
            trailing = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        onClick = { showImportSheet = true },
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_import_uri), color = colors.accentFg)
                    }
                    TextButton(
                        onClick = {
                            editingNode = null
                            showEditorSheet = true
                        },
                        modifier = Modifier.heightIn(min = 44.dp),
                    ) {
                        Text("+ ${stringResource(R.string.action_add_node)}", color = colors.accentFg)
                    }
                }
            },
        )

        if (state.isSkeletonForced) {
            NodesSkeleton(
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
            )
        } else if (sortedNodes.isEmpty()) {
            QuietEmptyState(
                icon = Icons.Outlined.Hub,
                title = stringResource(R.string.nodes_empty_title),
                body = stringResource(R.string.nodes_empty_body),
                actionLabel = stringResource(R.string.action_add_node),
                onAction = {
                    editingNode = null
                    showEditorSheet = true
                },
            )
        } else {
            Column {
                sortedNodes.forEachIndexed { idx, node ->
                    val probe = state.probeResults[node.id]
                    val probing = node.id in state.probingNodes
                    val diag = state.service.diagnostics.nodes[node.id]
                    val (healthBadge, cooldownUntil) = diag?.parsedHealth() ?: (NodeHealthBadge.UNKNOWN to null)

                    val (subStatus, tone) = when {
                        probing -> stringResource(R.string.probing) to SemanticTone.DIRECT
                        !node.enabled -> stringResource(R.string.disabled) to SemanticTone.NEUTRAL
                        probe != null && probe.ok -> "${probe.rttMs ?: 0} ms" to SemanticTone.PROTECTED
                        probe != null && !probe.ok -> (probe.error ?: stringResource(R.string.probe_failed)) to SemanticTone.BLOCKED
                        healthBadge == NodeHealthBadge.HEALTHY -> (diag?.lastRttMs?.let { "$it ms" } ?: stringResource(R.string.health_healthy)) to SemanticTone.PROTECTED
                        healthBadge == NodeHealthBadge.COOLDOWN -> (cooldownUntil ?: stringResource(R.string.health_cooldown)) to SemanticTone.WARNING
                        healthBadge == NodeHealthBadge.NEEDS_FIX -> stringResource(R.string.health_needs_fix) to SemanticTone.BLOCKED
                        else -> stringResource(R.string.enabled) to SemanticTone.DIRECT
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { detailNodeId = node.id }
                            .padding(vertical = 12.dp, horizontal = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Text(
                                text = "#${node.priority} ${node.name}",
                                color = colors.fg,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = describeNode(node),
                                color = colors.fgMuted,
                                style = BootfiMonoStyle,
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (probing) {
                                    QuietSpinner(color = colors.accentFg, size = 12.dp, reducedMotion = state.dev.reducedMotion)
                                } else {
                                    StatusDot(tone = tone)
                                }
                                Text(
                                    text = subStatus,
                                    color = when (tone) {
                                        SemanticTone.PROTECTED -> colors.okFg
                                        SemanticTone.WARNING, SemanticTone.DEGRADED -> colors.warnFg
                                        SemanticTone.BLOCKED -> colors.errFg
                                        SemanticTone.DIRECT -> colors.accentFg
                                        SemanticTone.NEUTRAL -> colors.fgMuted
                                    },
                                    style = BootfiMonoStyle,
                                )
                            }
                        }
                        Switch(
                            checked = node.enabled,
                            onCheckedChange = { onToggleNode(node.id) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = colors.onAccent,
                                checkedTrackColor = colors.accent,
                                checkedBorderColor = colors.accentBorder,
                                uncheckedThumbColor = colors.fgMuted,
                                uncheckedTrackColor = colors.surface,
                                uncheckedBorderColor = colors.borderStrong,
                            ),
                        )
                    }
                    if (idx < sortedNodes.lastIndex) {
                        HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                    }
                }
            }
        }

        if (pp != null) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = "${stringResource(R.string.probing)} ${pp.currentNodeName}",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.fgMuted,
                    )
                    Text("${pp.done} / ${pp.total}", style = BootfiMonoStyle, color = colors.fgMuted)
                }
                QuietProgressBar(
                    progress = if (pp.total > 0) pp.done.toFloat() / pp.total.toFloat() else 0f,
                    tone = SemanticTone.DIRECT,
                    reducedMotion = state.dev.reducedMotion,
                    slowMotion = state.dev.slowMotion,
                )
            }
        }

        OutlinedButton(
            onClick = onProbeAllNodes,
            enabled = pp == null && sortedNodes.any { it.enabled },
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(colors.borderWidth, colors.borderStrong),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            if (pp != null) {
                QuietSpinner(color = colors.fg, reducedMotion = state.dev.reducedMotion)
            } else {
                Icon(Icons.Outlined.MonitorHeart, contentDescription = null, tint = colors.fg, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (pp != null) "${pp.done} / ${pp.total}…" else stringResource(R.string.action_probe_all),
                color = colors.fg,
            )
        }
    }

    val selectedNode = detailNodeId?.let { id -> state.profile.nodes.firstOrNull { it.id == id } }
    if (selectedNode != null) {
        val sortedIdx = sortedNodes.indexOfFirst { it.id == selectedNode.id }
        val diag = state.service.diagnostics.nodes[selectedNode.id]
        val isBuiltIn = selectedNode.kind is NodeKind.Direct || selectedNode.kind is NodeKind.LocalCompat
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

        ModalBottomSheet(
            onDismissRequest = { detailNodeId = null },
            sheetState = sheetState,
            containerColor = colors.bg,
            contentColor = colors.fg,
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(selectedNode.name, style = MaterialTheme.typography.titleMedium, color = colors.fg)
                Text(describeNode(selectedNode), style = BootfiMonoStyle, color = colors.fgMuted)

                Column {
                    QuietRow(
                        title = stringResource(R.string.node_detail_stats),
                        trailing = {
                            Text(
                                text = stringResource(R.string.node_stats_line, diag?.successCount ?: 0, diag?.failureCount ?: 0),
                                style = BootfiMonoStyle,
                                color = colors.fgMuted,
                            )
                        },
                    )
                    diag?.capabilities?.declared?.let { decl ->
                        QuietRow(
                            title = stringResource(R.string.caps_declared, buildCapSummary(decl.tcp, decl.udp, decl.ipv6, decl.encryptedToNode)),
                            trailing = null,
                        )
                    }
                    diag?.capabilities?.verified?.let { ver ->
                        QuietRow(
                            title = stringResource(R.string.caps_verified, buildCapSummary(ver.tcp, ver.udp, ver.ipv6, ver.encryptedToNode)),
                            showDivider = false,
                            trailing = null,
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            detailNodeId = null
                            onProbeNode(selectedNode)
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_probe))
                    }
                    if (!isBuiltIn) {
                        OutlinedButton(
                            onClick = {
                                detailNodeId = null
                                editingNode = selectedNode
                                showEditorSheet = true
                            },
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(colors.borderWidth, colors.borderStrong),
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) {
                            Text(stringResource(R.string.action_edit), color = colors.fg)
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { onMoveNodePriority(selectedNode.id, -1) },
                        enabled = sortedIdx > 0,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Icon(Icons.Outlined.ArrowUpward, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.node_move_up))
                    }
                    OutlinedButton(
                        onClick = { onMoveNodePriority(selectedNode.id, 1) },
                        enabled = sortedIdx in 0 until sortedNodes.lastIndex,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Icon(Icons.Outlined.ArrowDownward, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.node_move_down))
                    }
                    if (selectedNode.id != "direct" && !isBuiltIn) {
                        OutlinedButton(
                            onClick = { pendingDeleteNode = selectedNode },
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(colors.borderWidth, colors.errFg),
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Delete,
                                contentDescription = stringResource(R.string.action_delete),
                                tint = colors.errFg,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(14.dp))
            }
        }
    }

    pendingDeleteNode?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteNode = null },
            containerColor = colors.surfaceElev,
            title = { Text("${stringResource(R.string.action_delete)}?", color = colors.fg) },
            text = { Text(target.name, color = colors.fgMuted) },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDeleteNode = null
                        detailNodeId = null
                        onDeleteNode(target.id)
                    },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.action_delete), color = colors.errFg, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { pendingDeleteNode = null },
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
                showEditorSheet = false
                editingNode = null
            },
            sheetState = sheetState,
            containerColor = colors.bg,
            contentColor = colors.fg,
        ) {
            NodeEditorSheetContent(
                initial = editingNode,
                onGetSecret = onGetSecret,
                onSave = { node, secretsMap ->
                    onSaveNode(node, secretsMap)
                    showEditorSheet = false
                    editingNode = null
                },
            )
        }
    }

    if (showImportSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showImportSheet = false },
            sheetState = sheetState,
            containerColor = colors.bg,
            contentColor = colors.fg,
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.import_node_title), style = MaterialTheme.typography.titleMedium, color = colors.fg)
                OutlinedTextField(
                    value = importText,
                    onValueChange = { importText = it },
                    label = { Text(stringResource(R.string.import_node_hint)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 4,
                    maxLines = 8,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            if (onImportNodeText(importText)) {
                                importText = ""
                                showImportSheet = false
                            }
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_apply))
                    }
                    OutlinedButton(
                        onClick = { openConfLauncher.launch(arrayOf("*/*")) },
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Icon(Icons.Outlined.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.action_import_file), color = colors.fg)
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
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
private fun NodeEditorSheetContent(
    initial: NodeConfig?,
    onGetSecret: (String?) -> String,
    onSave: (NodeConfig, Map<String, String>) -> Unit,
) {
    val colors = LocalBootfiColors.current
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
    var showWgAdvanced by remember { mutableStateOf(false) }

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
    var showSecret by remember { mutableStateOf(false) }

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
    var validationError by remember { mutableStateOf<String?>(null) }

    val errHostPort = stringResource(R.string.field_err_host_port)
    val errWgPub = stringResource(R.string.field_err_wg_pub)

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
            QuietSegmentedRow(
                items = NewNodeType.entries.map { it to it.name },
                selected = type,
                onSelect = { t ->
                    type = t
                    port = when (t) {
                        NewNodeType.WIREGUARD -> "51820"
                        NewNodeType.SOCKS5 -> "1080"
                        NewNodeType.HTTPS -> "443"
                        NewNodeType.HTTP -> "8080"
                    }
                    validationError = null
                },
            )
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

        if (type == NewNodeType.WIREGUARD) {
            OutlinedTextField(
                value = wgPeerPub,
                onValueChange = { wgPeerPub = it },
                label = { Text(stringResource(R.string.field_wg_peer_pub)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = wgPriv,
                onValueChange = { wgPriv = it },
                label = { Text(stringResource(R.string.field_wg_priv)) },
                textStyle = BootfiMonoStyle,
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showSecret = !showSecret }) {
                        Icon(
                            imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = null,
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            QuietRow(
                title = stringResource(R.string.wg_advanced_section),
                showDivider = showWgAdvanced,
                onClick = { showWgAdvanced = !showWgAdvanced },
                trailing = {
                    Icon(
                        imageVector = if (showWgAdvanced) Icons.Outlined.KeyboardArrowUp else Icons.Outlined.KeyboardArrowDown,
                        contentDescription = null,
                        tint = colors.fgMuted,
                    )
                },
            )
            if (showWgAdvanced) {
                OutlinedTextField(
                    value = wgPsk,
                    onValueChange = { wgPsk = it },
                    label = { Text(stringResource(R.string.field_wg_psk)) },
                    textStyle = BootfiMonoStyle,
                    visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = wgLocalV4,
                        onValueChange = { wgLocalV4 = it },
                        label = { Text(stringResource(R.string.field_wg_local_v4)) },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgLocalV6,
                        onValueChange = { wgLocalV6 = it },
                        label = { Text(stringResource(R.string.field_wg_local_v6)) },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                OutlinedTextField(
                    value = wgAllowedIps,
                    onValueChange = { wgAllowedIps = it },
                    label = { Text(stringResource(R.string.field_wg_allowed_ips)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = wgKeepalive,
                        onValueChange = { wgKeepalive = it },
                        label = { Text(stringResource(R.string.field_wg_keepalive)) },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = wgMtu,
                        onValueChange = { wgMtu = it },
                        label = { Text(stringResource(R.string.field_wg_mtu)) },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
            }
        } else {
            if (type == NewNodeType.HTTPS) {
                OutlinedTextField(
                    value = sniOverride,
                    onValueChange = { sniOverride = it },
                    label = { Text(stringResource(R.string.field_sni_override)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text(stringResource(R.string.field_username_opt)) },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.field_password_opt)) },
                    textStyle = BootfiMonoStyle,
                    visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showSecret = !showSecret }) {
                            Icon(
                                imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = null,
                            )
                        }
                    },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }
            Column {
                QuietSwitchRow(
                    title = stringResource(R.string.field_allow_ipv6),
                    checked = allowIpv6,
                    onCheckedChange = { allowIpv6 = it },
                )
                if (type == NewNodeType.SOCKS5) {
                    QuietSwitchRow(
                        title = stringResource(R.string.field_udp_associate),
                        checked = udpAssociate,
                        onCheckedChange = { udpAssociate = it },
                    )
                    QuietSwitchRow(
                        title = stringResource(R.string.field_remote_dns),
                        checked = remoteDns,
                        onCheckedChange = { remoteDns = it },
                    )
                }
                if (type == NewNodeType.SOCKS5 || type == NewNodeType.HTTP) {
                    QuietSwitchRow(
                        title = stringResource(R.string.field_plaintext_auth),
                        checked = allowPlaintextAuth,
                        onCheckedChange = { allowPlaintextAuth = it },
                        showDivider = false,
                    )
                }
                if (type == NewNodeType.HTTPS) {
                    QuietSwitchRow(
                        title = stringResource(R.string.field_classical_curves),
                        checked = allowClassicalCurves,
                        onCheckedChange = { allowClassicalCurves = it },
                        showDivider = false,
                    )
                }
            }
        }

        validationError?.let {
            Text(text = it, color = colors.errFg, style = MaterialTheme.typography.labelMedium)
        }

        Button(
            onClick = {
                val trimmedHost = host.trim()
                val portNum = port.toIntOrNull()
                if (trimmedHost.isEmpty() || portNum == null || portNum !in 1..65535) {
                    validationError = errHostPort
                    return@Button
                }
                if (type == NewNodeType.WIREGUARD && wgPeerPub.trim().isEmpty()) {
                    validationError = errWgPub
                    return@Button
                }
                validationError = null

                val id = initial?.id ?: ("node_" + UUID.randomUUID().toString().take(8))
                val prioNum = priority.toIntOrNull()?.coerceIn(1, 10_000) ?: 20
                val displayName = name.ifBlank { "${type.name} · $trimmedHost" }
                val secrets = linkedMapOf<String, String>()

                val kind = when (type) {
                    NewNodeType.WIREGUARD -> {
                        val privRef = initWg?.privateKeyRef ?: "${id}_priv"
                        if (wgPriv.isNotBlank()) secrets[privRef] = wgPriv.trim()
                        val pskRef = if (wgPsk.isNotBlank()) {
                            (initWg?.presharedKeyRef ?: "${id}_psk").also { secrets[it] = wgPsk.trim() }
                        } else {
                            null
                        }
                        val allowed = wgAllowedIps.split(',').map { it.trim() }.filter { it.isNotEmpty() }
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
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(stringResource(R.string.action_save))
        }
        Spacer(modifier = Modifier.height(14.dp))
    }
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
