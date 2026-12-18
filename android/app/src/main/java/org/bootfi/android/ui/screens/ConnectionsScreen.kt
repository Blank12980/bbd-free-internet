package org.bootfi.android.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.ProfileSchemaCodec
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
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.NodesSkeleton
import org.bootfi.android.ui.components.QuietChip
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

private enum class NewNodeType { WIREGUARD, SOCKS5, HTTPS, HTTP, WSS_RELAY }

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ConnectionsScreen(
    state: MainUiState,
    onToggleNode: (String) -> Unit,
    onMoveNodePriority: (String, Int) -> Unit,
    onDeleteNode: (String) -> Unit,
    onProbeNode: (NodeConfig) -> Unit,
    onProbeAllNodes: () -> Unit,
    onSaveNode: (NodeConfig, Map<String, String>) -> Unit,
    onSaveWssRelay: (
        existingId: String?,
        name: String,
        url: String,
        authToken: String?,
        clearToken: Boolean,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        allowIpv6: Boolean,
    ) -> Unit = { _, _, _, _, _, _, _, _ -> },
    onGetSecret: (String?) -> String,
    onGetSecretStatus: (String?) -> SecretReadResult = { SecretReadResult.Missing },
    onImportNodeText: (String) -> Boolean,
    onImportNodeUri: (Uri, (Boolean, String?) -> Unit) -> Unit = { _, _ -> },
    onCancelImport: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)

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
            onImportNodeUri(uri) { ok, failedText ->
                if (ok) {
                    showImportSheet = false
                    importText = ""
                } else if (!failedText.isNullOrBlank()) {
                    importText = failedText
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
        QuietSectionHeader(title = stringResource(R.string.home_nodes_card))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            OutlinedButton(
                onClick = onProbeAllNodes,
                enabled = pp == null && sortedNodes.isNotEmpty(),
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                if (pp != null) {
                    QuietSpinner(color = colors.fg, reducedMotion = state.dev.reducedMotion)
                } else {
                    Icon(Icons.Outlined.MonitorHeart, contentDescription = null, tint = colors.fg, modifier = Modifier.size(16.dp))
                }
                Spacer(Modifier.width(6.dp))
                Text(
                    text = if (pp != null) "${pp.done}/${pp.total}…" else stringResource(R.string.action_probe_all),
                    color = colors.fg,
                    maxLines = 1,
                )
            }
            OutlinedButton(
                onClick = { showImportSheet = true },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.action_import_uri), color = colors.accentFg, maxLines = 1)
            }
            OutlinedButton(
                onClick = {
                    editingNode = null
                    showEditorSheet = true
                },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.accentBorder),
                modifier = Modifier.heightIn(min = 44.dp),
            ) {
                Text("+ ${stringResource(R.string.action_add_node)}", color = colors.accentFg, maxLines = 1)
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
                        probe != null && probe.serviceChecks.isNotEmpty() -> {
                            val okCount = probe.serviceChecks.count { it.ok }
                            val total = probe.serviceChecks.size
                            when {
                                okCount == total -> {
                                    val rttPart = probe.rttMs?.let { " · ${it} ms" }.orEmpty()
                                    "${stringResource(R.string.node_reach_ok)}$rttPart" to SemanticTone.PROTECTED
                                }
                                okCount > 0 -> stringResource(R.string.node_reach_partial_fmt, okCount, total) to SemanticTone.WARNING
                                else -> stringResource(R.string.node_reach_blocked) to SemanticTone.BLOCKED
                            }
                        }
                        probe != null && probe.ok -> "${stringResource(R.string.node_reach_ok)} · ${probe.rttMs ?: 0} ms" to SemanticTone.PROTECTED
                        probe != null && !probe.ok -> BootfiErrorTranslator.translateError(
                            probe.error ?: stringResource(R.string.probe_failed),
                            isRussian,
                        ) to SemanticTone.BLOCKED
                        !node.enabled -> stringResource(R.string.disabled) to SemanticTone.NEUTRAL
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
                            verticalArrangement = Arrangement.spacedBy(4.dp),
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
                            val nodeMissingKey = when (val k = node.kind) {
                                is NodeKind.WireGuard -> k.privateKeyRef in state.missingSecretRefs ||
                                    ProfileSchemaCodec.isUnboundImportRef(k.privateKeyRef)
                                is NodeKind.Socks5 -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                                is NodeKind.HttpProxy -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                                is NodeKind.HttpsProxy -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                                is NodeKind.WssRelay -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                                is NodeKind.XhttpRelay -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                                is NodeKind.XdriveRelay -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                                is NodeKind.WasmTransport -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                                is NodeKind.ProxyPool -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                                is NodeKind.DnsTunnel -> false
                                else -> false
                            }
                            if (nodeMissingKey) {
                                InlineStatusTag(
                                    text = stringResource(R.string.secret_missing_badge),
                                    tone = SemanticTone.WARNING,
                                )
                            }
                            if (!node.enabled) {
                                InlineStatusTag(
                                    text = stringResource(R.string.disabled),
                                    tone = SemanticTone.NEUTRAL,
                                )
                            }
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
                            if (probe != null && probe.serviceChecks.isNotEmpty()) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    probe.serviceChecks.forEach { chk ->
                                        val svcText = if (chk.ok) {
                                            "${chk.service} ✓ ${chk.rttMs ?: 0}ms"
                                        } else {
                                            "${chk.service} ✗"
                                        }
                                        Row(
                                            modifier = Modifier
                                                .background(colors.surface, RoundedCornerShape(6.dp))
                                                .border(colors.borderWidth, colors.border, RoundedCornerShape(6.dp))
                                                .padding(horizontal = 6.dp, vertical = 3.dp),
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            StatusDot(tone = if (chk.ok) SemanticTone.PROTECTED else SemanticTone.BLOCKED)
                                            Text(
                                                text = svcText,
                                                style = BootfiMonoStyle,
                                                color = if (chk.ok) colors.fg else colors.errFg,
                                            )
                                        }
                                    }
                                }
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
            enabled = pp == null && sortedNodes.isNotEmpty(),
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
                    (selectedNode.kind as? NodeKind.WireGuard)?.obfuscation?.let { awg ->
                        QuietRow(
                            title = stringResource(R.string.wg_awg_detail_label),
                            trailing = {
                                Text(
                                    text = "Jc=${awg.jc} (${awg.jmin}–${awg.jmax}) · S1=${awg.s1} S2=${awg.s2} · H=${awg.h1}/${awg.h2}/${awg.h3}/${awg.h4}",
                                    style = BootfiMonoStyle,
                                    color = colors.accentFg,
                                )
                            },
                        )
                    }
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

                val selectedProbe = state.probeResults[selectedNode.id]
                if (selectedProbe != null && selectedProbe.serviceChecks.isNotEmpty()) {
                    QuietSectionHeader(title = stringResource(R.string.node_services_title), showTopDivider = true)
                    Column {
                        selectedProbe.serviceChecks.forEachIndexed { cIdx, chk ->
                            val detailLine = buildString {
                                append(chk.host)
                                chk.strategy?.let { append(" · $it") }
                                chk.detail?.let { rawDet ->
                                    append("\n")
                                    append(BootfiErrorTranslator.translateError(rawDet, isRussian))
                                }
                            }
                            QuietRow(
                                title = chk.service,
                                subtitle = detailLine,
                                monoSubtitle = true,
                                showDivider = cIdx < selectedProbe.serviceChecks.lastIndex,
                                trailing = {
                                    InlineStatusTag(
                                        text = if (chk.ok) {
                                            chk.rttMs?.let { "${it} ms" } ?: stringResource(R.string.node_reach_ok)
                                        } else {
                                            stringResource(R.string.node_reach_blocked)
                                        },
                                        tone = if (chk.ok) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
                                        mono = true,
                                    )
                                },
                            )
                        }
                    }
                }

                if (state.importBusy) {
                    OutlinedButton(
                        onClick = onCancelImport,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_cancel), color = colors.errFg)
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

                if (state.importBusy) {
                    OutlinedButton(
                        onClick = onCancelImport,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_cancel), color = colors.errFg)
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
                onGetSecretStatus = onGetSecretStatus,
                onSaveWssRelay = { existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6 ->
                    onSaveWssRelay(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6)
                    showEditorSheet = false
                    editingNode = null
                },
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
                if (state.importBusy) {
                    OutlinedButton(
                        onClick = onCancelImport,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                    ) {
                        Text(stringResource(R.string.action_cancel), color = colors.errFg)
                    }
                }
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NodeEditorSheetContent(
    initial: NodeConfig?,
    onGetSecret: (String?) -> String,
    onGetSecretStatus: (String?) -> SecretReadResult,
    onSaveWssRelay: (
        existingId: String?,
        name: String,
        url: String,
        authToken: String?,
        clearToken: Boolean,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        allowIpv6: Boolean,
    ) -> Unit = { _, _, _, _, _, _, _, _ -> },
    onSave: (NodeConfig, Map<String, String>) -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    val initType = when (initial?.kind) {
        is NodeKind.WireGuard -> NewNodeType.WIREGUARD
        is NodeKind.Socks5 -> NewNodeType.SOCKS5
        is NodeKind.HttpsProxy -> NewNodeType.HTTPS
        is NodeKind.HttpProxy -> NewNodeType.HTTP
        is NodeKind.WssRelay -> NewNodeType.WSS_RELAY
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
    val wgPrivStatus = remember(initWg?.privateKeyRef) { onGetSecretStatus(initWg?.privateKeyRef) }
    val wgPskStatus = remember(initWg?.presharedKeyRef) { onGetSecretStatus(initWg?.presharedKeyRef) }
    var wgPeerPub by remember { mutableStateOf(initWg?.peerPublicKeyB64.orEmpty()) }
    var wgPriv by remember { mutableStateOf("") }
    var wgPsk by remember { mutableStateOf("") }
    var wgLocalV4 by remember { mutableStateOf(initWg?.localIpv4 ?: "10.0.0.2/32") }
    var wgLocalV6 by remember { mutableStateOf(initWg?.localIpv6.orEmpty()) }
    var wgAllowedIps by remember {
        mutableStateOf(initWg?.allowedIps?.joinToString(", ") ?: "0.0.0.0/0")
    }
    var wgKeepalive by remember { mutableStateOf((initWg?.keepaliveSecs ?: 25).toString()) }
    var wgMtu by remember { mutableStateOf((initWg?.mtu ?: 1280).toString()) }
    var showWgAdvanced by remember { mutableStateOf(false) }

    val initAwg = initWg?.obfuscation
    var awgEnabled by remember { mutableStateOf(initAwg != null) }
    var awgJc by remember { mutableStateOf((initAwg?.jc ?: 4).toString()) }
    var awgJmin by remember { mutableStateOf((initAwg?.jmin ?: 40).toString()) }
    var awgJmax by remember { mutableStateOf((initAwg?.jmax ?: 70).toString()) }
    var awgS1 by remember { mutableStateOf((initAwg?.s1 ?: 30).toString()) }
    var awgS2 by remember { mutableStateOf((initAwg?.s2 ?: 45).toString()) }
    var awgH1 by remember { mutableStateOf((initAwg?.h1 ?: 101_010L).toString()) }
    var awgH2 by remember { mutableStateOf((initAwg?.h2 ?: 202_020L).toString()) }
    var awgH3 by remember { mutableStateOf((initAwg?.h3 ?: 303_030L).toString()) }
    var awgH4 by remember { mutableStateOf((initAwg?.h4 ?: 404_040L).toString()) }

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
        is NodeKind.WssRelay -> k.authTokenRef
        is NodeKind.XhttpRelay -> k.authTokenRef
        is NodeKind.XdriveRelay -> k.authTokenRef
        is NodeKind.WasmTransport -> k.authTokenRef
        is NodeKind.ProxyPool -> k.authTokenRef
        else -> null
    }
    val pwStatus = remember(initPwRef) { onGetSecretStatus(initPwRef) }
    var username by remember { mutableStateOf(initUser) }
    var password by remember { mutableStateOf("") }
    var showSecret by remember { mutableStateOf(false) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                showSecret = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val initWss = initial?.kind as? NodeKind.WssRelay
    var wssUrl by remember { mutableStateOf(initWss?.url.orEmpty()) }
    var clearWssToken by remember { mutableStateOf(false) }
    var wssDesyncMode by remember { mutableStateOf(initWss?.desyncMode ?: TcpDesyncMode.AUTO) }

    var sniOverride by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.HttpsProxy -> k.sniOverride.orEmpty()
                is NodeKind.WssRelay -> k.sniOverride.orEmpty()
                is NodeKind.XhttpRelay -> k.sniOverride.orEmpty()
                is NodeKind.XdriveRelay -> k.sniOverride.orEmpty()
                is NodeKind.WasmTransport -> k.sniOverride.orEmpty()
                is NodeKind.ProxyPool -> k.sniOverride.orEmpty()
                else -> ""
            },
        )
    }
    var allowIpv6 by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.Socks5 -> k.allowIpv6
                is NodeKind.HttpProxy -> k.allowIpv6
                is NodeKind.HttpsProxy -> k.allowIpv6
                is NodeKind.WssRelay -> k.allowIpv6
                is NodeKind.XhttpRelay -> k.allowIpv6
                is NodeKind.XdriveRelay -> k.allowIpv6
                is NodeKind.WasmTransport -> k.allowIpv6
                is NodeKind.ProxyPool -> k.allowIpv6
                is NodeKind.DnsTunnel -> k.allowIpv6
                else -> false
            },
        )
    }
    var connectUdp by remember {
        mutableStateOf((initial?.kind as? NodeKind.HttpsProxy)?.connectUdp ?: false)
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
    val errWssUrl = stringResource(R.string.field_err_wss_url)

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
                                NewNodeType.WSS_RELAY -> "443"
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
        } else {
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

        if (type == NewNodeType.WIREGUARD) {
            OutlinedTextField(
                value = wgPeerPub,
                onValueChange = { wgPeerPub = it },
                label = { Text(stringResource(R.string.field_wg_peer_pub)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            val wgPrivStatusText = when {
                wgPriv.isNotBlank() -> stringResource(R.string.secret_status_replace)
                wgPrivStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
                wgPrivStatus is SecretReadResult.TemporarilyUnavailable || wgPrivStatus is SecretReadResult.Corrupted ->
                    stringResource(R.string.secret_status_unavailable)
                else -> stringResource(R.string.secret_status_unset)
            }
            OutlinedTextField(
                value = wgPriv,
                onValueChange = { wgPriv = it },
                label = { Text(stringResource(R.string.field_wg_priv)) },
                supportingText = { Text(wgPrivStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
                textStyle = BootfiMonoStyle,
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = {
                        if (!showSecret && wgPriv.isEmpty() && wgPrivStatus is SecretReadResult.Present) {
                            wgPriv = onGetSecret(initWg?.privateKeyRef)
                        }
                        showSecret = !showSecret
                    }) {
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
            QuietSwitchRow(
                title = stringResource(R.string.wg_awg_toggle),
                checked = awgEnabled,
                onCheckedChange = { awgEnabled = it },
                showDivider = awgEnabled,
            )
            if (awgEnabled) {
                Text(
                    text = stringResource(R.string.wg_awg_note),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgJc,
                        onValueChange = { awgJc = it },
                        label = { Text("Jc") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgJmin,
                        onValueChange = { awgJmin = it },
                        label = { Text("Jmin") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgJmax,
                        onValueChange = { awgJmax = it },
                        label = { Text("Jmax") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgS1,
                        onValueChange = { awgS1 = it },
                        label = { Text("S1") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgS2,
                        onValueChange = { awgS2 = it },
                        label = { Text("S2") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH1,
                        onValueChange = { awgH1 = it },
                        label = { Text("H1") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH2,
                        onValueChange = { awgH2 = it },
                        label = { Text("H2") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH3,
                        onValueChange = { awgH3 = it },
                        label = { Text("H3") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH4,
                        onValueChange = { awgH4 = it },
                        label = { Text("H4") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                TextButton(
                    onClick = {
                        val gen = NodeKind.AmneziaWgConfig.generateRandom()
                        awgJc = gen.jc.toString()
                        awgJmin = gen.jmin.toString()
                        awgJmax = gen.jmax.toString()
                        awgS1 = gen.s1.toString()
                        awgS2 = gen.s2.toString()
                        awgH1 = gen.h1.toString()
                        awgH2 = gen.h2.toString()
                        awgH3 = gen.h3.toString()
                        awgH4 = gen.h4.toString()
                        validationError = null
                    },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.wg_awg_randomize), color = colors.accentFg)
                }
            }
        } else if (type == NewNodeType.WSS_RELAY) {
            OutlinedTextField(
                value = sniOverride,
                onValueChange = { sniOverride = it },
                label = { Text(stringResource(R.string.field_sni_override)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            val tokStatusText = when {
                clearWssToken -> stringResource(R.string.secret_status_unset)
                password.isNotBlank() -> stringResource(R.string.secret_status_replace)
                pwStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
                pwStatus is SecretReadResult.TemporarilyUnavailable || pwStatus is SecretReadResult.Corrupted ->
                    stringResource(R.string.secret_status_unavailable)
                else -> stringResource(R.string.secret_status_unset)
            }
            OutlinedTextField(
                value = password,
                onValueChange = {
                    password = it
                    if (it.isNotBlank()) clearWssToken = false
                },
                label = { Text(stringResource(R.string.field_wss_token_opt)) },
                supportingText = { Text(tokStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
                textStyle = BootfiMonoStyle,
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = {
                        if (!showSecret && password.isEmpty() && pwStatus is SecretReadResult.Present) {
                            password = onGetSecret(initPwRef)
                        }
                        showSecret = !showSecret
                    }) {
                        Icon(
                            imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = null,
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            if (initPwRef != null) {
                QuietSwitchRow(
                    title = stringResource(R.string.field_wss_clear_token),
                    checked = clearWssToken,
                    onCheckedChange = {
                        clearWssToken = it
                        if (it) password = ""
                    },
                )
            }
            QuietSwitchRow(
                title = stringResource(R.string.field_allow_ipv6),
                checked = allowIpv6,
                onCheckedChange = { allowIpv6 = it },
            )
            Text(
                text = stringResource(R.string.field_wss_desync_mode),
                style = MaterialTheme.typography.labelMedium,
                color = colors.fgMuted,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf(
                    TcpDesyncMode.AUTO,
                    TcpDesyncMode.SPLIT,
                    TcpDesyncMode.RAW_SPLIT,
                    TcpDesyncMode.DISORDER,
                    TcpDesyncMode.OOB,
                ).forEach { mode ->
                    QuietChip(
                        label = mode.name.lowercase(),
                        selected = wssDesyncMode == mode,
                        onClick = { wssDesyncMode = mode },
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
                val pwStatusText = when {
                    password.isNotBlank() -> stringResource(R.string.secret_status_replace)
                    pwStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
                    pwStatus is SecretReadResult.TemporarilyUnavailable || pwStatus is SecretReadResult.Corrupted ->
                        stringResource(R.string.secret_status_unavailable)
                    else -> stringResource(R.string.secret_status_unset)
                }
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.field_password_opt)) },
                    supportingText = { Text(pwStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
                    textStyle = BootfiMonoStyle,
                    visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = {
                            if (!showSecret && password.isEmpty() && pwStatus is SecretReadResult.Present) {
                                password = onGetSecret(initPwRef)
                            }
                            showSecret = !showSecret
                        }) {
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
                        title = stringResource(R.string.field_connect_udp),
                        checked = connectUdp,
                        onCheckedChange = { connectUdp = it },
                    )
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
                if (type == NewNodeType.WSS_RELAY) {
                    val trimmedUrl = wssUrl.trim()
                    if (!trimmedUrl.startsWith("wss://", ignoreCase = true) || trimmedUrl.length <= 6) {
                        validationError = errWssUrl
                        return@Button
                    }
                    validationError = null
                    val displayName = name.trim().ifBlank { "WSS Relay" }
                    onSaveWssRelay(
                        initial?.id,
                        displayName,
                        trimmedUrl,
                        password.trim().ifEmpty { null },
                        clearWssToken,
                        sniOverride.trim().ifEmpty { null },
                        wssDesyncMode,
                        allowIpv6,
                    )
                    return@Button
                }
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
                val parsedAwg = if (type == NewNodeType.WIREGUARD && awgEnabled) {
                    val jcVal = awgJc.trim().toIntOrNull()
                    val jminVal = awgJmin.trim().toIntOrNull()
                    val jmaxVal = awgJmax.trim().toIntOrNull()
                    val s1Val = awgS1.trim().toIntOrNull()
                    val s2Val = awgS2.trim().toIntOrNull()
                    val h1Val = awgH1.trim().toLongOrNull()
                    val h2Val = awgH2.trim().toLongOrNull()
                    val h3Val = awgH3.trim().toLongOrNull()
                    val h4Val = awgH4.trim().toLongOrNull()
                    if (jcVal == null || jminVal == null || jmaxVal == null ||
                        s1Val == null || s2Val == null ||
                        h1Val == null || h2Val == null || h3Val == null || h4Val == null
                    ) {
                        validationError = context.getString(R.string.field_err_awg_invalid, "Jc/Jmin/Jmax/S1/S2/H1-H4")
                        return@Button
                    }
                    val candidate = NodeKind.AmneziaWgConfig(
                        jc = jcVal,
                        jmin = jminVal,
                        jmax = jmaxVal,
                        s1 = s1Val,
                        s2 = s2Val,
                        h1 = h1Val,
                        h2 = h2Val,
                        h3 = h3Val,
                        h4 = h4Val,
                    )
                    val err = candidate.validate()
                    if (err != null) {
                        validationError = context.getString(R.string.field_err_awg_invalid, err)
                        return@Button
                    }
                    candidate
                } else {
                    null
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
                        val pskRef = when {
                            wgPsk.isNotBlank() ->
                                (initWg?.presharedKeyRef ?: "${id}_psk").also { secrets[it] = wgPsk.trim() }
                            initWg?.presharedKeyRef != null -> initWg.presharedKeyRef
                            else -> null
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
                            obfuscation = parsedAwg,
                        )
                    }
                    NewNodeType.SOCKS5 -> {
                        val pwRef = when {
                            password.isNotBlank() ->
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            initPwRef != null -> initPwRef
                            else -> null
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
                        val pwRef = when {
                            password.isNotBlank() ->
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            initPwRef != null -> initPwRef
                            else -> null
                        }
                        NodeKind.HttpsProxy(
                            host = trimmedHost,
                            port = portNum,
                            sniOverride = sniOverride.trim().ifEmpty { null },
                            username = username.takeIf { it.isNotBlank() },
                            passwordRef = pwRef,
                            allowIpv6 = allowIpv6,
                            allowClassicalCurvesFallback = allowClassicalCurves,
                            connectUdp = connectUdp,
                        )
                    }
                    NewNodeType.HTTP -> {
                        val pwRef = when {
                            password.isNotBlank() ->
                                (initPwRef ?: "${id}_pw").also { secrets[it] = password }
                            initPwRef != null -> initPwRef
                            else -> null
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
                    NewNodeType.WSS_RELAY -> NodeKind.WssRelay(url = wssUrl.trim())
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
            "AmneziaWG ${k.endpointHost}:${k.endpointPort} · Jc=${awg.jc} S=${awg.s1}/${awg.s2}"
        } else {
            "WireGuard ${k.endpointHost}:${k.endpointPort} · ${k.localIpv4 ?: k.localIpv6.orEmpty()}"
        }
    }
    is NodeKind.Socks5 ->
        "SOCKS5 ${k.host}:${k.port} (UDP=${k.udpAssociate}, RemoteDNS=${k.remoteDns})"
    is NodeKind.HttpProxy -> "HTTP CONNECT ${k.host}:${k.port}"
    is NodeKind.HttpsProxy -> "HTTPS CONNECT ${k.host}:${k.port}" + if (k.connectUdp) " + UDP" else ""
    is NodeKind.WssRelay -> "WSS Relay · ${k.url}"
    is NodeKind.XhttpRelay -> "XHTTP Relay · ${k.url}"
    is NodeKind.XdriveRelay -> "XDRIVE Relay · ${k.putUrlTemplate}"
    is NodeKind.WasmTransport -> "W.A.T.E.R. WASM · ${k.upstreamUrl}"
    is NodeKind.ProxyPool -> "ProxyPool (${k.poolKind.name}) · ${k.sourceUrl}"
    is NodeKind.DnsTunnel -> "DNS Tunnel (${k.transport.name}) · ${k.domain}"
}
