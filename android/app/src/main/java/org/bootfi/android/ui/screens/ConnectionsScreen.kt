package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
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
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ArrowDownward
import androidx.compose.material.icons.outlined.ArrowUpward
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.FileCopy
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Router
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiExtendedFab
import org.bootfi.android.ui.components.BootfiGhostButton
import org.bootfi.android.ui.components.BootfiSheetHeader
import org.bootfi.android.ui.components.BootfiStatTile
import org.bootfi.android.ui.components.BootfiSwitch
import org.bootfi.android.ui.components.BootfiTextField
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.LocalBootfiBurstController
import org.bootfi.android.ui.components.NodeRttSparkCanvas
import org.bootfi.android.ui.components.NodeTopologyCanvas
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
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

private enum class NewNodeType {
    WIREGUARD,
    SOCKS5,
    HTTPS,
    HTTP,
    WSS_RELAY,
    VLESS,
    HYSTERIA2,
    WARP,
    TRUST_TUNNEL,
    ANY_TLS,
    TURN_RELAY,
    WEBRTC_SFU,
    XHTTP_RELAY,
    XDRIVE_RELAY,
    WASM_TRANSPORT,
    PROXY_POOL,
    DNS_TUNNEL,
}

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
        backupUrls: List<String>?,
        priority: Int?,
    ) -> Unit = { _, _, _, _, _, _, _, _, _, _ -> },
    onGetSecret: (String?) -> String,
    onGetSecretStatus: (String?) -> SecretReadResult = { SecretReadResult.Missing },
    onImportNodeText: (String) -> Boolean,
    onImportNodeUri: (Uri, (Boolean, String?) -> Unit) -> Unit = { _, _ -> },
    onCancelImport: () -> Unit = {},
    onOpenWizard: (WizardView) -> Unit = {},
    onDuplicateNode: (String) -> Unit = {},
    onCopySafeNode: (String) -> String? = { null },
    onLoadSecretStates: suspend (List<String>) -> Map<String, SecretReadResult> = { emptyMap() },
    onClearRequestedNodeEditor: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val burstController = LocalBootfiBurstController.current
    val isRussian = isRussianLocale()

    var detailNodeId by remember { mutableStateOf<String?>(null) }
    var nodeSearch by remember { mutableStateOf("") }
    var nodeCategory by remember { mutableStateOf("all") }
    var editingNode by remember { mutableStateOf<NodeConfig?>(null) }
    var showEditorSheet by remember { mutableStateOf(false) }
    var pendingDeleteNode by remember { mutableStateOf<NodeConfig?>(null) }

    LaunchedEffect(state.requestedNodeEditorId) {
        val req = state.requestedNodeEditorId ?: return@LaunchedEffect
        editingNode = if (req == "__new__") null else state.profile.nodes.firstOrNull { it.id == req }
        showEditorSheet = true
        onClearRequestedNodeEditor()
    }

    val sortedNodes = remember(state.profile.nodes) { state.profile.nodes.sortedBy { it.priority } }
    val pp = state.probeAllProgress

    val filteredNodes = remember(sortedNodes, nodeSearch, nodeCategory, state.probeResults, state.service.diagnostics.nodes) {
        sortedNodes.filter { n ->
            val desc = describeNode(n)
            val matchesSearch = nodeSearch.isBlank() ||
                n.name.contains(nodeSearch, ignoreCase = true) ||
                desc.contains(nodeSearch, ignoreCase = true)
            val matchesCat = when (nodeCategory) {
                "workers" -> n.kind is NodeKind.WssRelay ||
                    n.kind is NodeKind.XhttpRelay ||
                    n.kind is NodeKind.XdriveRelay ||
                    n.kind is NodeKind.Warp ||
                    n.kind is NodeKind.TurnRelay ||
                    n.kind is NodeKind.WebRtcSfu ||
                    n.kind is NodeKind.WasmTransport ||
                    n.kind is NodeKind.DnsTunnel
                "proxy" -> n.kind is NodeKind.Socks5 || n.kind is NodeKind.HttpProxy || n.kind is NodeKind.HttpsProxy || n.kind is NodeKind.ProxyPool
                "vpn" -> n.kind is NodeKind.WireGuard || n.kind is NodeKind.Vless || n.kind is NodeKind.Hysteria2 || n.kind is NodeKind.AnyTls || n.kind is NodeKind.TrustTunnel
                "healthy" -> {
                    val probe = state.probeResults[n.id]
                    val diagHealth = state.service.diagnostics.nodes[n.id]?.parsedHealth()?.first
                    val okByProbe = if (probe != null) probe.ok else (diagHealth == NodeHealthBadge.HEALTHY)
                    n.enabled && okByProbe && diagHealth != NodeHealthBadge.COOLDOWN && diagHealth != NodeHealthBadge.NEEDS_FIX
                }
                else -> true
            }
            matchesSearch && matchesCat
        }
    }

    val nodeHealthMap = remember(sortedNodes, state.probeResults, state.service.diagnostics.nodes) {
        sortedNodes.associate { n ->
            val probe = state.probeResults[n.id]
            val diagHealth = state.service.diagnostics.nodes[n.id]?.parsedHealth()?.first
            val key = when {
                !n.enabled -> "off"
                diagHealth == NodeHealthBadge.COOLDOWN -> "cooldown"
                diagHealth == NodeHealthBadge.NEEDS_FIX -> "needs_fix"
                probe != null -> if (probe.ok) "healthy" else "needs_fix"
                diagHealth == NodeHealthBadge.HEALTHY -> "healthy"
                else -> "unknown"
            }
            n.id to key
        }
    }
    val nodeRttMap = remember(sortedNodes, state.probeResults, state.service.diagnostics.nodes) {
        buildMap {
            sortedNodes.forEach { n ->
                val rtt = state.probeResults[n.id]?.rttMs ?: state.service.diagnostics.nodes[n.id]?.lastRttMs
                if (rtt != null && rtt > 0) put(n.id, rtt)
            }
        }
    }
    val nodeEncryptedMap = remember(sortedNodes, state.service.diagnostics.nodes) {
        sortedNodes.associate { n ->
            val diag = state.service.diagnostics.nodes[n.id]
            val enc = diag?.capabilities?.verified?.encryptedToNode
                ?: diag?.capabilities?.declared?.encryptedToNode
                ?: (n.kind !is NodeKind.Direct && n.kind !is NodeKind.LocalCompat && n.kind !is NodeKind.HttpProxy)
            n.id to enc
        }
    }
    val boundPackNodeIds = remember(state.profile.domainProfiles) {
        buildSet {
            state.profile.domainProfiles.forEach { dp ->
                dp.rules.forEach { r ->
                    (r.action as? org.bootfi.android.model.DomainRouteAction.Node)?.nodeId?.let(::add)
                }
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 88.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Topology Card
            item(key = "topology") {
                BootfiCard(
                    kicker = stringResource(R.string.home_nodes_card),
                    title = if (isRussian) "Топология (18 протоколов)" else "Topology (18 protocols)",
                    trailing = {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            BootfiGhostButton(
                                text = if (isRussian) "Лучший" else "Best",
                                icon = Icons.Outlined.Bolt,
                                enabled = sortedNodes.isNotEmpty(),
                                compact = true,
                                onClick = {
                                    val best = sortedNodes
                                        .filter { n ->
                                            val diagH = state.service.diagnostics.nodes[n.id]?.parsedHealth()?.first
                                            val pr = state.probeResults[n.id]
                                            n.enabled &&
                                                n.kind !is NodeKind.Direct &&
                                                diagH != NodeHealthBadge.COOLDOWN &&
                                                diagH != NodeHealthBadge.NEEDS_FIX &&
                                                (pr?.ok != false)
                                        }
                                        .minByOrNull { nodeRttMap[it.id] ?: Int.MAX_VALUE }
                                    if (best != null) {
                                        detailNodeId = best.id
                                        burstController?.emit(colors.okFg)
                                    }
                                },
                            )
                            BootfiTonalButton(
                                text = if (pp != null) "${pp.done}/${pp.total}" else (if (isRussian) "Проверить" else "Probe"),
                                icon = if (pp == null) Icons.Outlined.MonitorHeart else null,
                                enabled = pp == null && sortedNodes.isNotEmpty(),
                                compact = true,
                                onClick = onProbeAllNodes,
                            )
                        }
                    },
                ) {
                    if (sortedNodes.isNotEmpty()) {
                        NodeTopologyCanvas(
                            nodes = sortedNodes,
                            selectedNodeId = detailNodeId,
                            reducedMotion = state.dev.reducedMotion,
                            slowMotion = state.dev.slowMotion,
                            onSelectNode = { nid -> detailNodeId = nid },
                            nodeHealthMap = nodeHealthMap,
                            nodeRttMap = nodeRttMap,
                            nodeEncryptedMap = nodeEncryptedMap,
                            nodeProbeWave = pp?.done ?: 0,
                            boundPackNodeIds = boundPackNodeIds,
                            modifier = Modifier.fillMaxWidth().height(344.dp),
                        )
                    }
                    // Semantic topology legend (.topo-legend) matching canvas colors
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.surfaceContainer)
                            .border(colors.borderWidth, colors.border, RoundedCornerShape(10.dp))
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        listOf(
                            (if (isRussian) "AI/Соц. · VPN" else "AI/Social · VPN") to colors.okFg,
                            "Base / DPI" to colors.accentFg,
                            "Direct / LAN" to colors.cyanFg,
                            (if (isRussian) "Пауза" else "Cooldown") to colors.warnFg,
                            "Needs Fix" to colors.errFg,
                        ).forEach { (lbl, col) ->
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Box(Modifier.size(7.dp).background(col, CircleShape))
                                Text(lbl, style = BootfiMonoStyle.copy(fontSize = 11.sp), color = colors.fgMuted)
                            }
                        }
                    }
                    // 4 Icon wizard chips
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        QuietChip(
                            label = if (isRussian) "CF Worker" else "CF Worker",
                            selected = false,
                            leadingIcon = Icons.Outlined.Cloud,
                            onClick = { onOpenWizard(WizardView.CF_WORKER) },
                        )
                        QuietChip(
                            label = if (isRussian) "Прокси" else "Proxy",
                            selected = false,
                            leadingIcon = Icons.Outlined.Router,
                            onClick = { onOpenWizard(WizardView.PROXY) },
                        )
                        QuietChip(
                            label = if (isRussian) "Импорт / QR" else "Import / QR",
                            selected = false,
                            leadingIcon = Icons.Outlined.QrCodeScanner,
                            onClick = { onOpenWizard(WizardView.SMART_IMPORT) },
                        )
                        QuietChip(
                            label = "WARP",
                            selected = false,
                            leadingIcon = Icons.Outlined.Bolt,
                            onClick = { onOpenWizard(WizardView.WARP) },
                        )
                    }
                    if (pp != null) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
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
                }
            }

            // Carded search + 5 filter chips
            item(key = "filters") {
                BootfiCard(contentPadding = 12.dp) {
                    BootfiTextField(
                        value = nodeSearch,
                        onValueChange = { nodeSearch = it },
                        label = stringResource(R.string.v2_nodes_search_hint),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf(
                            "all" to (if (isRussian) "Все" else "All"),
                            "workers" to "Workers",
                            "proxy" to (if (isRussian) "Прокси" else "Proxy"),
                            "vpn" to "VPN",
                            "healthy" to (if (isRussian) "Рабочие" else "Healthy"),
                        ).forEach { (id, lbl) ->
                            QuietChip(lbl, nodeCategory == id) { nodeCategory = id }
                        }
                    }
                }
            }

            if (state.isSkeletonForced) {
                item(key = "skeleton") {
                    NodesSkeleton(
                        reducedMotion = state.dev.reducedMotion,
                        slowMotion = state.dev.slowMotion,
                    )
                }
            } else if (filteredNodes.isEmpty()) {
                item(key = "empty") {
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
                }
            } else {
                items(filteredNodes, key = { it.id }) { node ->
                    val probe = state.probeResults[node.id]
                    val probing = node.id in state.probingNodes
                    val diag = state.service.diagnostics.nodes[node.id]
                    val (healthBadge, cooldownUntil) = diag?.parsedHealth() ?: (NodeHealthBadge.UNKNOWN to null)
                    val nodeDesc = remember(node) { describeNode(node) }
                    val protoLabel = remember(node.kind) {
                        when (node.kind) {
                            is NodeKind.Direct -> "DIRECT"
                            is NodeKind.LocalCompat -> "DPI"
                            is NodeKind.WireGuard -> "WG/AWG"
                            is NodeKind.Socks5 -> "SOCKS5"
                            is NodeKind.HttpProxy -> "HTTP"
                            is NodeKind.HttpsProxy -> "HTTPS"
                            is NodeKind.WssRelay -> "WSS"
                            is NodeKind.Vless -> "VLESS"
                            is NodeKind.Hysteria2 -> "HY2"
                            is NodeKind.Warp -> "WARP"
                            is NodeKind.TrustTunnel -> "TRUST"
                            is NodeKind.AnyTls -> "ANYTLS"
                            is NodeKind.TurnRelay -> "TURN"
                            is NodeKind.WebRtcSfu -> "WEBRTC"
                            is NodeKind.XhttpRelay -> "XHTTP"
                            is NodeKind.XdriveRelay -> "XDRIVE"
                            is NodeKind.WasmTransport -> "WASM"
                            is NodeKind.ProxyPool -> "POOL"
                            is NodeKind.DnsTunnel -> "DNSTUN"
                        }
                    }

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

                    val nodeMissingKey = remember(node.kind, state.missingSecretRefs) {
                        when (val k = node.kind) {
                            is NodeKind.WireGuard -> k.privateKeyRef in state.missingSecretRefs ||
                                ProfileSchemaCodec.isUnboundImportRef(k.privateKeyRef) ||
                                (k.presharedKeyRef != null && k.presharedKeyRef in state.missingSecretRefs)
                            is NodeKind.Socks5 -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                            is NodeKind.HttpProxy -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                            is NodeKind.HttpsProxy -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                            is NodeKind.WssRelay -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                            is NodeKind.Vless -> k.uuidRef in state.missingSecretRefs
                            is NodeKind.Hysteria2 -> k.passwordRef in state.missingSecretRefs ||
                                (k.salamanderPasswordRef != null && k.salamanderPasswordRef in state.missingSecretRefs)
                            is NodeKind.Warp -> k.privateKeyRef != null && k.privateKeyRef in state.missingSecretRefs
                            is NodeKind.TrustTunnel -> k.passwordRef != null && k.passwordRef in state.missingSecretRefs
                            is NodeKind.AnyTls -> k.passwordRef in state.missingSecretRefs
                            is NodeKind.TurnRelay -> k.passwordRef in state.missingSecretRefs
                            is NodeKind.WebRtcSfu -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                            is NodeKind.XhttpRelay -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                            is NodeKind.XdriveRelay -> (k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs) ||
                                (k.s3SecretKeyRef != null && k.s3SecretKeyRef in state.missingSecretRefs)
                            is NodeKind.WasmTransport -> k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs
                            is NodeKind.ProxyPool -> (k.authTokenRef != null && k.authTokenRef in state.missingSecretRefs) ||
                                (k.vlessUuidRef != null && k.vlessUuidRef in state.missingSecretRefs)
                            is NodeKind.DnsTunnel -> false
                            else -> false
                        }
                    }

                    val rttHist = state.nodeRttHistory[node.id]
                    val fallbackRtt = probe?.rttMs ?: diag?.lastRttMs
                    val sparkHistory = remember(rttHist, fallbackRtt) {
                        when {
                            !rttHist.isNullOrEmpty() -> rttHist
                            fallbackRtt != null && fallbackRtt > 0 -> listOf(fallbackRtt, fallbackRtt)
                            else -> emptyList()
                        }
                    }
                    val sortedIdx = sortedNodes.indexOfFirst { it.id == node.id }

                    BootfiCompactCard(
                        selected = detailNodeId == node.id,
                        onClick = { detailNodeId = node.id },
                        contentPadding = 12.dp,
                        modifier = Modifier.alpha(if (node.enabled) 1f else 0.62f),
                    ) {
                        // Row 1 (.node-top): Node info + Switch
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f).padding(end = 10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                FlowRow(
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    StatusDot(tone = tone)
                                    Text(
                                        text = "#${node.priority} ${node.name}",
                                        color = colors.fg,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    InlineStatusTag(text = protoLabel, tone = SemanticTone.DIRECT, showDot = false, mono = true)
                                    if (nodeMissingKey) {
                                        InlineStatusTag(
                                            text = stringResource(R.string.secret_missing_badge),
                                            tone = SemanticTone.BLOCKED,
                                        )
                                    }
                                }
                                Text(
                                    text = "$nodeDesc · ✓${diag?.successCount ?: 0} / ✕${diag?.failureCount ?: 0}",
                                    color = colors.fgMuted,
                                    style = BootfiMonoStyle.copy(fontSize = 11.5.sp),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            BootfiSwitch(
                                checked = node.enabled,
                                onCheckedChange = { onToggleNode(node.id) },
                            )
                        }
                        // Row 2 (.node-spark-row): [↑][↓] + sparkline box + status pill
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            IconButton(
                                onClick = { onMoveNodePriority(node.id, -1) },
                                enabled = sortedIdx > 0,
                                modifier = Modifier.size(44.dp),
                            ) {
                                Icon(
                                    Icons.Outlined.KeyboardArrowUp,
                                    contentDescription = stringResource(R.string.node_move_up),
                                    tint = if (sortedIdx > 0) colors.fg else colors.fgMuted.copy(alpha = 0.3f),
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                            IconButton(
                                onClick = { onMoveNodePriority(node.id, 1) },
                                enabled = sortedIdx in 0 until sortedNodes.lastIndex,
                                modifier = Modifier.size(44.dp),
                            ) {
                                Icon(
                                    Icons.Outlined.KeyboardArrowDown,
                                    contentDescription = stringResource(R.string.node_move_down),
                                    tint = if (sortedIdx in 0 until sortedNodes.lastIndex) colors.fg else colors.fgMuted.copy(alpha = 0.3f),
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .height(28.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.surfaceLow)
                                    .padding(horizontal = 6.dp, vertical = 3.dp),
                            ) {
                                if (sparkHistory.isNotEmpty()) {
                                    NodeRttSparkCanvas(
                                        history = sparkHistory,
                                        color = if (tone == SemanticTone.PROTECTED) colors.okFg else colors.accentFg,
                                        modifier = Modifier.fillMaxSize(),
                                    )
                                }
                            }
                            if (probing) {
                                QuietSpinner(color = colors.accentFg, size = 14.dp, reducedMotion = state.dev.reducedMotion)
                            }
                            InlineStatusTag(
                                text = subStatus,
                                tone = tone,
                                mono = true,
                            )
                        }
                    }
                }
            }
        }

        BootfiExtendedFab(
            icon = Icons.Outlined.Add,
            label = if (isRussian) "Добавить узел" else stringResource(R.string.action_add_node),
            onClick = { onOpenWizard(WizardView.HUB) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp),
        )
    }

    val selectedNode = detailNodeId?.let { id -> state.profile.nodes.firstOrNull { it.id == id } }
    if (selectedNode != null) {
        val sortedIdx = sortedNodes.indexOfFirst { it.id == selectedNode.id }
        val diag = state.service.diagnostics.nodes[selectedNode.id]
        val isBuiltIn = selectedNode.kind is NodeKind.Direct || selectedNode.kind is NodeKind.LocalCompat
        val selectedProbe = state.probeResults[selectedNode.id]
        val boundPacks = remember(state.profile.domainProfiles, selectedNode.id) {
            state.profile.domainProfiles.filter { dp ->
                dp.rules.any { r ->
                    val act = r.action as? org.bootfi.android.model.DomainRouteAction.Node
                    act?.nodeId == selectedNode.id
                }
            }
        }
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

        ModalBottomSheet(
            onDismissRequest = { detailNodeId = null },
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            scrimColor = colors.scrim,
            containerColor = colors.surfaceLow,
            contentColor = colors.fg,
        ) {
            BootfiSheetHeader(
                title = selectedNode.name,
                onDismiss = { detailNodeId = null },
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 18.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(describeNode(selectedNode), style = BootfiMonoStyle, color = colors.fgMuted)

                // 2-tile stat grid
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BootfiStatTile(
                        label = stringResource(R.string.node_detail_stats),
                        value = "${diag?.successCount ?: 0} OK / ${diag?.failureCount ?: 0} FAIL",
                        modifier = Modifier.weight(1f),
                    )
                    val rtt = selectedProbe?.rttMs ?: diag?.lastRttMs
                    BootfiStatTile(
                        label = "RTT",
                        value = rtt?.let { "$it ms" } ?: "—",
                        valueColor = if (rtt != null && rtt < 250) colors.okFg else colors.fg,
                        modifier = Modifier.weight(1f),
                    )
                }

                // Declared vs Verified capability pills
                val declaredCaps = diag?.capabilities?.declared
                val verifiedCaps = diag?.capabilities?.verified
                if (declaredCaps != null) {
                    Text(if (isRussian) "Заявлено" else "Declared", style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        InlineStatusTag("TCP", if (declaredCaps.tcp) SemanticTone.DIRECT else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("UDP", if (declaredCaps.udp) SemanticTone.DIRECT else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("IPv6", if (declaredCaps.ipv6) SemanticTone.DIRECT else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("ENC", if (declaredCaps.encryptedToNode) SemanticTone.DIRECT else SemanticTone.WARNING, mono = true)
                    }
                }
                if (verifiedCaps != null) {
                    Text(if (isRussian) "Подтверждено" else "Verified", style = MaterialTheme.typography.labelSmall, color = colors.fgMuted)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        InlineStatusTag("TCP", if (verifiedCaps.tcp) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("UDP", if (verifiedCaps.udp) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("IPv6", if (verifiedCaps.ipv6) SemanticTone.PROTECTED else SemanticTone.NEUTRAL, mono = true)
                        InlineStatusTag("ENC", if (verifiedCaps.encryptedToNode) SemanticTone.PROTECTED else SemanticTone.WARNING, mono = true)
                    }
                }

                // Pack Binding chips
                if (boundPacks.isNotEmpty()) {
                    Text(if (isRussian) "Привязан к пакетам" else "Bound packs", style = MaterialTheme.typography.labelMedium, color = colors.fgMuted)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        boundPacks.forEach { dp ->
                            InlineStatusTag(dp.name, SemanticTone.DIRECT)
                        }
                    }
                }

                if (selectedProbe != null && selectedProbe.serviceChecks.isNotEmpty()) {
                    QuietSectionHeader(title = stringResource(R.string.node_services_title), showTopDivider = true)
                    selectedProbe.serviceChecks.forEach { chk ->
                        BootfiCompactCard(contentPadding = 10.dp) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(chk.service, style = MaterialTheme.typography.labelMedium, color = colors.fg, fontWeight = FontWeight.SemiBold)
                                    Text(chk.host, style = BootfiMonoStyle, color = colors.fgMuted)
                                }
                                InlineStatusTag(
                                    text = if (chk.ok) chk.rttMs?.let { "${it} ms" } ?: "OK" else "FAIL",
                                    tone = if (chk.ok) SemanticTone.PROTECTED else SemanticTone.BLOCKED,
                                    mono = true,
                                )
                            }
                        }
                    }
                }

                // Copy safe (without secrets) + Duplicate
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BootfiGhostButton(
                        text = if (isRussian) "Без секретов" else "Copy safe",
                        icon = Icons.Outlined.ContentCopy,
                        onClick = {
                            val safe = onCopySafeNode(selectedNode.id)
                                ?: "${selectedNode.name} · ${describeNode(selectedNode)}"
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("BootFI Node", safe))
                        },
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                    if (!isBuiltIn) {
                        BootfiTonalButton(
                            text = if (isRussian) "Дублировать" else "Duplicate",
                            icon = Icons.Outlined.FileCopy,
                            onClick = {
                                onDuplicateNode(selectedNode.id)
                                detailNodeId = null
                            },
                            compact = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            detailNodeId = null
                            onProbeNode(selectedNode)
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_probe)) }
                    if (!isBuiltIn) {
                        BootfiGhostButton(
                            text = stringResource(R.string.action_edit),
                            onClick = {
                                detailNodeId = null
                                editingNode = selectedNode
                                showEditorSheet = true
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        )
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    BootfiGhostButton(
                        text = stringResource(R.string.node_move_up),
                        icon = Icons.Outlined.ArrowUpward,
                        enabled = sortedIdx > 0,
                        onClick = { onMoveNodePriority(selectedNode.id, -1) },
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                    BootfiGhostButton(
                        text = stringResource(R.string.node_move_down),
                        icon = Icons.Outlined.ArrowDownward,
                        enabled = sortedIdx in 0 until sortedNodes.lastIndex,
                        onClick = { onMoveNodePriority(selectedNode.id, 1) },
                        compact = true,
                        modifier = Modifier.weight(1f),
                    )
                    if (selectedNode.id != "direct" && !isBuiltIn) {
                        BootfiDangerOutlineButton(
                            text = stringResource(R.string.action_delete),
                            icon = Icons.Outlined.Delete,
                            onClick = { pendingDeleteNode = selectedNode },
                            compact = true,
                        )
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
            scrimColor = colors.scrim,
            containerColor = colors.surfaceLow,
            contentColor = colors.fg,
        ) {
            key(editingNode?.id) {
                NodeEditorSheetContent(
                    initial = editingNode,
                    onGetSecret = onGetSecret,
                    onGetSecretStatus = onGetSecretStatus,
                    onLoadSecretStates = onLoadSecretStates,
                    onSaveWssRelay = { existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, priority ->
                        onSaveWssRelay(existingId, name, url, authToken, clearToken, sniOverride, desyncMode, allowIpv6, backupUrls, priority)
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
    val initType = when (initial?.kind) {
        is NodeKind.WireGuard -> NewNodeType.WIREGUARD
        is NodeKind.Socks5 -> NewNodeType.SOCKS5
        is NodeKind.HttpsProxy -> NewNodeType.HTTPS
        is NodeKind.HttpProxy -> NewNodeType.HTTP
        is NodeKind.WssRelay -> NewNodeType.WSS_RELAY
        is NodeKind.Vless -> NewNodeType.VLESS
        is NodeKind.Hysteria2 -> NewNodeType.HYSTERIA2
        is NodeKind.Warp -> NewNodeType.WARP
        is NodeKind.TrustTunnel -> NewNodeType.TRUST_TUNNEL
        is NodeKind.AnyTls -> NewNodeType.ANY_TLS
        is NodeKind.TurnRelay -> NewNodeType.TURN_RELAY
        is NodeKind.WebRtcSfu -> NewNodeType.WEBRTC_SFU
        is NodeKind.XhttpRelay -> NewNodeType.XHTTP_RELAY
        is NodeKind.XdriveRelay -> NewNodeType.XDRIVE_RELAY
        is NodeKind.WasmTransport -> NewNodeType.WASM_TRANSPORT
        is NodeKind.ProxyPool -> NewNodeType.PROXY_POOL
        is NodeKind.DnsTunnel -> NewNodeType.DNS_TUNNEL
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
    val secretRefsToLoad = remember(initial?.id, initial?.kind) {
        buildList {
            when (val k = initial?.kind) {
                is NodeKind.WireGuard -> {
                    add(k.privateKeyRef)
                    k.presharedKeyRef?.let(::add)
                }
                is NodeKind.Socks5 -> k.passwordRef?.let(::add)
                is NodeKind.HttpProxy -> k.passwordRef?.let(::add)
                is NodeKind.HttpsProxy -> k.passwordRef?.let(::add)
                is NodeKind.WssRelay -> k.authTokenRef?.let(::add)
                is NodeKind.Vless -> add(k.uuidRef)
                is NodeKind.Hysteria2 -> {
                    add(k.passwordRef)
                    k.salamanderPasswordRef?.let(::add)
                }
                is NodeKind.Warp -> k.privateKeyRef?.let(::add)
                is NodeKind.TrustTunnel -> k.passwordRef?.let(::add)
                is NodeKind.AnyTls -> add(k.passwordRef)
                is NodeKind.TurnRelay -> add(k.passwordRef)
                is NodeKind.WebRtcSfu -> k.authTokenRef?.let(::add)
                is NodeKind.XhttpRelay -> k.authTokenRef?.let(::add)
                is NodeKind.XdriveRelay -> {
                    k.authTokenRef?.let(::add)
                    k.s3SecretKeyRef?.let(::add)
                }
                is NodeKind.WasmTransport -> k.authTokenRef?.let(::add)
                is NodeKind.ProxyPool -> {
                    k.authTokenRef?.let(::add)
                    k.vlessUuidRef?.let(::add)
                }
                else -> Unit
            }
        }.distinct()
    }
    var asyncSecretStates by remember(initial?.id) { mutableStateOf<Map<String, SecretReadResult>>(emptyMap()) }
    LaunchedEffect(secretRefsToLoad) {
        if (secretRefsToLoad.isNotEmpty()) {
            asyncSecretStates = onLoadSecretStates(secretRefsToLoad)
        }
    }
    val wgPrivStatus = initWg?.privateKeyRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
    val wgPskStatus = initWg?.presharedKeyRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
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
    var awgS3 by remember { mutableStateOf((initAwg?.s3 ?: 0).toString()) }
    var awgS4 by remember { mutableStateOf((initAwg?.s4 ?: 0).toString()) }
    var awgH1 by remember { mutableStateOf((initAwg?.h1 ?: 101_010L).toString()) }
    var awgH1Max by remember { mutableStateOf(initAwg?.h1Max?.toString().orEmpty()) }
    var awgH2 by remember { mutableStateOf((initAwg?.h2 ?: 202_020L).toString()) }
    var awgH2Max by remember { mutableStateOf(initAwg?.h2Max?.toString().orEmpty()) }
    var awgH3 by remember { mutableStateOf((initAwg?.h3 ?: 303_030L).toString()) }
    var awgH3Max by remember { mutableStateOf(initAwg?.h3Max?.toString().orEmpty()) }
    var awgH4 by remember { mutableStateOf((initAwg?.h4 ?: 404_040L).toString()) }
    var awgH4Max by remember { mutableStateOf(initAwg?.h4Max?.toString().orEmpty()) }
    var awgI1 by remember { mutableStateOf(initAwg?.i1.orEmpty()) }
    var awgI2 by remember { mutableStateOf(initAwg?.i2.orEmpty()) }
    var awgI3 by remember { mutableStateOf(initAwg?.i3.orEmpty()) }
    var awgI4 by remember { mutableStateOf(initAwg?.i4.orEmpty()) }
    var awgI5 by remember { mutableStateOf(initAwg?.i5.orEmpty()) }

    val initXhttp = initial?.kind as? NodeKind.XhttpRelay
    var xhttpUrl by remember { mutableStateOf(initXhttp?.url.orEmpty()) }
    var xhttpDownloadUrl by remember { mutableStateOf(initXhttp?.downloadUrl.orEmpty()) }
    var xhttpMaxPacketUp by remember { mutableStateOf((initXhttp?.maxPacketUpBytes ?: 12_288).toString()) }
    var xhttpXmuxConns by remember { mutableStateOf((initXhttp?.xmuxMaxConnections ?: 2).toString()) }
    var xhttpXmuxReqs by remember { mutableStateOf((initXhttp?.xmuxMaxRequests ?: 600).toString()) }

    val initVless = initial?.kind as? NodeKind.Vless
    var vlessHost by remember { mutableStateOf(initVless?.host.orEmpty()) }
    var vlessPort by remember { mutableStateOf((initVless?.port ?: 443).toString()) }
    var vlessSni by remember { mutableStateOf(initVless?.sni.orEmpty()) }
    var vlessPbk by remember { mutableStateOf(initVless?.realityPublicKeyB64.orEmpty()) }
    var vlessSid by remember { mutableStateOf(initVless?.realityShortIdHex.orEmpty()) }
    var vlessPath by remember { mutableStateOf(initVless?.path.orEmpty()) }
    var vlessHostHeader by remember { mutableStateOf(initVless?.hostHeader.orEmpty()) }
    var vlessTransport by remember { mutableStateOf(initVless?.transport ?: NodeKind.VlessTransport.TCP) }
    var vlessXhttpMode by remember { mutableStateOf(initVless?.xhttpMode ?: NodeKind.XhttpMode.PACKET_UP) }
    var vlessFp by remember { mutableStateOf(initVless?.fingerprint ?: NodeKind.TlsFingerprintPreset.FIREFOX) }
    var vlessSniPushOut by remember { mutableStateOf(initVless?.sniPushOut ?: false) }
    var vlessUdpEnabled by remember { mutableStateOf(initVless?.udpEnabled ?: true) }

    val warpScope = rememberCoroutineScope()
    var warpRegistering by remember { mutableStateOf(false) }
    var warpRegStatus by remember { mutableStateOf<String?>(null) }

    val initHy2 = initial?.kind as? NodeKind.Hysteria2
    var hy2Host by remember { mutableStateOf(initHy2?.host.orEmpty()) }
    var hy2Port by remember { mutableStateOf((initHy2?.port ?: 443).toString()) }
    var hy2Sni by remember { mutableStateOf(initHy2?.sni.orEmpty()) }
    var hy2PortHop by remember { mutableStateOf(initHy2?.portHopping.orEmpty()) }
    var hy2Pin by remember { mutableStateOf(initHy2?.pinSha256Hex.orEmpty()) }
    var hy2Salamander by remember { mutableStateOf("") }
    var hy2Udp by remember { mutableStateOf(initHy2?.udpEnabled ?: true) }

    val initWarp = initial?.kind as? NodeKind.Warp
    var warpHost by remember { mutableStateOf(initWarp?.endpointHost ?: "162.159.192.1") }
    var warpPort by remember { mutableStateOf((initWarp?.endpointPort ?: 2408).toString()) }
    var warpMode by remember { mutableStateOf(initWarp?.mode ?: NodeKind.WarpMode.WIRE_GUARD_AWG) }
    var warpPeerPub by remember { mutableStateOf(initWarp?.peerPublicKeyB64.orEmpty()) }
    var warpClientId by remember { mutableStateOf(initWarp?.clientIdB64.orEmpty()) }
    var warpV4 by remember { mutableStateOf(initWarp?.localIpv4 ?: "172.16.0.2/32") }
    var warpV6 by remember { mutableStateOf(initWarp?.localIpv6.orEmpty()) }

    val initTt = initial?.kind as? NodeKind.TrustTunnel
    var ttHost by remember { mutableStateOf(initTt?.host.orEmpty()) }
    var ttPort by remember { mutableStateOf((initTt?.port ?: 443).toString()) }
    var ttSni by remember { mutableStateOf(initTt?.sni.orEmpty()) }
    var ttProto by remember { mutableStateOf(initTt?.protocol ?: NodeKind.TrustTunnelProtocol.AUTO) }
    var ttUdp by remember { mutableStateOf(initTt?.udpEnabled ?: true) }

    val initAnyTls = initial?.kind as? NodeKind.AnyTls
    var atHost by remember { mutableStateOf(initAnyTls?.host.orEmpty()) }
    var atPort by remember { mutableStateOf((initAnyTls?.port ?: 443).toString()) }
    var atSni by remember { mutableStateOf(initAnyTls?.sni.orEmpty()) }
    var atPad by remember { mutableStateOf(initAnyTls?.paddingScheme.orEmpty()) }
    var atUdp by remember { mutableStateOf(initAnyTls?.udpEnabled ?: true) }

    val initTurn = initial?.kind as? NodeKind.TurnRelay
    var turnHost by remember { mutableStateOf(initTurn?.host.orEmpty()) }
    var turnPort by remember { mutableStateOf((initTurn?.port ?: 3478).toString()) }
    var turnPeer by remember { mutableStateOf(initTurn?.peerAddr ?: "203.0.113.1:51820") }
    var turnSni by remember { mutableStateOf(initTurn?.sni.orEmpty()) }
    var turnTransport by remember { mutableStateOf(initTurn?.transport ?: NodeKind.TurnTransport.UDP) }

    val initSfu = initial?.kind as? NodeKind.WebRtcSfu
    var sfuUrl by remember { mutableStateOf(initSfu?.signalingUrl.orEmpty()) }
    var sfuMode by remember { mutableStateOf(initSfu?.mode ?: NodeKind.WebRtcSfuMode.LIVE_KIT_WS) }
    var sfuPubkey by remember { mutableStateOf(initSfu?.peerPubkeyHex.orEmpty()) }
    var sfuPacing by remember { mutableStateOf((initSfu?.framePacingMs ?: 0).toString()) }

    val initXdrive = initial?.kind as? NodeKind.XdriveRelay
    var xdrivePutTmpl by remember { mutableStateOf(initXdrive?.putUrlTemplate.orEmpty()) }
    var xdriveGetTmpl by remember { mutableStateOf(initXdrive?.getUrlTemplate.orEmpty()) }
    var xdriveDelTmpl by remember { mutableStateOf(initXdrive?.deleteUrlTemplate.orEmpty()) }
    var xdriveSlots by remember { mutableStateOf((initXdrive?.slotCount ?: 8).toString()) }
    var xdrivePollMs by remember { mutableStateOf((initXdrive?.pollIntervalMs ?: 150).toString()) }

    val initWasm = initial?.kind as? NodeKind.WasmTransport
    var wasmUpstreamUrl by remember { mutableStateOf(initWasm?.upstreamUrl.orEmpty()) }
    var wasmModuleB64 by remember { mutableStateOf(initWasm?.moduleBase64.orEmpty()) }
    var wasmSigHex by remember { mutableStateOf(initWasm?.signatureHex.orEmpty()) }
    var wasmSignerKeys by remember {
        mutableStateOf(initWasm?.trustedSignerPubkeysHex?.joinToString(", ").orEmpty())
    }

    val initPool = initial?.kind as? NodeKind.ProxyPool
    var poolSourceUrl by remember { mutableStateOf(initPool?.sourceUrl.orEmpty()) }
    var poolWorkerUrl by remember { mutableStateOf(initPool?.workerUrl.orEmpty()) }
    var poolKind by remember { mutableStateOf(initPool?.poolKind ?: NodeKind.ProxyPoolKind.PROXY_IP) }

    val initDnsTun = initial?.kind as? NodeKind.DnsTunnel
    var dnsTunDomain by remember { mutableStateOf(initDnsTun?.domain.orEmpty()) }
    var dnsTunResolver by remember { mutableStateOf(initDnsTun?.resolver ?: "https://1.1.1.1/dns-query") }
    var dnsTunPubkeyHex by remember { mutableStateOf(initDnsTun?.serverPubkeyHex.orEmpty()) }
    var dnsTunTransport by remember { mutableStateOf(initDnsTun?.transport ?: NodeKind.DnsTunnelTransport.DOH) }

    val initUser = when (val k = initial?.kind) {
        is NodeKind.Socks5 -> k.username.orEmpty()
        is NodeKind.HttpProxy -> k.username.orEmpty()
        is NodeKind.HttpsProxy -> k.username.orEmpty()
        is NodeKind.TurnRelay -> k.username
        is NodeKind.TrustTunnel -> k.username.orEmpty()
        else -> ""
    }
    val initPwRef = when (val k = initial?.kind) {
        is NodeKind.Socks5 -> k.passwordRef
        is NodeKind.HttpProxy -> k.passwordRef
        is NodeKind.HttpsProxy -> k.passwordRef
        is NodeKind.WssRelay -> k.authTokenRef
        is NodeKind.Vless -> k.uuidRef
        is NodeKind.Hysteria2 -> k.passwordRef
        is NodeKind.Warp -> k.privateKeyRef
        is NodeKind.TrustTunnel -> k.passwordRef
        is NodeKind.AnyTls -> k.passwordRef
        is NodeKind.TurnRelay -> k.passwordRef
        is NodeKind.WebRtcSfu -> k.authTokenRef
        is NodeKind.XhttpRelay -> k.authTokenRef
        is NodeKind.XdriveRelay -> k.authTokenRef
        is NodeKind.WasmTransport -> k.authTokenRef
        is NodeKind.ProxyPool -> k.authTokenRef
        else -> null
    }
    val pwStatus = initPwRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
    var username by remember { mutableStateOf(initUser) }
    var password by remember { mutableStateOf("") }
    var showSecret by remember { mutableStateOf(false) }
    var showSalamander by remember { mutableStateOf(false) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                showSecret = false
                showSalamander = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val initWss = initial?.kind as? NodeKind.WssRelay
    var wssUrl by remember { mutableStateOf(initWss?.url.orEmpty()) }
    var wssBackupUrls by remember { mutableStateOf(initWss?.backupUrls?.joinToString(", ").orEmpty()) }
    var clearWssToken by remember { mutableStateOf(false) }
    var wssDesyncMode by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.WssRelay -> k.desyncMode
                is NodeKind.Vless -> k.desyncMode
                is NodeKind.XhttpRelay -> k.desyncMode
                is NodeKind.XdriveRelay -> k.desyncMode
                is NodeKind.WasmTransport -> k.desyncMode
                is NodeKind.ProxyPool -> k.desyncMode
                is NodeKind.DnsTunnel -> k.desyncMode
                else -> TcpDesyncMode.AUTO
            },
        )
    }

    var sniOverride by remember {
        mutableStateOf(
            when (val k = initial?.kind) {
                is NodeKind.HttpsProxy -> k.sniOverride.orEmpty()
                is NodeKind.WssRelay -> k.sniOverride.orEmpty()
                is NodeKind.WebRtcSfu -> k.sniOverride.orEmpty()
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
                is NodeKind.Vless -> k.allowIpv6
                is NodeKind.Hysteria2 -> k.allowIpv6
                is NodeKind.Warp -> k.allowIpv6
                is NodeKind.TrustTunnel -> k.allowIpv6
                is NodeKind.AnyTls -> k.allowIpv6
                is NodeKind.TurnRelay -> k.allowIpv6
                is NodeKind.WebRtcSfu -> k.allowIpv6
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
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
                    OutlinedTextField(
                        value = awgS3,
                        onValueChange = { awgS3 = it },
                        label = { Text("S3") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgS4,
                        onValueChange = { awgS4 = it },
                        label = { Text("S4") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH1,
                        onValueChange = { awgH1 = it },
                        label = { Text("H1 min") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH1Max,
                        onValueChange = { awgH1Max = it },
                        label = { Text("H1 max") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH2,
                        onValueChange = { awgH2 = it },
                        label = { Text("H2 min") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH2Max,
                        onValueChange = { awgH2Max = it },
                        label = { Text("H2 max") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH3,
                        onValueChange = { awgH3 = it },
                        label = { Text("H3 min") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH3Max,
                        onValueChange = { awgH3Max = it },
                        label = { Text("H3 max") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = awgH4,
                        onValueChange = { awgH4 = it },
                        label = { Text("H4 min") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = awgH4Max,
                        onValueChange = { awgH4Max = it },
                        label = { Text("H4 max") },
                        textStyle = BootfiMonoStyle,
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                }
                OutlinedTextField(
                    value = awgI1,
                    onValueChange = { awgI1 = it },
                    label = { Text("I1 CPS (AWG 2.0/3.1)") },
                    placeholder = { Text("<b 0x...> <r 16> <t>") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = awgI2,
                    onValueChange = { awgI2 = it },
                    label = { Text("I2 CPS") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = awgI3,
                    onValueChange = { awgI3 = it },
                    label = { Text("I3 CPS") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = awgI4,
                    onValueChange = { awgI4 = it },
                    label = { Text("I4 CPS") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = awgI5,
                    onValueChange = { awgI5 = it },
                    label = { Text("I5 CPS") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                TextButton(
                    onClick = {
                        val gen = NodeKind.AmneziaWgConfig.generateRandom()
                        awgJc = gen.jc.toString()
                        awgJmin = gen.jmin.toString()
                        awgJmax = gen.jmax.toString()
                        awgS1 = gen.s1.toString()
                        awgS2 = gen.s2.toString()
                        awgS3 = gen.s3.toString()
                        awgS4 = gen.s4.toString()
                        awgH1 = gen.h1.toString()
                        awgH1Max = gen.h1Max?.toString().orEmpty()
                        awgH2 = gen.h2.toString()
                        awgH2Max = gen.h2Max?.toString().orEmpty()
                        awgH3 = gen.h3.toString()
                        awgH3Max = gen.h3Max?.toString().orEmpty()
                        awgH4 = gen.h4.toString()
                        awgH4Max = gen.h4Max?.toString().orEmpty()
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
            OutlinedTextField(
                value = wssBackupUrls,
                onValueChange = { wssBackupUrls = it },
                label = { Text("backup_urls (comma-separated, optional)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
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
        } else if (type == NewNodeType.VLESS) {
            OutlinedTextField(
                value = vlessHost,
                onValueChange = { vlessHost = it },
                label = { Text("Host / IP") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = vlessPort,
                onValueChange = { vlessPort = it },
                label = { Text("Port") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            val uuidStatusText = when {
                pwStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
                pwStatus is SecretReadResult.TemporarilyUnavailable || pwStatus is SecretReadResult.Corrupted ->
                    stringResource(R.string.secret_status_unavailable)
                else -> "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("UUID (secret)") },
                supportingText = { Text(uuidStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.VlessTransport.entries.forEach { tr ->
                    QuietChip(
                        label = tr.name,
                        selected = vlessTransport == tr,
                        onClick = { vlessTransport = tr },
                    )
                }
            }
            if (vlessTransport == NodeKind.VlessTransport.XHTTP) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    NodeKind.XhttpMode.entries.forEach { m ->
                        QuietChip(
                            label = m.name,
                            selected = vlessXhttpMode == m,
                            onClick = { vlessXhttpMode = m },
                        )
                    }
                }
            }
            OutlinedTextField(
                value = vlessSni,
                onValueChange = { vlessSni = it },
                label = { Text("SNI") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = vlessPbk,
                onValueChange = { vlessPbk = it },
                label = { Text("REALITY Public Key (optional base64)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = vlessSid,
                onValueChange = { vlessSid = it },
                label = { Text("REALITY Short ID (optional hex)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (vlessTransport != NodeKind.VlessTransport.TCP) {
                OutlinedTextField(
                    value = vlessPath,
                    onValueChange = { vlessPath = it },
                    label = { Text("WS / XHTTP Path") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = vlessHostHeader,
                    onValueChange = { vlessHostHeader = it },
                    label = { Text("Host Header (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.TlsFingerprintPreset.entries.forEach { fp ->
                    QuietChip(
                        label = fp.name,
                        selected = vlessFp == fp,
                        onClick = { vlessFp = fp },
                    )
                }
            }
            QuietSwitchRow(
                title = "SNI Push-Out (>1460B MSS)",
                checked = vlessSniPushOut,
                onCheckedChange = { vlessSniPushOut = it },
            )
            QuietSwitchRow(
                title = "UDP relay (voice / DNS)",
                checked = vlessUdpEnabled,
                onCheckedChange = { vlessUdpEnabled = it },
            )
        } else if (type == NewNodeType.HYSTERIA2) {
            OutlinedTextField(value = hy2Host, onValueChange = { hy2Host = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = hy2Port, onValueChange = { hy2Port = it }, label = { Text("Port") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password (secret)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = hy2Salamander,
                onValueChange = { hy2Salamander = it },
                label = { Text("Salamander password (optional)") },
                visualTransformation = if (showSalamander) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = {
                        val salRef = initHy2?.salamanderPasswordRef
                        if (!showSalamander && hy2Salamander.isEmpty() && salRef != null) {
                            hy2Salamander = onGetSecret(salRef)
                        }
                        showSalamander = !showSalamander
                    }) {
                        Icon(
                            imageVector = if (showSalamander) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = stringResource(if (showSalamander) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(value = hy2PortHop, onValueChange = { hy2PortHop = it }, label = { Text("Port hopping (e.g. 20000-20099)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = hy2Sni, onValueChange = { hy2Sni = it }, label = { Text("SNI") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = hy2Pin, onValueChange = { hy2Pin = it }, label = { Text("Cert SHA-256 Pin (64 hex, optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            QuietSwitchRow(title = "UDP relay (QUIC datagrams)", checked = hy2Udp, onCheckedChange = { hy2Udp = it })
        } else if (type == NewNodeType.WARP) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.WarpMode.entries.forEach { m ->
                    QuietChip(label = m.name, selected = warpMode == m, onClick = { warpMode = m })
                }
            }
            OutlinedButton(
                enabled = !warpRegistering,
                onClick = {
                    warpRegistering = true
                    warpRegStatus = "Registering…"
                    warpScope.launch {
                        val cb = object : NativeCallbacks {
                            override fun protectSocket(fd: Int): Boolean = BootfiVpnService.protectSocketIfRunning(fd)
                            override fun getConnectionOwnerUid(protocol: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Int = -1
                            override fun getPackageForUid(uid: Int): String = ""
                            override fun onEngineEvent(eventJson: String) {}
                        }
                        val raw = try {
                            withContext(Dispatchers.IO) { NativeEngine.nativeRegisterWarpAccount(cb) }
                        } catch (ce: kotlinx.coroutines.CancellationException) {
                            throw ce
                        } catch (t: Throwable) {
                            """{"ok":false,"error":"${t.message?.replace("\"", "'") ?: "failed"}"}"""
                        }
                        val parsed = runCatching {
                            val obj = org.bootfi.android.data.BootfiJson.parseToJsonElement(raw).jsonObject
                            val ok = obj["ok"]?.jsonPrimitive?.content == "true"
                            if (ok) {
                                val reg = obj["registration"]?.jsonObject
                                if (reg != null) {
                                    password = reg["private_key_b64"]?.jsonPrimitive?.content.orEmpty()
                                    warpPeerPub = reg["peer_public_key_b64"]?.jsonPrimitive?.content.orEmpty()
                                    warpClientId = reg["client_id_b64"]?.jsonPrimitive?.content.orEmpty()
                                    warpV4 = reg["local_ipv4"]?.jsonPrimitive?.content ?: warpV4
                                    warpV6 = reg["local_ipv6"]?.jsonPrimitive?.content.orEmpty()
                                    warpHost = reg["endpoint_host"]?.jsonPrimitive?.content ?: warpHost
                                    warpPort = reg["endpoint_port"]?.jsonPrimitive?.content ?: warpPort
                                    "Registered WARP account"
                                } else "Missing registration data"
                            } else {
                                obj["error"]?.jsonPrimitive?.content ?: "Registration failed"
                            }
                        }.getOrElse { "Invalid response" }
                        warpRegStatus = parsed
                        warpRegistering = false
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(if (warpRegistering) "Registering WARP…" else "Register free WARP (1-tap)")
            }
            warpRegStatus?.let { st ->
                Text(st, style = MaterialTheme.typography.bodySmall, color = colors.fgMuted)
            }
            OutlinedTextField(value = warpHost, onValueChange = { warpHost = it }, label = { Text("Endpoint Host / Anycast IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = warpPort, onValueChange = { warpPort = it }, label = { Text("Endpoint Port") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Private Key (base64, optional for MASQUE)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(value = warpPeerPub, onValueChange = { warpPeerPub = it }, label = { Text("Peer Public Key (base64)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = warpClientId, onValueChange = { warpClientId = it }, label = { Text("Client ID (base64)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = warpV4, onValueChange = { warpV4 = it }, label = { Text("Local IPv4 CIDR") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = warpV6, onValueChange = { warpV6 = it }, label = { Text("Local IPv6 CIDR (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        } else if (type == NewNodeType.TRUST_TUNNEL) {
            OutlinedTextField(value = ttHost, onValueChange = { ttHost = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = ttPort, onValueChange = { ttPort = it }, label = { Text("Port") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = ttSni, onValueChange = { ttSni = it }, label = { Text("SNI") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password (optional)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.TrustTunnelProtocol.entries.forEach { p ->
                    QuietChip(label = p.name, selected = ttProto == p, onClick = { ttProto = p })
                }
            }
            QuietSwitchRow(title = "UDP relay", checked = ttUdp, onCheckedChange = { ttUdp = it })
        } else if (type == NewNodeType.ANY_TLS) {
            OutlinedTextField(value = atHost, onValueChange = { atHost = it }, label = { Text("Host / IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = atPort, onValueChange = { atPort = it }, label = { Text("Port") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = atSni, onValueChange = { atSni = it }, label = { Text("SNI") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password (secret)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(value = atPad, onValueChange = { atPad = it }, label = { Text("Padding scheme (optional, e.g. 0=30-60)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            QuietSwitchRow(title = "UDP relay (UoT)", checked = atUdp, onCheckedChange = { atUdp = it })
        } else if (type == NewNodeType.TURN_RELAY) {
            OutlinedTextField(value = turnHost, onValueChange = { turnHost = it }, label = { Text("TURN Host / IP") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = turnPort, onValueChange = { turnPort = it }, label = { Text("Port (3478 / 5349)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password (secret)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(value = turnPeer, onValueChange = { turnPeer = it }, label = { Text("Peer Addr (ip:port)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = turnSni, onValueChange = { turnSni = it }, label = { Text("SNI (for TLS)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.TurnTransport.entries.forEach { tr ->
                    QuietChip(label = tr.name, selected = turnTransport == tr, onClick = { turnTransport = tr })
                }
            }
        } else if (type == NewNodeType.WEBRTC_SFU) {
            OutlinedTextField(value = sfuUrl, onValueChange = { sfuUrl = it }, label = { Text("Signaling URL (wss://...)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Auth Token (optional)") },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(value = sfuPubkey, onValueChange = { sfuPubkey = it }, label = { Text("Peer X25519 Pubkey (64 hex, optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = sfuPacing, onValueChange = { sfuPacing = it }, label = { Text("Frame pacing ms (0 = off)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                NodeKind.WebRtcSfuMode.entries.forEach { m ->
                    QuietChip(label = m.name, selected = sfuMode == m, onClick = { sfuMode = m })
                }
            }
        } else if (type == NewNodeType.XHTTP_RELAY) {
            OutlinedTextField(
                value = xhttpUrl,
                onValueChange = { xhttpUrl = it },
                label = { Text("XHTTP URL (https://...)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = xhttpDownloadUrl,
                onValueChange = { xhttpDownloadUrl = it },
                label = { Text("Download URL (optional, asymmetric)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = sniOverride,
                onValueChange = { sniOverride = it },
                label = { Text(stringResource(R.string.field_sni_override)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = xhttpMaxPacketUp,
                    onValueChange = { xhttpMaxPacketUp = it },
                    label = { Text("Chunk B") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = xhttpXmuxConns,
                    onValueChange = { xhttpXmuxConns = it },
                    label = { Text("XMUX conn") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = xhttpXmuxReqs,
                    onValueChange = { xhttpXmuxReqs = it },
                    label = { Text("XMUX reqs") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(R.string.field_wss_token_opt)) },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            QuietSwitchRow(
                title = stringResource(R.string.field_allow_ipv6),
                checked = allowIpv6,
                onCheckedChange = { allowIpv6 = it },
                showDivider = false,
            )
        } else if (type == NewNodeType.XDRIVE_RELAY) {
            OutlinedTextField(
                value = xdrivePutTmpl,
                onValueChange = { xdrivePutTmpl = it },
                label = { Text("PUT URL template ({slot})") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = xdriveGetTmpl,
                onValueChange = { xdriveGetTmpl = it },
                label = { Text("GET URL template ({slot})") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = xdriveDelTmpl,
                onValueChange = { xdriveDelTmpl = it },
                label = { Text("DELETE URL template (optional)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = xdriveSlots,
                    onValueChange = { xdriveSlots = it },
                    label = { Text("Slots") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = xdrivePollMs,
                    onValueChange = { xdrivePollMs = it },
                    label = { Text("Poll ms") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                )
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(R.string.field_wss_token_opt)) },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
        } else if (type == NewNodeType.WASM_TRANSPORT) {
            OutlinedTextField(
                value = wasmUpstreamUrl,
                onValueChange = { wasmUpstreamUrl = it },
                label = { Text("Upstream URL (wss:// or https://)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = wasmSignerKeys,
                onValueChange = { wasmSignerKeys = it },
                label = { Text("Pinned Ed25519 pubkeys (hex, comma-sep)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = wasmSigHex,
                onValueChange = { wasmSigHex = it },
                label = { Text("Ed25519 signature (128 hex)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = wasmModuleB64,
                onValueChange = { wasmModuleB64 = it },
                label = { Text(".wasm module (base64)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                maxLines = 4,
            )
        } else if (type == NewNodeType.PROXY_POOL) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                NodeKind.ProxyPoolKind.entries.forEach { pk ->
                    QuietChip(
                        label = pk.name.lowercase(),
                        selected = poolKind == pk,
                        onClick = { poolKind = pk },
                    )
                }
            }
            OutlinedTextField(
                value = poolSourceUrl,
                onValueChange = { poolSourceUrl = it },
                label = { Text("Source URL (https://...)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            if (poolKind != NodeKind.ProxyPoolKind.HTTP_PROXY_LIST) {
                OutlinedTextField(
                    value = poolWorkerUrl,
                    onValueChange = { poolWorkerUrl = it },
                    label = { Text("Worker URL (wss://...)") },
                    textStyle = BootfiMonoStyle,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(R.string.field_wss_token_opt)) },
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
                            contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
        } else if (type == NewNodeType.DNS_TUNNEL) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                NodeKind.DnsTunnelTransport.entries.forEach { tr ->
                    QuietChip(
                        label = tr.name.lowercase(),
                        selected = dnsTunTransport == tr,
                        onClick = { dnsTunTransport = tr },
                    )
                }
            }
            OutlinedTextField(
                value = dnsTunDomain,
                onValueChange = { dnsTunDomain = it },
                label = { Text("Delegated zone (e.g. t.example.com)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = dnsTunResolver,
                onValueChange = { dnsTunResolver = it },
                label = { Text("Resolver (https://... or ip:port)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = dnsTunPubkeyHex,
                onValueChange = { dnsTunPubkeyHex = it },
                label = { Text("Server X25519 pubkey (64 hex)") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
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
                    val parsedBackups = wssBackupUrls
                        .split(',', '\n', ';')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    onSaveWssRelay(
                        initial?.id,
                        displayName,
                        trimmedUrl,
                        password.trim().ifEmpty { null },
                        clearWssToken,
                        sniOverride.trim().ifEmpty { null },
                        wssDesyncMode,
                        allowIpv6,
                        parsedBackups,
                        priority.toIntOrNull()?.coerceIn(1, 10_000),
                    )
                    return@Button
                }
                if (type == NewNodeType.VLESS || type == NewNodeType.HYSTERIA2 || type == NewNodeType.WARP ||
                    type == NewNodeType.TRUST_TUNNEL || type == NewNodeType.ANY_TLS ||
                    type == NewNodeType.TURN_RELAY || type == NewNodeType.WEBRTC_SFU ||
                    type == NewNodeType.XHTTP_RELAY || type == NewNodeType.XDRIVE_RELAY ||
                    type == NewNodeType.WASM_TRANSPORT || type == NewNodeType.PROXY_POOL ||
                    type == NewNodeType.DNS_TUNNEL
                ) {
                    val id = initial?.id ?: ("node_" + UUID.randomUUID().toString().take(8))
                    val prioNum = priority.toIntOrNull()?.coerceIn(1, 10_000) ?: 20
                    val secrets = linkedMapOf<String, String>()
                    val tokRef = when {
                        type == NewNodeType.WARP -> null
                        password.isNotBlank() ->
                            (initPwRef ?: "${id}_tok").also { secrets[it] = password.trim() }
                        initPwRef != null -> initPwRef
                        else -> null
                    }
                    val kind = when (type) {
                        NewNodeType.TURN_RELAY -> {
                            val h = turnHost.trim()
                            val p = turnPort.toIntOrNull()
                            val pwRef = tokRef ?: initTurn?.passwordRef
                            if (h.isEmpty() || p == null || p !in 1..65535 || username.isBlank() || pwRef.isNullOrBlank()) {
                                validationError = "TURN requires host, port, username, and password"
                                return@Button
                            }
                            NodeKind.TurnRelay(
                                host = h,
                                port = p,
                                transport = turnTransport,
                                sni = turnSni.trim().ifEmpty { h },
                                username = username.trim(),
                                passwordRef = pwRef,
                                peerAddr = turnPeer.trim().ifEmpty { "203.0.113.1:51820" },
                                allowIpv6 = allowIpv6,
                            )
                        }
                        NewNodeType.WEBRTC_SFU -> {
                            val u = sfuUrl.trim()
                            if (!(u.startsWith("wss://", ignoreCase = true) || u.startsWith("https://", ignoreCase = true))) {
                                validationError = "WebRTC SFU requires wss:// or https:// signaling URL"
                                return@Button
                            }
                            NodeKind.WebRtcSfu(
                                signalingUrl = u,
                                mode = sfuMode,
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                authTokenRef = tokRef,
                                peerPubkeyHex = sfuPubkey.trim().ifEmpty { null },
                                framePacingMs = sfuPacing.toIntOrNull()?.coerceIn(0, 500) ?: 0,
                                allowIpv6 = allowIpv6,
                            )
                        }
                        NewNodeType.HYSTERIA2 -> {
                            val h = hy2Host.trim()
                            val p = hy2Port.toIntOrNull()
                            val pwRef = tokRef ?: initHy2?.passwordRef
                            if (h.isEmpty() || p == null || p !in 1..65535 || pwRef.isNullOrBlank()) {
                                validationError = "Hysteria2 requires host, valid port, and password"
                                return@Button
                            }
                            val salRef = if (hy2Salamander.isNotBlank()) (initHy2?.salamanderPasswordRef ?: "${id}_sal") else initHy2?.salamanderPasswordRef
                            if (hy2Salamander.isNotBlank() && salRef != null) secrets[salRef] = hy2Salamander.trim()
                            (initHy2 ?: NodeKind.Hysteria2(host = h, port = p, passwordRef = pwRef)).copy(
                                host = h,
                                port = p,
                                portHopping = hy2PortHop.trim().ifEmpty { null },
                                passwordRef = pwRef,
                                salamanderPasswordRef = salRef,
                                sni = hy2Sni.trim().ifEmpty { h },
                                pinSha256Hex = hy2Pin.trim().ifEmpty { null },
                                allowIpv6 = allowIpv6,
                                udpEnabled = hy2Udp,
                            )
                        }
                        NewNodeType.WARP -> {
                            val h = warpHost.trim()
                            val p = warpPort.toIntOrNull()
                            if (h.isEmpty() || p == null || p !in 1..65535) {
                                validationError = "WARP requires endpoint host and valid port"
                                return@Button
                            }
                            val privRef = if (password.isNotBlank()) (initWarp?.privateKeyRef ?: "${id}_priv") else initWarp?.privateKeyRef
                            if (password.isNotBlank() && privRef != null) secrets[privRef] = password.trim()
                            (initWarp ?: NodeKind.Warp(endpointHost = h, endpointPort = p)).copy(
                                mode = warpMode,
                                endpointHost = h,
                                endpointPort = p,
                                privateKeyRef = privRef,
                                peerPublicKeyB64 = warpPeerPub.trim().ifEmpty { null },
                                clientIdB64 = warpClientId.trim().ifEmpty { null },
                                localIpv4 = warpV4.trim().ifEmpty { null },
                                localIpv6 = warpV6.trim().ifEmpty { null },
                                allowIpv6 = allowIpv6,
                            )
                        }
                        NewNodeType.TRUST_TUNNEL -> {
                            val h = ttHost.trim()
                            val p = ttPort.toIntOrNull()
                            if (h.isEmpty() || p == null || p !in 1..65535) {
                                validationError = "TrustTunnel requires host and valid port"
                                return@Button
                            }
                            (initTt ?: NodeKind.TrustTunnel(host = h, port = p)).copy(
                                host = h,
                                port = p,
                                sni = ttSni.trim().ifEmpty { h },
                                username = username.trim().ifEmpty { null },
                                passwordRef = tokRef,
                                protocol = ttProto,
                                allowIpv6 = allowIpv6,
                                udpEnabled = ttUdp,
                            )
                        }
                        NewNodeType.ANY_TLS -> {
                            val h = atHost.trim()
                            val p = atPort.toIntOrNull()
                            val pwRef = tokRef ?: initAnyTls?.passwordRef
                            if (h.isEmpty() || p == null || p !in 1..65535 || pwRef.isNullOrBlank()) {
                                validationError = "AnyTLS requires host, valid port, and password"
                                return@Button
                            }
                            (initAnyTls ?: NodeKind.AnyTls(host = h, port = p, passwordRef = pwRef)).copy(
                                host = h,
                                port = p,
                                sni = atSni.trim().ifEmpty { h },
                                passwordRef = pwRef,
                                paddingScheme = atPad.trim().ifEmpty { null },
                                allowIpv6 = allowIpv6,
                                udpEnabled = atUdp,
                            )
                        }
                        NewNodeType.VLESS -> {
                            val h = vlessHost.trim()
                            val p = vlessPort.toIntOrNull()
                            val uuidRef = tokRef ?: initVless?.uuidRef
                            if (h.isEmpty() || p == null || p !in 1..65535 || uuidRef.isNullOrBlank()) {
                                validationError = "VLESS requires host, valid port, and UUID"
                                return@Button
                            }
                            (initVless ?: NodeKind.Vless(host = h, port = p, uuidRef = uuidRef)).copy(
                                host = h,
                                port = p,
                                uuidRef = uuidRef,
                                transport = vlessTransport,
                                xhttpMode = vlessXhttpMode,
                                path = vlessPath.trim().ifEmpty { null },
                                hostHeader = vlessHostHeader.trim().ifEmpty { null },
                                sni = vlessSni.trim().ifEmpty { h },
                                fingerprint = vlessFp,
                                sniPushOut = vlessSniPushOut,
                                realityPublicKeyB64 = vlessPbk.trim().ifEmpty { null },
                                realityShortIdHex = vlessSid.trim().ifEmpty { null },
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                                udpEnabled = vlessUdpEnabled,
                            )
                        }
                        NewNodeType.XHTTP_RELAY -> {
                            val u = xhttpUrl.trim()
                            if (!u.startsWith("https://", ignoreCase = true)) {
                                validationError = "XHTTP URL must start with https://"
                                return@Button
                            }
                            (initXhttp ?: NodeKind.XhttpRelay(url = u)).copy(
                                url = u,
                                downloadUrl = xhttpDownloadUrl.trim().ifEmpty { null },
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                authTokenRef = tokRef,
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                                maxPacketUpBytes = xhttpMaxPacketUp.toIntOrNull()?.coerceIn(1024, 65536) ?: 12_288,
                                xmuxMaxConnections = xhttpXmuxConns.toIntOrNull()?.coerceIn(1, 8) ?: 2,
                                xmuxMaxRequests = xhttpXmuxReqs.toIntOrNull()?.coerceIn(10, 10_000) ?: 600,
                            )
                        }
                        NewNodeType.XDRIVE_RELAY -> {
                            val p = xdrivePutTmpl.trim()
                            val g = xdriveGetTmpl.trim()
                            if (!p.startsWith("https://", ignoreCase = true) || !g.startsWith("https://", ignoreCase = true)) {
                                validationError = "XDRIVE templates must start with https://"
                                return@Button
                            }
                            (initXdrive ?: NodeKind.XdriveRelay(putUrlTemplate = p, getUrlTemplate = g)).copy(
                                putUrlTemplate = p,
                                getUrlTemplate = g,
                                deleteUrlTemplate = xdriveDelTmpl.trim().ifEmpty { null },
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                authTokenRef = tokRef,
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                                slotCount = xdriveSlots.toIntOrNull()?.coerceIn(2, 32) ?: 8,
                                pollIntervalMs = xdrivePollMs.toIntOrNull()?.coerceIn(50, 5000) ?: 150,
                            )
                        }
                        NewNodeType.WASM_TRANSPORT -> {
                            val up = wasmUpstreamUrl.trim()
                            val keys = wasmSignerKeys.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                            if (up.isEmpty() || wasmModuleB64.isBlank() || wasmSigHex.isBlank() || keys.isEmpty()) {
                                validationError = "W.A.T.E.R. requires upstream URL, module, signature, and pinned signer key"
                                return@Button
                            }
                            (initWasm ?: NodeKind.WasmTransport(
                                upstreamUrl = up,
                                moduleBase64 = wasmModuleB64.trim(),
                                signatureHex = wasmSigHex.trim(),
                                trustedSignerPubkeysHex = keys,
                            )).copy(
                                upstreamUrl = up,
                                moduleBase64 = wasmModuleB64.trim(),
                                signatureHex = wasmSigHex.trim(),
                                trustedSignerPubkeysHex = keys,
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                authTokenRef = tokRef,
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                            )
                        }
                        NewNodeType.PROXY_POOL -> {
                            val src = poolSourceUrl.trim()
                            if (!src.startsWith("https://", ignoreCase = true)) {
                                validationError = "ProxyPool source URL must start with https://"
                                return@Button
                            }
                            (initPool ?: NodeKind.ProxyPool(sourceUrl = src)).copy(
                                sourceUrl = src,
                                poolKind = poolKind,
                                workerUrl = poolWorkerUrl.trim().ifEmpty { null },
                                sniOverride = sniOverride.trim().ifEmpty { null },
                                authTokenRef = tokRef,
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                            )
                        }
                        else -> {
                            val dom = dnsTunDomain.trim()
                            val res = dnsTunResolver.trim()
                            val pk = dnsTunPubkeyHex.trim()
                            if (dom.isEmpty() || res.isEmpty() || pk.length != 64) {
                                validationError = "DNS Tunnel requires domain, resolver, and 64-hex X25519 pubkey"
                                return@Button
                            }
                            (initDnsTun ?: NodeKind.DnsTunnel(
                                domain = dom,
                                resolver = res,
                                serverPubkeyHex = pk,
                            )).copy(
                                domain = dom,
                                resolver = res,
                                transport = dnsTunTransport,
                                serverPubkeyHex = pk,
                                desyncMode = wssDesyncMode,
                                allowIpv6 = allowIpv6,
                            )
                        }
                    }
                    validationError = null
                    onSave(
                        NodeConfig(
                            id = id,
                            name = name.trim().ifBlank { type.name },
                            enabled = initial?.enabled ?: true,
                            priority = prioNum,
                            kind = kind,
                        ),
                        secrets,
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
                if (type == NewNodeType.WIREGUARD && initial == null && wgPriv.trim().isEmpty()) {
                    validationError = context.getString(R.string.field_wg_priv) + " required"
                    return@Button
                }
                val parsedAwg = if (type == NewNodeType.WIREGUARD && awgEnabled) {
                    val jcVal = awgJc.trim().toIntOrNull()
                    val jminVal = awgJmin.trim().toIntOrNull()
                    val jmaxVal = awgJmax.trim().toIntOrNull()
                    val s1Val = awgS1.trim().toIntOrNull()
                    val s2Val = awgS2.trim().toIntOrNull()
                    val s3Val = awgS3.trim().ifEmpty { "0" }.toIntOrNull()
                    val s4Val = awgS4.trim().ifEmpty { "0" }.toIntOrNull()
                    val h1Val = awgH1.trim().toLongOrNull()
                    val h2Val = awgH2.trim().toLongOrNull()
                    val h3Val = awgH3.trim().toLongOrNull()
                    val h4Val = awgH4.trim().toLongOrNull()
                    val h1MaxVal = awgH1Max.trim().takeIf { it.isNotEmpty() }?.toLongOrNull()
                    val h2MaxVal = awgH2Max.trim().takeIf { it.isNotEmpty() }?.toLongOrNull()
                    val h3MaxVal = awgH3Max.trim().takeIf { it.isNotEmpty() }?.toLongOrNull()
                    val h4MaxVal = awgH4Max.trim().takeIf { it.isNotEmpty() }?.toLongOrNull()
                    if (jcVal == null || jminVal == null || jmaxVal == null ||
                        s1Val == null || s2Val == null || s3Val == null || s4Val == null ||
                        h1Val == null || h2Val == null || h3Val == null || h4Val == null ||
                        (awgH1Max.isNotBlank() && h1MaxVal == null) ||
                        (awgH2Max.isNotBlank() && h2MaxVal == null) ||
                        (awgH3Max.isNotBlank() && h3MaxVal == null) ||
                        (awgH4Max.isNotBlank() && h4MaxVal == null)
                    ) {
                        validationError = context.getString(R.string.field_err_awg_invalid, "Jc/Jmin/Jmax/S1-S4/H1-H4")
                        return@Button
                    }
                    val candidate = NodeKind.AmneziaWgConfig(
                        jc = jcVal,
                        jmin = jminVal,
                        jmax = jmaxVal,
                        s1 = s1Val,
                        s2 = s2Val,
                        s3 = s3Val,
                        s4 = s4Val,
                        h1 = h1Val,
                        h1Max = h1MaxVal,
                        h2 = h2Val,
                        h2Max = h2MaxVal,
                        h3 = h3Val,
                        h3Max = h3MaxVal,
                        h4 = h4Val,
                        h4Max = h4MaxVal,
                        i1 = awgI1.trim().takeIf { it.isNotEmpty() },
                        i2 = awgI2.trim().takeIf { it.isNotEmpty() },
                        i3 = awgI3.trim().takeIf { it.isNotEmpty() },
                        i4 = awgI4.trim().takeIf { it.isNotEmpty() },
                        i5 = awgI5.trim().takeIf { it.isNotEmpty() },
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
                    else -> NodeKind.Direct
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
}
