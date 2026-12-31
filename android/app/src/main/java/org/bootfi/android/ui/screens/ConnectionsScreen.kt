package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.ProfileSchemaCodec
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.material.icons.outlined.FileCopy
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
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
import org.bootfi.android.ui.components.NodeRttSparkCanvas
import org.bootfi.android.ui.components.NodesSkeleton
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietEmptyState
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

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
    onOpenPlugins: () -> Unit = {},
    onOpenPersonalWorkerSettings: () -> Unit = {},
    onTogglePersonalWorker: (Boolean) -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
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
                    n.kind is NodeKind.DnsTunnel ||
                    n.kind is NodeKind.Plugin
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

    val nodeRttMap = remember(sortedNodes, state.probeResults, state.service.diagnostics.nodes) {
        buildMap {
            sortedNodes.forEach { n ->
                val rtt = state.probeResults[n.id]?.rttMs ?: state.service.diagnostics.nodes[n.id]?.lastRttMs
                if (rtt != null && rtt > 0) put(n.id, rtt)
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
                    title = if (isRussian) "Узлы и протоколы" else "Nodes & protocols",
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

            // Personal Cloudflare Worker summary card
            item(key = "personal_worker_card") {
                val pw = state.personalWorker.config
                val caps = pw.lastCapabilities
                BootfiCard(
                    kicker = stringResource(R.string.pw_kicker_status),
                    title = if (pw.isConfigured()) {
                        pw.baseUrl.removePrefix("https://")
                    } else {
                        stringResource(R.string.pw_card_setup_title)
                    },
                    trailing = {
                        if (pw.isConfigured()) {
                            BootfiSwitch(
                                checked = pw.enabled,
                                onCheckedChange = onTogglePersonalWorker,
                            )
                        }
                    },
                ) {
                    if (pw.isConfigured()) {
                        val edgeTxt = listOfNotNull(
                            caps?.edge?.colo,
                            caps?.rttMs?.let { "${it} ms" },
                            stringResource(R.string.pw_card_roles_fmt, pw.activeRoleCount()),
                        ).joinToString(" · ")
                        Text(edgeTxt, style = BootfiMonoStyle, color = colors.fgMuted)
                        BootfiTonalButton(
                            text = stringResource(R.string.pw_card_open_settings),
                            icon = Icons.Outlined.Cloud,
                            onClick = onOpenPersonalWorkerSettings,
                            compact = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.pw_card_setup_sub),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                        BootfiTonalButton(
                            text = stringResource(R.string.pw_card_setup_btn),
                            icon = Icons.Outlined.Cloud,
                            onClick = { onOpenWizard(WizardView.CF_WORKER) },
                            compact = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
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
                            is NodeKind.Plugin -> "PLUGIN"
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
                            is NodeKind.Plugin -> k.secretRefs.values.any {
                                it in state.missingSecretRefs || ProfileSchemaCodec.isUnboundImportRef(it)
                            }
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

    ConnectionsDialogs(
        state = state,
        pendingDeleteNode = pendingDeleteNode,
        onDismissDelete = { pendingDeleteNode = null },
        onConfirmDelete = { id -> onDeleteNode(id); pendingDeleteNode = null; detailNodeId = null },
        showEditorSheet = showEditorSheet,
        editingNode = editingNode,
        onDismissEditor = { showEditorSheet = false; editingNode = null },
        onOpenPlugins = onOpenPlugins,
        onGetSecret = onGetSecret,
        onGetSecretStatus = onGetSecretStatus,
        onLoadSecretStates = onLoadSecretStates,
        onSaveWssRelay = onSaveWssRelay,
        onSaveNode = { node, secrets -> onSaveNode(node, secrets); showEditorSheet = false; editingNode = null },
    )
}
