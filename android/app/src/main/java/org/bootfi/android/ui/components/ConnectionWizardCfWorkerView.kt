package org.bootfi.android.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

internal class WizardFormState(
    initialView: WizardView,
    initialCfKind: String,
) {
    var view by mutableStateOf(initialView)
    var cfStep by mutableIntStateOf(1)
    var cfKind by mutableStateOf(initialCfKind)
    var cfToken by mutableStateOf(generateRelayToken())
    var cfUrl by mutableStateOf("")
    var cfBackupUrl by mutableStateOf("")
    var cfProxyIp by mutableStateOf("")
    var cfName by mutableStateOf("")
    var cfSni by mutableStateOf("")
    var cfDesync by mutableStateOf(TcpDesyncMode.AUTO)
    var cfCodeTab by mutableStateOf("code")
    var cfCopied by mutableStateOf(false)
    var cfEnableRelay by mutableStateOf(true)
    var cfEnableTg by mutableStateOf(true)
    var cfEnableDoh by mutableStateOf(false)
    var cfEnableTelemetry by mutableStateOf(false)
    var cfEnableUpdateMirror by mutableStateOf(false)
    var cfEnableSocialAiPacks by mutableStateOf(false)
    var importTab by mutableStateOf("text")
    var importRaw by mutableStateOf("")
    var proxyProto by mutableStateOf("SOCKS5")
    var proxyQuick by mutableStateOf("")
    var proxyHost by mutableStateOf("")
    var proxyPort by mutableStateOf("1080")
    var proxyUser by mutableStateOf("")
    var proxyPass by mutableStateOf("")
    var proxyShowPass by mutableStateOf(false)
    var proxyName by mutableStateOf("")
    var proxyUdpAssoc by mutableStateOf(true)
    var proxyRemoteDns by mutableStateOf(true)
    var proxyConnectUdp by mutableStateOf(false)
    var proxyAllowPlaintextAuth by mutableStateOf(false)
    var proxySni by mutableStateOf("")
    var clipboardDismissed by mutableStateOf(false)
    var vpnProto by mutableStateOf("WireGuard")
    var vpnUri by mutableStateOf("")
    var warpMode by mutableStateOf("masque")
    var subUrl by mutableStateOf("")
    var subName by mutableStateOf("")
    var subRefreshHours by mutableIntStateOf(12)
    var clipboardText by mutableStateOf("")
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.ConnectionWizardCfWorkerView(
    ws: WizardFormState,
    state: MainUiState,
    isRussian: Boolean,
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
    onSavePersonalWorker: (
        baseUrl: String,
        token: String?,
        proxyIpFallback: String?,
        sniOverride: String?,
        desyncMode: TcpDesyncMode,
        backupBaseUrls: List<String>,
        roles: PersonalWorkerRoles,
    ) -> Boolean = { _, _, _, _, _, _, _ -> false },
    onProbePersonalWorker: (baseUrlOverride: String, tokenOverride: String?) -> Unit = { _, _ -> },
    onOpenPersonalWorkerSettings: () -> Unit = {},
    onOpenAutoDeploy: () -> Unit = {},
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    when (ws.view) {
        WizardView.CF_WORKER -> {
            val isUniversal = ws.cfKind == "universal"
            val backupList = remember(ws.cfBackupUrl, ws.cfKind) {
                ws.cfBackupUrl
                    .split(',', '\n', ';')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .map { normalizeWorkerEndpoint(it, ws.cfKind) }
                    .filter { it.isNotEmpty() }
            }
            val cfSteps = listOf(
                1 to (if (isRussian) "Тип" else "Type"),
                2 to (if (isRussian) "Деплой" else "Deploy"),
                3 to (if (isRussian) "Роли" else "Connect"),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                cfSteps.forEachIndexed { idx, (num, label) ->
                    val isDone = ws.cfStep > num
                    val isActiveStep = ws.cfStep == num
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
                            .clickable { ws.cfStep = num }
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
                                .background(if (ws.cfStep > num) colors.okFg else colors.border),
                        )
                    }
                }
            }
            when (ws.cfStep) {
                1 -> {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuietChip(stringResource(R.string.pw_wiz_chip_universal), ws.cfKind == "universal") { ws.cfKind = "universal" }
                        QuietChip("CF WSS", ws.cfKind == "cf_wss") { ws.cfKind = "cf_wss" }
                        QuietChip("Telegram WS", ws.cfKind == "tg_ws") { ws.cfKind = "tg_ws" }
                        QuietChip("Telemetry R2", ws.cfKind == "cf_telemetry") { ws.cfKind = "cf_telemetry" }
                        QuietChip("XHTTP", ws.cfKind == "cf_xhttp") { ws.cfKind = "cf_xhttp" }
                        QuietChip("XDrive", ws.cfKind == "cf_xdrive") { ws.cfKind = "cf_xdrive" }
                    }
                    if (isUniversal) {
                        BootfiCard(
                            kicker = stringResource(R.string.cf_auto_kicker),
                            title = stringResource(R.string.cf_auto_wiz_card_title),
                        ) {
                            Text(
                                text = stringResource(R.string.cf_auto_wiz_card_sub),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                            Button(
                                onClick = onOpenAutoDeploy,
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp),
                            ) { Text(stringResource(R.string.cf_auto_wiz_card_btn)) }
                        }
                        Text(
                            text = stringResource(R.string.pw_wiz_universal_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                    }
                    if (isUniversal || ws.cfKind == "cf_wss" || ws.cfKind == "cf_xhttp" || ws.cfKind == "cf_xdrive") {
                        BootfiTextField(
                            value = ws.cfToken,
                            onValueChange = { ws.cfToken = it },
                            label = "RELAY_TOKEN",
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        BootfiGhostButton(
                            text = stringResource(R.string.v2_wiz_gen_token),
                            onClick = { ws.cfToken = generateRelayToken() },
                            compact = true,
                        )
                        BootfiTextField(
                            value = ws.cfProxyIp,
                            onValueChange = { ws.cfProxyIp = it },
                            label = stringResource(R.string.pw_proxyip_label),
                            placeholder = "proxyip.example:443",
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Button(
                        onClick = { ws.cfStep = 2 },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_next)) }
                }
                2 -> {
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
                            if (isRussian) "3. Задайте секрет RELAY_TOKEN и скопируйте *.workers.dev URL" else "3. Set the RELAY_TOKEN secret and copy the *.workers.dev URL",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fg,
                        )
                    }
                    if (isUniversal) {
                        BootfiTonalButton(
                            text = stringResource(R.string.cf_auto_wiz_card_btn),
                            onClick = onOpenAutoDeploy,
                            compact = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    QuietSegmentedRow(
                        items = listOf("code" to "Quick Code", "cli" to "Wrangler CLI"),
                        selected = ws.cfCodeTab,
                        onSelect = { ws.cfCodeTab = it },
                    )
                    val snippet = if (ws.cfCodeTab == "code") {
                        cfWorkerJsTemplate(ws.cfKind)
                    } else {
                        when (ws.cfKind) {
                            "cf_telemetry" -> "cd workers/telemetry-ingest\nnpx wrangler deploy"
                            "universal", "cf_xdrive" -> "cd workers/personal-gateway\nnpx wrangler secret put RELAY_TOKEN\nnpx wrangler deploy"
                            else -> "npx wrangler secret put RELAY_TOKEN\nnpx wrangler deploy"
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
                            text = if (ws.cfCopied) "✓ Copied" else "Copy",
                            icon = Icons.Outlined.ContentCopy,
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("BootFI Worker", snippet))
                                ws.cfCopied = true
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
                        onClick = { ws.cfStep = 3 },
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_next)) }
                }
                else -> {
                    BootfiTextField(
                        value = ws.cfUrl,
                        onValueChange = { ws.cfUrl = it },
                        label = "Worker URL",
                        placeholder = "https://my-gateway.workers.dev",
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    val normalizedPreview = normalizeWorkerEndpoint(ws.cfUrl, ws.cfKind)
                    val universalNormalized = if (isUniversal) normalizePersonalWorkerBaseUrl(ws.cfUrl) else null
                    if (isUniversal && universalNormalized != null) {
                        Text("→ $universalNormalized", style = BootfiMonoStyle, color = colors.okFg)
                    } else if (!isUniversal && normalizedPreview.isNotBlank()) {
                        Text("→ $normalizedPreview", style = BootfiMonoStyle, color = colors.okFg)
                    }
                    if (isUniversal) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            BootfiTonalButton(
                                text = if (state.personalWorker.probing) stringResource(R.string.probing) else stringResource(R.string.pw_btn_probe),
                                icon = Icons.Outlined.NetworkCheck,
                                enabled = universalNormalized != null && !state.personalWorker.probing,
                                onClick = {
                                    if (universalNormalized != null) {
                                        onProbePersonalWorker(universalNormalized, ws.cfToken.trim().ifBlank { null })
                                    }
                                },
                                compact = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        val caps = state.personalWorker.config.lastCapabilities
                        if (caps != null && caps.ok) {
                            val info = listOfNotNull(
                                caps.edge.colo,
                                caps.edge.asn?.let { "AS$it" },
                                caps.rttMs?.let { "${it} ms" },
                            ).joinToString(" · ")
                            InlineStatusTag(info.ifBlank { stringResource(R.string.pw_probe_ok) }, SemanticTone.PROTECTED, mono = true)
                        } else if (!state.personalWorker.lastErrorMessage.isNullOrBlank()) {
                            InlineStatusTag(state.personalWorker.lastErrorMessage, SemanticTone.BLOCKED, mono = true)
                        }
                        BootfiCompactCard(contentPadding = 10.dp) {
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_relay_title),
                                subtitle = stringResource(R.string.pw_role_relay_sub),
                                checked = ws.cfEnableRelay,
                                onCheckedChange = { ws.cfEnableRelay = it },
                            )
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_tg_title),
                                checked = ws.cfEnableTg,
                                onCheckedChange = { ws.cfEnableTg = it },
                            )
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_doh_title),
                                checked = ws.cfEnableDoh,
                                onCheckedChange = { ws.cfEnableDoh = it },
                            )
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_telemetry_title),
                                checked = ws.cfEnableTelemetry,
                                onCheckedChange = { ws.cfEnableTelemetry = it },
                            )
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_updates_title),
                                checked = ws.cfEnableUpdateMirror,
                                onCheckedChange = { ws.cfEnableUpdateMirror = it },
                            )
                            QuietSwitchRow(
                                title = stringResource(R.string.pw_role_social_ai_title),
                                subtitle = stringResource(R.string.pw_role_social_ai_sub),
                                checked = ws.cfEnableSocialAiPacks,
                                onCheckedChange = { ws.cfEnableSocialAiPacks = it },
                                showDivider = false,
                            )
                        }
                    }
                    if (isUniversal || ws.cfKind == "cf_wss" || ws.cfKind == "cf_xhttp") {
                        BootfiTextField(
                            value = ws.cfBackupUrl,
                            onValueChange = { ws.cfBackupUrl = it },
                            label = "backup_urls (optional)",
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (isUniversal || ws.cfKind == "cf_wss" || ws.cfKind == "cf_xhttp" || ws.cfKind == "cf_xdrive") {
                        if (!isUniversal) {
                            BootfiTextField(
                                value = ws.cfName,
                                onValueChange = { ws.cfName = it },
                                label = stringResource(R.string.node_name_label),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        BootfiTextField(
                            value = ws.cfSni,
                            onValueChange = { ws.cfSni = it },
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
                                QuietChip(mode.name.lowercase(), ws.cfDesync == mode) { ws.cfDesync = mode }
                            }
                        }
                        if (!isUniversal) {
                            Text(
                                text = stringResource(R.string.pw_pack_gate_truth_hint),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }
                    Button(
                        onClick = {
                            when (ws.cfKind) {
                                "universal" -> {
                                    val base = universalNormalized ?: return@Button
                                    val ok = onSavePersonalWorker(
                                        base,
                                        ws.cfToken.trim().ifBlank { null },
                                        ws.cfProxyIp.trim().ifBlank { null },
                                        ws.cfSni.trim().ifBlank { null },
                                        ws.cfDesync,
                                        backupList,
                                        PersonalWorkerRoles(
                                            enableTrafficRelay = ws.cfEnableRelay,
                                            autoEnableSocialAndAiPacks = ws.cfEnableSocialAiPacks,
                                            enableTelegramWs = ws.cfEnableTg,
                                            enablePrivateDoh = ws.cfEnableDoh,
                                            enableTelemetryAndPriors = ws.cfEnableTelemetry,
                                            enableUpdateMirror = ws.cfEnableUpdateMirror,
                                            enableDiagBeacon = true,
                                        ),
                                    )
                                    if (ok) {
                                        onDismiss()
                                        onOpenPersonalWorkerSettings()
                                    }
                                }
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
                                    val tokRef = if (ws.cfToken.isNotBlank()) "${id}_tok" else null
                                    val secrets = if (tokRef != null) mapOf(tokRef to ws.cfToken.trim()) else emptyMap()
                                    onSaveNode(
                                        NodeConfig(
                                            id = id,
                                            name = ws.cfName.ifBlank { "CF XHTTP" },
                                            enabled = true,
                                            priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                            kind = NodeKind.XhttpRelay(
                                                url = httpsUrl,
                                                backupUrls = backupList,
                                                sniOverride = ws.cfSni.ifBlank { null },
                                                authTokenRef = tokRef,
                                                desyncMode = ws.cfDesync,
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
                                    val tmpl = if (httpsBase.contains("{slot}")) httpsBase else "$httpsBase/{sid}/{slot}"
                                    val putTmpl = when {
                                        tmpl.contains("/xdrive/up/") -> tmpl
                                        tmpl.contains("/xdrive/") -> tmpl.replace("/xdrive/", "/xdrive/up/")
                                        else -> tmpl
                                    }
                                    val getTmpl = when {
                                        tmpl.contains("/xdrive/dn/") -> tmpl
                                        tmpl.contains("/xdrive/") -> tmpl.replace("/xdrive/", "/xdrive/dn/")
                                        else -> tmpl
                                    }
                                    val id = "xdrive_${UUID.randomUUID().toString().take(8)}"
                                    val tokRef = if (ws.cfToken.isNotBlank()) "${id}_tok" else null
                                    val secrets = if (tokRef != null) mapOf(tokRef to ws.cfToken.trim()) else emptyMap()
                                    onSaveNode(
                                        NodeConfig(
                                            id = id,
                                            name = ws.cfName.ifBlank { "CF XDrive" },
                                            enabled = true,
                                            priority = (state.profile.nodes.maxOfOrNull { it.priority } ?: 0) + 10,
                                            kind = NodeKind.XdriveRelay(
                                                putUrlTemplate = putTmpl,
                                                getUrlTemplate = getTmpl,
                                                sniOverride = ws.cfSni.ifBlank { null },
                                                authTokenRef = tokRef,
                                                desyncMode = ws.cfDesync,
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
                                        ws.cfName.ifBlank { "CF Worker · WSS" },
                                        normalizedPreview,
                                        ws.cfToken.ifBlank { null },
                                        false,
                                        ws.cfSni.ifBlank { null },
                                        ws.cfDesync,
                                        true,
                                        backupList,
                                    )
                                    onDismiss()
                                }
                            }
                        },
                        enabled = if (isUniversal) universalNormalized != null else ws.cfUrl.isNotBlank(),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.action_save)) }
                }
            }
        }
        else -> Unit
    }
}
