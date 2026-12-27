package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.key
import org.bootfi.android.data.SecretReadResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import org.bootfi.android.model.PluginCapability
import org.bootfi.android.model.PluginFieldType

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.NodeEditorAdvancedFields(
    es: NodeEditorState,
    onGetSecret: (String?) -> String,
    onOpenPlugins: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    with(es) {
        if (type == NewNodeType.WEBRTC_SFU) {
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
        } else if (type == NewNodeType.PLUGIN) {
            if (installedPlugins.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    installedPlugins.forEach { rec ->
                        QuietChip(
                            label = rec.manifest.name.ifBlank { rec.id },
                            selected = pluginIdInput.trim() == rec.id,
                            onClick = {
                                pluginIdInput = rec.id
                                pluginSupportsTcp = PluginCapability.TRANSPORT_TCP in rec.manifest.capabilities
                                pluginSupportsUdp = PluginCapability.TRANSPORT_UDP in rec.manifest.capabilities
                                pluginEncryptedTunnel = PluginCapability.NET_TLS in rec.manifest.capabilities
                            },
                        )
                    }
                }
            } else {
                OutlinedButton(
                    onClick = onOpenPlugins,
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.plugins_import_btn))
                }
            }
            OutlinedTextField(
                value = pluginIdInput,
                onValueChange = { pluginIdInput = it },
                label = { Text(stringResource(R.string.field_plugin_id)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = pluginConfigJson,
                onValueChange = { pluginConfigJson = it },
                label = { Text(stringResource(R.string.field_plugin_config_json)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
                maxLines = 5,
            )
            val selectedPluginRec = installedPlugins.firstOrNull { it.id == pluginIdInput.trim() }
            val extraPluginSecretSlots = remember(selectedPluginRec?.id, initPlug?.secretRefs) {
                (selectedPluginRec?.manifest?.configSchema.orEmpty()
                    .filter { it.fieldType == PluginFieldType.SECRET_REF }
                    .map { it.key } + initPlug?.secretRefs?.keys.orEmpty())
                    .filter { it != "token" }
                    .distinct()
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(R.string.plugins_secret_placeholder) + " (token)") },
                placeholder = {
                    if (pwStatus is SecretReadResult.Present) {
                        Text(stringResource(R.string.plugins_secret_saved_hint))
                    }
                },
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showSecret = !showSecret }) {
                        Icon(
                            if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = null,
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            extraPluginSecretSlots.forEach { slot ->
                val existingRef = initPlug?.secretRefs?.get(slot)
                val existingPresent = existingRef != null &&
                    (asyncSecretStates[existingRef] ?: onGetSecretStatus(existingRef)) is SecretReadResult.Present
                OutlinedTextField(
                    value = pluginExtraSecretInputs[slot].orEmpty(),
                    onValueChange = { pluginExtraSecretInputs[slot] = it },
                    label = { Text("${stringResource(R.string.plugins_secret_placeholder)} ($slot)") },
                    placeholder = {
                        if (existingPresent) {
                            Text(stringResource(R.string.plugins_secret_saved_hint))
                        }
                    },
                    visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
            }
            BootfiCard(modifier = Modifier.fillMaxWidth()) {
                QuietSwitchRow(
                    title = stringResource(R.string.field_plugin_tcp_transport),
                    checked = pluginSupportsTcp,
                    onCheckedChange = { pluginSupportsTcp = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.field_plugin_udp_transport),
                    checked = pluginSupportsUdp,
                    onCheckedChange = { pluginSupportsUdp = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.field_plugin_encrypted_tunnel),
                    checked = pluginEncryptedTunnel,
                    onCheckedChange = { pluginEncryptedTunnel = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.field_remote_dns),
                    checked = pluginRemoteDns,
                    onCheckedChange = { pluginRemoteDns = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.field_allow_ipv6),
                    checked = allowIpv6,
                    onCheckedChange = { allowIpv6 = it },
                    showDivider = false,
                )
            }
        }
    }
}
