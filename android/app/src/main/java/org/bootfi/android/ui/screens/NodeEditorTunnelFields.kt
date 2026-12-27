package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ColumnScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bootfi.android.data.SecretReadResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.components.QuietChip
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.UUID

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.NodeEditorTunnelFields(
    es: NodeEditorState,
    onGetSecret: (String?) -> String,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    with(es) {
        if (type == NewNodeType.WSS_RELAY) {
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
        }
    }
}
