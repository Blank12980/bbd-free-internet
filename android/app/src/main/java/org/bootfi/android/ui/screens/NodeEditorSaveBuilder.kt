package org.bootfi.android.ui.screens

import android.content.Context
import androidx.compose.runtime.key
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import org.bootfi.android.R
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import java.util.UUID

internal fun buildAndSaveEditedNode(
    es: NodeEditorState,
    context: android.content.Context,
    errHostPort: String,
    errWgPub: String,
    errWssUrl: String,
    invalidPluginIdMsg: String,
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
    ) -> Unit,
    onSave: (NodeConfig, Map<String, String>) -> Unit,
) {
    with(es) {
                if (type == NewNodeType.WSS_RELAY) {
                    val trimmedUrl = wssUrl.trim()
                    if (!trimmedUrl.startsWith("wss://", ignoreCase = true) || trimmedUrl.length <= 6) {
                        validationError = errWssUrl
                        return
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
                    return
                }
                if (type == NewNodeType.VLESS || type == NewNodeType.HYSTERIA2 || type == NewNodeType.WARP ||
                    type == NewNodeType.TRUST_TUNNEL || type == NewNodeType.ANY_TLS ||
                    type == NewNodeType.TURN_RELAY || type == NewNodeType.WEBRTC_SFU ||
                    type == NewNodeType.XHTTP_RELAY || type == NewNodeType.XDRIVE_RELAY ||
                    type == NewNodeType.WASM_TRANSPORT || type == NewNodeType.PROXY_POOL ||
                    type == NewNodeType.DNS_TUNNEL || type == NewNodeType.PLUGIN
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                                return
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
                        NewNodeType.PLUGIN -> {
                            val pid = pluginIdInput.trim()
                            if (pid.isEmpty() || pid.length > 64 || !pid.all { it.isLetterOrDigit() || it in "._-" }) {
                                validationError = invalidPluginIdMsg
                                return
                            }
                            val nextRefs = initPlug?.secretRefs.orEmpty().toMutableMap()
                            if (password.isNotBlank()) {
                                val ref = nextRefs["token"] ?: "${id}_tok"
                                nextRefs["token"] = ref
                                secrets[ref] = password.trim()
                            }
                            pluginExtraSecretInputs.forEach { (slot, rawVal) ->
                                if (rawVal.isNotBlank()) {
                                    val ref = nextRefs[slot] ?: "${id}_sec_$slot"
                                    nextRefs[slot] = ref
                                    secrets[ref] = rawVal.trim()
                                }
                            }
                            (initPlug ?: NodeKind.Plugin(pluginId = pid)).copy(
                                pluginId = pid,
                                configJson = pluginConfigJson.trim(),
                                secretRefs = nextRefs,
                                supportsTcp = pluginSupportsTcp,
                                supportsUdp = pluginSupportsUdp,
                                isEncryptedTunnel = pluginEncryptedTunnel,
                                allowIpv6 = allowIpv6,
                                remoteDns = pluginRemoteDns,
                                desyncMode = wssDesyncMode,
                            )
                        }
                        else -> {
                            val dom = dnsTunDomain.trim()
                            val res = dnsTunResolver.trim()
                            val pk = dnsTunPubkeyHex.trim()
                            if (dom.isEmpty() || res.isEmpty() || pk.length != 64) {
                                validationError = "DNS Tunnel requires domain, resolver, and 64-hex X25519 pubkey"
                                return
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
                    return
                }
                val trimmedHost = host.trim()
                val portNum = port.toIntOrNull()
                if (trimmedHost.isEmpty() || portNum == null || portNum !in 1..65535) {
                    validationError = errHostPort
                    return
                }
                if (type == NewNodeType.WIREGUARD && wgPeerPub.trim().isEmpty()) {
                    validationError = errWgPub
                    return
                }
                if (type == NewNodeType.WIREGUARD && initial == null && wgPriv.trim().isEmpty()) {
                    validationError = context.getString(R.string.field_wg_priv) + " required"
                    return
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
                        return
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
                        return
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
    }
}
