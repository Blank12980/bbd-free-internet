package org.bootfi.android.ui.screens

import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.bootfi.android.data.SecretReadResult
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import androidx.compose.runtime.mutableStateMapOf
import org.bootfi.android.model.InstalledPluginRecord

internal enum class NewNodeType {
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
    PLUGIN,
}

internal class NodeEditorState(
    val initial: NodeConfig?,
    val installedPlugins: List<InstalledPluginRecord>,
    val onGetSecretStatus: (String?) -> SecretReadResult,
) {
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
            is NodeKind.Plugin -> NewNodeType.PLUGIN
            else -> NewNodeType.WIREGUARD
        }
    var type by mutableStateOf(initType)
    var name by mutableStateOf(initial?.name ?: "")
    var priority by mutableStateOf((initial?.priority ?: 20).toString())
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
    var host by mutableStateOf(initHost)
    var port by mutableStateOf(initPort)
    val initWg = initial?.kind as? NodeKind.WireGuard
    var asyncSecretStates by mutableStateOf<Map<String, SecretReadResult>>(emptyMap())
    val wgPrivStatus: SecretReadResult
            get() = initWg?.privateKeyRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
    val wgPskStatus: SecretReadResult
            get() = initWg?.presharedKeyRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
    var wgPeerPub by mutableStateOf(initWg?.peerPublicKeyB64.orEmpty())
    var wgPriv by mutableStateOf("")
    var wgPsk by mutableStateOf("")
    var wgLocalV4 by mutableStateOf(initWg?.localIpv4 ?: "10.0.0.2/32")
    var wgLocalV6 by mutableStateOf(initWg?.localIpv6.orEmpty())
    var wgAllowedIps by mutableStateOf(initWg?.allowedIps?.joinToString(", ") ?: "0.0.0.0/0")
    var wgKeepalive by mutableStateOf((initWg?.keepaliveSecs ?: 25).toString())
    var wgMtu by mutableStateOf((initWg?.mtu ?: 1280).toString())
    var showWgAdvanced by mutableStateOf(false)
    val initAwg = initWg?.obfuscation
    var awgEnabled by mutableStateOf(initAwg != null)
    var awgJc by mutableStateOf((initAwg?.jc ?: 4).toString())
    var awgJmin by mutableStateOf((initAwg?.jmin ?: 40).toString())
    var awgJmax by mutableStateOf((initAwg?.jmax ?: 70).toString())
    var awgS1 by mutableStateOf((initAwg?.s1 ?: 30).toString())
    var awgS2 by mutableStateOf((initAwg?.s2 ?: 45).toString())
    var awgS3 by mutableStateOf((initAwg?.s3 ?: 0).toString())
    var awgS4 by mutableStateOf((initAwg?.s4 ?: 0).toString())
    var awgH1 by mutableStateOf((initAwg?.h1 ?: 101_010L).toString())
    var awgH1Max by mutableStateOf(initAwg?.h1Max?.toString().orEmpty())
    var awgH2 by mutableStateOf((initAwg?.h2 ?: 202_020L).toString())
    var awgH2Max by mutableStateOf(initAwg?.h2Max?.toString().orEmpty())
    var awgH3 by mutableStateOf((initAwg?.h3 ?: 303_030L).toString())
    var awgH3Max by mutableStateOf(initAwg?.h3Max?.toString().orEmpty())
    var awgH4 by mutableStateOf((initAwg?.h4 ?: 404_040L).toString())
    var awgH4Max by mutableStateOf(initAwg?.h4Max?.toString().orEmpty())
    var awgI1 by mutableStateOf(initAwg?.i1.orEmpty())
    var awgI2 by mutableStateOf(initAwg?.i2.orEmpty())
    var awgI3 by mutableStateOf(initAwg?.i3.orEmpty())
    var awgI4 by mutableStateOf(initAwg?.i4.orEmpty())
    var awgI5 by mutableStateOf(initAwg?.i5.orEmpty())
    val initXhttp = initial?.kind as? NodeKind.XhttpRelay
    var xhttpUrl by mutableStateOf(initXhttp?.url.orEmpty())
    var xhttpDownloadUrl by mutableStateOf(initXhttp?.downloadUrl.orEmpty())
    var xhttpMaxPacketUp by mutableStateOf((initXhttp?.maxPacketUpBytes ?: 12_288).toString())
    var xhttpXmuxConns by mutableStateOf((initXhttp?.xmuxMaxConnections ?: 2).toString())
    var xhttpXmuxReqs by mutableStateOf((initXhttp?.xmuxMaxRequests ?: 600).toString())
    val initVless = initial?.kind as? NodeKind.Vless
    var vlessHost by mutableStateOf(initVless?.host.orEmpty())
    var vlessPort by mutableStateOf((initVless?.port ?: 443).toString())
    var vlessSni by mutableStateOf(initVless?.sni.orEmpty())
    var vlessPbk by mutableStateOf(initVless?.realityPublicKeyB64.orEmpty())
    var vlessSid by mutableStateOf(initVless?.realityShortIdHex.orEmpty())
    var vlessPath by mutableStateOf(initVless?.path.orEmpty())
    var vlessHostHeader by mutableStateOf(initVless?.hostHeader.orEmpty())
    var vlessTransport by mutableStateOf(initVless?.transport ?: NodeKind.VlessTransport.TCP)
    var vlessXhttpMode by mutableStateOf(initVless?.xhttpMode ?: NodeKind.XhttpMode.PACKET_UP)
    var vlessFp by mutableStateOf(initVless?.fingerprint ?: NodeKind.TlsFingerprintPreset.FIREFOX)
    var vlessSniPushOut by mutableStateOf(initVless?.sniPushOut ?: false)
    var vlessUdpEnabled by mutableStateOf(initVless?.udpEnabled ?: true)
    lateinit var warpScope: kotlinx.coroutines.CoroutineScope
    var warpRegistering by mutableStateOf(false)
    var warpRegStatus by mutableStateOf<String?>(null)
    val initHy2 = initial?.kind as? NodeKind.Hysteria2
    var hy2Host by mutableStateOf(initHy2?.host.orEmpty())
    var hy2Port by mutableStateOf((initHy2?.port ?: 443).toString())
    var hy2Sni by mutableStateOf(initHy2?.sni.orEmpty())
    var hy2PortHop by mutableStateOf(initHy2?.portHopping.orEmpty())
    var hy2Pin by mutableStateOf(initHy2?.pinSha256Hex.orEmpty())
    var hy2Salamander by mutableStateOf("")
    var hy2Udp by mutableStateOf(initHy2?.udpEnabled ?: true)
    val initWarp = initial?.kind as? NodeKind.Warp
    var warpHost by mutableStateOf(initWarp?.endpointHost ?: "162.159.192.1")
    var warpPort by mutableStateOf((initWarp?.endpointPort ?: 2408).toString())
    var warpMode by mutableStateOf(initWarp?.mode ?: NodeKind.WarpMode.WIRE_GUARD_AWG)
    var warpPeerPub by mutableStateOf(initWarp?.peerPublicKeyB64.orEmpty())
    var warpClientId by mutableStateOf(initWarp?.clientIdB64.orEmpty())
    var warpV4 by mutableStateOf(initWarp?.localIpv4 ?: "172.16.0.2/32")
    var warpV6 by mutableStateOf(initWarp?.localIpv6.orEmpty())
    val initTt = initial?.kind as? NodeKind.TrustTunnel
    var ttHost by mutableStateOf(initTt?.host.orEmpty())
    var ttPort by mutableStateOf((initTt?.port ?: 443).toString())
    var ttSni by mutableStateOf(initTt?.sni.orEmpty())
    var ttProto by mutableStateOf(initTt?.protocol ?: NodeKind.TrustTunnelProtocol.AUTO)
    var ttUdp by mutableStateOf(initTt?.udpEnabled ?: true)
    val initAnyTls = initial?.kind as? NodeKind.AnyTls
    var atHost by mutableStateOf(initAnyTls?.host.orEmpty())
    var atPort by mutableStateOf((initAnyTls?.port ?: 443).toString())
    var atSni by mutableStateOf(initAnyTls?.sni.orEmpty())
    var atPad by mutableStateOf(initAnyTls?.paddingScheme.orEmpty())
    var atUdp by mutableStateOf(initAnyTls?.udpEnabled ?: true)
    val initTurn = initial?.kind as? NodeKind.TurnRelay
    var turnHost by mutableStateOf(initTurn?.host.orEmpty())
    var turnPort by mutableStateOf((initTurn?.port ?: 3478).toString())
    var turnPeer by mutableStateOf(initTurn?.peerAddr ?: "203.0.113.1:51820")
    var turnSni by mutableStateOf(initTurn?.sni.orEmpty())
    var turnTransport by mutableStateOf(initTurn?.transport ?: NodeKind.TurnTransport.UDP)
    val initSfu = initial?.kind as? NodeKind.WebRtcSfu
    var sfuUrl by mutableStateOf(initSfu?.signalingUrl.orEmpty())
    var sfuMode by mutableStateOf(initSfu?.mode ?: NodeKind.WebRtcSfuMode.LIVE_KIT_WS)
    var sfuPubkey by mutableStateOf(initSfu?.peerPubkeyHex.orEmpty())
    var sfuPacing by mutableStateOf((initSfu?.framePacingMs ?: 0).toString())
    val initXdrive = initial?.kind as? NodeKind.XdriveRelay
    var xdrivePutTmpl by mutableStateOf(initXdrive?.putUrlTemplate.orEmpty())
    var xdriveGetTmpl by mutableStateOf(initXdrive?.getUrlTemplate.orEmpty())
    var xdriveDelTmpl by mutableStateOf(initXdrive?.deleteUrlTemplate.orEmpty())
    var xdriveSlots by mutableStateOf((initXdrive?.slotCount ?: 8).toString())
    var xdrivePollMs by mutableStateOf((initXdrive?.pollIntervalMs ?: 150).toString())
    val initWasm = initial?.kind as? NodeKind.WasmTransport
    var wasmUpstreamUrl by mutableStateOf(initWasm?.upstreamUrl.orEmpty())
    var wasmModuleB64 by mutableStateOf(initWasm?.moduleBase64.orEmpty())
    var wasmSigHex by mutableStateOf(initWasm?.signatureHex.orEmpty())
    var wasmSignerKeys by mutableStateOf(initWasm?.trustedSignerPubkeysHex?.joinToString(", ").orEmpty())
    val initPool = initial?.kind as? NodeKind.ProxyPool
    var poolSourceUrl by mutableStateOf(initPool?.sourceUrl.orEmpty())
    var poolWorkerUrl by mutableStateOf(initPool?.workerUrl.orEmpty())
    var poolKind by mutableStateOf(initPool?.poolKind ?: NodeKind.ProxyPoolKind.PROXY_IP)
    val initDnsTun = initial?.kind as? NodeKind.DnsTunnel
    var dnsTunDomain by mutableStateOf(initDnsTun?.domain.orEmpty())
    var dnsTunResolver by mutableStateOf(initDnsTun?.resolver ?: "https://1.1.1.1/dns-query")
    var dnsTunPubkeyHex by mutableStateOf(initDnsTun?.serverPubkeyHex.orEmpty())
    var dnsTunTransport by mutableStateOf(initDnsTun?.transport ?: NodeKind.DnsTunnelTransport.DOH)
    val initPlug = initial?.kind as? NodeKind.Plugin
    var pluginIdInput by mutableStateOf(initPlug?.pluginId ?: installedPlugins.firstOrNull()?.id.orEmpty())
    var pluginConfigJson by mutableStateOf(initPlug?.configJson.orEmpty())
    var pluginSupportsTcp by mutableStateOf(initPlug?.supportsTcp ?: true)
    var pluginSupportsUdp by mutableStateOf(initPlug?.supportsUdp ?: false)
    var pluginEncryptedTunnel by mutableStateOf(initPlug?.isEncryptedTunnel ?: false)
    var pluginRemoteDns by mutableStateOf(initPlug?.remoteDns ?: false)
    val pluginExtraSecretInputs = mutableStateMapOf<String, String>()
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
            is NodeKind.Plugin -> k.secretRefs["token"]
            else -> null
        }
    val pwStatus: SecretReadResult
            get() = initPwRef?.let { asyncSecretStates[it] ?: onGetSecretStatus(it) } ?: SecretReadResult.Missing
    var username by mutableStateOf(initUser)
    var password by mutableStateOf("")
    var showSecret by mutableStateOf(false)
    var showSalamander by mutableStateOf(false)
    val initWss = initial?.kind as? NodeKind.WssRelay
    var wssUrl by mutableStateOf(initWss?.url.orEmpty())
    var wssBackupUrls by mutableStateOf(initWss?.backupUrls?.joinToString(", ").orEmpty())
    var clearWssToken by mutableStateOf(false)
    var wssDesyncMode by mutableStateOf(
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
    var sniOverride by mutableStateOf(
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
    var allowIpv6 by mutableStateOf(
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
                    is NodeKind.Plugin -> k.allowIpv6
                    else -> false
                },
            )
    var connectUdp by mutableStateOf((initial?.kind as? NodeKind.HttpsProxy)?.connectUdp ?: false)
    var udpAssociate by mutableStateOf((initial?.kind as? NodeKind.Socks5)?.udpAssociate ?: true)
    var remoteDns by mutableStateOf((initial?.kind as? NodeKind.Socks5)?.remoteDns ?: true)
    var allowPlaintextAuth by mutableStateOf(
                when (val k = initial?.kind) {
                    is NodeKind.Socks5 -> k.allowInsecurePlaintextAuth
                    is NodeKind.HttpProxy -> k.allowInsecurePlaintextAuth
                    else -> false
                },
            )
    var allowClassicalCurves by mutableStateOf((initial?.kind as? NodeKind.HttpsProxy)?.allowClassicalCurvesFallback ?: true)
    var validationError by mutableStateOf<String?>(null)
}

@Composable
internal fun rememberNodeEditorState(
    initial: NodeConfig?,
    installedPlugins: List<InstalledPluginRecord>,
    onGetSecretStatus: (String?) -> SecretReadResult,
    onLoadSecretStates: suspend (List<String>) -> Map<String, SecretReadResult>,
): NodeEditorState {
    val warpScope = rememberCoroutineScope()
    val es = remember(initial?.id, initial?.kind, installedPlugins) {
        NodeEditorState(initial = initial, installedPlugins = installedPlugins, onGetSecretStatus = onGetSecretStatus)
    }
    es.warpScope = warpScope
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
                is NodeKind.Plugin -> addAll(k.secretRefs.values)
                else -> Unit
            }
        }.distinct()
    }
    LaunchedEffect(secretRefsToLoad) {
        if (secretRefsToLoad.isNotEmpty()) es.asyncSecretStates = onLoadSecretStates(secretRefsToLoad)
    }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                es.showSecret = false
                es.showSalamander = false
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    return es
}
