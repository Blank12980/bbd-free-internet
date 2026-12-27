package org.bootfi.android.data

import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import java.net.URI
import java.util.UUID

data class ParsedNodeImport(
    val node: NodeConfig,
    val secrets: Map<String, String>,
    val requestedInsecureTls: Boolean = false,
)

/**
 * Pure parsers for WireGuard `.conf` files and `socks5://`, `http://`, `https://` proxy URIs.
 */
object ConfigParsers {
    fun parseImportText(rawInput: String, defaultPriority: Int = 20): Result<ParsedNodeImport> {
        val text = rawInput.trim()
        if (text.isEmpty()) {
            return Result.failure(IllegalArgumentException("Empty import text"))
        }
        return if (text.startsWith("[Interface]", ignoreCase = true) ||
            (!text.contains("://") && text.contains("PrivateKey", ignoreCase = true))
        ) {
            parseWireGuardConf(text, defaultPriority)
        } else {
            parseProxyUri(text, defaultPriority)
        }
    }

    fun parseWireGuardConf(confText: String, priority: Int = 20): Result<ParsedNodeImport> = runCatching {
        var section = ""
        val iface = linkedMapOf<String, String>()
        val peer = linkedMapOf<String, String>()

        for (rawLine in confText.lineSequence()) {
            val line = rawLine.substringBefore('#').substringBefore(';').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase()
                continue
            }
            val eqIdx = line.indexOf('=')
            if (eqIdx <= 0) continue
            val key = line.substring(0, eqIdx).trim().lowercase()
            val value = line.substring(eqIdx + 1).trim()
            when (section) {
                "interface" -> iface[key] = value
                "peer" -> peer[key] = value
            }
        }

        val privKey = iface["privatekey"]
            ?: throw IllegalArgumentException("Missing [Interface] PrivateKey")
        val peerPub = peer["publickey"]
            ?: throw IllegalArgumentException("Missing [Peer] PublicKey")
        val endpoint = peer["endpoint"]
            ?: throw IllegalArgumentException("Missing [Peer] Endpoint")

        val (host, port) = splitHostPort(endpoint)
        val addresses = iface["address"].orEmpty()
            .split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val localV4 = addresses.firstOrNull { !it.contains(':') }
        val localV6 = addresses.firstOrNull { it.contains(':') }

        val allowedIps = peer["allowedips"].orEmpty()
            .split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .ifEmpty { listOf("0.0.0.0/0") }

        val mtu = iface["mtu"]?.toIntOrNull()?.coerceIn(1280, 1500) ?: 1280
        val keepalive = peer["persistentkeepalive"]?.toIntOrNull()?.takeIf { it > 0 } ?: 25
        val psk = peer["presharedkey"]?.takeIf { it.isNotBlank() }

        val awgKeys = listOf(
            "jc", "jmin", "jmax",
            "s1", "s2", "s3", "s4",
            "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5",
        )
        val awg = if (awgKeys.any { it in iface }) {
            fun parseAwgInt(k: String, def: Int): Int {
                val raw = iface[k] ?: return def
                return raw.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid integer for $k: '$raw'")
            }
            fun parseAwgHeaderRange(k: String, def: Long): Pair<Long, Long?> {
                val raw = iface[k]?.trim() ?: return def to null
                if (raw.contains('-')) {
                    val parts = raw.split('-', limit = 2).map { it.trim() }
                    val lo = parts.getOrNull(0)?.toLongOrNull()
                        ?: throw IllegalArgumentException("Invalid header range start for $k: '$raw'")
                    val hi = parts.getOrNull(1)?.toLongOrNull()
                        ?: throw IllegalArgumentException("Invalid header range end for $k: '$raw'")
                    return lo to hi
                }
                val single = raw.toLongOrNull()
                    ?: throw IllegalArgumentException("Invalid header integer for $k: '$raw'")
                return single to null
            }
            val (h1, h1Max) = parseAwgHeaderRange("h1", 1L)
            val (h2, h2Max) = parseAwgHeaderRange("h2", 2L)
            val (h3, h3Max) = parseAwgHeaderRange("h3", 3L)
            val (h4, h4Max) = parseAwgHeaderRange("h4", 4L)
            NodeKind.AmneziaWgConfig(
                jc = parseAwgInt("jc", 0),
                jmin = parseAwgInt("jmin", 0),
                jmax = parseAwgInt("jmax", 0),
                s1 = parseAwgInt("s1", 0),
                s2 = parseAwgInt("s2", 0),
                s3 = parseAwgInt("s3", 0),
                s4 = parseAwgInt("s4", 0),
                h1 = h1,
                h1Max = h1Max,
                h2 = h2,
                h2Max = h2Max,
                h3 = h3,
                h3Max = h3Max,
                h4 = h4,
                h4Max = h4Max,
                i1 = iface["i1"]?.trim()?.takeIf { it.isNotEmpty() },
                i2 = iface["i2"]?.trim()?.takeIf { it.isNotEmpty() },
                i3 = iface["i3"]?.trim()?.takeIf { it.isNotEmpty() },
                i4 = iface["i4"]?.trim()?.takeIf { it.isNotEmpty() },
                i5 = iface["i5"]?.trim()?.takeIf { it.isNotEmpty() },
            ).also { parsedAwg ->
                parsedAwg.validate()?.let { err ->
                    throw IllegalArgumentException("Invalid AmneziaWG config: $err")
                }
            }
        } else {
            null
        }

        val id = (if (awg != null) "awg_" else "wg_") + UUID.randomUUID().toString().take(8)
        val privRef = "${id}_priv"
        val pskRef = if (psk != null) "${id}_psk" else null

        val secrets = linkedMapOf(privRef to privKey)
        if (psk != null && pskRef != null) {
            secrets[pskRef] = psk
        }

        ParsedNodeImport(
            node = NodeConfig(
                id = id,
                name = if (awg != null) "AWG $host" else "WG $host",
                enabled = true,
                priority = priority,
                kind = NodeKind.WireGuard(
                    endpointHost = host,
                    endpointPort = port,
                    localIpv4 = localV4,
                    localIpv6 = localV6,
                    peerPublicKeyB64 = peerPub,
                    privateKeyRef = privRef,
                    presharedKeyRef = pskRef,
                    allowedIps = allowedIps,
                    keepaliveSecs = keepalive,
                    mtu = mtu,
                    obfuscation = awg,
                ),
            ),
            secrets = secrets,
        )
    }

    fun parseProxyUri(uriText: String, priority: Int = 20): Result<ParsedNodeImport> = runCatching {
        val uri = URI(uriText.trim())
        val scheme = uri.scheme?.lowercase()
            ?: throw IllegalArgumentException("Missing URI scheme")
        val host = uri.host?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Missing host in URI")
        val port = when {
            uri.port > 0 -> uri.port
            scheme == "https" -> 443
            scheme == "http" -> 8080
            else -> 1080
        }
        val userInfo = uri.rawUserInfo?.let { raw ->
            val colon = raw.indexOf(':')
            if (colon >= 0) {
                urlDecode(raw.substring(0, colon)) to urlDecode(raw.substring(colon + 1))
            } else {
                urlDecode(raw) to null
            }
        }
        val username = userInfo?.first?.takeIf { it.isNotEmpty() }
        val password = userInfo?.second?.takeIf { it.isNotEmpty() }
        val queryParams = parseQueryParams(uri.rawQuery)
        val label = uri.rawFragment?.let(::urlDecode)?.takeIf { it.isNotBlank() }

        val id = "${scheme}_${UUID.randomUUID().toString().take(8)}"
        val pwRef = if (password != null) "${id}_pw" else null
        val secrets = if (password != null && pwRef != null) mapOf(pwRef to password) else emptyMap()
        // Never enable plaintext auth automatically from an imported URI query parameter (BUG-068).

        val kind = when (scheme) {
            "socks5", "socks5h" -> NodeKind.Socks5(
                host = host,
                port = port,
                username = username,
                passwordRef = pwRef,
                udpAssociate = queryParams["udp"] != "false",
                remoteDns = scheme == "socks5h" || queryParams["remote_dns"] != "false",
                allowIpv6 = queryParams["ipv6"] == "true",
                allowInsecurePlaintextAuth = false,
            )
            "http" -> NodeKind.HttpProxy(
                host = host,
                port = port,
                username = username,
                passwordRef = pwRef,
                allowIpv6 = queryParams["ipv6"] == "true",
                allowInsecurePlaintextAuth = false,
            )
            "https" -> NodeKind.HttpsProxy(
                host = host,
                port = port,
                sniOverride = queryParams["sni"]?.takeIf { it.isNotBlank() },
                username = username,
                passwordRef = pwRef,
                allowIpv6 = queryParams["ipv6"] == "true",
                allowClassicalCurvesFallback = queryParams["classical_fallback"] != "false",
                connectUdp = when (val raw = queryParams["connect_udp"]?.trim()?.lowercase(java.util.Locale.ROOT)) {
                    null, "false", "0", "no" -> false
                    "true", "1", "yes" -> true
                    else -> throw IllegalArgumentException("Invalid connect_udp value: $raw")
                },
            )
            "turn", "turns" -> {
                val turnUser = username?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Missing username in $scheme:// URI")
                val turnPw = password?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Missing password in $scheme:// URI")
                val turnPort = if (uri.port > 0) uri.port else if (scheme == "turns") 5349 else 3478
                val tr = when {
                    scheme == "turns" || queryParams["transport"]?.lowercase() == "tls" -> NodeKind.TurnTransport.TLS
                    queryParams["transport"]?.lowercase() == "tcp" -> NodeKind.TurnTransport.TCP
                    else -> NodeKind.TurnTransport.UDP
                }
                val peer = queryParams["peer"]?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Missing required ?peer=host:port in $scheme:// URI")
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "TURN $host:$turnPort",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.TurnRelay(
                            host = host,
                            port = turnPort,
                            transport = tr,
                            sni = queryParams["sni"]?.takeIf { it.isNotBlank() } ?: host,
                            username = turnUser,
                            passwordRef = pwRef ?: "${id}_pw",
                            peerAddr = peer,
                            allowIpv6 = queryParams["ipv6"] == "true",
                        ),
                    ),
                    secrets = mapOf((pwRef ?: "${id}_pw") to turnPw),
                )
            }
            "hy2", "hysteria2" -> {
                val hyPw = uri.rawUserInfo?.takeIf { it.isNotEmpty() }?.let(::urlDecode)
                    ?: throw IllegalArgumentException("Missing password in $scheme:// URI")
                val hyPort = if (uri.port > 0) uri.port else 443
                val hyPwRef = "${id}_pw"
                val salPw = queryParams["obfs-password"]?.takeIf { it.isNotBlank() }
                    ?.takeIf { queryParams["obfs"].equals("salamander", ignoreCase = true) }
                val salRef = if (salPw != null) "${id}_sal" else null
                val map = linkedMapOf(hyPwRef to hyPw)
                if (salPw != null && salRef != null) map[salRef] = salPw
                val mport = queryParams["mport"]?.takeIf { it.isNotBlank() }
                val pin = queryParams["pinsha256"]?.takeIf { it.isNotBlank() }
                    ?: queryParams["pin_sha256"]?.takeIf { it.isNotBlank() }
                val wantsInsecure = queryParams["insecure"] == "1" || queryParams["insecure"] == "true"
                val needsInsecureConsent = wantsInsecure && pin.isNullOrBlank()
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "Hysteria2 $host:$hyPort",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.Hysteria2(
                            host = host,
                            port = hyPort,
                            portHopping = mport,
                            passwordRef = hyPwRef,
                            salamanderPasswordRef = salRef,
                            sni = queryParams["sni"]?.takeIf { it.isNotBlank() } ?: host,
                            pinSha256Hex = pin,
                            insecure = false,
                            allowIpv6 = queryParams["ipv6"] == "true",
                            udpEnabled = queryParams["udp"] != "false",
                        ),
                    ),
                    secrets = map,
                    requestedInsecureTls = needsInsecureConsent,
                )
            }
            "tt", "trusttunnel" -> {
                val ttPort = if (uri.port > 0) uri.port else 443
                val proto = when (queryParams["proto"]?.lowercase()) {
                    "http3", "h3" -> NodeKind.TrustTunnelProtocol.HTTP3
                    "http2", "h2" -> NodeKind.TrustTunnelProtocol.HTTP2
                    else -> NodeKind.TrustTunnelProtocol.AUTO
                }
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "TrustTunnel $host:$ttPort",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.TrustTunnel(
                            host = host,
                            port = ttPort,
                            sni = queryParams["sni"]?.takeIf { it.isNotBlank() } ?: host,
                            username = username,
                            passwordRef = pwRef,
                            protocol = proto,
                            allowIpv6 = queryParams["ipv6"] == "true",
                            udpEnabled = queryParams["udp"] != "false",
                        ),
                    ),
                    secrets = secrets,
                )
            }
            "anytls" -> {
                val atPw = uri.rawUserInfo?.takeIf { it.isNotEmpty() }?.let(::urlDecode)
                    ?: throw IllegalArgumentException("Missing password in anytls:// URI")
                val atPort = if (uri.port > 0) uri.port else 443
                val atPwRef = "${id}_pw"
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "AnyTLS $host:$atPort",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.AnyTls(
                            host = host,
                            port = atPort,
                            sni = queryParams["sni"]?.takeIf { it.isNotBlank() } ?: host,
                            passwordRef = atPwRef,
                            paddingScheme = queryParams["padding"]?.takeIf { it.isNotBlank() },
                            allowIpv6 = queryParams["ipv6"] == "true",
                            udpEnabled = queryParams["udp"] != "false",
                        ),
                    ),
                    secrets = mapOf(atPwRef to atPw),
                )
            }
            "vless" -> {
                val uuid = username?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Missing UUID in vless:// URI")
                val vlessPort = if (uri.port > 0) uri.port else 443
                val uuidRef = "${id}_uuid"
                val sec = queryParams["security"].orEmpty().lowercase()
                val pbk = queryParams["pbk"]?.takeIf { it.isNotBlank() }
                val isTls = sec == "tls" || sec == "reality" || pbk != null || (sec.isEmpty() && vlessPort == 443)
                val transport = when (queryParams["type"]?.lowercase()) {
                    "ws", "websocket" -> NodeKind.VlessTransport.WS
                    "xhttp", "splithttp" -> NodeKind.VlessTransport.XHTTP
                    else -> NodeKind.VlessTransport.TCP
                }
                val xhttpMode = when (queryParams["mode"]?.lowercase()) {
                    "stream-one", "stream_one", "streamone" -> NodeKind.XhttpMode.STREAM_ONE
                    else -> NodeKind.XhttpMode.PACKET_UP
                }
                val fp = when (queryParams["fp"]?.lowercase()) {
                    "firefox" -> NodeKind.TlsFingerprintPreset.FIREFOX
                    "okhttp", "android" -> NodeKind.TlsFingerprintPreset.OKHTTP
                    "chrome" -> NodeKind.TlsFingerprintPreset.CHROME
                    else -> NodeKind.TlsFingerprintPreset.DEFAULT
                }
                val desync = queryParams["desync"]?.let { rawD ->
                    TcpDesyncMode.entries.firstOrNull { it.name.equals(rawD, ignoreCase = true) }
                } ?: TcpDesyncMode.AUTO
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "VLESS $host:$vlessPort",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.Vless(
                            host = host,
                            port = vlessPort,
                            uuidRef = uuidRef,
                            transport = transport,
                            xhttpMode = xhttpMode,
                            path = queryParams["path"]?.takeIf { it.isNotBlank() },
                            hostHeader = queryParams["host"]?.takeIf { it.isNotBlank() },
                            downloadUrl = queryParams["download_url"]?.takeIf { it.isNotBlank() },
                            tls = isTls,
                            sni = queryParams["sni"]?.takeIf { it.isNotBlank() } ?: host,
                            fingerprint = fp,
                            sniPushOut = queryParams["sni_push_out"] == "true" || queryParams["sni_push_out"] == "1",
                            realityPublicKeyB64 = pbk,
                            realityShortIdHex = queryParams["sid"]?.takeIf { it.isNotBlank() },
                            flow = queryParams["flow"]?.takeIf { it.isNotBlank() },
                            desyncMode = desync,
                            allowIpv6 = queryParams["ipv6"] == "true",
                            udpEnabled = queryParams["udp"] != "false",
                        ),
                    ),
                    secrets = mapOf(uuidRef to uuid),
                )
            }
            "wss" -> {
                val reservedKeys = setOf("token", "sni", "desync", "ipv6")
                val keptQuery = uri.rawQuery?.takeIf { it.isNotBlank() }?.split('&')
                    ?.filter { part ->
                        val k = part.substringBefore('=').let(::urlDecode).lowercase()
                        k.isNotEmpty() && k !in reservedKeys
                    }
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString("&")
                val cleanUrl = buildString {
                    append("wss://")
                    append(if (':' in host) "[$host]" else host)
                    if (uri.port > 0) append(":${uri.port}")
                    append(uri.rawPath?.takeIf { it.isNotBlank() } ?: "/")
                    if (keptQuery != null) {
                        append('?')
                        append(keptQuery)
                    }
                }
                val token = queryParams["token"]?.takeIf { it.isNotBlank() } ?: password
                val tokRef = if (token != null) "${id}_tok" else null
                val desync = queryParams["desync"]?.let { rawD ->
                    TcpDesyncMode.entries.firstOrNull { it.name.equals(rawD, ignoreCase = true) }
                } ?: TcpDesyncMode.AUTO
                return@runCatching ParsedNodeImport(
                    node = NodeConfig(
                        id = id,
                        name = label ?: "Relay $host",
                        enabled = true,
                        priority = priority,
                        kind = NodeKind.WssRelay(
                            url = cleanUrl,
                            sniOverride = queryParams["sni"]?.takeIf { it.isNotBlank() },
                            authTokenRef = tokRef,
                            desyncMode = desync,
                            allowIpv6 = queryParams["ipv6"] == "true",
                        ),
                    ),
                    secrets = if (token != null && tokRef != null) mapOf(tokRef to token) else emptyMap(),
                )
            }
            else -> throw IllegalArgumentException("Unsupported URI scheme: $scheme")
        }

        ParsedNodeImport(
            node = NodeConfig(
                id = id,
                name = label ?: "${scheme.uppercase()} $host:$port",
                enabled = true,
                priority = priority,
                kind = kind,
            ),
            secrets = secrets,
        )
    }

    private fun splitHostPort(endpoint: String): Pair<String, Int> {
        val trimmed = endpoint.trim()
        if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf(']')
            if (closeIdx > 1 && closeIdx + 2 <= trimmed.length && trimmed[closeIdx + 1] == ':') {
                val host = trimmed.substring(1, closeIdx)
                val port = trimmed.substring(closeIdx + 2).toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid IPv6 endpoint port")
                return host to port
            }
        }
        val lastColon = trimmed.lastIndexOf(':')
        if (lastColon <= 0 || lastColon == trimmed.lastIndex) {
            throw IllegalArgumentException("Endpoint must be host:port")
        }
        val host = trimmed.substring(0, lastColon)
        val port = trimmed.substring(lastColon + 1).toIntOrNull()
            ?: throw IllegalArgumentException("Invalid endpoint port")
        return host to port
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = linkedMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            val eq = pair.indexOf('=')
            if (eq > 0) {
                out[urlDecode(pair.substring(0, eq)).lowercase()] =
                    urlDecode(pair.substring(eq + 1))
            }
        }
        return out
    }

    private fun urlDecode(s: String): String {
        val out = java.io.ByteArrayOutputStream(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val hi = s[i + 1].digitToIntOrNull(16)
                val lo = s[i + 2].digitToIntOrNull(16)
                if (hi != null && lo != null) {
                    out.write((hi shl 4) or lo)
                    i += 3
                    continue
                }
            }
            if (Character.isHighSurrogate(c) && i + 1 < s.length && Character.isLowSurrogate(s[i + 1])) {
                out.write(s.substring(i, i + 2).toByteArray(Charsets.UTF_8))
                i += 2
            } else {
                out.write(c.toString().toByteArray(Charsets.UTF_8))
                i += 1
            }
        }
        return out.toString("UTF-8")
    }

    fun requiresPlaintextAuthConsent(parsed: ParsedNodeImport): Boolean = when (val k = parsed.node.kind) {
        is NodeKind.Socks5 -> (k.username != null || k.passwordRef != null) && !k.allowInsecurePlaintextAuth
        is NodeKind.HttpProxy -> (k.username != null || k.passwordRef != null) && !k.allowInsecurePlaintextAuth
        else -> false
    }

    fun withPlaintextAuthApproved(parsed: ParsedNodeImport): ParsedNodeImport {
        val updatedKind = when (val k = parsed.node.kind) {
            is NodeKind.Socks5 -> k.copy(allowInsecurePlaintextAuth = true)
            is NodeKind.HttpProxy -> k.copy(allowInsecurePlaintextAuth = true)
            else -> k
        }
        return parsed.copy(node = parsed.node.copy(kind = updatedKind))
    }

    fun requiresInsecureTlsConsent(parsed: ParsedNodeImport): Boolean =
        parsed.requestedInsecureTls &&
            parsed.node.kind is NodeKind.Hysteria2 &&
            !(parsed.node.kind as NodeKind.Hysteria2).insecure &&
            (parsed.node.kind as NodeKind.Hysteria2).pinSha256Hex.isNullOrBlank()

    fun withInsecureTlsApproved(parsed: ParsedNodeImport): ParsedNodeImport {
        val k = parsed.node.kind as? NodeKind.Hysteria2 ?: return parsed
        return parsed.copy(
            node = parsed.node.copy(kind = k.copy(insecure = true)),
            requestedInsecureTls = false,
        )
    }
}
