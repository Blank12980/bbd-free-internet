package org.bootfi.android.data

import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.TcpDesyncMode
import java.net.URI
import java.net.URLDecoder
import java.util.UUID

data class ParsedNodeImport(
    val node: NodeConfig,
    val secrets: Map<String, String>,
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
            text.contains("PrivateKey", ignoreCase = true)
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

        val awgKeys = listOf("jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4")
        val awg = if (awgKeys.any { it in iface }) {
            fun parseAwgInt(k: String, def: Int): Int {
                val raw = iface[k] ?: return def
                return raw.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid integer for $k: '$raw'")
            }
            fun parseAwgLong(k: String, def: Long): Long {
                val raw = iface[k] ?: return def
                return raw.toLongOrNull()
                    ?: throw IllegalArgumentException("Invalid header integer for $k: '$raw'")
            }
            NodeKind.AmneziaWgConfig(
                jc = parseAwgInt("jc", 0),
                jmin = parseAwgInt("jmin", 0),
                jmax = parseAwgInt("jmax", 0),
                s1 = parseAwgInt("s1", 0),
                s2 = parseAwgInt("s2", 0),
                h1 = parseAwgLong("h1", 1L),
                h2 = parseAwgLong("h2", 2L),
                h3 = parseAwgLong("h3", 3L),
                h4 = parseAwgLong("h4", 4L),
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
        val host = uri.host?.takeIf { it.isNotBlank() }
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
        val label = uri.fragment?.let(::urlDecode)?.takeIf { it.isNotBlank() }

        val id = "${scheme}_${UUID.randomUUID().toString().take(8)}"
        val pwRef = if (password != null) "${id}_pw" else null
        val secrets = if (password != null && pwRef != null) mapOf(pwRef to password) else emptyMap()
        val allowPlaintext = queryParams["allow_plaintext"] == "true"

        val kind = when (scheme) {
            "socks5", "socks5h" -> NodeKind.Socks5(
                host = host,
                port = port,
                username = username,
                passwordRef = pwRef,
                udpAssociate = queryParams["udp"] != "false",
                remoteDns = scheme == "socks5h" || queryParams["remote_dns"] != "false",
                allowIpv6 = queryParams["ipv6"] == "true",
                allowInsecurePlaintextAuth = allowPlaintext,
            )
            "http" -> NodeKind.HttpProxy(
                host = host,
                port = port,
                username = username,
                passwordRef = pwRef,
                allowIpv6 = queryParams["ipv6"] == "true",
                allowInsecurePlaintextAuth = allowPlaintext,
            )
            "https" -> NodeKind.HttpsProxy(
                host = host,
                port = port,
                sniOverride = queryParams["sni"]?.takeIf { it.isNotBlank() },
                username = username,
                passwordRef = pwRef,
                allowIpv6 = queryParams["ipv6"] == "true",
                allowClassicalCurvesFallback = queryParams["classical_fallback"] != "false",
                connectUdp = queryParams["connect_udp"]?.toBooleanStrict() ?: false,
            )
            "wss" -> {
                val cleanUrl = buildString {
                    append("wss://")
                    append(host)
                    if (uri.port > 0) append(":${uri.port}")
                    append(uri.rawPath?.takeIf { it.isNotBlank() } ?: "/")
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

    private fun urlDecode(s: String): String = URLDecoder.decode(s, "UTF-8")

    fun requiresPlaintextAuthConsent(parsed: ParsedNodeImport): Boolean = when (val k = parsed.node.kind) {
        is NodeKind.Socks5 -> k.passwordRef != null && !k.allowInsecurePlaintextAuth
        is NodeKind.HttpProxy -> k.passwordRef != null && !k.allowInsecurePlaintextAuth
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
}
