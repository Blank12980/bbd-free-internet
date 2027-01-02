package org.bootfi.android.model

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNames
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

@Serializable
data class StrategySearchFlagsDto(
    @SerialName("freeze_detection") val freezeDetection: Boolean = true,
    @SerialName("shared_host_search") val sharedHostSearch: Boolean = true,
    @SerialName("explicit_shared_claim") val explicitSharedClaim: Boolean = true,
    @SerialName("cooperative_autotune") val cooperativeAutotune: Boolean = true,
    @SerialName("rtt_adaptive_timeout") val rttAdaptiveTimeout: Boolean = true,
    @SerialName("two_stage_verify") val twoStageVerify: Boolean = true,
    @SerialName("body_probe_64kb") val bodyProbe64kb: Boolean = true,
    @SerialName("pq_client_hello_probe") val pqClientHelloProbe: Boolean = true,
    @SerialName("failure_action_routing") val failureActionRouting: Boolean = true,
    @SerialName("bayesian_scoring") val bayesianScoring: Boolean = true,
    @SerialName("nano_live_enabled") val nanoLiveEnabled: Boolean = false,
    @SerialName("fake_ttl_whitelist_enabled") val fakeTtlWhitelistEnabled: Boolean = true,
    @SerialName("quic_fake_crypto_enabled") val quicFakeCryptoEnabled: Boolean = true,
    @SerialName("quic_auto_allow_h3") val quicAutoAllowH3: Boolean = false,
)

@Serializable
sealed class NodeKind {
    @Serializable
    @SerialName("direct")
    data object Direct : NodeKind()

    @Serializable
    @SerialName("local_compat")
    data class LocalCompat(
        @SerialName("tcp_split_pos") val tcpSplitPos: Int? = 2,
        @SerialName("tls_record_split") val tlsRecordSplit: Boolean = true,
        @SerialName("udp_decoy_count") val udpDecoyCount: Int = 1,
        @SerialName("quic_upgrade_v2") val quicUpgradeV2: Boolean = false,
        @SerialName("udplen_padding") val udplenPadding: Int = 0,
        @SerialName("prefer_ipv4") val preferIpv4: Boolean = false,
        @SerialName("split_delay_ms") val splitDelayMs: Int = 0,
        @SerialName("block_quic_443") val blockQuic443: Boolean = false,
        @SerialName("udp_voice_compat") val udpVoiceCompat: Boolean = false,
        @SerialName("http_host_mix") val httpHostMix: Boolean = false,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("fake_ttl") val fakeTtl: Int = 6,
        @SerialName("telegram_ws_bridge") val telegramWsBridge: Boolean = false,
        @SerialName("tcp_mss") val tcpMss: Int? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("preferred_addresses") val preferredAddresses: Map<String, List<String>> = emptyMap(),
        @SerialName("sni_strategy_map") val sniStrategyMap: Map<String, TcpDesyncMode> = emptyMap(),
        @SerialName("telegram_dc_ips") val telegramDcIps: Map<Int, String> = emptyMap(),
        @SerialName("telegram_ws_relay_url") val telegramWsRelayUrl: String? = null,
        @SerialName("telegram_cf_proxy_enabled") val telegramCfProxyEnabled: Boolean = true,
        @SerialName("telegram_cf_proxy_ws80") val telegramCfProxyWs80: Boolean = true,
        @SerialName("telegram_cf_proxy_domains") val telegramCfProxyDomains: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("quic_fake_crypto") val quicFakeCrypto: Boolean = false,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("fake_sni_whitelist") val fakeSniWhitelist: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("search_flags") val searchFlags: StrategySearchFlagsDto? = null,
    ) : NodeKind()

    @Serializable
    data class AmneziaWgConfig(
        val jc: Int = 4,
        val jmin: Int = 40,
        val jmax: Int = 70,
        val s1: Int = 0,
        val s2: Int = 0,
        val s3: Int = 0,
        val s4: Int = 0,
        val h1: Long = 1L,
        @SerialName("h1_max") val h1Max: Long? = null,
        val h2: Long = 2L,
        @SerialName("h2_max") val h2Max: Long? = null,
        val h3: Long = 3L,
        @SerialName("h3_max") val h3Max: Long? = null,
        val h4: Long = 4L,
        @SerialName("h4_max") val h4Max: Long? = null,
        val i1: String? = null,
        val i2: String? = null,
        val i3: String? = null,
        val i4: String? = null,
        val i5: String? = null,
    ) {
        fun validate(): String? {
            if (jc !in 0..128) return "Jc must be 0..128"
            if (jmin !in 0..1280 || jmax !in 0..1280 || jmin > jmax) {
                return "Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280"
            }
            if (jc > 0 && jmax < 1) return "Jmax must be >= 1 when Jc > 0"
            if (s1 !in 0..1132) return "S1 must be 0..1132"
            if (s2 !in 0..1188 || s3 !in 0..1188 || s4 !in 0..1188) {
                return "S2-S4 must be 0..1188"
            }
            if (s1 + 56 == s2) return "S1 + 56 must not equal S2"
            if (s1 + 84 == s3) return "S1 + 84 must not equal S3"
            if (s2 + 28 == s3) return "S2 + 28 must not equal S3"
            val ranges = listOf(
                h1 to (h1Max ?: h1),
                h2 to (h2Max ?: h2),
                h3 to (h3Max ?: h3),
                h4 to (h4Max ?: h4),
            )
            if (ranges.any { (lo, hi) -> lo !in 1L..4_294_967_295L || hi !in lo..4_294_967_295L }) {
                return "H1-H4 ranges must be within 1..4294967295 with max >= min"
            }
            val sorted = ranges.sortedBy { it.first }
            for (i in 0 until sorted.lastIndex) {
                if (sorted[i + 1].first <= sorted[i].second) {
                    return "H1-H4 ranges must not overlap"
                }
            }
            for ((label, expr) in listOf("I1" to i1, "I2" to i2, "I3" to i3, "I4" to i4, "I5" to i5)) {
                val trimmed = expr?.trim().orEmpty()
                if (trimmed.isNotEmpty()) {
                    val err = validateCpsExpr(trimmed)
                    if (err != null) return "$label: $err"
                }
            }
            return null
        }

        private fun validateCpsExpr(expr: String): String? {
            var pos = 0
            var totalBytes = 0
            while (pos < expr.length) {
                while (pos < expr.length && expr[pos].isWhitespace()) pos++
                if (pos >= expr.length) break
                if (expr[pos] != '<') return "unexpected character outside CPS tag"
                val close = expr.indexOf('>', pos + 1)
                if (close < 0) return "unclosed CPS tag"
                val tag = expr.substring(pos + 1, close).trim()
                if (tag.isEmpty()) return "empty CPS tag"
                val parts = tag.split(Regex("\\s+"))
                when (parts[0]) {
                    "b" -> {
                        if (parts.size != 2) {
                            return "invalid <b> hex tag"
                        }
                        val rawHex = parts[1]
                        val hex = if (rawHex.startsWith("0x", ignoreCase = true)) rawHex.substring(2) else rawHex
                        if (hex.isEmpty() || hex.length % 2 != 0 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                            return "invalid <b> hex payload"
                        }
                        totalBytes += hex.length / 2
                    }
                    "c", "t" -> {
                        if (parts.size != 1) return "invalid <${parts[0]}> tag"
                        totalBytes += 4
                    }
                    "r", "rc", "rd" -> {
                        if (parts.size != 2) return "invalid <${parts[0]}> tag"
                        val n = parts[1].toIntOrNull() ?: return "invalid <${parts[0]}> length"
                        if (n !in 1..1400) return "<${parts[0]}> length must be 1..1400"
                        totalBytes += n
                    }
                    else -> return "unknown CPS tag <${parts[0]}>"
                }
                if (totalBytes > 1400) return "CPS expression exceeds 1400 bytes"
                pos = close + 1
            }
            return null
        }

        companion object {
            fun generateRandom(rng: java.util.Random = java.security.SecureRandom()): AmneziaWgConfig {
                val jc = 3 + rng.nextInt(5)
                val jmin = 40 + rng.nextInt(21)
                val jmax = jmin + 30 + rng.nextInt(71)
                val s1 = 15 + rng.nextInt(136)
                var s2 = 15 + rng.nextInt(136)
                while (s1 + 56 == s2) {
                    s2 = 15 + rng.nextInt(136)
                }
                val hs = linkedSetOf<Long>()
                while (hs.size < 4) {
                    hs += (5L + rng.nextInt(Int.MAX_VALUE - 5).toLong())
                }
                val list = hs.toList()
                return AmneziaWgConfig(
                    jc = jc,
                    jmin = jmin,
                    jmax = jmax,
                    s1 = s1,
                    s2 = s2,
                    h1 = list[0],
                    h2 = list[1],
                    h3 = list[2],
                    h4 = list[3],
                )
            }
        }
    }

    @Serializable
    @SerialName("wire_guard")
    data class WireGuard(
        @SerialName("endpoint_host") val endpointHost: String,
        @SerialName("endpoint_port") val endpointPort: Int,
        @SerialName("local_ipv4") val localIpv4: String? = "10.0.0.2/32",
        @SerialName("local_ipv6") val localIpv6: String? = null,
        @SerialName("peer_public_key_b64") val peerPublicKeyB64: String,
        @SerialName("private_key_ref") val privateKeyRef: String,
        @SerialName("preshared_key_ref") val presharedKeyRef: String? = null,
        @SerialName("allowed_ips") val allowedIps: List<String> = listOf("0.0.0.0/0"),
        @SerialName("keepalive_secs") val keepaliveSecs: Int? = 25,
        val mtu: Int = 1280,
        val obfuscation: AmneziaWgConfig? = null,
    ) : NodeKind()

    @Serializable
    @SerialName("socks5")
    data class Socks5(
        val host: String,
        val port: Int,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("udp_associate") val udpAssociate: Boolean = true,
        @SerialName("remote_dns") val remoteDns: Boolean = true,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_insecure_plaintext_auth") val allowInsecurePlaintextAuth: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("http_proxy")
    data class HttpProxy(
        val host: String,
        val port: Int,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_insecure_plaintext_auth") val allowInsecurePlaintextAuth: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("https_proxy")
    data class HttpsProxy(
        val host: String,
        val port: Int,
        @SerialName("sni_override") val sniOverride: String? = null,
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("allow_classical_curves_fallback") val allowClassicalCurvesFallback: Boolean = true,
        // Preserve the canonical JSON and checksum of existing profile containers.
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("connect_udp") val connectUdp: Boolean = false,
    ) : NodeKind()

    @Serializable
    @SerialName("wss_relay")
    data class WssRelay(
        val url: String,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("backup_urls") val backupUrls: List<String> = emptyList(),
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class TlsFingerprintPreset {
        @SerialName("default")
        DEFAULT,

        @SerialName("firefox")
        FIREFOX,

        @SerialName("okhttp")
        OKHTTP,

        @SerialName("chrome")
        CHROME,
    }

    @Serializable
    enum class VlessTransport {
        @SerialName("tcp")
        TCP,

        @SerialName("ws")
        WS,

        @SerialName("xhttp")
        XHTTP,
    }

    @Serializable
    enum class XhttpMode {
        @SerialName("packet_up")
        PACKET_UP,

        @SerialName("stream_one")
        STREAM_ONE,
    }

    @Serializable
    @SerialName("vless")
    data class Vless(
        val host: String,
        val port: Int,
        @SerialName("uuid_ref") val uuidRef: String,
        val transport: VlessTransport = VlessTransport.TCP,
        @SerialName("xhttp_mode") val xhttpMode: XhttpMode = XhttpMode.PACKET_UP,
        val path: String? = null,
        @SerialName("host_header") val hostHeader: String? = null,
        @SerialName("download_url") val downloadUrl: String? = null,
        val tls: Boolean = true,
        val sni: String = "",
        val fingerprint: TlsFingerprintPreset = TlsFingerprintPreset.DEFAULT,
        @SerialName("sni_push_out") val sniPushOut: Boolean = false,
        @SerialName("reality_public_key_b64") val realityPublicKeyB64: String? = null,
        @SerialName("reality_short_id_hex") val realityShortIdHex: String? = null,
        val flow: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("xmux_max_connections") val xmuxMaxConnections: Int = 2,
        @SerialName("xmux_max_requests") val xmuxMaxRequests: Int = 600,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("hysteria2")
    data class Hysteria2(
        val host: String,
        val port: Int,
        @SerialName("port_hopping") val portHopping: String? = null,
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("salamander_password_ref") val salamanderPasswordRef: String? = null,
        val sni: String = "",
        @SerialName("pin_sha256_hex") val pinSha256Hex: String? = null,
        val insecure: Boolean = false,
        @SerialName("up_mbps") val upMbps: Int = 0,
        @SerialName("down_mbps") val downMbps: Int = 0,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    enum class WarpMode {
        @SerialName("wire_guard_awg")
        WIRE_GUARD_AWG,

        @SerialName("masque_h3")
        MASQUE_H3,
    }

    @Serializable
    @SerialName("warp")
    data class Warp(
        val mode: WarpMode = WarpMode.WIRE_GUARD_AWG,
        @SerialName("endpoint_host") val endpointHost: String,
        @SerialName("endpoint_port") val endpointPort: Int,
        @SerialName("private_key_ref") val privateKeyRef: String? = null,
        @SerialName("peer_public_key_b64") val peerPublicKeyB64: String? = null,
        @SerialName("client_id_b64") val clientIdB64: String? = null,
        @SerialName("local_ipv4") val localIpv4: String? = null,
        @SerialName("local_ipv6") val localIpv6: String? = null,
        val mtu: Int = 1280,
        val obfuscation: AmneziaWgConfig? = null,
        @SerialName("chain_node_id") val chainNodeId: String? = null,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    enum class TrustTunnelProtocol {
        @SerialName("auto")
        AUTO,

        @SerialName("http3")
        HTTP3,

        @SerialName("http2")
        HTTP2,
    }

    @Serializable
    @SerialName("trust_tunnel")
    data class TrustTunnel(
        val host: String,
        val port: Int,
        val sni: String = "",
        val username: String? = null,
        @SerialName("password_ref") val passwordRef: String? = null,
        val protocol: TrustTunnelProtocol = TrustTunnelProtocol.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("any_tls")
    data class AnyTls(
        val host: String,
        val port: Int,
        val sni: String = "",
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("padding_scheme") val paddingScheme: String? = null,
        @SerialName("idle_session_check_interval_secs") val idleSessionCheckIntervalSecs: Int = 30,
        @SerialName("idle_session_timeout_secs") val idleSessionTimeoutSecs: Int = 30,
        @SerialName("min_idle_session") val minIdleSession: Int = 1,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("udp_enabled") val udpEnabled: Boolean = true,
    ) : NodeKind()

    @Serializable
    @SerialName("xhttp_relay")
    data class XhttpRelay(
        val url: String,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("backup_urls") val backupUrls: List<String> = emptyList(),
        @SerialName("download_url") val downloadUrl: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("max_packet_up_bytes") val maxPacketUpBytes: Int = 12_288,
        @SerialName("xmux_max_connections") val xmuxMaxConnections: Int = 2,
        @SerialName("xmux_max_requests") val xmuxMaxRequests: Int = 600,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val http2: Boolean = false,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("h2_header_fragmentation") val h2HeaderFragmentation: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class XdriveStorageMode {
        @SerialName("raw_template")
        RAW_TEMPLATE,

        @SerialName("s3_sigv4")
        S3_SIGV4,
    }

    @Serializable
    @SerialName("xdrive_relay")
    data class XdriveRelay(
        @SerialName("put_url_template") val putUrlTemplate: String,
        @SerialName("get_url_template") val getUrlTemplate: String,
        @SerialName("delete_url_template") val deleteUrlTemplate: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("slot_count") val slotCount: Int = 8,
        @SerialName("max_chunk_bytes") val maxChunkBytes: Int = 12_288,
        @SerialName("poll_interval_ms") val pollIntervalMs: Int = 150,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("storage_mode") val storageMode: XdriveStorageMode = XdriveStorageMode.RAW_TEMPLATE,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_region") val s3Region: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_access_key_id") val s3AccessKeyId: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("s3_secret_key_ref") val s3SecretKeyRef: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("server_pubkey_hex") val serverPubkeyHex: String? = null,
    ) : NodeKind()

    @Serializable
    enum class ProxyPoolKind {
        @SerialName("proxy_ip")
        PROXY_IP,

        @SerialName("edge_tunnel")
        EDGE_TUNNEL,

        @SerialName("http_proxy_list")
        HTTP_PROXY_LIST,

        @SerialName("subscription_uri_list")
        SUBSCRIPTION_URI_LIST,
    }

    @Serializable
    enum class DnsTunnelTransport {
        @SerialName("doh")
        DOH,

        @SerialName("dot")
        DOT,

        @SerialName("udp")
        UDP,

        @SerialName("tcp")
        TCP,
    }

    @Serializable
    enum class DnsTunnelRecordType {
        @SerialName("txt")
        TXT,

        @SerialName("https_svc")
        HTTPS_SVC,

        @SerialName("aaaa")
        AAAA,
    }

    @Serializable
    enum class DnsTunnelProtocol {
        @SerialName("bootfi_arq")
        BOOTFI_ARQ,

        @SerialName("dnstt_compat")
        DNSTT_COMPAT,
    }

    @Serializable
    enum class TurnTransport {
        @SerialName("udp")
        UDP,

        @SerialName("tcp")
        TCP,

        @SerialName("tls")
        TLS,
    }

    @Serializable
    @SerialName("turn_relay")
    data class TurnRelay(
        val host: String,
        val port: Int,
        val transport: TurnTransport = TurnTransport.UDP,
        val sni: String = "",
        val username: String,
        @SerialName("password_ref") val passwordRef: String,
        @SerialName("peer_addr") val peerAddr: String,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class WebRtcSfuMode {
        @SerialName("live_kit_ws")
        LIVE_KIT_WS,

        @SerialName("generic_web_socket")
        GENERIC_WEB_SOCKET,
    }

    @Serializable
    @SerialName("web_rtc_sfu")
    data class WebRtcSfu(
        @SerialName("signaling_url") val signalingUrl: String,
        val mode: WebRtcSfuMode = WebRtcSfuMode.LIVE_KIT_WS,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("peer_pubkey_hex") val peerPubkeyHex: String? = null,
        @SerialName("frame_pacing_ms") val framePacingMs: Int = 0,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    ) : NodeKind()

    @Serializable
    enum class WasmAbiMode {
        @SerialName("byte_filter") BYTE_FILTER,
        @SerialName("water_v1") WATER_V1,
    }

    @Serializable
    @SerialName("wasm_transport")
    data class WasmTransport(
        @SerialName("upstream_url") val upstreamUrl: String,
        @SerialName("module_base64") val moduleBase64: String,
        @SerialName("signature_hex") val signatureHex: String,
        @SerialName("trusted_signer_pubkeys_hex") val trustedSignerPubkeysHex: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("abi_mode") val abiMode: WasmAbiMode = WasmAbiMode.BYTE_FILTER,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("max_memory_bytes") val maxMemoryBytes: Int = 4 * 1024 * 1024,
        @SerialName("fuel_per_call") val fuelPerCall: Long = 1_000_000L,
    ) : NodeKind()

    @Serializable
    @SerialName("plugin")
    data class Plugin(
        @SerialName("plugin_id") val pluginId: String,
        @SerialName("config_json") val configJson: String = "",
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("secret_refs") val secretRefs: Map<String, String> = emptyMap(),
        @SerialName("supports_tcp") val supportsTcp: Boolean = true,
        @SerialName("supports_udp") val supportsUdp: Boolean = false,
        @SerialName("is_encrypted_tunnel") val isEncryptedTunnel: Boolean = false,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("remote_dns") val remoteDns: Boolean = false,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
    ) : NodeKind()

    @Serializable
    @SerialName("proxy_pool")
    data class ProxyPool(
        @SerialName("source_url") val sourceUrl: String,
        @SerialName("pool_kind") val poolKind: ProxyPoolKind = ProxyPoolKind.PROXY_IP,
        @SerialName("worker_url") val workerUrl: String? = null,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("vless_uuid_ref") val vlessUuidRef: String? = null,
        @SerialName("sni_override") val sniOverride: String? = null,
        @SerialName("auth_token_ref") val authTokenRef: String? = null,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @SerialName("refresh_interval_secs") val refreshIntervalSecs: Int = 1800,
        @SerialName("max_entries") val maxEntries: Int = 64,
    ) : NodeKind()

    @Serializable
    @SerialName("dns_tunnel")
    data class DnsTunnel(
        val domain: String,
        val resolver: String,
        val transport: DnsTunnelTransport = DnsTunnelTransport.DOH,
        @SerialName("server_pubkey_hex") val serverPubkeyHex: String,
        @SerialName("max_label_bytes") val maxLabelBytes: Int = 63,
        @SerialName("max_qname_bytes") val maxQnameBytes: Int = 220,
        @SerialName("poll_interval_ms") val pollIntervalMs: Int = 120,
        @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
        @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val resolvers: List<String> = emptyList(),
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        @SerialName("record_type") val recordType: DnsTunnelRecordType = DnsTunnelRecordType.TXT,
        @OptIn(ExperimentalSerializationApi::class)
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val protocol: DnsTunnelProtocol = DnsTunnelProtocol.BOOTFI_ARQ,
    ) : NodeKind()

    fun isExternalTunnel(): Boolean = this !is Direct && this !is LocalCompat
}
