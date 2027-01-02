package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class PersonalWorkerTransportMode {
    @SerialName("wss_relay")
    WSS_RELAY,

    @SerialName("xhttp_relay")
    XHTTP_RELAY,

    @SerialName("xdrive_relay")
    XDRIVE_RELAY,

    @SerialName("vless_ws")
    VLESS_WS,
}

@Serializable
data class PersonalWorkerRoles(
    @SerialName("enable_traffic_relay") val enableTrafficRelay: Boolean = true,
    @SerialName("transport_mode") val transportMode: PersonalWorkerTransportMode = PersonalWorkerTransportMode.WSS_RELAY,
    @SerialName("auto_enable_social_and_ai_packs") val autoEnableSocialAndAiPacks: Boolean = false,
    @SerialName("enable_telegram_ws") val enableTelegramWs: Boolean = true,
    @SerialName("enable_private_doh") val enablePrivateDoh: Boolean = false,
    @SerialName("enable_telemetry_and_priors") val enableTelemetryAndPriors: Boolean = false,
    @SerialName("enable_update_mirror") val enableUpdateMirror: Boolean = false,
    @SerialName("enable_diag_beacon") val enableDiagBeacon: Boolean = false,
    @SerialName("enable_turn") val enableTurn: Boolean = false,
    @SerialName("enable_profile_sync") val enableProfileSync: Boolean = false,
)

@Serializable
data class PersonalWorkerEdgeDto(
    val colo: String? = null,
    val asn: Int? = null,
    val country: String? = null,
    val region: String? = null,
)

@Serializable
data class PersonalWorkerBindingsDto(
    @SerialName("session_do") val durableObject: Boolean = false,
    val r2: Boolean = false,
    val kv: Boolean = false,
    @SerialName("rate_limiter") val rateLimiter: Boolean = false,
    val turn: Boolean = false,
    val github: Boolean = false,
    @SerialName("auth_configured") val authConfigured: Boolean = false,
    @SerialName("default_proxyip") val defaultProxyIp: Boolean = false,
)

@Serializable
data class PersonalWorkerCapabilitiesDto(
    val ok: Boolean = false,
    val version: String = "1.0.0",
    val service: String = "",
    val edge: PersonalWorkerEdgeDto = PersonalWorkerEdgeDto(),
    val bindings: PersonalWorkerBindingsDto = PersonalWorkerBindingsDto(),
    @SerialName("capabilities") val features: Map<String, Boolean> = emptyMap(),
    @SerialName("checked_at_ms") val checkedAtMs: Long = 0L,
    @SerialName("rtt_ms") val rttMs: Int? = null,
)

@Serializable
data class PersonalWorkerDiagResultDto(
    val ok: Boolean = false,
    @SerialName("edge_colo") val edgeColo: String? = null,
    @SerialName("edge_asn") val edgeAsn: Int? = null,
    @SerialName("edge_country") val edgeCountry: String? = null,
    @SerialName("bytes_read") val bytesRead: Int = 0,
    @SerialName("expected_bytes") val expectedBytes: Int = 20_480,
    @SerialName("throttle_16k_detected") val throttle16kDetected: Boolean = false,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val error: String? = null,
)

@Serializable
data class AsnStrategyPriorDto(
    @SerialName("strategy_ir") val strategyIr: String,
    @SerialName("legacy_name") val legacyName: String? = null,
    val transport: String = "other",
    @SerialName("ok_count") val okCount: Int = 0,
    @SerialName("fail_count") val failCount: Int = 0,
    val score: Double = 0.0,
    @SerialName("avg_rtt_ms") val avgRttMs: Int? = null,
)

@Serializable
data class AsnPriorsResponseDto(
    val ok: Boolean = false,
    val asn: Int? = null,
    val country: String? = null,
    val colo: String? = null,
    val priors: Map<String, List<AsnStrategyPriorDto>> = emptyMap(),
)

@Serializable
data class TurnCredentialsDto(
    val ok: Boolean = false,
    val host: String = "turn.cloudflare.com",
    @SerialName("udp_port") val udpPort: Int = 443,
    @SerialName("tcp_port") val tcpPort: Int = 443,
    @SerialName("tls_port") val tlsPort: Int = 5349,
    val urls: List<String> = emptyList(),
    val username: String = "",
    val credential: String = "",
    val ttl: Int = 86_400,
    @SerialName("fetched_at_ms") val fetchedAtMs: Long = 0L,
)

@Serializable
data class EncryptedProfileEnvelopeDto(
    val schema: String = "bootfi.e2ee-profile-sync/v1",
    val version: Int = 1,
    val kdf: String = "pbkdf2-sha256",
    val iterations: Int = 120_000,
    @SerialName("salt_b64") val saltB64: String,
    @SerialName("iv_b64") val ivB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("updated_at_ms") val updatedAtMs: Long = 0L,
)

@Serializable
data class PersonalWorkerConfig(
    val enabled: Boolean = true,
    @SerialName("base_url") val baseUrl: String = "",
    @SerialName("backup_base_urls") val backupBaseUrls: List<String> = emptyList(),
    @SerialName("token_secret_ref") val tokenSecretRef: String = DEFAULT_TOKEN_SECRET_REF,
    @SerialName("proxy_ip_fallback") val proxyIpFallback: String? = null,
    @SerialName("sni_override") val sniOverride: String? = null,
    @SerialName("desync_mode") val desyncMode: TcpDesyncMode = TcpDesyncMode.AUTO,
    @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
    @SerialName("use_http2") val useHttp2: Boolean = true,
    val roles: PersonalWorkerRoles = PersonalWorkerRoles(),
    @SerialName("previous_dns_backup") val previousDnsBackup: DnsConfig? = null,
    @SerialName("previous_telegram_relay_url") val previousTelegramRelayUrl: String? = null,
    @SerialName("last_capabilities") val lastCapabilities: PersonalWorkerCapabilitiesDto? = null,
    @SerialName("last_turn_fetched_at_ms") val lastTurnFetchedAtMs: Long? = null,
    @SerialName("last_turn_host") val lastTurnHost: String? = null,
    @SerialName("last_turn_port") val lastTurnPort: Int? = null,
    @SerialName("last_turn_username") val lastTurnUsername: String? = null,
    @SerialName("last_turn_peer_addr") val lastTurnPeerAddr: String? = null,
    @SerialName("last_sync_at_ms") val lastSyncAtMs: Long? = null,
    @SerialName("managed_script_name") val managedScriptName: String? = null,
    @SerialName("managed_account_id") val managedAccountId: String? = null,
    @SerialName("cached_provider_priors") val cachedProviderPriors: Map<String, List<Int>> = emptyMap(),
    @SerialName("cached_provider_priors_at_ms") val cachedProviderPriorsAtMs: Long = 0L,
) {
    fun isConfigured(): Boolean = baseUrl.isNotBlank()

    fun activeRoleCount(): Int = listOf(
        roles.enableTrafficRelay,
        roles.enableTelegramWs,
        roles.enablePrivateDoh,
        roles.enableTelemetryAndPriors,
        roles.enableUpdateMirror,
        roles.enableDiagBeacon,
        roles.enableTurn,
        roles.enableProfileSync,
    ).count { it }

    companion object {
        const val DEFAULT_TOKEN_SECRET_REF = "personal_cf_worker_token"
        const val VLESS_UUID_SECRET_REF = "personal_cf_vless_uuid"
        const val TURN_PASSWORD_SECRET_REF = "personal_cf_turn_password"
    }
}
