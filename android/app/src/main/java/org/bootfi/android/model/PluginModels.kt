package org.bootfi.android.model

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

@Serializable
enum class PluginCapability {
    @SerialName("transport_tcp") TRANSPORT_TCP,
    @SerialName("transport_udp") TRANSPORT_UDP,
    @SerialName("stream_transform") STREAM_TRANSFORM,
    @SerialName("packet_filter") PACKET_FILTER,
    @SerialName("strategy_provider") STRATEGY_PROVIDER,
    @SerialName("policy_hook") POLICY_HOOK,
    @SerialName("dns_hook") DNS_HOOK,
    @SerialName("diagnostic_probe") DIAGNOSTIC_PROBE,
    @SerialName("auto_tune_advisor") AUTO_TUNE_ADVISOR,
    @SerialName("subscription_parser") SUBSCRIPTION_PARSER,
    @SerialName("event_observer") EVENT_OBSERVER,
    @SerialName("net_tcp") NET_TCP,
    @SerialName("net_udp") NET_UDP,
    @SerialName("net_tls") NET_TLS,
    @SerialName("dns_resolve") DNS_RESOLVE,
    @SerialName("crypto_random") CRYPTO_RANDOM,
    @SerialName("kv_state") KV_STATE,
    @SerialName("clock") CLOCK,
    @SerialName("log") LOG,
}

@Serializable
enum class PluginHookKind {
    @SerialName("transport_tcp") TRANSPORT_TCP,
    @SerialName("transport_udp") TRANSPORT_UDP,
    @SerialName("stream_transform") STREAM_TRANSFORM,
    @SerialName("packet_filter") PACKET_FILTER,
    @SerialName("strategy_provider") STRATEGY_PROVIDER,
    @SerialName("policy_hook") POLICY_HOOK,
    @SerialName("dns_hook") DNS_HOOK,
    @SerialName("diagnostic_probe") DIAGNOSTIC_PROBE,
    @SerialName("auto_tune_advisor") AUTO_TUNE_ADVISOR,
    @SerialName("subscription_parser") SUBSCRIPTION_PARSER,
    @SerialName("event_observer") EVENT_OBSERVER,
}

@Serializable
enum class PluginFieldType {
    @SerialName("string") STRING,
    @SerialName("integer") INTEGER,
    @SerialName("boolean") BOOLEAN,
    @SerialName("enum") ENUM,
    @SerialName("secret_ref") SECRET_REF,
    @SerialName("host_port") HOST_PORT,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class PluginConfigFieldSchema(
    val key: String,
    val label: String,
    val description: String = "",
    @SerialName("field_type") val fieldType: PluginFieldType = PluginFieldType.STRING,
    val required: Boolean = false,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("default_value") val defaultValue: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("enum_options") val enumOptions: List<String> = emptyList(),
)

@Serializable
data class PluginNetworkScope(
    @SerialName("allowed_hosts") val allowedHosts: List<String> = emptyList(),
    @SerialName("allowed_ports") val allowedPorts: List<Int> = emptyList(),
    @SerialName("allow_ipv6") val allowIpv6: Boolean = false,
)

@Serializable
data class PluginResourceLimits(
    @SerialName("max_memory_bytes") val maxMemoryBytes: Int = 4 * 1024 * 1024,
    @SerialName("fuel_per_call") val fuelPerCall: Long = 2_000_000L,
    @SerialName("call_timeout_ms") val callTimeoutMs: Int = 5_000,
    @SerialName("max_concurrent_sockets") val maxConcurrentSockets: Int = 8,
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class PluginManifestDto(
    val format: String = "bootfi.plugin/v1",
    @SerialName("abi_version") val abiVersion: Int = 1,
    val id: String,
    val name: String,
    val version: String,
    val author: String = "",
    val description: String = "",
    val license: String = "",
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val homepage: String? = null,
    val capabilities: List<PluginCapability> = emptyList(),
    val hooks: List<PluginHookKind> = emptyList(),
    @SerialName("config_schema") val configSchema: List<PluginConfigFieldSchema> = emptyList(),
    @SerialName("network_scope") val networkScope: PluginNetworkScope = PluginNetworkScope(),
    val limits: PluginResourceLimits = PluginResourceLimits(),
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("min_core_version") val minCoreVersion: String? = null,
    @SerialName("wasm_sha256_hex") val wasmSha256Hex: String = "",
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class PluginBundleDto(
    val format: String = "bootfi.plugin/v1",
    val manifest: PluginManifestDto,
    @SerialName("wasm_base64") val wasmBase64: String,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("signature_hex") val signatureHex: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("signer_pubkey_hex") val signerPubkeyHex: String? = null,
)

@Serializable
data class PluginTrustPolicyDto(
    @SerialName("allow_unsigned_dev") val allowUnsignedDev: Boolean = false,
    @SerialName("trusted_signer_pubkeys_hex") val trustedSignerPubkeysHex: List<String> = emptyList(),
    @SerialName("pinned_dev_sha256_hex") val pinnedDevSha256Hex: List<String> = emptyList(),
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("status")
sealed class PluginTrustStatusDto {
    @Serializable
    @SerialName("verified_signed")
    data class VerifiedSigned(
        @SerialName("signer_pubkey_hex") val signerPubkeyHex: String,
    ) : PluginTrustStatusDto()

    @Serializable
    @SerialName("unsigned_dev_pinned")
    data class UnsignedDevPinned(
        @SerialName("bundle_sha256_hex") val bundleSha256Hex: String,
    ) : PluginTrustStatusDto()

    @Serializable
    @SerialName("untrusted")
    data class Untrusted(
        val reason: String,
    ) : PluginTrustStatusDto()
}

@Serializable
data class PluginRuntimeSpecDto(
    val enabled: Boolean = false,
    val trust: PluginTrustPolicyDto = PluginTrustPolicyDto(),
    val bundles: List<PluginBundleDto> = emptyList(),
)

@Serializable
data class PluginInspectionResultDto(
    val ok: Boolean = false,
    @SerialName("plugin_id") val pluginId: String? = null,
    val name: String? = null,
    val version: String? = null,
    val author: String? = null,
    val description: String? = null,
    val license: String? = null,
    @SerialName("abi_version") val abiVersion: Int? = null,
    @SerialName("wasm_size_bytes") val wasmSizeBytes: Int = 0,
    @SerialName("wasm_sha256_hex") val wasmSha256Hex: String? = null,
    @SerialName("bundle_sha256_hex") val bundleSha256Hex: String? = null,
    val capabilities: List<PluginCapability> = emptyList(),
    val hooks: List<PluginHookKind> = emptyList(),
    @SerialName("declared_imports") val declaredImports: List<String> = emptyList(),
    @SerialName("trust_status") val trustStatus: PluginTrustStatusDto = PluginTrustStatusDto.Untrusted("uninspected"),
    val manifest: PluginManifestDto? = null,
    val error: String? = null,
)

@Serializable
data class PluginProbeResultDto(
    val ok: Boolean = false,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val tcp: Boolean = false,
    val udp: Boolean = false,
    val ipv4: Boolean = false,
    val ipv6: Boolean = false,
    val encrypted: Boolean = false,
    @SerialName("remote_dns") val remoteDns: Boolean = false,
    val detail: String? = null,
    val error: String? = null,
)

@Serializable
data class InstalledPluginRecord(
    val id: String,
    val manifest: PluginManifestDto,
    val enabled: Boolean = true,
    @SerialName("bundle_sha256_hex") val bundleSha256Hex: String = "",
    @SerialName("signer_pubkey_hex") val signerPubkeyHex: String? = null,
    @SerialName("is_signed") val isSigned: Boolean = false,
    @SerialName("installed_at_ms") val installedAtMs: Long = 0L,
    @SerialName("file_name") val fileName: String = "",
)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class PluginAttachmentConfig(
    @SerialName("plugin_id") val pluginId: String,
    val enabled: Boolean = true,
    val priority: Int = 100,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("enabled_hooks") val enabledHooks: List<PluginHookKind> = emptyList(),
    @SerialName("config_json") val configJson: String = "",
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("secret_refs") val secretRefs: Map<String, String> = emptyMap(),
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("target_domains") val targetDomains: List<String> = emptyList(),
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("target_node_ids") val targetNodeIds: List<String> = emptyList(),
)

@Serializable
data class PluginSubscriptionParseResultDto(
    val uris: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
)
