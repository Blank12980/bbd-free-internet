package org.bootfi.android.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

const val SUPPORTED_PREVIEW_SCHEMA_VERSION = 1

@Serializable
enum class PreviewSourceDto {
    @SerialName("active_session")
    ACTIVE_SESSION,

    @SerialName("draft_profile")
    DRAFT_PROFILE,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("kind")
sealed class PreviewOwnerKindDto {
    @Serializable
    @SerialName("known_app")
    data class KnownApp(
        @SerialName("package_name") val packageName: String,
        val installed: Boolean = true,
    ) : PreviewOwnerKindDto()

    @Serializable
    @SerialName("unknown_uid")
    data object UnknownUid : PreviewOwnerKindDto()
}

@Serializable
enum class PreviewDestinationKindDto {
    @SerialName("public_v4")
    PUBLIC_V4,

    @SerialName("public_v6")
    PUBLIC_V6,

    @SerialName("lan_v4")
    LAN_V4,

    @SerialName("lan_v6")
    LAN_V6,

    @SerialName("virtual_dns")
    VIRTUAL_DNS,
}

@Serializable
enum class PreviewScopeStatusDto {
    @SerialName("captured_by_vpn")
    CAPTURED_BY_VPN,

    @SerialName("excluded_by_scope")
    EXCLUDED_BY_SCOPE,

    @SerialName("own_package_excluded")
    OWN_PACKAGE_EXCLUDED,

    @SerialName("package_not_installed")
    PACKAGE_NOT_INSTALLED,

    @SerialName("empty_allow_list_invalid")
    EMPTY_ALLOW_LIST_INVALID,
}

@Serializable
data class PreviewRouteRequestDto(
    @SerialName("preview_schema_version") val previewSchemaVersion: Int = SUPPORTED_PREVIEW_SCHEMA_VERSION,
    val source: PreviewSourceDto,
    @SerialName("own_package_name") val ownPackageName: String = "",
    val owner: PreviewOwnerKindDto,
    val proto: String = "tcp",
    val destination: PreviewDestinationKindDto = PreviewDestinationKindDto.PUBLIC_V4,
    @SerialName("dst_port") val dstPort: Int? = null,
    @SerialName("now_ms") val nowMs: Long = 0L,
    val profile: ProfileConfig? = null,
    val network: NetworkStateDto = NetworkStateDto(),
    val domain: String? = null,
)

@Serializable
data class PreviewRouteResponseDto(
    @SerialName("preview_schema_version") val previewSchemaVersion: Int = SUPPORTED_PREVIEW_SCHEMA_VERSION,
    val ok: Boolean = false,
    val error: String? = null,
    @SerialName("scope_status") val scopeStatus: PreviewScopeStatusDto = PreviewScopeStatusDto.CAPTURED_BY_VPN,
    @SerialName("policy_decision") val policyDecision: String = "unavailable",
    @SerialName("eligible_node_ids") val eligibleNodeIds: List<String> = emptyList(),
    @SerialName("selected_node_id") val selectedNodeId: String? = null,
    @SerialName("reason_code") val reasonCode: String = "preview_unavailable",
    val evidence: String = "none",
    @SerialName("policy_version") val policyVersion: Long = 0L,
    @SerialName("network_generation") val networkGeneration: Long = 0L,
    @SerialName("profile_revision") val profileRevision: Long = 0L,
    @SerialName("matched_profile_id") val matchedProfileId: String? = null,
    @SerialName("matched_rule_id") val matchedRuleId: String? = null,
    @SerialName("effective_dns") val effectiveDns: String? = null,
    @SerialName("precedence_winner") val precedenceWinner: String? = null,
    val limitations: List<String> = emptyList(),
)

sealed class RoutePreviewState {
    data object Idle : RoutePreviewState()

    data class Ready(
        val response: PreviewRouteResponseDto,
        val requestedProfileRevision: Long,
        val requestedSource: PreviewSourceDto,
    ) : RoutePreviewState()

    data class Unavailable(
        val reasonCode: String,
        val detail: String? = null,
    ) : RoutePreviewState()
}
