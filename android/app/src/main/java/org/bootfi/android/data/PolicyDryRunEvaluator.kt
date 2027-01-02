package org.bootfi.android.data

import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.NodeStatusSnapshotDto
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewRouteRequestDto
import org.bootfi.android.model.PreviewRouteResponseDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.SUPPORTED_PREVIEW_SCHEMA_VERSION
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.nativebridge.NativeEngine

/**
 * Returns true when at least one in-TUN policy rule requires BootFI to inspect LAN destinations
 * inside Rust rather than excluding private subnets from Android `VpnService.Builder` (D4).
 */
fun ProfileConfig.requiresInTunLanEnforcement(): Boolean {
    if (killSwitch == KillSwitchMode.STRICT || killSwitch == KillSwitchMode.SELECTIVE) return true
    if (nodes.none { it.enabled && (it.kind is NodeKind.Direct || it.kind is NodeKind.LocalCompat) }) {
        return true
    }
    if (!defaultRule.allowDirect ||
        defaultRule.kind == AppRuleKind.BLOCKED ||
        defaultRule.kind == AppRuleKind.MANDATORY_TUNNEL ||
        defaultRule.kind == AppRuleKind.MANDATORY_NODE
    ) {
        return true
    }
    return appRules.values.any { rule ->
        !rule.allowDirect ||
            rule.kind == AppRuleKind.BLOCKED ||
            rule.kind == AppRuleKind.MANDATORY_TUNNEL ||
            rule.kind == AppRuleKind.MANDATORY_NODE
    }
}

fun interface RoutePreviewBridge {
    fun preview(sessionId: Long, requestJson: String): String?
}

object NativeRoutePreviewBridge : RoutePreviewBridge {
    override fun preview(sessionId: Long, requestJson: String): String? =
        runCatching { NativeEngine.nativePreviewRoute(sessionId, requestJson) }.getOrNull()
}

/**
 * Side-effect-free client for Rust `PreviewRoute`. Never invents an `ALLOW` fallback verdict
 * when JNI or schema support is unavailable (`D9`).
 */
object RoutePreviewEvaluator {
    fun preview(
        bridge: RoutePreviewBridge,
        sessionId: Long?,
        ownPackageName: String,
        source: PreviewSourceDto,
        profile: ProfileConfig,
        networkState: NetworkStateDto,
        owner: PreviewOwnerKindDto,
        protocol: String,
        destination: PreviewDestinationKindDto,
        nowMs: Long = System.currentTimeMillis(),
        domain: String? = null,
    ): RoutePreviewState {
        if (source == PreviewSourceDto.ACTIVE_SESSION && (sessionId == null || sessionId <= 0L)) {
            return RoutePreviewState.Unavailable("no_active_session")
        }
        val normalizedNet = if (networkState.transport == "none") {
            networkState.copy(transport = "other", hasIpv4 = false, hasIpv6 = false)
        } else {
            networkState
        }
        val request = PreviewRouteRequestDto(
            previewSchemaVersion = SUPPORTED_PREVIEW_SCHEMA_VERSION,
            source = source,
            ownPackageName = ownPackageName,
            owner = owner,
            proto = protocol.lowercase(),
            destination = destination,
            dstPort = when (destination) {
                PreviewDestinationKindDto.VIRTUAL_DNS -> 53
                else -> 443
            },
            nowMs = nowMs,
            profile = if (source == PreviewSourceDto.DRAFT_PROFILE) profile else null,
            network = normalizedNet,
            domain = domain?.takeIf { it.isNotBlank() },
        )
        val rawJson = BootfiJson.encodeToString(PreviewRouteRequestDto.serializer(), request)
        val rawResp = bridge.preview(sessionId ?: 0L, rawJson)
            ?: return RoutePreviewState.Unavailable("jni_unavailable")

        val parsed = runCatching {
            BootfiJson.decodeFromString(PreviewRouteResponseDto.serializer(), rawResp)
        }.getOrNull() ?: return RoutePreviewState.Unavailable("invalid_preview_response")

        if (!parsed.ok || parsed.previewSchemaVersion != SUPPORTED_PREVIEW_SCHEMA_VERSION) {
            return RoutePreviewState.Unavailable(parsed.reasonCode, parsed.error)
        }
        return RoutePreviewState.Ready(
            response = parsed,
            requestedProfileRevision = profile.revision,
            requestedSource = source,
        )
    }
}

enum class TunReconfigAction {
    NO_OP,
    ENGINE_POLICY_ONLY,
    REBUILD_TUN,
}

data class CanonicalTunSignature(
    val scopeMode: String,
    val scopePackages: List<String>,
    val effectiveTunMtu: Int,
    val effectiveIpv6: Boolean,
    val lanPolicy: LanPolicy,
    val strictKillSwitch: Boolean,
    val excludedLanCidrs: List<String>,
    val excludedEcoPackages: List<String> = emptyList(),
    val excludeBankingApps: Boolean = false,
    val customBankPackages: List<String> = emptyList(),
)

object TunSignatureHash {
    fun buildCanonicalSignature(
        profile: ProfileConfig,
        effectiveTunMtu: Int = profile.mtu.tunMtu,
        effectiveIpv6: Boolean = profile.allowIpv6,
        apiLevel: Int = 35,
    ): CanonicalTunSignature {
        val (scopeMode, pkgs) = when (val s = profile.scope) {
            ScopeConfig.AllApps -> "AllApps" to emptyList()
            is ScopeConfig.DenyList -> "DenyList" to s.packages.sorted()
            is ScopeConfig.AllowList -> "AllowList" to s.packages.sorted()
        }
        val ecoPkgs = if (profile.powerSettings.excludeEcoAppsFromVpn && profile.scope !is ScopeConfig.AllowList) {
            profile.powerSettings.appPolicies
                .filterValues { it == org.bootfi.android.model.AppPowerPolicy.ECO }
                .keys
                .sorted()
        } else {
            emptyList()
        }
        val lanCidrs = if (profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
            !profile.requiresInTunLanEnforcement() &&
            apiLevel >= 33
        ) {
            buildList {
                addAll(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"))
                if (effectiveIpv6) {
                    addAll(listOf("fc00::/7", "fe80::/10"))
                }
            }
        } else {
            emptyList()
        }
        val bankingEnabled = profile.powerSettings.excludeBankingApps &&
            profile.scope !is ScopeConfig.AllowList &&
            profile.killSwitch != KillSwitchMode.STRICT
        val customBanks = if (bankingEnabled) {
            profile.powerSettings.customBankPackages.sorted()
        } else {
            emptyList()
        }
        return CanonicalTunSignature(
            scopeMode = scopeMode,
            scopePackages = pkgs,
            effectiveTunMtu = effectiveTunMtu,
            effectiveIpv6 = effectiveIpv6,
            lanPolicy = profile.lanPolicy,
            strictKillSwitch = profile.killSwitch == KillSwitchMode.STRICT,
            excludedLanCidrs = lanCidrs,
            excludedEcoPackages = ecoPkgs,
            excludeBankingApps = bankingEnabled,
            customBankPackages = customBanks,
        )
    }

    fun compute(
        profile: ProfileConfig,
        effectiveTunMtu: Int = profile.mtu.tunMtu,
        effectiveIpv6: Boolean = profile.allowIpv6,
        apiLevel: Int = 35,
    ): String {
        val sig = buildCanonicalSignature(profile, effectiveTunMtu, effectiveIpv6, apiLevel)
        val seed = buildList {
            add(sig.scopeMode)
            add(sig.scopePackages.joinToString(","))
            add(sig.effectiveTunMtu.toString())
            add(if (sig.effectiveIpv6) "v6" else "v4")
            add(if (sig.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS) "lan1" else "lan0")
            add(if (sig.strictKillSwitch) "strict1" else "strict0")
            add(sig.excludedLanCidrs.joinToString(","))
            if (sig.excludedEcoPackages.isNotEmpty()) {
                add("eco:" + sig.excludedEcoPackages.joinToString(","))
            }
            if (sig.excludeBankingApps) {
                add("bank:1:" + sig.customBankPackages.joinToString(","))
            }
        }.joinToString("|")
        var h = 0x811c9dc5u
        for (ch in seed) {
            h = h xor ch.code.toUInt()
            h *= 0x01000193u
        }
        return "sig-%08x".format(h.toLong())
    }
}

object TunRebuildClassifier {
    fun classify(
        activeTunSignature: CanonicalTunSignature?,
        activeProfile: ProfileConfig?,
        candidateProfile: ProfileConfig,
        candidateEffectiveMtu: Int,
        candidateEffectiveIpv6: Boolean,
        apiLevel: Int = 35,
    ): TunReconfigAction {
        if (activeTunSignature == null) return TunReconfigAction.REBUILD_TUN
        val candidateSig = TunSignatureHash.buildCanonicalSignature(
            profile = candidateProfile,
            effectiveTunMtu = candidateEffectiveMtu,
            effectiveIpv6 = candidateEffectiveIpv6,
            apiLevel = apiLevel,
        )
        if (candidateSig != activeTunSignature) {
            return TunReconfigAction.REBUILD_TUN
        }
        if (activeProfile != null && activeProfile == candidateProfile) {
            return TunReconfigAction.NO_OP
        }
        return TunReconfigAction.ENGINE_POLICY_ONLY
    }
}

enum class DryRunProtocol { TCP, UDP, DNS }

enum class DryRunDestination { PUBLIC, LAN, IPV6 }

enum class DryRunVerdictTone { PROTECTED, DIRECT, BLOCKED, NEUTRAL }

data class DryRunResult(
    val tone: DryRunVerdictTone,
    val title: String,
    val code: String,
    val detail: String,
)

object PolicyDryRunEvaluator {
    fun evaluate(
        profile: ProfileConfig,
        isVpnActive: Boolean,
        isLockdownEnabled: Boolean,
        baseNetworkLost: Boolean,
        nodeStatuses: Map<String, NodeStatusSnapshotDto>,
        packageName: String?,
        protocol: DryRunProtocol,
        destination: DryRunDestination,
    ): DryRunResult {
        if (!isVpnActive) {
            return DryRunResult(
                tone = DryRunVerdictTone.NEUTRAL,
                title = "ALLOW (VPN остановлен)",
                code = "VpnStoppedDirect",
                detail = "BootFI не перехватывает трафик — пакет идёт в базовую сеть.",
            )
        }
        if (baseNetworkLost) {
            return DryRunResult(
                tone = DryRunVerdictTone.BLOCKED,
                title = "BLOCK (нет базовой сети)",
                code = "BaseNetworkLost",
                detail = "Физический интерфейс недоступен · соединение отклонено.",
            )
        }
        if (packageName == null) {
            return if (profile.killSwitch != KillSwitchMode.AUTO_DIRECT_ALLOWED) {
                DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (${profile.killSwitch.name} Fail-Closed)",
                    code = "UnknownOwnerFailClosed",
                    detail = "UID не определён ConnectivityManager — выход без владельца запрещён.",
                )
            } else {
                DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "DIRECT (${profile.killSwitch.name})",
                    code = "UnknownOwnerAllowed",
                    detail = "Неизвестный UID разрешён напрямую в режиме AUTO_DIRECT_ALLOWED.",
                )
            }
        }

        when (val scope = profile.scope) {
            is ScopeConfig.DenyList -> if (packageName in scope.packages) {
                return DryRunResult(
                    tone = if (isLockdownEnabled) DryRunVerdictTone.BLOCKED else DryRunVerdictTone.DIRECT,
                    title = if (isLockdownEnabled) "BLOCK (Lockdown ОС)" else "DIRECT (вне TUN)",
                    code = "ScopeDenyListBypass",
                    detail = "$packageName исключён (DenyList).",
                )
            }
            is ScopeConfig.AllowList -> if (packageName !in scope.packages) {
                return DryRunResult(
                    tone = if (isLockdownEnabled) DryRunVerdictTone.BLOCKED else DryRunVerdictTone.DIRECT,
                    title = if (isLockdownEnabled) "BLOCK (Lockdown ОС)" else "DIRECT (не в AllowList)",
                    code = "ScopeAllowListBypass",
                    detail = "$packageName не входит в AllowList.",
                )
            }
            ScopeConfig.AllApps -> {}
        }

        if (destination == DryRunDestination.IPV6 && !profile.allowIpv6) {
            return DryRunResult(
                tone = DryRunVerdictTone.BLOCKED,
                title = "BLOCK (IPv6 отключён)",
                code = "Ipv6DisabledPolicy",
                detail = "Глобальная политика IPv6 выключена.",
            )
        }

        val rule = profile.appRules[packageName] ?: profile.defaultRule
        if (rule.kind == AppRuleKind.BLOCKED) {
            return DryRunResult(
                tone = DryRunVerdictTone.BLOCKED,
                title = "BLOCK (правило приложения)",
                code = "AppRuleBlocked",
                detail = "Для $packageName установлено правило BLOCKED.",
            )
        }

        if (destination == DryRunDestination.LAN) {
            val directLanAllowed = profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
                profile.killSwitch != KillSwitchMode.STRICT &&
                !isLockdownEnabled &&
                (rule.kind == AppRuleKind.DIRECT_ONLY || (rule.kind == AppRuleKind.AUTO && rule.allowDirect))
            if (profile.lanPolicy != LanPolicy.ALLOW_PRIVATE_SUBNETS ||
                profile.killSwitch == KillSwitchMode.STRICT ||
                isLockdownEnabled
            ) {
                return DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (LAN запрещён)",
                    code = if (profile.killSwitch == KillSwitchMode.STRICT) "LanBlockedByStrict" else "LanPolicyDeny",
                    detail = "Доступ к 192.168.1.1 запрещён политикой ${profile.killSwitch.name}.",
                )
            }
            if (directLanAllowed) {
                return DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "DIRECT (LAN)",
                    code = "LanAllowedDirect",
                    detail = "$packageName → 192.168.1.1 напрямую.",
                )
            }
        }
        if (rule.kind == AppRuleKind.DIRECT_ONLY) {
            return if (profile.killSwitch == KillSwitchMode.STRICT) {
                DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (Strict отменяет Direct)",
                    code = "DirectDeniedByStrict",
                    detail = "В режиме STRICT прямой выход для $packageName запрещён.",
                )
            } else {
                DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "DIRECT (Прямой выход)",
                    code = "AppRuleDirectOnly",
                    detail = "$packageName (${protocol.name}) отправлен напрямую.",
                )
            }
        }

        fun isNodeHealthy(nodeId: String): Boolean {
            val badge = nodeStatuses[nodeId]?.parsedHealth()?.first ?: NodeHealthBadge.HEALTHY
            return badge != NodeHealthBadge.COOLDOWN && badge != NodeHealthBadge.NEEDS_FIX
        }

        if (rule.kind == AppRuleKind.MANDATORY_NODE) {
            val pinnedId = rule.allowedNodes.firstOrNull()
            val pinned = profile.nodes.firstOrNull {
                it.id == pinnedId && it.enabled && isNodeHealthy(it.id)
            }
            return if (pinned == null) {
                DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (закреплённый узел недоступен)",
                    code = "PinnedNodeUnavailable",
                    detail = "Узел ${pinnedId ?: "none"} отключён или на паузе; fail-closed.",
                )
            } else if (pinned.kind is NodeKind.LocalCompat) {
                DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "LOCAL COMPAT (${pinned.name})",
                    code = "AllowedViaLocalCompat",
                    detail = "$packageName (${protocol.name}, ${rule.quality.name.lowercase()}) → локальная совместимость.",
                )
            } else {
                val isProtected = isProtectedTunnelKind(pinned.kind)
                DryRunResult(
                    tone = if (isProtected) DryRunVerdictTone.PROTECTED else DryRunVerdictTone.DIRECT,
                    title = "ALLOW → ${pinned.name}",
                    code = if (isProtected) "AllowedViaPinnedNode" else "AllowedViaUnencryptedNode",
                    detail = "$packageName (${protocol.name}, ${rule.quality.name.lowercase()}) через закреплённый узел.",
                )
            }
        }

        if (rule.kind == AppRuleKind.AUTO && rule.allowedNodes.isNotEmpty()) {
            val matchedAllowed = profile.nodes
                .sortedBy { it.priority }
                .firstOrNull {
                    it.enabled &&
                        it.id in rule.allowedNodes &&
                        isNodeHealthy(it.id)
                }
            if (matchedAllowed != null) {
                val isProtected = isProtectedTunnelKind(matchedAllowed.kind)
                return DryRunResult(
                    tone = if (isProtected) DryRunVerdictTone.PROTECTED else DryRunVerdictTone.DIRECT,
                    title = "ALLOW → ${matchedAllowed.name}",
                    code = if (isProtected) "AllowedViaPrimaryNode" else "AllowedViaLocalCompat",
                    detail = "$packageName (${protocol.name}) через ${matchedAllowed.name}.",
                )
            }
        }

        val primaryExt = profile.nodes
            .sortedBy { it.priority }
            .firstOrNull {
                it.enabled &&
                    it.kind !is NodeKind.Direct &&
                    it.kind !is NodeKind.LocalCompat &&
                    isNodeHealthy(it.id)
            }
        if (primaryExt != null) {
            val isProtected = isProtectedTunnelKind(primaryExt.kind)
            return DryRunResult(
                tone = if (isProtected) DryRunVerdictTone.PROTECTED else DryRunVerdictTone.DIRECT,
                title = "ALLOW → ${primaryExt.name}",
                code = "AllowedViaPrimaryNode",
                detail = "$packageName (${protocol.name}) через приоритет #${primaryExt.priority}.",
            )
        }

        if (rule.kind == AppRuleKind.MANDATORY_TUNNEL ||
            profile.killSwitch == KillSwitchMode.STRICT ||
            (profile.killSwitch == KillSwitchMode.SELECTIVE && !rule.allowDirect)
        ) {
            return DryRunResult(
                tone = DryRunVerdictTone.BLOCKED,
                title = "BLOCK (нет внешнего узла)",
                code = "MandatoryTunnelNoNode",
                detail = "Откат на прямой выход запрещён (fail-closed).",
            )
        }

        val compatNode = profile.nodes.firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
        return if (compatNode != null) {
            DryRunResult(
                tone = DryRunVerdictTone.DIRECT,
                title = "ALLOW → ${compatNode.name}",
                code = "FallbackLocalCompat",
                detail = "Внешние узлы недоступны · локальная совместимость.",
            )
        } else {
            DryRunResult(
                tone = DryRunVerdictTone.DIRECT,
                title = "DIRECT (резервный выход)",
                code = "AutoFallbackDirect",
                detail = "Kill Switch AUTO разрешил прямой выход.",
            )
        }
    }

    private fun isProtectedTunnelKind(kind: NodeKind): Boolean = when (kind) {
        is NodeKind.WireGuard, is NodeKind.AnyTls, is NodeKind.TrustTunnel -> true
        is NodeKind.Hysteria2 -> !kind.insecure || !kind.pinSha256Hex.isNullOrBlank()
        is NodeKind.Warp -> kind.mode == NodeKind.WarpMode.WIRE_GUARD_AWG
        is NodeKind.Vless -> kind.tls || !kind.realityPublicKeyB64.isNullOrBlank()
        is NodeKind.TurnRelay -> kind.transport == NodeKind.TurnTransport.TLS
        is NodeKind.WebRtcSfu -> {
            val h = kind.peerPubkeyHex?.trim().orEmpty()
            h.length == 64 && h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        }
        is NodeKind.Plugin -> kind.isEncryptedTunnel
        else -> false
    }
}

fun formatBytesHuman(bytes: Long): String {
    if (bytes <= 0L) return "0 Б"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        bytes < 1024L -> "$bytes Б"
        bytes < 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f КБ", bytes / kb)
        bytes < 1024L * 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f МБ", bytes / mb)
        else -> String.format(java.util.Locale.US, "%.2f ГБ", bytes / gb)
    }
}

fun formatSafeNodeSummaryJson(
    name: String,
    protocol: String,
    endpoint: String,
    priority: Int,
    enabled: Boolean,
): String = kotlinx.serialization.json.buildJsonObject {
    put("name", kotlinx.serialization.json.JsonPrimitive(name))
    put("protocol", kotlinx.serialization.json.JsonPrimitive(protocol))
    put("endpoint", kotlinx.serialization.json.JsonPrimitive(endpoint))
    put("priority", kotlinx.serialization.json.JsonPrimitive(priority))
    put("enabled", kotlinx.serialization.json.JsonPrimitive(enabled))
    put("secretsIncluded", kotlinx.serialization.json.JsonPrimitive(false))
}.toString()
