package org.bootfi.android.data

import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.NodeStatusSnapshotDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig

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
        val lanCidrs = if (profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
            profile.killSwitch != KillSwitchMode.STRICT &&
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
        return CanonicalTunSignature(
            scopeMode = scopeMode,
            scopePackages = pkgs,
            effectiveTunMtu = effectiveTunMtu,
            effectiveIpv6 = effectiveIpv6,
            lanPolicy = profile.lanPolicy,
            strictKillSwitch = profile.killSwitch == KillSwitchMode.STRICT,
            excludedLanCidrs = lanCidrs,
        )
    }

    fun compute(
        profile: ProfileConfig,
        effectiveTunMtu: Int = profile.mtu.tunMtu,
        effectiveIpv6: Boolean = profile.allowIpv6,
        apiLevel: Int = 35,
    ): String {
        val sig = buildCanonicalSignature(profile, effectiveTunMtu, effectiveIpv6, apiLevel)
        val seed = listOf(
            sig.scopeMode,
            sig.scopePackages.joinToString(","),
            sig.effectiveTunMtu.toString(),
            if (sig.effectiveIpv6) "v6" else "v4",
            if (sig.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS) "lan1" else "lan0",
            if (sig.strictKillSwitch) "strict1" else "strict0",
            sig.excludedLanCidrs.joinToString(","),
        ).joinToString("|")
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
        val defaultMandatory = profile.defaultRule.kind == AppRuleKind.MANDATORY_TUNNEL ||
            profile.defaultRule.kind == AppRuleKind.MANDATORY_NODE
        if (packageName == null) {
            return if (profile.killSwitch == KillSwitchMode.STRICT || defaultMandatory) {
                DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (Strict Fail-Closed)",
                    code = "UnknownOwnerFailClosed",
                    detail = "UID не определён ConnectivityManager — выход без владельца запрещён.",
                )
            } else {
                DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "DIRECT (${profile.killSwitch.name})",
                    code = "UnknownOwnerAllowed",
                    detail = "Неизвестный UID разрешён напрямую, т.к. Kill Switch не STRICT.",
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

        if (destination == DryRunDestination.LAN) {
            val lanDenied = profile.lanPolicy != LanPolicy.ALLOW_PRIVATE_SUBNETS ||
                profile.killSwitch == KillSwitchMode.STRICT ||
                isLockdownEnabled
            return if (lanDenied) {
                DryRunResult(
                    tone = DryRunVerdictTone.BLOCKED,
                    title = "BLOCK (LAN запрещён)",
                    code = if (profile.killSwitch == KillSwitchMode.STRICT) "LanBlockedByStrict" else "LanPolicyDeny",
                    detail = "Доступ к 192.168.1.1 запрещён политикой ${profile.killSwitch.name}.",
                )
            } else {
                DryRunResult(
                    tone = DryRunVerdictTone.DIRECT,
                    title = "DIRECT (LAN)",
                    code = "LanAllowedDirect",
                    detail = "$packageName → 192.168.1.1 напрямую.",
                )
            }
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
                DryRunResult(
                    tone = DryRunVerdictTone.PROTECTED,
                    title = "ALLOW → ${pinned.name}",
                    code = "AllowedViaPinnedNode",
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
                val isProtected = matchedAllowed.kind !is NodeKind.Direct &&
                    matchedAllowed.kind !is NodeKind.LocalCompat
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
            return DryRunResult(
                tone = DryRunVerdictTone.PROTECTED,
                title = "ALLOW → ${primaryExt.name}",
                code = "AllowedViaPrimaryNode",
                detail = "$packageName (${protocol.name}) через приоритет #${primaryExt.priority}.",
            )
        }

        if (rule.kind == AppRuleKind.MANDATORY_TUNNEL ||
            profile.killSwitch == KillSwitchMode.STRICT ||
            (profile.killSwitch == KillSwitchMode.SELECTIVE && defaultMandatory)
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
}

fun formatBytesHuman(bytes: Long): String {
    if (bytes <= 0L) return "0 Б"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        bytes < 1024L -> "$bytes Б"
        bytes < 1024L * 1024L -> "%.1f КБ".format(bytes / kb)
        bytes < 1024L * 1024L * 1024L -> "%.1f МБ".format(bytes / mb)
        else -> "%.2f ГБ".format(bytes / gb)
    }
}
