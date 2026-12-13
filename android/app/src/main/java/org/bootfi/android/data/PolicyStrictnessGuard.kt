package org.bootfi.android.data

import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DnsFallbackMode
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileDifferenceItem
import org.bootfi.android.model.ScopeConfig

/**
 * Detects privacy/security relaxations between a candidate profile and a baseline profile (D10).
 * Used to block automatic rollback from silently weakening user restrictions and to highlight
 * privacy-sensitive diffs in Recovery/Import UI.
 */
object PolicyStrictnessGuard {
    fun findRelaxations(
        candidate: ProfileConfig,
        baseline: ProfileConfig,
    ): List<ProfileDifferenceItem> {
        val out = mutableListOf<ProfileDifferenceItem>()

        if (killSwitchRank(candidate.killSwitch) < killSwitchRank(baseline.killSwitch)) {
            out += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "kill_switch",
                currentValue = baseline.killSwitch.name,
                candidateValue = candidate.killSwitch.name,
                affectsPrivacy = true,
            )
        }

        if (baseline.lanPolicy == LanPolicy.BLOCK &&
            candidate.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS
        ) {
            out += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "lan_policy",
                currentValue = baseline.lanPolicy.name,
                candidateValue = candidate.lanPolicy.name,
                affectsPrivacy = true,
            )
        }

        if (!baseline.allowIpv6 && candidate.allowIpv6) {
            out += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "allow_ipv6",
                currentValue = "false",
                candidateValue = "true",
                affectsPrivacy = true,
            )
        }

        if (scopeWidened(candidate.scope, baseline.scope)) {
            out += ProfileDifferenceItem(
                section = "scope",
                fieldKey = "scope",
                currentValue = describeScope(baseline.scope),
                candidateValue = describeScope(candidate.scope),
                affectsPrivacy = true,
            )
        }

        if (ruleRelaxed(candidate.defaultRule, baseline.defaultRule)) {
            out += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "default_rule",
                currentValue = describeRule(baseline.defaultRule),
                candidateValue = describeRule(candidate.defaultRule),
                affectsPrivacy = true,
            )
        }

        for ((pkg, baseRule) in baseline.appRules) {
            val candRule = candidate.appRules[pkg] ?: candidate.defaultRule
            if (ruleRelaxed(candRule, baseRule)) {
                out += ProfileDifferenceItem(
                    section = "app_rules",
                    fieldKey = "app_rules.$pkg",
                    currentValue = describeRule(baseRule),
                    candidateValue = describeRule(candRule),
                    affectsPrivacy = true,
                )
            }
        }

        if (dnsWeakened(candidate.dns, baseline.dns)) {
            out += ProfileDifferenceItem(
                section = "dns",
                fieldKey = "dns",
                currentValue = describeDns(baseline.dns),
                candidateValue = describeDns(candidate.dns),
                affectsPrivacy = true,
            )
        }

        return out
    }

    fun hasAnyRelaxation(candidate: ProfileConfig, baseline: ProfileConfig): Boolean =
        findRelaxations(candidate, baseline).isNotEmpty()

    private fun killSwitchRank(mode: KillSwitchMode): Int = when (mode) {
        KillSwitchMode.AUTO_DIRECT_ALLOWED -> 0
        KillSwitchMode.SELECTIVE -> 1
        KillSwitchMode.STRICT -> 2
    }

    private fun scopeWidened(candidate: ScopeConfig, baseline: ScopeConfig): Boolean = when (baseline) {
        ScopeConfig.AllApps -> when (candidate) {
            ScopeConfig.AllApps -> false
            is ScopeConfig.DenyList -> candidate.packages.isNotEmpty()
            is ScopeConfig.AllowList -> true
        }
        is ScopeConfig.DenyList -> when (candidate) {
            ScopeConfig.AllApps -> false
            is ScopeConfig.DenyList -> !baseline.packages.containsAll(candidate.packages)
            is ScopeConfig.AllowList -> true
        }
        is ScopeConfig.AllowList -> when (candidate) {
            ScopeConfig.AllApps -> false
            is ScopeConfig.DenyList -> candidate.packages.any { it in baseline.packages }
            is ScopeConfig.AllowList -> !candidate.packages.containsAll(baseline.packages)
        }
    }

    private fun ruleStrictnessRank(kind: AppRuleKind): Int = when (kind) {
        AppRuleKind.DIRECT_ONLY -> 0
        AppRuleKind.AUTO -> 1
        AppRuleKind.MANDATORY_NODE -> 2
        AppRuleKind.MANDATORY_TUNNEL -> 3
        AppRuleKind.BLOCKED -> 4
    }

    private fun ruleRelaxed(candidate: AppRule, baseline: AppRule): Boolean {
        if (baseline.kind == AppRuleKind.BLOCKED && candidate.kind != AppRuleKind.BLOCKED) return true
        if (ruleStrictnessRank(candidate.kind) < ruleStrictnessRank(baseline.kind)) return true
        if (!baseline.allowDirect && candidate.allowDirect) return true
        return false
    }

    private fun dnsFallbackRank(dns: DnsConfig): Int = when (dns) {
        is DnsConfig.DoH -> when (dns.fallbackMode) {
            DnsFallbackMode.STRICT -> 2
            DnsFallbackMode.BALANCED -> 1
            DnsFallbackMode.MAX_AVAILABILITY -> 0
        }
        is DnsConfig.DoT -> when (dns.fallbackMode) {
            DnsFallbackMode.STRICT -> 2
            DnsFallbackMode.BALANCED -> 1
            DnsFallbackMode.MAX_AVAILABILITY -> 0
        }
        else -> 0
    }

    private fun dnsPlainFallbackAllowed(dns: DnsConfig): Boolean = when (dns) {
        is DnsConfig.DoH -> dns.fallbackMode == DnsFallbackMode.MAX_AVAILABILITY && dns.allowPlainUdpFallback
        is DnsConfig.DoT -> dns.fallbackMode == DnsFallbackMode.MAX_AVAILABILITY && dns.allowPlainUdpFallback
        else -> false
    }

    private fun dnsWeakened(candidate: DnsConfig, baseline: DnsConfig): Boolean {
        val baseEncrypted = baseline is DnsConfig.DoH || baseline is DnsConfig.DoT
        val candPlain = candidate is DnsConfig.PlainUdp || candidate is DnsConfig.SystemTunnel
        if (baseEncrypted && candPlain) return true
        if (baseEncrypted && (candidate is DnsConfig.DoH || candidate is DnsConfig.DoT)) {
            if (dnsFallbackRank(candidate) < dnsFallbackRank(baseline)) return true
            if (!dnsPlainFallbackAllowed(baseline) && dnsPlainFallbackAllowed(candidate)) return true
            val baseTarget = when (baseline) {
                is DnsConfig.DoH -> baseline.url
                is DnsConfig.DoT -> "${baseline.host}:${baseline.port}"
                else -> ""
            }
            val candTarget = when (candidate) {
                is DnsConfig.DoH -> candidate.url
                is DnsConfig.DoT -> "${candidate.host}:${candidate.port}"
                else -> ""
            }
            if (baseTarget != candTarget) return true
        }
        return false
    }

    private fun describeScope(scope: ScopeConfig): String = when (scope) {
        ScopeConfig.AllApps -> "AllApps"
        is ScopeConfig.AllowList -> "AllowList(${scope.packages.size})"
        is ScopeConfig.DenyList -> "DenyList(${scope.packages.size})"
    }

    private fun describeRule(rule: AppRule): String =
        "${rule.kind.name}(direct=${rule.allowDirect})"

    private fun describeDns(dns: DnsConfig): String = when (dns) {
        DnsConfig.SystemTunnel -> "SystemTunnel"
        is DnsConfig.DoH -> "DoH(${dns.url})"
        is DnsConfig.DoT -> "DoT(${dns.host}:${dns.port})"
        is DnsConfig.PlainUdp -> "PlainUdp(${dns.servers.joinToString(",")})"
    }
}
