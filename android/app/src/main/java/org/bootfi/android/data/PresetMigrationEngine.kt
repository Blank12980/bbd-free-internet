package org.bootfi.android.data

import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CURRENT_PRESET_BASE_VERSION
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PresetUpgradeProposal
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileDifferenceItem
import org.bootfi.android.model.ProfilePresetOrigin
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.TcpDesyncMode

data class PresetMigrationOutcome(
    val profile: ProfileConfig,
    val origin: ProfilePresetOrigin?,
    val changed: Boolean,
    val proposal: PresetUpgradeProposal? = null,
)

/**
 * Implements D1/D3 3-way preset migration and structured profile comparison without ever
 * overwriting user restrictions, scope, DNS, Kill Switch, LAN policy, or custom nodes.
 */
object PresetMigrationEngine {
    /**
     * Known factory base snapshot for `preset_services_default` prior to v2/v3 migrations.
     */
    fun legacyV1ServicesBase(): ProfileConfig {
        val rules = linkedMapOf<String, AppRule>()
        BootfiDefaultPresets.YOUTUBE_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(AppRuleKind.AUTO, QualityProfile.VIDEO, true, listOf("compat_video"))
        }
        BootfiDefaultPresets.DISCORD_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(AppRuleKind.AUTO, QualityProfile.VOICE, true, listOf("compat_discord"))
        }
        BootfiDefaultPresets.TELEGRAM_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(AppRuleKind.AUTO, QualityProfile.DEFAULT, true, listOf("compat_messengers"))
        }
        BootfiDefaultPresets.WHATSAPP_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(AppRuleKind.AUTO, QualityProfile.VOICE, true, listOf("compat_messengers"))
        }
        return ProfileConfig(
            schemaVersion = 1,
            profileId = BootfiDefaultPresets.PRESET_SERVICES_ID,
            name = "YouTube · Telegram · Discord · WhatsApp",
            revision = 1L,
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            scope = ScopeConfig.AllApps,
            defaultRule = AppRule(AppRuleKind.DIRECT_ONLY, QualityProfile.DEFAULT, true, emptyList()),
            appRules = rules,
            nodes = listOf(
                NodeConfig("compat_video", "YouTube & Видео", true, 10, NodeKind.LocalCompat()),
                NodeConfig("compat_discord", "Discord & Голос", true, 20, NodeKind.LocalCompat()),
                NodeConfig("compat_messengers", "Telegram & WhatsApp", true, 30, NodeKind.LocalCompat()),
                NodeConfig.directDefault(),
            ),
            dns = DnsConfig.SystemTunnel,
            lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
            captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
            mtu = MtuConfig(1420, 1280),
            autoRouting = true,
            allowIpv6 = true,
        )
    }

    fun knownOldBaseFor(presetId: String, baseVersion: Int?): ProfileConfig? = when (presetId) {
        BootfiDefaultPresets.PRESET_SERVICES_ID -> when (baseVersion) {
            1 -> legacyV1ServicesBase()
            2, 3, 4 -> BootfiDefaultPresets.defaultServicesProfile()
            else -> null
        }
        BootfiDefaultPresets.PRESET_BROWSERS_ID -> when (baseVersion) {
            2, 3, 4 -> BootfiDefaultPresets.servicesAndBrowsersProfile()
            else -> null
        }
        BootfiDefaultPresets.PRESET_ALL_QUIC_ID -> when (baseVersion) {
            2, 3, 4 -> BootfiDefaultPresets.allAppsQuicV2Profile()
            else -> null
        }
        else -> null
    }

    fun hasEquivalentSecurityConstraints(a: ProfileConfig, b: ProfileConfig): Boolean =
        a.profileId == b.profileId &&
            a.killSwitch == b.killSwitch &&
            a.scope == b.scope &&
            a.lanPolicy == b.lanPolicy &&
            a.allowIpv6 == b.allowIpv6 &&
            a.dns == b.dns &&
            a.defaultRule == b.defaultRule &&
            a.appRules == b.appRules &&
            a.captivePortalPolicy == b.captivePortalPolicy

    fun diffProfiles(
        current: ProfileConfig,
        candidate: ProfileConfig,
    ): List<ProfileDifferenceItem> {
        val diffs = mutableListOf<ProfileDifferenceItem>()
        if (current.killSwitch != candidate.killSwitch) {
            diffs += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "kill_switch",
                currentValue = current.killSwitch.name,
                candidateValue = candidate.killSwitch.name,
                affectsPrivacy = true,
            )
        }
        if (current.lanPolicy != candidate.lanPolicy) {
            diffs += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "lan_policy",
                currentValue = current.lanPolicy.name,
                candidateValue = candidate.lanPolicy.name,
                affectsPrivacy = true,
            )
        }
        if (current.allowIpv6 != candidate.allowIpv6) {
            diffs += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "allow_ipv6",
                currentValue = current.allowIpv6.toString(),
                candidateValue = candidate.allowIpv6.toString(),
                affectsPrivacy = true,
            )
        }
        if (current.captivePortalPolicy != candidate.captivePortalPolicy) {
            diffs += ProfileDifferenceItem(
                section = "privacy",
                fieldKey = "captive_portal_policy",
                currentValue = describeCaptivePolicy(current.captivePortalPolicy),
                candidateValue = describeCaptivePolicy(candidate.captivePortalPolicy),
                affectsPrivacy = true,
            )
        }
        if (current.scope != candidate.scope) {
            diffs += ProfileDifferenceItem(
                section = "scope",
                fieldKey = "scope",
                currentValue = describeScope(current.scope),
                candidateValue = describeScope(candidate.scope),
                affectsPrivacy = true,
            )
        }
        if (current.defaultRule != candidate.defaultRule) {
            diffs += ProfileDifferenceItem(
                section = "app_rules",
                fieldKey = "default_rule",
                currentValue = "${current.defaultRule.kind.name} (direct=${current.defaultRule.allowDirect})",
                candidateValue = "${candidate.defaultRule.kind.name} (direct=${candidate.defaultRule.allowDirect})",
                affectsPrivacy = true,
            )
        }
        if (current.appRules != candidate.appRules) {
            diffs += ProfileDifferenceItem(
                section = "app_rules",
                fieldKey = "app_rules",
                currentValue = "${current.appRules.size} rules",
                candidateValue = "${candidate.appRules.size} rules",
                affectsPrivacy = true,
            )
        }
        if (current.dns != candidate.dns) {
            diffs += ProfileDifferenceItem(
                section = "dns",
                fieldKey = "dns",
                currentValue = describeDns(current.dns),
                candidateValue = describeDns(candidate.dns),
                affectsPrivacy = true,
            )
        }
        if (current.nodes != candidate.nodes) {
            diffs += ProfileDifferenceItem(
                section = "nodes",
                fieldKey = "nodes",
                currentValue = current.nodes.joinToString(", ") { "${it.id}:${if (it.enabled) "on" else "off"}" },
                candidateValue = candidate.nodes.joinToString(", ") { "${it.id}:${if (it.enabled) "on" else "off"}" },
                affectsPrivacy = current.nodes.any { it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat } !=
                    candidate.nodes.any { it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat },
            )
        }
        if (current.mtu != candidate.mtu || current.autoRouting != candidate.autoRouting) {
            diffs += ProfileDifferenceItem(
                section = "network",
                fieldKey = "mtu_auto_routing",
                currentValue = "MTU ${current.mtu.tunMtu}/${current.mtu.wireguardMtu}, auto=${current.autoRouting}",
                candidateValue = "MTU ${candidate.mtu.tunMtu}/${candidate.mtu.wireguardMtu}, auto=${candidate.autoRouting}",
                affectsPrivacy = false,
            )
        }
        return diffs
    }

    /**
     * Performs a safe 3-way merge of a built-in preset against a known `oldBase`:
     * - Never alters `scope`, `killSwitch`, `lanPolicy`, `allowIpv6`, `dns`, `captivePortalPolicy`,
     *   `defaultRule`, user-modified/deleted `appRules`, or user-modified/disabled/deleted `nodes`.
     * - Updates only provably factory-untouched `LocalCompat` non-security tuning fields (matched by
     *   stable node ID, never by localized name or index) when `oldBase` is known.
     * - If `oldBase` is unknown or security/policy diffs exist against `newBase`, pins current profile
     *   untouched and returns a `PresetUpgradeProposal` for U10 manual comparison.
     */
    fun threeWayMigrateBuiltinPreset(
        current: ProfileConfig,
        oldBase: ProfileConfig?,
        newBase: ProfileConfig,
        existingOrigin: ProfilePresetOrigin?,
    ): PresetMigrationOutcome {
        val originBase = existingOrigin ?: ProfilePresetOrigin(
            presetId = newBase.profileId,
            basePresetVersion = CURRENT_PRESET_BASE_VERSION,
        )

        // Never touch profiles with external nodes (WireGuard / SOCKS5 / HTTP / HTTPS).
        val hasExternal = current.nodes.any { it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat }
        if (hasExternal) {
            return PresetMigrationOutcome(
                profile = current,
                origin = existingOrigin,
                changed = false,
                proposal = null,
            )
        }

        if (oldBase == null) {
            val diffs = diffProfiles(current, newBase)
            val proposal = if (diffs.isNotEmpty()) {
                PresetUpgradeProposal(
                    profileId = current.profileId,
                    presetId = newBase.profileId,
                    proposedProfile = newBase.copy(revision = current.revision + 1),
                    differences = diffs,
                )
            } else {
                null
            }
            return PresetMigrationOutcome(
                profile = current,
                origin = existingOrigin,
                changed = false,
                proposal = proposal,
            )
        }

        // Update only provably factory-untouched non-security fields on nodes matched by stable ID.
        val oldNodesById = oldBase.nodes.associateBy { it.id }
        val newNodesById = newBase.nodes.associateBy { it.id }
        var nodesChanged = false

        val mergedNodes = current.nodes.map { curNode ->
            val oldFactory = oldNodesById[curNode.id]
            val newFactory = newNodesById[curNode.id]
            if (oldFactory != null && newFactory != null &&
                curNode.kind is NodeKind.LocalCompat &&
                oldFactory.kind is NodeKind.LocalCompat &&
                newFactory.kind is NodeKind.LocalCompat &&
                curNode.enabled == oldFactory.enabled &&
                curNode.priority == oldFactory.priority &&
                curNode.kind == oldFactory.kind &&
                curNode.kind != newFactory.kind
            ) {
                nodesChanged = true
                curNode.copy(kind = newFactory.kind)
            } else {
                curNode
            }
        }

        val nextMtu = if (current.mtu == oldBase.mtu) newBase.mtu else current.mtu
        val nextAutoRouting = if (current.autoRouting == oldBase.autoRouting) newBase.autoRouting else current.autoRouting
        val nextDomainProfiles = if (current.domainProfiles.isEmpty() && newBase.domainProfiles.isNotEmpty()) {
            newBase.domainProfiles
        } else {
            current.domainProfiles
        }
        val nextSmartDnsCatalog = if (current.smartDnsCatalog == oldBase.smartDnsCatalog) {
            newBase.smartDnsCatalog
        } else {
            current.smartDnsCatalog
        }
        val nonSecurityChanged = nodesChanged ||
            nextMtu != current.mtu ||
            nextAutoRouting != current.autoRouting ||
            nextDomainProfiles != current.domainProfiles ||
            nextSmartDnsCatalog != current.smartDnsCatalog

        val merged = if (nonSecurityChanged) {
            current.copy(
                nodes = mergedNodes,
                mtu = nextMtu,
                autoRouting = nextAutoRouting,
                domainProfiles = nextDomainProfiles,
                smartDnsCatalog = nextSmartDnsCatalog,
                revision = current.revision + 1,
            )
        } else {
            current
        }

        val remainingDiffs = diffProfiles(merged, newBase)
        val proposal = if (remainingDiffs.isNotEmpty()) {
            PresetUpgradeProposal(
                profileId = merged.profileId,
                presetId = newBase.profileId,
                proposedProfile = newBase.copy(revision = merged.revision + 1),
                differences = remainingDiffs,
            )
        } else {
            null
        }

        val deletedFactoryNodes = oldNodesById.keys
            .filter { id -> merged.nodes.none { it.id == id } }
            .toSet()
        val deletedFactoryRules = oldBase.appRules.keys
            .filter { pkg -> pkg !in merged.appRules }
            .toSet()

        return PresetMigrationOutcome(
            profile = merged,
            origin = originBase.copy(
                basePresetVersion = CURRENT_PRESET_BASE_VERSION,
                deletedFactoryNodeIds = originBase.deletedFactoryNodeIds + deletedFactoryNodes,
                deletedFactoryAppRules = originBase.deletedFactoryAppRules + deletedFactoryRules,
            ),
            changed = nonSecurityChanged,
            proposal = proposal,
        )
    }

    private fun describeScope(scope: ScopeConfig): String = when (scope) {
        ScopeConfig.AllApps -> "AllApps"
        is ScopeConfig.AllowList -> "AllowList(${scope.packages.size})"
        is ScopeConfig.DenyList -> "DenyList(${scope.packages.size})"
    }

    private fun describeDns(dns: DnsConfig): String = when (dns) {
        DnsConfig.SystemTunnel -> "SystemTunnel"
        is DnsConfig.DoH -> "DoH(${dns.url})"
        is DnsConfig.DoT -> "DoT(${dns.host}:${dns.port})"
        is DnsConfig.PlainUdp -> "PlainUdp(${dns.servers.joinToString(",")})"
    }

    private fun describeCaptivePolicy(policy: org.bootfi.android.model.CaptivePortalPolicy): String = when (policy) {
        org.bootfi.android.model.CaptivePortalPolicy.BlockUntilUserAction -> "BlockUntilUserAction"
        is org.bootfi.android.model.CaptivePortalPolicy.TemporaryBypass -> "TemporaryBypass"
    }
}
