package org.bootfi.android.data

import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.EffectiveFieldDiff
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutonomousStrategyPlanner

data class EffectiveConfiguration(
    val runtimeProfile: ProfileConfig,
    val activeOverlay: AutoTuneRuntimeOverlay?,
    val diffs: List<EffectiveFieldDiff>,
)

/**
 * Pure boundary separating UserProfile intent from temporary Auto-Tune / manual session overrides (`B09`).
 * Never writes back into UserProfile or bypasses privacy consent masks.
 */
object EffectiveConfigurationResolver {
    private fun isCategoryConfirmedDirect(
        category: String,
        overlay: AutoTuneRuntimeOverlay,
    ): Boolean = category !in overlay.categoryModes &&
        overlay.resolvedServiceStrategies.entries.any { (key, strat) ->
            key.endsWith(":$category") &&
                strat.method == DomainStrategyMethod.DIRECT &&
                strat.rootCause == BlockRootCause.NONE
        }

    private fun DomainServiceRule.bind(profileId: String, overlay: AutoTuneRuntimeOverlay): DomainServiceRule {
        if (action != DomainRouteAction.Auto) return this
        val key = "$profileId:$id"
        val byHost = probes.mapNotNull { probe ->
            val host = probe.host.lowercase()
            overlay.resolvedServiceStrategies["$key@$host"]?.let { host to it }
        }.toMap()
        return copy(
            resolvedBinding = overlay.resolvedServiceStrategies[key] ?: resolvedBinding,
            resolvedByHost = resolvedByHost + byHost,
        )
    }

    fun resolve(
        userProfile: ProfileConfig,
        consents: PrivacyConsentState,
        overlay: AutoTuneRuntimeOverlay?,
        strategyControlMode: StrategyControlMode,
        currentNetworkGeneration: Long,
    ): EffectiveConfiguration {
        val consentMasked = ProfileSanitizer.applyConsentMask(userProfile, consents)
        val validOverlay = overlay?.takeIf { cand ->
            cand.profileId == consentMasked.profileId &&
                cand.userRevision == consentMasked.revision &&
                cand.consentRevision == consents.consentRevision &&
                cand.networkGeneration == currentNetworkGeneration &&
                (AutonomousStrategyPlanner.hasManagedLocalCompat(consentMasked) ||
                    AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(consentMasked)) &&
                (strategyControlMode != StrategyControlMode.MANUAL ||
                    cand.source == AutoTuneOverlaySource.MANUAL_SESSION_OVERRIDE)
        } ?: return EffectiveConfiguration(
            runtimeProfile = consentMasked,
            activeOverlay = null,
            diffs = emptyList(),
        )

        val diffs = mutableListOf<EffectiveFieldDiff>()
        val firstCompat = consentMasked.nodes
            .sortedBy { it.priority }
            .firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }
        val hasDomainWork = validOverlay.resolvedServiceStrategies.isNotEmpty()
        if (firstCompat == null && !hasDomainWork) {
            return EffectiveConfiguration(
                runtimeProfile = consentMasked,
                activeOverlay = null,
                diffs = emptyList(),
            )
        }

        if (firstCompat != null) {
            if (firstCompat.desyncMode != validOverlay.desyncMode) {
                diffs += EffectiveFieldDiff(
                    fieldKey = "desync_mode",
                    userValue = firstCompat.desyncMode.name.lowercase(),
                    effectiveValue = validOverlay.desyncMode.name.lowercase(),
                    source = validOverlay.source,
                )
            }
            if (firstCompat.sniStrategyMap != validOverlay.categoryModes && validOverlay.categoryModes.isNotEmpty()) {
                diffs += EffectiveFieldDiff(
                    fieldKey = "sni_strategy_map",
                    userValue = firstCompat.sniStrategyMap.entries.sortedBy { it.key }.joinToString { "${it.key}=${it.value.name.lowercase()}" }.ifEmpty { "default" },
                    effectiveValue = validOverlay.categoryModes.entries.sortedBy { it.key }.joinToString { "${it.key}=${it.value.name.lowercase()}" },
                    source = validOverlay.source,
                )
            }
            if (firstCompat.tcpMss != validOverlay.tcpMss) {
                diffs += EffectiveFieldDiff(
                    fieldKey = "tcp_mss",
                    userValue = firstCompat.tcpMss?.toString() ?: "auto",
                    effectiveValue = validOverlay.tcpMss?.toString() ?: "auto",
                    source = validOverlay.source,
                )
            }
        }

        // Only allowlisted LocalCompat parameters are overlaid; scope/dns/killSwitch/rules/CF-consent stay untouched.
        val mergedNodes = consentMasked.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = AutonomousStrategyPlanner.dedicatedCategoryForNode(node.id)
            val keepNodeAutoForDirect = nodeCat != null && isCategoryConfirmedDirect(nodeCat, validOverlay)
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else validOverlay.desyncMode,
                    sniStrategyMap = validOverlay.categoryModes.ifEmpty { compat.sniStrategyMap },
                    preferredAddresses = validOverlay.preferredAddresses,
                    tcpMss = if (keepNodeAutoForDirect) null else validOverlay.tcpMss,
                    telegramWsBridge = compat.telegramWsBridge,
                    telegramDcIps = if (validOverlay.telegramDcIps.isNotEmpty()) {
                        compat.telegramDcIps + validOverlay.telegramDcIps
                    } else {
                        compat.telegramDcIps
                    },
                ),
            )
        }

        val mergedDomainProfiles = if (validOverlay.resolvedServiceStrategies.isNotEmpty()) {
            consentMasked.domainProfiles.map { dp ->
                dp.copy(
                    rules = dp.rules.map { it.bind(dp.id, validOverlay) },
                )
            }
        } else {
            consentMasked.domainProfiles
        }
        if (validOverlay.resolvedServiceStrategies.isNotEmpty()) {
            diffs += EffectiveFieldDiff(
                fieldKey = "domain_profiles",
                userValue = "${consentMasked.domainProfiles.count { it.enabled }} профилей",
                effectiveValue = "${validOverlay.resolvedServiceStrategies.size} откалибровано",
                source = validOverlay.source,
            )
        }

        return EffectiveConfiguration(
            runtimeProfile = consentMasked.copy(nodes = mergedNodes, domainProfiles = mergedDomainProfiles),
            activeOverlay = if (diffs.isNotEmpty() || validOverlay.preferredAddresses.isNotEmpty()) validOverlay else null,
            diffs = diffs,
        )
    }

    /**
     * Explicit user-confirmed promotion of temporary overlay changes into persistent `UserProfile` (`B09`).
     */
    fun applyOverlayToUserProfile(
        userProfile: ProfileConfig,
        overlay: AutoTuneRuntimeOverlay,
    ): ProfileConfig {
        val updatedNodes = userProfile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = AutonomousStrategyPlanner.dedicatedCategoryForNode(node.id)
            val keepNodeAutoForDirect = nodeCat != null && isCategoryConfirmedDirect(nodeCat, overlay)
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else overlay.desyncMode,
                    sniStrategyMap = overlay.categoryModes.ifEmpty { compat.sniStrategyMap },
                    tcpMss = if (keepNodeAutoForDirect) null else overlay.tcpMss,
                    telegramWsBridge = compat.telegramWsBridge,
                    telegramDcIps = if (overlay.telegramDcIps.isNotEmpty()) {
                        compat.telegramDcIps + overlay.telegramDcIps
                    } else {
                        compat.telegramDcIps
                    },
                ),
            )
        }
        val updatedDomainProfiles = if (overlay.resolvedServiceStrategies.isNotEmpty()) {
            userProfile.domainProfiles.map { dp ->
                dp.copy(
                    rules = dp.rules.map { it.bind(dp.id, overlay) },
                )
            }
        } else {
            userProfile.domainProfiles
        }
        return userProfile.copy(nodes = updatedNodes, domainProfiles = updatedDomainProfiles)
    }
}
