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

    private fun DomainServiceRule.bind(
        profileId: String,
        overlay: AutoTuneRuntimeOverlay,
        allowQuicH3Unlock: Boolean,
    ): DomainServiceRule {
        if (action != DomainRouteAction.Auto) return this
        val key = "$profileId:$id"
        val prefix = "$key@"
        val byHost = overlay.resolvedServiceStrategies.entries
            .filter { it.key.startsWith(prefix) }
            .associate { (k, v) -> k.substringAfter('@').trim().lowercase() to v }
        val quicVerified = allowQuicH3Unlock &&
            (id in overlay.verifiedQuicServices || key in overlay.verifiedQuicServices)
        return copy(
            resolvedBinding = overlay.resolvedServiceStrategies[key] ?: resolvedBinding,
            resolvedByHost = resolvedByHost + byHost,
            blockQuic443 = if (quicVerified) false else blockQuic443,
        )
    }

    private fun messengersNeedOverride(overlay: AutoTuneRuntimeOverlay): Boolean {
        if (overlay.resolvedServiceStrategies.isEmpty()) return true
        return overlay.categoryModes.keys.any { k ->
            val low = k.trim().lowercase()
            low == "whatsapp" || low == "telegram" ||
                low.endsWith("whatsapp.net") || low.endsWith("whatsapp.com") ||
                low.endsWith("telegram.org")
        }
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

        val sortedUserNodes = consentMasked.nodes.filter { it.enabled }.sortedBy { it.priority }
        val firstCompat = sortedUserNodes
            .firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }
        val hasDomainWork = validOverlay.resolvedServiceStrategies.isNotEmpty()
        if (firstCompat == null && !hasDomainWork) {
            return EffectiveConfiguration(
                runtimeProfile = consentMasked,
                activeOverlay = null,
                diffs = emptyList(),
            )
        }

        // Only allowlisted LocalCompat parameters are overlaid; scope/dns/killSwitch/rules/CF-consent stay untouched.
        val isolateMessengers = !messengersNeedOverride(validOverlay)
        val allowQuicH3Unlock = firstCompat?.searchFlags?.quicAutoAllowH3 == true &&
            validOverlay.verifiedQuicServices.isNotEmpty()
        val mergedNodes = consentMasked.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = AutonomousStrategyPlanner.dedicatedCategoryForNode(node.id)
            val isMessengers = node.id.contains("messengers", ignoreCase = true)
            val keepNodeAutoForDirect = (nodeCat != null && isCategoryConfirmedDirect(nodeCat, validOverlay)) ||
                (isMessengers && isolateMessengers)
            val nextSniMap = mergeSniStrategyMap(compat.sniStrategyMap, validOverlay.categoryModes)
            val nextFakeSni = if (compat.fakeSniWhitelist.isEmpty() && !validOverlay.recommendedFakeSni.isNullOrBlank()) {
                listOf(validOverlay.recommendedFakeSni)
            } else {
                compat.fakeSniWhitelist
            }
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else validOverlay.desyncMode,
                    sniStrategyMap = nextSniMap,
                    preferredAddresses = validOverlay.preferredAddresses,
                    tcpMss = if (keepNodeAutoForDirect) null else validOverlay.tcpMss,
                    telegramWsBridge = compat.telegramWsBridge,
                    telegramDcIps = if (validOverlay.telegramDcIps.isNotEmpty()) {
                        compat.telegramDcIps + validOverlay.telegramDcIps
                    } else {
                        compat.telegramDcIps
                    },
                    quicFakeCrypto = compat.quicFakeCrypto || allowQuicH3Unlock,
                    fakeSniWhitelist = nextFakeSni,
                ),
            )
        }

        val mergedDomainProfiles = if (validOverlay.resolvedServiceStrategies.isNotEmpty() || allowQuicH3Unlock) {
            consentMasked.domainProfiles.map { dp ->
                dp.copy(
                    rules = dp.rules.map { it.bind(dp.id, validOverlay, allowQuicH3Unlock) },
                )
            }
        } else {
            consentMasked.domainProfiles
        }
        val diffs = mutableListOf<EffectiveFieldDiff>()
        val mergedById = mergedNodes.associateBy { it.id }
        val emittedKeys = mutableSetOf<String>()
        for (userNode in sortedUserNodes) {
            val userCompat = userNode.kind as? NodeKind.LocalCompat ?: continue
            val effCompat = mergedById[userNode.id]?.kind as? NodeKind.LocalCompat ?: continue
            if ("desync_mode" !in emittedKeys && userCompat.desyncMode != effCompat.desyncMode) {
                emittedKeys += "desync_mode"
                diffs += EffectiveFieldDiff(
                    fieldKey = "desync_mode",
                    userValue = userCompat.desyncMode.wireName(),
                    effectiveValue = effCompat.desyncMode.wireName(),
                    source = validOverlay.source,
                )
            }
            if ("sni_strategy_map" !in emittedKeys && userCompat.sniStrategyMap != effCompat.sniStrategyMap) {
                emittedKeys += "sni_strategy_map"
                diffs += EffectiveFieldDiff(
                    fieldKey = "sni_strategy_map",
                    userValue = userCompat.sniStrategyMap.entries.sortedBy { it.key }.joinToString { "${it.key}=${it.value.wireName()}" }.ifEmpty { "default" },
                    effectiveValue = effCompat.sniStrategyMap.entries.sortedBy { it.key }.joinToString { "${it.key}=${it.value.wireName()}" }.ifEmpty { "default" },
                    source = validOverlay.source,
                )
            }
            if ("tcp_mss" !in emittedKeys && userCompat.tcpMss != effCompat.tcpMss) {
                emittedKeys += "tcp_mss"
                diffs += EffectiveFieldDiff(
                    fieldKey = "tcp_mss",
                    userValue = userCompat.tcpMss?.toString() ?: "auto",
                    effectiveValue = effCompat.tcpMss?.toString() ?: "auto",
                    source = validOverlay.source,
                )
            }
            if ("telegram_dc_ips" !in emittedKeys && userCompat.telegramDcIps != effCompat.telegramDcIps) {
                emittedKeys += "telegram_dc_ips"
                diffs += EffectiveFieldDiff(
                    fieldKey = "telegram_dc_ips",
                    userValue = userCompat.telegramDcIps.size.toString(),
                    effectiveValue = effCompat.telegramDcIps.size.toString(),
                    source = validOverlay.source,
                )
            }
        }
        if (mergedDomainProfiles != consentMasked.domainProfiles) {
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
        val isolateMessengers = !messengersNeedOverride(overlay)
        val updatedNodes = userProfile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = AutonomousStrategyPlanner.dedicatedCategoryForNode(node.id)
            val isMessengers = node.id.contains("messengers", ignoreCase = true)
            val keepNodeAutoForDirect = (nodeCat != null && isCategoryConfirmedDirect(nodeCat, overlay)) ||
                (isMessengers && isolateMessengers)
            val nextSniMap = mergeSniStrategyMap(compat.sniStrategyMap, overlay.categoryModes)
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else overlay.desyncMode,
                    sniStrategyMap = nextSniMap,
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
                    rules = dp.rules.map { it.bind(dp.id, overlay, allowQuicH3Unlock = false) },
                )
            }
        } else {
            userProfile.domainProfiles
        }
        return userProfile.copy(nodes = updatedNodes, domainProfiles = updatedDomainProfiles)
    }

    internal fun mergeSniStrategyMap(
        existing: Map<String, TcpDesyncMode>,
        overlayModes: Map<String, TcpDesyncMode>,
    ): Map<String, TcpDesyncMode> {
        if (overlayModes.isEmpty()) return existing
        return existing + overlayModes
    }
}
