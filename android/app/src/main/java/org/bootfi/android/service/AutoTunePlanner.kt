package org.bootfi.android.service

import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode

/**
 * Computes effective TUN MTU per underlying network without altering Home Wi-Fi defaults.
 */
object AdaptiveMtuPolicy {
    fun effectiveTunMtu(
        configuredMtu: Int,
        transport: String,
        hasIpv6: Boolean,
        hasNat64: Boolean,
    ): Int {
        val base = configuredMtu.coerceIn(1200, 1500)
        return when {
            transport.equals("cellular", ignoreCase = true) && (hasIpv6 || hasNat64) ->
                base.coerceAtMost(1280)
            transport.equals("cellular", ignoreCase = true) ->
                base.coerceAtMost(1360)
            else -> base
        }
    }
}

/**
 * Pure JVM-testable decision engine for autonomous without-human-in-the-loop strategy selection.
 */
object AutonomousStrategyPlanner {
    const val CACHE_FRESH_TTL_MS = 6L * 60L * 60L * 1000L

    internal val CORE_CATEGORIES = listOf(
        "youtube" to "YouTube",
        "telegram" to "Telegram",
        "discord" to "Discord",
        "whatsapp" to "WhatsApp",
    )

    internal fun requiredTcpMssForMode(mode: TcpDesyncMode): Int? = when (mode) {
        TcpDesyncMode.MSS_SPLIT,
        TcpDesyncMode.HYBRID_MSS_OOB,
        TcpDesyncMode.SNI_MICRO_LADDER,
        TcpDesyncMode.WINCLAMP_MSS_DISORDER,
        TcpDesyncMode.STMS_TINY_SPLIT,
        -> 88
        TcpDesyncMode.TTL2_DISORDER_MSS -> 104
        else -> null
    }

    data class ServiceHealthEvaluation(
        val degradedCategories: Set<String> = emptySet(),
        val recoveredCategories: Set<String> = emptySet(),
        val newlyPenalized: Map<String, List<String>> = emptyMap(),
        val schedulerFailures: Int = 0,
        val schedulerSuccesses: Int = 0,
        val failuresByCategory: Map<String, Int> = emptyMap(),
        val affectedRoles: Set<String> = emptySet(),
        val recoveredRoles: Set<String> = emptySet(),
        val confirmedRecoveredRoles: Set<String> = emptySet(),
        val successCountByRole: Map<String, Int> = emptyMap(),
        val reserveRoles: Set<String> = emptySet(),
        val suspectedBoundaryStallRoles: Set<String> = emptySet(),
    )

    fun evaluateServiceHealthDeltas(
        prevHealth: Map<String, ServiceRuntimeHealthDto>,
        curHealth: Map<String, ServiceRuntimeHealthDto>,
    ): ServiceHealthEvaluation {
        val degraded = linkedSetOf<String>()
        val recovered = linkedSetOf<String>()
        val penalized = linkedMapOf<String, MutableList<String>>()
        val failures = linkedMapOf<String, Int>()
        val successCounts = linkedMapOf<String, Int>()
        val reserveRoles = linkedSetOf<String>()
        val suspectedBoundaryRoles = linkedSetOf<String>()
        var totalCleanSuccess = 0L

        for ((cat, cur) in curHealth) {
            // Rust clears the whole service record on a policy change. A stall
            // increments failure_count too, and the same flow can use a fallback.
            val prev = prevHealth[cat]?.takeIf {
                cur.failureCount >= it.failureCount && cur.stallCount >= it.stallCount &&
                    cur.fallbackCount >= it.fallbackCount &&
                    cur.fallbackSuccessCount >= it.fallbackSuccessCount &&
                    cur.successCount >= it.successCount &&
                    cur.suspectedBoundaryStallCount >= it.suspectedBoundaryStallCount
            } ?: ServiceRuntimeHealthDto()
            val reserves = (cur.fallbackSuccessCount - prev.fallbackSuccessCount).coerceAtLeast(0L)
            if (reserves > 0L) reserveRoles.add(cat)
            val dStall = (cur.stallCount - prev.stallCount).coerceAtLeast(0L)
            val dSuspected = (cur.suspectedBoundaryStallCount - prev.suspectedBoundaryStallCount)
                .coerceAtLeast(0L)
            if (dSuspected > 0L) {
                suspectedBoundaryRoles.add(cat)
            }
            val dBad = maxOf(
                cur.failureCount - prev.failureCount,
                dStall,
            )
            val dCleanSucc = (cur.successCount - prev.successCount).coerceAtLeast(0L)
            val dSucc = dCleanSucc + reserves
            val isDegraded = (dBad > 0L && (
                dStall > 0L ||
                    dBad / 2 >= dSucc ||
                    cur.consecutiveFailures >= AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD
                )) || dSuspected > 0L
            if (isDegraded) {
                degraded.add(cat)
                // Stage 1.1 Level 2: boundary-stall suspicion triggers targeted 64 KB AutoTune
                // verification WITHOUT prematurely penalizing the strategy.
                if (dBad > 0L) {
                    val badTok = cur.lastFailedStrategy?.takeIf { it.isNotBlank() }
                        ?: cur.activeStrategy?.takeIf { it.isNotBlank() }
                    if (badTok != null) {
                        penalized.getOrPut(cat) { mutableListOf() }.add(badTok)
                    }
                    failures[cat] = dBad.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                } else {
                    failures[cat] = dSuspected.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                }
            } else {
                if (reserves > 0L) {
                    cur.lastFailedStrategy?.takeIf { it.isNotBlank() }?.let { badTok ->
                        penalized.getOrPut(cat) { mutableListOf() }.add(badTok)
                    }
                }
                if (dCleanSucc > 0L && cur.consecutiveFailures == 0) {
                    recovered.add(cat)
                    val cleanInc = dCleanSucc.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    successCounts[cat] = cleanInc
                    totalCleanSuccess = (totalCleanSuccess + cleanInc.toLong())
                        .coerceAtMost(Int.MAX_VALUE.toLong())
                } else if (dSucc > 0L && cur.consecutiveFailures == 0) {
                    val inc = dSucc.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    successCounts[cat] = inc
                }
            }
        }

        return ServiceHealthEvaluation(
            degradedCategories = degraded,
            recoveredCategories = recovered,
            newlyPenalized = penalized,
            failuresByCategory = failures,
            successCountByRole = successCounts,
            reserveRoles = reserveRoles,
            suspectedBoundaryStallRoles = suspectedBoundaryRoles,
            schedulerFailures = failures.values.maxOrNull() ?: 0,
            schedulerSuccesses = if (degraded.isNotEmpty()) 0 else totalCleanSuccess.toInt(),
        )
    }

    fun dedicatedCategoryForNode(nodeId: String): String? = when {
        nodeId.contains("video", ignoreCase = true) -> "youtube"
        nodeId.contains("discord", ignoreCase = true) -> "discord"
        else -> null
    }

    fun hasManagedLocalCompat(profile: ProfileConfig): Boolean {
        val hasLocalCompat = profile.nodes.any { it.enabled && it.kind is NodeKind.LocalCompat }
        val hasExternal = profile.nodes.any {
            it.enabled && it.kind.isExternalTunnel()
        }
        return hasLocalCompat && !hasExternal
    }

    fun hasDomainProfilesToCalibrate(profile: ProfileConfig): Boolean =
        profile.domainProfiles.any { dp -> dp.enabled && dp.rules.any { it.enabled } }

    enum class VerifyOutcome {
        DEVICE_OFFLINE,
        INCONCLUSIVE,
        STILL_HEALTHY,
        NEEDS_FULL_SEARCH,
    }

    fun evaluateVerifyReport(
        report: AvailabilityDiagReportDto?,
        blockedCount: Int = report?.let(::effectiveBlockedCount) ?: 0,
    ): VerifyOutcome = when {
        report == null || shouldAutoRetryAfterReport(report) -> VerifyOutcome.DEVICE_OFFLINE
        !report.ok || report.error != null || report.targets.none { it.category != "reference" } ->
            VerifyOutcome.INCONCLUSIVE
        blockedCount > 0 -> VerifyOutcome.NEEDS_FULL_SEARCH
        else -> VerifyOutcome.STILL_HEALTHY
    }

    /**
     * Builds the effective `LocalCompat` probe config by masking user consents and merging
     * Telegram relay/WS settings from enabled messenger nodes (`#30 compat_messengers`) so
     * AutoTune diagnostics match runtime VPN policy identically.
     */
    fun resolveEffectiveProbeCompat(
        profile: ProfileConfig,
        consents: PrivacyConsentState,
    ): NodeKind.LocalCompat {
        val maskedProfile = ProfileSanitizer.applyConsentMask(profile, consents)
        val compatNodes = maskedProfile.nodes
            .filter { it.enabled }
            .sortedBy { it.priority }
            .mapNotNull { it.kind as? NodeKind.LocalCompat }
        val base = compatNodes.firstOrNull()
            ?: NodeKind.LocalCompat(
                telegramCfProxyEnabled = consents.allowExternalCfProxyRelay,
            )
        val messengers = compatNodes.firstOrNull { it.telegramWsBridge } ?: base
        return base.copy(
            telegramWsBridge = base.telegramWsBridge || messengers.telegramWsBridge,
            telegramDcIps = base.telegramDcIps + messengers.telegramDcIps,
            telegramWsRelayUrl = messengers.telegramWsRelayUrl ?: base.telegramWsRelayUrl,
            telegramCfProxyEnabled = messengers.telegramCfProxyEnabled &&
                consents.allowExternalCfProxyRelay,
            telegramCfProxyWs80 = messengers.telegramCfProxyWs80,
            telegramCfProxyDomains = (base.telegramCfProxyDomains + messengers.telegramCfProxyDomains).distinct(),
        )
    }

    fun buildDiagnosticsRequest(
        profile: ProfileConfig,
        consents: PrivacyConsentState,
        compat: NodeKind.LocalCompat,
        mode: AvailabilityDiagMode,
        cachedHint: TcpDesyncMode? = null,
        penalizedStrategies: Map<String, List<String>> = emptyMap(),
        strategyStats: Map<String, List<Int>> = emptyMap(),
        strategyStatsUpdatedMs: Long? = null,
        providerPriors: Map<String, List<Int>> = emptyMap(),
        researchExploration: Boolean = false,
    ): AvailabilityDiagRequestDto {
        val consentMaskedProfile = ProfileSanitizer.applyConsentMask(profile, consents)
        val gatedProfile = DomainProfileDefaults.enforceExternalNodeGate(consentMaskedProfile)
        val maskedCompat = compat.copy(
            telegramCfProxyEnabled = compat.telegramCfProxyEnabled && consents.allowExternalCfProxyRelay,
        )
        return AvailabilityDiagRequestDto(
            mode = mode,
            compatProfile = maskedCompat,
            domainProfiles = gatedProfile.domainProfiles.filter { it.enabled },
            smartDnsCatalog = emptyList(),
            externalNodes = gatedProfile.nodes.filter { it.enabled && it.kind.isExternalTunnel() },
            allowSmartDns = false,
            cachedDesyncHint = cachedHint,
            penalizedStrategies = penalizedStrategies,
            strategyStats = strategyStats,
            strategyStatsUpdatedMs = strategyStatsUpdatedMs,
            providerPriors = providerPriors,
            researchExploration = researchExploration,
        )
    }

    fun shouldRefreshCachedStrategy(learned: LearnedNetworkStrategy, nowMs: Long): Boolean {
        if (learned.updatedAtMs <= 0L || learned.updatedAtMs > nowMs) return true
        return (nowMs - learned.updatedAtMs) >= CACHE_FRESH_TTL_MS
    }

    internal fun tuningContext(profile: ProfileConfig, consentRevision: Long): String {
        // Canonical sorted projection of tuning-relevant fields ONLY (excludes profile.revision/name/appRules/scope/mtu/lanPolicy)
        // so promoting an overlay (revision++) never immediately invalidates cached networks.
        val normalized = DomainProfileDefaults.seedDefaultsIfEmpty(profile)
        val sb = StringBuilder()
        sb.append(consentRevision).append('|')
        normalized.domainProfiles
            .filter { it.enabled }
            .sortedBy { it.id }
            .forEach { dp ->
                sb.append("DP:").append(dp.id).append(':')
                dp.strategyChain.forEach { sb.append(it.name).append(',') }
                dp.rules.filter { it.enabled }.sortedBy { it.id }.forEach { r ->
                    sb.append("R:").append(r.id)
                        .append(":a=").append(r.action)
                        .append(":d=").append(r.dnsPolicy)
                        .append(":q=").append(r.blockQuic443)
                        .append(":ws=").append(r.telegramWsBridge)
                        .append(":dom=").append(r.domains.map { it.trim().lowercase() }.sorted().joinToString(","))
                        .append(":p=").append(
                            r.probes.map {
                                "${it.host.trim().lowercase()}:${it.port}:${it.isTls}:${it.httpPath}:${it.checkBody20kb}:${it.checkQuic}:${it.checkWsUpgrade}:${it.checkGeoBlock}:${it.okHttpStatuses.sorted().joinToString(",")}"
                            }.sorted().joinToString(";"),
                        )
                        .append('|')
                }
            }
        normalized.nodes
            .filter { it.enabled }
            .sortedBy { it.id }
            .forEach { n ->
                if (n.kind is NodeKind.LocalCompat) {
                    val c = n.kind
                    sb.append("LC:").append(n.id)
                        .append(":ws=").append(c.telegramWsBridge)
                        .append(":cf=").append(c.telegramCfProxyEnabled)
                        .append(":cf80=").append(c.telegramCfProxyWs80)
                        .append(":cfd=").append(c.telegramCfProxyDomains.map { it.trim().lowercase() }.sorted().joinToString(","))
                        .append(":rl=").append(c.telegramWsRelayUrl.orEmpty())
                        .append(":dc=").append(c.telegramDcIps.entries.sortedBy { it.key }.joinToString(",") { "${it.key}=${it.value}" })
                        .append(":rs=").append(c.tlsRecordSplit)
                        .append(":v4=").append(c.preferIpv4)
                        .append('|')
                } else if (n.kind.isExternalTunnel()) {
                    sb.append("EX:").append(n.id).append(':').append(BootfiJson.encodeToString(n.kind)).append('|')
                }
            }
        val hash = java.security.MessageDigest.getInstance("SHA-256")
            .digest(sb.toString().toByteArray(Charsets.UTF_8))
        return java.util.Base64.getEncoder().encodeToString(hash)
    }

    internal fun isPassingStatusToken(status: String?, binding: ResolvedDomainStrategy?): Boolean = when {
        status != null -> {
            val norm = status.trim().lowercase()
            norm in setOf("ok", "ws", "proxy", "wss_relay", "bypass", "smart_dns", "working") ||
                norm.startsWith("ws_relay") ||
                norm.startsWith("cf_ws") ||
                norm.startsWith("mtproto_port_") ||
                TcpDesyncMode.fromRustStrategy(norm) != null
        }
        binding != null -> binding.rootCause == BlockRootCause.NONE ||
            binding.method != DomainStrategyMethod.DIRECT
        else -> false
    }

    internal fun coversActiveServices(learned: LearnedNetworkStrategy, profile: ProfileConfig): Boolean =
        DomainProfileDefaults.enforceExternalNodeGate(profile).domainProfiles.all { pack ->
            !pack.enabled || pack.rules.all { rule ->
                !rule.enabled || rule.action is DomainRouteAction.Block ||
                    (rule.probes.isEmpty() && rule.domains.isEmpty()) ||
                    isPassingStatusToken(
                        learned.serviceStatuses["${pack.id}:${rule.id}"] ?: learned.serviceStatuses[rule.id],
                        learned.resolvedServiceStrategies["${pack.id}:${rule.id}"],
                    )
            }
        }

    /** A completed search with blocked services must not start an offline retry loop. */
    fun shouldAutoRetryAfterReport(report: AvailabilityDiagReportDto): Boolean =
        report.ok && !report.summary.baseInternetOk

    fun resetLocalCompatToAuto(profile: ProfileConfig): List<NodeConfig> =
        profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            node.copy(
                kind = compat.copy(
                    desyncMode = TcpDesyncMode.AUTO,
                    sniStrategyMap = emptyMap(),
                    tcpMss = null,
                ),
            )
        }

    fun applyLearnedStrategy(
        profile: ProfileConfig,
        learned: LearnedNetworkStrategy,
    ): List<NodeConfig> =
        profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            node.copy(
                kind = compat.copy(
                    desyncMode = learned.desyncMode,
                    sniStrategyMap = learned.categoryModes,
                    tcpMss = learned.tcpMss,
                    telegramDcIps = if (learned.telegramDcIps.isNotEmpty()) {
                        compat.telegramDcIps + learned.telegramDcIps
                    } else {
                        compat.telegramDcIps
                    },
                ),
            )
        }

    /**
     * Applies an incremental `diag_progress` event from Rust directly onto the live `AutoTuneSnapshot`,
     * marking passing services immediately without waiting for other waves/services to finish.
     */

    fun applyProgressEvent(
    current: AutoTuneSnapshot,
    ev: DiagProgressEventDto,
    mode: AvailabilityDiagMode? = null,
): AutoTuneSnapshot = applyProgressEventImpl(current, ev, mode)

    internal fun isTelegramTransportTarget(target: ServiceTargetReportDto): Boolean =
        isTelegramWsReportTarget(target) ||
            target.host == "149.154.167.50" ||
            target.id.contains("dc", ignoreCase = true) ||
            target.id.contains("mtproto", ignoreCase = true)

    internal fun isCriticalServiceTarget(target: ServiceTargetReportDto): Boolean =
        target.host.equals("youtubei.googleapis.com", ignoreCase = true) ||
            target.id.contains("app_api", ignoreCase = true) ||
            target.host.equals("g.whatsapp.net", ignoreCase = true) ||
            target.host.equals("e1.whatsapp.net", ignoreCase = true) ||
            target.host.equals("chat.cdn.whatsapp.net", ignoreCase = true) ||
            target.host.equals("mmg.whatsapp.net", ignoreCase = true) ||
            target.host.equals("www.whatsapp.com", ignoreCase = true) ||
            target.id.contains("media", ignoreCase = true) ||
            (target.profileId != null && target.host.equals("gateway.discord.gg", ignoreCase = true))

    internal fun isBypassStatus(status: ServiceCheckStatus): Boolean = status == ServiceCheckStatus.OK_WITH_DESYNC ||
        status == ServiceCheckStatus.OK_VIA_PROXY ||
        status == ServiceCheckStatus.OK_VIA_RELAY ||
        status == ServiceCheckStatus.OK_VIA_SMART_DNS

    fun unavailableCount(report: AvailabilityDiagReportDto): Int =
        serviceTargets(report).values.count { !it.passed() }

    /** One representative per service drives both the badge and the scheduler decision. */
    internal fun serviceTargets(report: AvailabilityDiagReportDto): Map<String, ServiceTargetReportDto> =
        report.targets.filter { it.category != "reference" }
            .groupBy { it.serviceId ?: it.category }
            .flatMap { (category, targets) ->
                val packs = targets.groupBy { it.profileId }
                packs.map { (pack, group) ->
                    val key = if (packs.size > 1) "$pack:$category" else category
                    key to requireNotNull(pickBestTargetForCategory(category, group))
                }
            }.toMap()

    fun effectiveBlockedCount(report: AvailabilityDiagReportDto): Int =
        serviceTargets(report).values.count { isBlockedStatus(it.status) }

    internal fun summarizeCategoryStatuses(report: AvailabilityDiagReportDto): Map<String, String> =
        serviceTargets(report).mapValues { (_, target) -> statusTokenForTarget(target) }

    /** Session-local hints can only rank members of a fresh answer for this exact host. */
    internal fun verifiedAddresses(report: AvailabilityDiagReportDto): Map<String, List<String>> =
        report.targets.asSequence()
            .filter { it.category != "reference" && it.port == 443 && it.tlsOk == true }
            .filter { it.status == ServiceCheckStatus.OK_DIRECT || it.status == ServiceCheckStatus.OK_WITH_DESYNC }
            .mapNotNull { target ->
                val address = target.resolvedIp?.takeIf {
                    it.length in 2..45 && it.all { c -> c in "0123456789abcdefABCDEF.:" }
                } ?: return@mapNotNull null
                target.host.lowercase() to address
            }
            .take(128)
            .groupBy({ it.first }, { it.second })
            .mapValues { (_, ips) -> ips.distinct().take(2) }

    fun buildLearnedAndNodesFromReport(
        profile: ProfileConfig,
        report: AvailabilityDiagReportDto,
        nowMs: Long,
    ): Pair<List<NodeConfig>, LearnedNetworkStrategy> {
        val summary = report.summary
        val effBlocked = effectiveBlockedCount(report)
        val statuses = summarizeCategoryStatuses(report)
        val nextCats = summary.recommendedCategoryModes
        val directOnlyCategories = statuses
            .filter { (cat, st) ->
                val base = cat.substringAfter(':')
                (st == "ok" || st == "ws") && base !in nextCats && cat !in nextCats
            }
            .keys
            .map { it.substringAfter(':') }
            .toSet()
        // Only service categories vote on the global fallback. Host-specific
        // overrides must not turn one service into several votes.
        val tunedCategories = statuses.keys.count { it in nextCats || it.substringAfter(':') in nextCats }
        val nextGlobal = when {
            effBlocked > 0 -> TcpDesyncMode.AUTO
            tunedCategories < directOnlyCategories.size -> TcpDesyncMode.AUTO
            else -> summary.recommendedDesyncMode ?: TcpDesyncMode.AUTO
        }
        // Never leak an MSS clamp (e.g. 88) from an unrelated category onto nodes whose own
        // strategy does not require MSS clamping.
        val globalMss = requiredTcpMssForMode(nextGlobal)
        val discoveredTgIps = summary.recommendedTelegramDcIps

        val nextNodes = profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = dedicatedCategoryForNode(node.id)
            val isMessengersNode = node.id.contains("messengers", ignoreCase = true)
            val messengersNeedOverride = nextCats.containsKey("whatsapp") || nextCats.containsKey("telegram")
            val keepNodeAutoForDirect = (nodeCat != null && nodeCat in directOnlyCategories) ||
                (isMessengersNode && !messengersNeedOverride)
            val nodeMss = when {
                keepNodeAutoForDirect -> null
                nodeCat != null -> nextCats[nodeCat]?.let(::requiredTcpMssForMode)
                isMessengersNode -> listOfNotNull(
                    nextCats["whatsapp"]?.let(::requiredTcpMssForMode),
                    nextCats["telegram"]?.let(::requiredTcpMssForMode),
                ).minOrNull()
                else -> globalMss
            }
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else nextGlobal,
                    sniStrategyMap = nextCats,
                    tcpMss = nodeMss,
                    telegramWsBridge = compat.telegramWsBridge,
                    telegramDcIps = if (discoveredTgIps.isNotEmpty()) {
                        compat.telegramDcIps + discoveredTgIps
                    } else {
                        compat.telegramDcIps
                    },
                ),
            )
        }

        val learned = LearnedNetworkStrategy(
            desyncMode = nextGlobal,
            categoryModes = nextCats,
            tcpMss = globalMss,
            telegramDcIps = discoveredTgIps,
            updatedAtMs = nowMs,
            elapsedMs = report.elapsedMs,
            directOkCount = summary.directOkCount,
            bypassOkCount = summary.bypassOkCount,
            blockedCount = effBlocked,
            serviceStatuses = statuses,
            resolvedServiceStrategies = summary.resolvedServiceStrategies,
            workingSmartDns = summary.workingSmartDns,
            whitelistActive = summary.whitelistActive,
            layeredUnlockCount = summary.layeredUnlockCount,
            preferredAddresses = verifiedAddresses(report),
            strategyStats = summary.strategyStatsDelta,
            verifiedQuicServices = summary.verifiedQuicServices,
            recommendedFakeSni = summary.recommendedFakeSni,
        )
        return nextNodes to learned
    }


    fun buildServiceBadges(
    report: AvailabilityDiagReportDto?,
    learned: LearnedNetworkStrategy?,
    profile: ProfileConfig,
    isProbing: Boolean = false,
): List<AutoTuneServiceBadge> = buildServiceBadgesImpl(report, learned, profile, isProbing)

    internal fun isBlockedStatus(status: ServiceCheckStatus): Boolean = isBlockedStatusImpl(status)

    internal fun blockedCategoriesFromStatuses(statuses: Map<String, String>): Set<String> = blockedCategoriesFromStatusesImpl(statuses)

    internal fun blockedCategoriesFromReport(report: AvailabilityDiagReportDto): Set<String> = blockedCategoriesFromReportImpl(report)
}
