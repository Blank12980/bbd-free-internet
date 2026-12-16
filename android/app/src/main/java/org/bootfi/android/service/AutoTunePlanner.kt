package org.bootfi.android.service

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
import org.bootfi.android.model.DomainDnsPolicy
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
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
    const val MIN_RETUNE_COOLDOWN_MS = 90_000L
    const val PARTIAL_SUPPRESS_MS = 10L * 60L * 1000L
    const val DEGRADED_RETRY_BASE_MS = 60_000L

    private val CORE_CATEGORIES = listOf(
        "youtube" to "YouTube",
        "telegram" to "Telegram",
        "discord" to "Discord",
        "whatsapp" to "WhatsApp",
    )

    private fun requiredTcpMssForMode(mode: TcpDesyncMode): Int? = when (mode) {
        TcpDesyncMode.MSS_SPLIT,
        TcpDesyncMode.HYBRID_MSS_OOB,
        TcpDesyncMode.SNI_MICRO_LADDER,
        TcpDesyncMode.WINCLAMP_MSS_DISORDER,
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
    )

    fun canonicalStrategyToken(mode: TcpDesyncMode): String = when (mode) {
        TcpDesyncMode.AUTO -> "auto"
        TcpDesyncMode.RAW_SPLIT -> "raw_split"
        TcpDesyncMode.RAW_MULTI_SPLIT -> "raw_multisplit"
        TcpDesyncMode.MSS_SPLIT -> "mss_split"
        TcpDesyncMode.DISORDER -> "disorder"
        TcpDesyncMode.SPLIT -> "split"
        TcpDesyncMode.OOB -> "raw_oob"
        TcpDesyncMode.DIS_OOB -> "disoob"
        TcpDesyncMode.HYBRID_TLSREC_OOB -> "hybrid_tlsrec_oob"
        TcpDesyncMode.HYBRID_MSS_OOB -> "hybrid_mss_oob"
        TcpDesyncMode.HYBRID_DISORDER_TLSREC -> "hybrid_disorder_tlsrec"
        TcpDesyncMode.OOB_MULTISPLIT -> "oob_multisplit"
        TcpDesyncMode.TTL2_DISORDER_MSS -> "ttl2_disorder_mss"
        TcpDesyncMode.TTL3_DISORDER_OOB -> "ttl3_disorder_oob"
        TcpDesyncMode.TLSREC_VER_FUZZ -> "tlsrec_ver_fuzz"
        TcpDesyncMode.SNI_MICRO_LADDER -> "sni_micro_ladder"
        TcpDesyncMode.HYBRID_WINCLAMP_OOB -> "hybrid_winclamp_oob"
        TcpDesyncMode.SPLIT1_OOB_SNI -> "split1_oob_sni"
        TcpDesyncMode.OOB_POS1 -> "oob_pos1"
        TcpDesyncMode.FAKE_TTL_TLSREC -> "fake_ttl_tlsrec"
        TcpDesyncMode.FAKE_TTL_OOB -> "fake_ttl_oob"
        TcpDesyncMode.SPLIT1_DISORDER_SNI -> "split1_disorder_sni"
        TcpDesyncMode.DISORDER1_TLSREC_SNI -> "disorder1_tlsrec_sni"
        TcpDesyncMode.HOST_FAKE_SPLIT -> "host_fake_split"
        TcpDesyncMode.FAKE_TTL3_TLSREC_OOB -> "fake_ttl3_tlsrec_oob"
        TcpDesyncMode.MULTI_DISORDER_SNI -> "multi_disorder_sni"
        TcpDesyncMode.WINCLAMP_MSS_DISORDER -> "winclamp_mss_disorder"
    }

    fun isModePenalized(mode: TcpDesyncMode, penalizedStrategies: Map<String, List<String>>): Boolean {
        if (mode == TcpDesyncMode.AUTO || penalizedStrategies.isEmpty()) return false
        val tok = canonicalStrategyToken(mode)
        val altTok = mode.name.lowercase()
        return penalizedStrategies.values.any { list ->
            list.any { it.equals(tok, ignoreCase = true) || it.equals(altTok, ignoreCase = true) }
        }
    }

    fun evaluateServiceHealthDeltas(
        prevHealth: Map<String, ServiceRuntimeHealthDto>,
        curHealth: Map<String, ServiceRuntimeHealthDto>,
    ): ServiceHealthEvaluation {
        val degraded = linkedSetOf<String>()
        val recovered = linkedSetOf<String>()
        val penalized = linkedMapOf<String, MutableList<String>>()
        var maxBadAmongDegraded = 0
        var totalCleanSuccess = 0L

        for ((cat, cur) in curHealth) {
            val prev = prevHealth[cat]
            val dFail = (cur.failureCount - (prev?.failureCount ?: 0L)).coerceAtLeast(0L)
            val dStall = (cur.stallCount - (prev?.stallCount ?: 0L)).coerceAtLeast(0L)
            val dFallback = (cur.fallbackCount - (prev?.fallbackCount ?: 0L)).coerceAtLeast(0L)
            val dSucc = (cur.successCount - (prev?.successCount ?: 0L)).coerceAtLeast(0L)
            val dBad = dFail + dStall + dFallback

            val isDegraded = (dBad > 0L && (dSucc == 0L || dBad >= dSucc * 2L)) ||
                cur.consecutiveFailures >= AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD
            if (isDegraded) {
                degraded.add(cat)
                val badTok = cur.lastFailedStrategy?.takeIf { it.isNotBlank() }
                    ?: cur.activeStrategy?.takeIf { it.isNotBlank() }
                if (badTok != null) {
                    penalized.getOrPut(cat) { mutableListOf() }.add(badTok)
                }
                maxBadAmongDegraded = maxOf(
                    maxBadAmongDegraded,
                    dBad.toInt(),
                    cur.consecutiveFailures,
                )
            } else if (dSucc > 0L && dBad == 0L && cur.consecutiveFailures == 0) {
                recovered.add(cat)
                totalCleanSuccess += dSucc
            }
        }

        return ServiceHealthEvaluation(
            degradedCategories = degraded,
            recoveredCategories = recovered,
            newlyPenalized = penalized,
            schedulerFailures = if (degraded.isNotEmpty()) maxBadAmongDegraded else 0,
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
        STILL_HEALTHY,
        NEEDS_FULL_SEARCH,
    }

    fun evaluateVerifyReport(report: AvailabilityDiagReportDto?): VerifyOutcome {
        if (report == null || !report.ok || !report.summary.baseInternetOk) {
            return VerifyOutcome.DEVICE_OFFLINE
        }
        return if (effectiveBlockedCount(report) == 0) {
            VerifyOutcome.STILL_HEALTHY
        } else {
            VerifyOutcome.NEEDS_FULL_SEARCH
        }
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
            .sortedBy { it.priority }
            .mapNotNull { it.kind as? NodeKind.LocalCompat }
        val base = compatNodes.firstOrNull()
            ?: NodeKind.LocalCompat(
                telegramCfProxyEnabled = consents.allowExternalCfProxyRelay,
            )
        val messengers = compatNodes.firstOrNull { it.telegramWsBridge } ?: base
        return base.copy(
            telegramWsBridge = base.telegramWsBridge || messengers.telegramWsBridge,
            telegramDcIps = messengers.telegramDcIps + base.telegramDcIps,
            telegramWsRelayUrl = base.telegramWsRelayUrl ?: messengers.telegramWsRelayUrl,
            telegramCfProxyEnabled = (base.telegramCfProxyEnabled || messengers.telegramCfProxyEnabled) &&
                consents.allowExternalCfProxyRelay,
            telegramCfProxyWs80 = base.telegramCfProxyWs80 && messengers.telegramCfProxyWs80,
            telegramCfProxyDomains = (messengers.telegramCfProxyDomains + base.telegramCfProxyDomains).distinct(),
        )
    }

    fun buildDiagnosticsRequest(
        profile: ProfileConfig,
        consents: PrivacyConsentState,
        compat: NodeKind.LocalCompat,
        mode: AvailabilityDiagMode,
        cachedHint: TcpDesyncMode? = null,
        penalizedStrategies: Map<String, List<String>> = emptyMap(),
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
        )
    }

    fun shouldRefreshCachedStrategy(learned: LearnedNetworkStrategy, nowMs: Long): Boolean {
        if (learned.updatedAtMs <= 0L) return true
        return (nowMs - learned.updatedAtMs) >= CACHE_FRESH_TTL_MS
    }

    /**
     * Automatic retries happen ONLY when the whole network appears offline; permanent carrier IP
     * blocks already exhausted Wave 1 + Wave 2 and surface cleanly as PARTIAL without infinite looping.
     */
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
    ): AutoTuneSnapshot {
        val baseBadges = if (current.services.isEmpty()) {
            CORE_CATEGORIES.map { (cat, label) ->
                AutoTuneServiceBadge(
                    category = cat,
                    label = label,
                    status = "probing",
                    isProbing = true,
                )
            }
        } else {
            current.services
        }

        val targetCat = ev.category?.trim()?.lowercase()
        val updatedBadges = baseBadges.map { badge ->
            if (targetCat == null && ev.stage == "done") {
                if (badge.isProbing || badge.status == "probing") {
                    badge.copy(isProbing = false, status = "blocked")
                } else {
                    badge.copy(isProbing = false)
                }
            } else if (targetCat == null && ev.stage == "cancelled") {
                if (badge.isProbing || badge.status == "probing") {
                    badge.copy(isProbing = false, status = "cancelled")
                } else {
                    badge
                }
            } else if (targetCat == badge.category) {
                val isTgWsTarget = isTelegramWsProgressEvent(ev)
                val hasConcreteBypass = !isTgWsTarget &&
                    badge.strategy != null &&
                    badge.strategy != "direct" &&
                    badge.strategy != "ws_direct" &&
                    !badge.status.contains("block") &&
                    !badge.status.startsWith("dpi_") &&
                    badge.status != "dns_block" &&
                    badge.status != "mitm" &&
                    badge.status != "offline"
                val alreadyBlocked = badge.status.contains("block") ||
                    badge.status.startsWith("dpi_") ||
                    badge.status == "dns_block" ||
                    badge.status == "mitm" ||
                    badge.status == "offline"
                val parsedRootCause = parseRootCause(ev.rootCause)
                when (ev.status) {
                    "ok_direct" -> {
                        val isTgWs = isTgWsTarget
                        if (targetCat != "telegram" && (alreadyBlocked || hasConcreteBypass)) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = if (isTgWs) "ws" else "ok",
                                strategy = if (isTgWs) "ws_direct" else "direct",
                                rttMs = ev.rttMs ?: badge.rttMs,
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = BlockRootCause.NONE,
                            )
                        }
                    }
                    "ok_desync", "ok_with_desync" -> {
                        val strat = ev.strategy ?: "bypass"
                        if (targetCat != "telegram" && alreadyBlocked) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = strat,
                                strategy = strat,
                                rttMs = ev.rttMs ?: badge.rttMs,
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = parsedRootCause,
                            )
                        }
                    }
                    "ok_via_smart_dns" -> {
                        badge.copy(
                            status = "smart_dns",
                            strategy = ev.strategy ?: "smart_dns",
                            rttMs = ev.rttMs ?: badge.rttMs,
                            isProbing = false,
                            detail = ev.detail ?: badge.detail,
                            profileId = ev.profileId ?: badge.profileId,
                            rootCause = parsedRootCause,
                        )
                    }
                    "ok_via_proxy" -> {
                        badge.copy(
                            status = "proxy",
                            strategy = ev.strategy ?: "user_proxy",
                            rttMs = ev.rttMs ?: badge.rttMs,
                            isProbing = false,
                            detail = ev.detail ?: badge.detail,
                            profileId = ev.profileId ?: badge.profileId,
                            rootCause = parsedRootCause,
                        )
                    }
                    "ok_via_relay" -> {
                        badge.copy(
                            status = "wss_relay",
                            strategy = ev.strategy ?: "wss_relay",
                            rttMs = ev.rttMs ?: badge.rttMs,
                            isProbing = false,
                            detail = ev.detail ?: badge.detail,
                            profileId = ev.profileId ?: badge.profileId,
                            rootCause = parsedRootCause,
                        )
                    }
                    "probing" -> {
                        val hasSettledPassing = badge.status == "ok" || badge.status == "ws" ||
                            badge.status == "proxy" || badge.status == "wss_relay" ||
                            (badge.strategy != null && badge.status == badge.strategy)
                        if (hasSettledPassing || alreadyBlocked) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = "probing",
                                isProbing = true,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                            )
                        }
                    }
                    "service_unavailable" -> {
                        val hasSettledPassing = badge.status == "ok" || badge.status == "ws" ||
                            badge.status == "proxy" || badge.status == "wss_relay" ||
                            (badge.strategy != null && badge.status == badge.strategy)
                        if (hasSettledPassing || alreadyBlocked) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = "outage",
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = BlockRootCause.SERVICE_OUTAGE,
                            )
                        }
                    }
                    "blocked" -> {
                        val keepPassing = if (targetCat == "telegram") {
                            badge.status == "ok" ||
                                badge.status == "ws" ||
                                badge.status == "proxy" ||
                                badge.status == "wss_relay" ||
                                (badge.strategy != null && badge.status == badge.strategy)
                        } else {
                            hasConcreteBypass ||
                                badge.status == "proxy" ||
                                badge.status == "wss_relay"
                        }
                        if (keepPassing) {
                            badge
                        } else if (parsedRootCause == BlockRootCause.SERVICE_OUTAGE) {
                            badge.copy(
                                status = "outage",
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = BlockRootCause.SERVICE_OUTAGE,
                            )
                        } else {
                            badge.copy(
                                status = when (parsedRootCause) {
                                    BlockRootCause.SERVICE_GEO_BLOCKED -> "geo_block"
                                    BlockRootCause.SERVICE_WAF_CHALLENGE -> "waf_block"
                                    BlockRootCause.BOTH_PATH_AND_SERVICE -> "both_block"
                                    else -> "blocked"
                                },
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = parsedRootCause,
                            )
                        }
                    }
                    else -> badge
                }
            } else {
                badge
            }
        }

        return current.copy(
            phase = if (ev.stage == "cancelled") AutoTunePhase.IDLE else current.phase,
            services = updatedBadges,
            progressPct = ev.progressPct.coerceIn(0, 100),
            currentStage = ev.stage.ifBlank { current.currentStage },
            probingElapsedMs = ev.elapsedMs.coerceAtLeast(current.probingElapsedMs),
        )
    }

    private fun isTelegramTransportTarget(target: ServiceTargetReportDto): Boolean =
        isTelegramWsReportTarget(target) ||
            target.host == "149.154.167.50" ||
            target.id.contains("dc", ignoreCase = true) ||
            target.id.contains("mtproto", ignoreCase = true)

    private fun isCriticalServiceTarget(target: ServiceTargetReportDto): Boolean =
        target.host.equals("youtubei.googleapis.com", ignoreCase = true) ||
            target.id.contains("app_api", ignoreCase = true) ||
            target.host.equals("mmg.whatsapp.net", ignoreCase = true) ||
            target.host.equals("www.whatsapp.com", ignoreCase = true) ||
            target.id.contains("media", ignoreCase = true) ||
            (target.profileId != null && target.host.equals("gateway.discord.gg", ignoreCase = true))

    private fun isBypassStatus(status: ServiceCheckStatus): Boolean = status == ServiceCheckStatus.OK_WITH_DESYNC ||
        status == ServiceCheckStatus.OK_VIA_PROXY ||
        status == ServiceCheckStatus.OK_VIA_RELAY ||
        status == ServiceCheckStatus.OK_VIA_SMART_DNS

    private fun isGroupBlocked(
        category: String,
        targets: List<ServiceTargetReportDto>,
    ): Boolean {
        if (targets.isEmpty()) return false
        if (category == "telegram") {
            val transportTargets = targets.filter { isTelegramTransportTarget(it) }
            if (transportTargets.isNotEmpty()) {
                return transportTargets.all { isBlockedStatus(it.status) }
            }
            return targets.all { isBlockedStatus(it.status) }
        }
        if (targets.all { isBlockedStatus(it.status) }) return true
        if (targets.any { isCriticalServiceTarget(it) && isBlockedStatus(it.status) }) return true
        val hasAnyBlocked = targets.any { isBlockedStatus(it.status) }
        val hasAnyBypass = targets.any { isBypassStatus(it.status) }
        return hasAnyBlocked && !hasAnyBypass
    }

    /**
     * Counts blocked service groups (`youtube`, `telegram`, or active domain rule IDs),
     * ensuring broken non-Telegram critical API endpoints (e.g., `youtubei.googleapis.com`) and
     * direct-only partial failures always trigger recovery instead of false green state.
     */
    fun effectiveBlockedCount(report: AvailabilityDiagReportDto): Int {
        val grouped = report.targets
            .filter { it.category != "reference" }
            .groupBy { it.serviceId ?: it.category }
        if (grouped.isNotEmpty() && report.targets.any { it.profileId != null }) {
            return grouped.entries.count { (cat, targets) -> isGroupBlocked(cat, targets) }
        }
        var blockedCategories = 0
        for ((cat, _) in CORE_CATEGORIES) {
            val catTargets = report.targets.filter { it.category == cat }
            if (isGroupBlocked(cat, catTargets)) {
                blockedCategories += 1
            }
        }
        return blockedCategories
    }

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
            .filter { (cat, st) -> (st == "ok" || st == "ws") && cat !in nextCats }
            .keys
        // On partial success or when some categories work Direct while only others needed desync,
        // keep global fallback in AUTO so Direct-capable apps (e.g., YouTube on Wi-Fi) are not forced
        // into another service's OOB/TTL strategy while locking proven winners in sniStrategyMap.
        val nextGlobal = when {
            effBlocked > 0 -> TcpDesyncMode.AUTO
            directOnlyCategories.isNotEmpty() && nextCats.size < directOnlyCategories.size -> TcpDesyncMode.AUTO
            else -> summary.recommendedDesyncMode ?: TcpDesyncMode.AUTO
        }
        val nextMss = requiredTcpMssForMode(nextGlobal)
            ?: nextCats.values.firstNotNullOfOrNull(::requiredTcpMssForMode)
        val discoveredTgIps = summary.recommendedTelegramDcIps

        val nextNodes = profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = dedicatedCategoryForNode(node.id)
            val keepNodeAutoForDirect = nodeCat != null && nodeCat in directOnlyCategories
            node.copy(
                kind = compat.copy(
                    desyncMode = if (keepNodeAutoForDirect) TcpDesyncMode.AUTO else nextGlobal,
                    sniStrategyMap = nextCats.ifEmpty { compat.sniStrategyMap },
                    tcpMss = if (keepNodeAutoForDirect) null else nextMss,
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
            tcpMss = nextMss,
            telegramDcIps = discoveredTgIps,
            updatedAtMs = nowMs,
            elapsedMs = report.elapsedMs,
            directOkCount = summary.directOkCount,
            bypassOkCount = summary.bypassOkCount,
            blockedCount = effBlocked,
            serviceStatuses = statuses,
            resolvedServiceStrategies = summary.resolvedServiceStrategies,
            workingSmartDns = summary.workingSmartDns,
        )
        return nextNodes to learned
    }

    fun buildServiceBadges(
        report: AvailabilityDiagReportDto?,
        learned: LearnedNetworkStrategy?,
        profile: ProfileConfig,
        isProbing: Boolean = false,
    ): List<AutoTuneServiceBadge> {
        val primaryCompat = profile.nodes
            .sortedBy { it.priority }
            .firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }

        val activeDomainServices = DomainProfileDefaults.enforceExternalNodeGate(profile).domainProfiles
            .filter { it.enabled }
            .flatMap { dp ->
                dp.rules.filter { it.enabled }.map { rule -> dp to rule }
            }
            .distinctBy { (_, rule) -> rule.id }

        if (activeDomainServices.isNotEmpty()) {
            return activeDomainServices.map { (dp, rule) ->
                val matchingTargets = report?.targets?.filter {
                    (it.profileId == dp.id && it.serviceId == rule.id) ||
                        it.serviceId == rule.id ||
                        it.category == rule.id
                }.orEmpty()
                val best = pickBestTargetForCategory(rule.id, matchingTargets)
                if (best != null) {
                    AutoTuneServiceBadge(
                        category = rule.id,
                        label = rule.label,
                        status = statusTokenForTarget(best),
                        strategy = best.bestDesync ?: best.winningMethod?.name?.lowercase(),
                        rttMs = best.tlsRttMs ?: best.tcpRttMs,
                        isProbing = false,
                        detail = best.detail,
                        gatewayIp = best.resolvedIp,
                        profileId = dp.id,
                        rootCause = best.rootCause,
                    )
                } else if (isProbing) {
                    AutoTuneServiceBadge(
                        category = rule.id,
                        label = rule.label,
                        status = "probing",
                        isProbing = true,
                        profileId = dp.id,
                    )
                } else {
                    val learnedBinding = learned?.resolvedServiceStrategies?.get("${dp.id}:${rule.id}")
                        ?: rule.resolvedBinding
                    val cachedStatus = learned?.serviceStatuses?.get(rule.id)
                    val statusToken = when {
                        cachedStatus != null && cachedStatus != "smart_dns" -> cachedStatus
                        learnedBinding != null -> when (learnedBinding.method) {
                            DomainStrategyMethod.DIRECT -> "ok"
                            DomainStrategyMethod.DPI_DESYNC,
                            DomainStrategyMethod.SMART_DNS_WITH_DESYNC,
                            -> learnedBinding.desyncMode?.name?.lowercase() ?: "bypass"
                            DomainStrategyMethod.SMART_DNS -> "auto"
                            DomainStrategyMethod.USER_PROXY -> "proxy"
                            DomainStrategyMethod.WSS_RELAY -> "wss_relay"
                            DomainStrategyMethod.TELEGRAM_WS -> "ws"
                        }
                        rule.action is DomainRouteAction.Block -> "blocked"
                        rule.action is DomainRouteAction.Direct -> "ok"
                        rule.action is DomainRouteAction.SmartDns ->
                            rule.action.desyncMode?.name?.lowercase() ?: "auto"
                        rule.action is DomainRouteAction.Node -> "proxy"
                        rule.action is DomainRouteAction.DpiDesync ->
                            rule.action.mode.name.lowercase()
                        else -> {
                            val catMode = primaryCompat?.sniStrategyMap?.get(rule.id)
                                ?: learned?.categoryModes?.get(rule.id)
                                ?: primaryCompat?.desyncMode
                                ?: TcpDesyncMode.AUTO
                            if (rule.id == "telegram" && rule.telegramWsBridge && catMode == TcpDesyncMode.AUTO) {
                                "ws+auto"
                            } else {
                                catMode.name.lowercase()
                            }
                        }
                    }
                    AutoTuneServiceBadge(
                        category = rule.id,
                        label = rule.label,
                        status = statusToken,
                        strategy = learnedBinding?.desyncMode?.name?.lowercase()
                            ?: learned?.categoryModes?.get(rule.id)?.name?.lowercase(),
                        rttMs = learnedBinding?.rttMs,
                        isProbing = false,
                        detail = learnedBinding?.detail,
                        gatewayIp = if (rule.id == "telegram") learned?.telegramDcIps?.get(2) else null,
                        profileId = dp.id,
                        rootCause = learnedBinding?.rootCause ?: BlockRootCause.NONE,
                    )
                }
            }
        }

        return CORE_CATEGORIES.map { (cat, label) ->
            val fromReport = report?.targets
                ?.filter { it.category == cat }
                ?.let { pickBestTargetForCategory(cat, it) }

            if (fromReport != null) {
                AutoTuneServiceBadge(
                    category = cat,
                    label = label,
                    status = statusTokenForTarget(fromReport),
                    strategy = fromReport.bestDesync,
                    rttMs = fromReport.tlsRttMs ?: fromReport.tcpRttMs,
                    isProbing = false,
                    detail = fromReport.detail,
                    gatewayIp = fromReport.resolvedIp,
                    profileId = fromReport.profileId,
                    rootCause = fromReport.rootCause,
                )
            } else if (isProbing) {
                AutoTuneServiceBadge(
                    category = cat,
                    label = label,
                    status = "probing",
                    isProbing = true,
                )
            } else {
                val cachedStatus = learned?.serviceStatuses?.get(cat)
                val configuredCatMode = primaryCompat?.sniStrategyMap?.get(cat)
                    ?: learned?.categoryModes?.get(cat)
                val fallbackMode = (configuredCatMode ?: primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO)
                    .name.lowercase()
                val tgWsActive = cat == "telegram" &&
                    profile.nodes.any { it.enabled && (it.kind as? NodeKind.LocalCompat)?.telegramWsBridge == true }
                val statusToken = cachedStatus ?: if (tgWsActive && fallbackMode == "auto") "ws+auto" else fallbackMode
                AutoTuneServiceBadge(
                    category = cat,
                    label = label,
                    status = statusToken,
                    strategy = configuredCatMode?.name?.lowercase(),
                    rttMs = null,
                    isProbing = false,
                    gatewayIp = if (cat == "telegram") learned?.telegramDcIps?.get(2) else null,
                )
            }
        }
    }

    private fun isTelegramWsProgressEvent(ev: DiagProgressEventDto): Boolean =
        ev.targetId?.startsWith("telegram_ws") == true ||
            ev.targetLabel?.contains("kws", ignoreCase = true) == true ||
            ev.targetLabel?.contains("ws", ignoreCase = true) == true ||
            ev.detail?.contains("WS 101", ignoreCase = true) == true

    private fun isTelegramWsReportTarget(target: ServiceTargetReportDto): Boolean =
        target.id.startsWith("telegram_ws") ||
            target.id.contains("_ws", ignoreCase = true) ||
            (target.host.startsWith("kws", ignoreCase = true) &&
                target.host.contains("web.telegram.org", ignoreCase = true)) ||
            target.detail?.contains("WS 101", ignoreCase = true) == true

    private fun statusTokenForTarget(target: ServiceTargetReportDto): String = when (target.status) {
        ServiceCheckStatus.OK_DIRECT -> if (isTelegramWsReportTarget(target)) "ws" else "ok"
        ServiceCheckStatus.OK_WITH_DESYNC -> target.bestDesync ?: "bypass"
        ServiceCheckStatus.OK_VIA_SMART_DNS -> "smart_dns"
        ServiceCheckStatus.OK_VIA_PROXY -> "proxy"
        ServiceCheckStatus.OK_VIA_RELAY -> "wss_relay"
        ServiceCheckStatus.DPI_TLS_BLOCK -> "dpi_tls"
        ServiceCheckStatus.DPI_THROTTLE_16K -> "dpi_16k"
        ServiceCheckStatus.IP_TCP_BLOCKED -> "ip_block"
        ServiceCheckStatus.DNS_BLOCKED -> "dns_block"
        ServiceCheckStatus.CERT_MITM -> "mitm"
        ServiceCheckStatus.GEO_BLOCKED -> "geo_block"
        ServiceCheckStatus.WAF_BLOCKED -> "waf_block"
        ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED -> "both_block"
        ServiceCheckStatus.SERVICE_UNAVAILABLE -> "outage"
        ServiceCheckStatus.NETWORK_OFFLINE -> "offline"
    }

    private fun parseRootCause(raw: String?): BlockRootCause {
        val norm = raw?.trim()?.lowercase() ?: return BlockRootCause.NONE
        return when (norm) {
            "dns_poisoned" -> BlockRootCause.DNS_POISONED
            "path_dpi_tls" -> BlockRootCause.PATH_DPI_TLS
            "path_dpi_16k_throttle", "path_dpi16k_throttle" -> BlockRootCause.PATH_DPI_16K_THROTTLE
            "path_ip_blocked" -> BlockRootCause.PATH_IP_BLOCKED
            "path_cert_mitm" -> BlockRootCause.PATH_CERT_MITM
            "service_geo_blocked" -> BlockRootCause.SERVICE_GEO_BLOCKED
            "service_waf_challenge" -> BlockRootCause.SERVICE_WAF_CHALLENGE
            "both_path_and_service" -> BlockRootCause.BOTH_PATH_AND_SERVICE
            "service_outage" -> BlockRootCause.SERVICE_OUTAGE
            "network_offline" -> BlockRootCause.NETWORK_OFFLINE
            else -> BlockRootCause.NONE
        }
    }

    private fun summarizeCategoryStatuses(report: AvailabilityDiagReportDto): Map<String, String> {
        val out = linkedMapOf<String, String>()
        val grouped = report.targets
            .filter { it.category != "reference" }
            .groupBy { it.serviceId ?: it.category }
        if (grouped.isNotEmpty()) {
            for ((cat, targets) in grouped) {
                val best = pickBestTargetForCategory(cat, targets) ?: continue
                out[cat] = statusTokenForTarget(best)
            }
            return out
        }
        for ((cat, _) in CORE_CATEGORIES) {
            val targets = report.targets.filter { it.category == cat }
            val best = pickBestTargetForCategory(cat, targets) ?: continue
            out[cat] = statusTokenForTarget(best)
        }
        return out
    }

    private fun pickBestTargetForCategory(
        category: String,
        targets: List<ServiceTargetReportDto>,
    ): ServiceTargetReportDto? {
        if (targets.isEmpty()) return null
        if (category == "telegram") {
            val wsTargets = targets.filter { isTelegramWsReportTarget(it) }
            val wsPassing = wsTargets.firstOrNull { !isBlockedStatus(it.status) }
            if (wsPassing != null) return wsPassing
            val transportTargets = targets.filter { isTelegramTransportTarget(it) }
            val transportPassing = transportTargets.firstOrNull { !isBlockedStatus(it.status) }
            if (transportPassing != null) return transportPassing
            if (transportTargets.isNotEmpty() && transportTargets.all { isBlockedStatus(it.status) }) {
                return wsTargets.firstOrNull() ?: transportTargets.first()
            }
            return targets.minByOrNull { targetPriority(it.status) }
        }
        val criticalBlocked = targets.filter { isCriticalServiceTarget(it) && isBlockedStatus(it.status) }
        if (criticalBlocked.isNotEmpty()) {
            return criticalBlocked.minByOrNull { targetPriority(it.status) }
        }
        val bypassTargets = targets.filter { isBypassStatus(it.status) }
        val blockedTargets = targets.filter { isBlockedStatus(it.status) }
        if (blockedTargets.isNotEmpty() && bypassTargets.isEmpty()) {
            return blockedTargets.minByOrNull { targetPriority(it.status) }
        }
        if (bypassTargets.isNotEmpty()) {
            return bypassTargets.minByOrNull { targetPriority(it.status) }
        }
        return targets.minByOrNull { targetPriority(it.status) }
    }

    private fun targetPriority(status: ServiceCheckStatus): Int = when (status) {
        ServiceCheckStatus.OK_DIRECT -> 0
        ServiceCheckStatus.OK_WITH_DESYNC -> 1
        ServiceCheckStatus.OK_VIA_SMART_DNS -> 2
        ServiceCheckStatus.OK_VIA_PROXY -> 3
        ServiceCheckStatus.OK_VIA_RELAY -> 4
        ServiceCheckStatus.SERVICE_UNAVAILABLE -> 5
        ServiceCheckStatus.DPI_THROTTLE_16K -> 6
        ServiceCheckStatus.DPI_TLS_BLOCK -> 7
        ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED -> 8
        ServiceCheckStatus.GEO_BLOCKED -> 9
        ServiceCheckStatus.WAF_BLOCKED -> 10
        ServiceCheckStatus.IP_TCP_BLOCKED -> 11
        ServiceCheckStatus.DNS_BLOCKED -> 12
        ServiceCheckStatus.CERT_MITM -> 13
        ServiceCheckStatus.NETWORK_OFFLINE -> 14
    }

    private fun isBlockedStatus(status: ServiceCheckStatus): Boolean = when (status) {
        ServiceCheckStatus.OK_DIRECT,
        ServiceCheckStatus.OK_WITH_DESYNC,
        ServiceCheckStatus.OK_VIA_SMART_DNS,
        ServiceCheckStatus.OK_VIA_PROXY,
        ServiceCheckStatus.OK_VIA_RELAY,
        ServiceCheckStatus.SERVICE_UNAVAILABLE,
        -> false
        else -> true
    }
}
