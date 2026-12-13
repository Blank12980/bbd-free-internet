package org.bootfi.android.service

import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ServiceCheckStatus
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

    fun hasManagedLocalCompat(profile: ProfileConfig): Boolean {
        val hasLocalCompat = profile.nodes.any { it.enabled && it.kind is NodeKind.LocalCompat }
        val hasExternal = profile.nodes.any {
            it.enabled && it.kind !is NodeKind.Direct && it.kind !is NodeKind.LocalCompat
        }
        return hasLocalCompat && !hasExternal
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
                badge.copy(isProbing = false)
            } else if (targetCat == null && ev.stage == "cancelled") {
                if (badge.isProbing) badge.copy(isProbing = false, status = "cancelled") else badge
            } else if (targetCat == badge.category) {
                val alreadyPassing = badge.status == "ok" || badge.status == "ws" ||
                    (badge.strategy != null && badge.status == badge.strategy)
                when (ev.status) {
                    "ok_direct" -> {
                        val isTgWs = ev.targetId?.startsWith("telegram_ws") == true
                        badge.copy(
                            status = if (isTgWs) "ws" else "ok",
                            strategy = if (isTgWs) "ws_direct" else "direct",
                            rttMs = ev.rttMs ?: badge.rttMs,
                            isProbing = false,
                            detail = ev.detail ?: badge.detail,
                        )
                    }
                    "ok_desync" -> {
                        val strat = ev.strategy ?: "bypass"
                        badge.copy(
                            status = strat,
                            strategy = strat,
                            rttMs = ev.rttMs ?: badge.rttMs,
                            isProbing = false,
                            detail = ev.detail ?: badge.detail,
                        )
                    }
                    "probing" -> {
                        if (alreadyPassing) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = "probing",
                                isProbing = true,
                                detail = ev.detail ?: badge.detail,
                            )
                        }
                    }
                    "blocked" -> {
                        // Do not overwrite an already passing target (e.g., WS passed when raw DC IP blocked).
                        if (alreadyPassing) {
                            badge
                        } else {
                            badge.copy(
                                status = "blocked",
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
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

    /**
     * Counts blocked core service categories (`youtube`, `telegram`, `discord`, `whatsapp`),
     * so skipped secondary targets or reference domains never trigger false `PARTIAL` status.
     */
    fun effectiveBlockedCount(report: AvailabilityDiagReportDto): Int {
        var blockedCategories = 0
        for ((cat, _) in CORE_CATEGORIES) {
            val catTargets = report.targets.filter { it.category == cat }
            if (catTargets.isEmpty()) continue
            val hasPassingTarget = catTargets.any {
                it.status == ServiceCheckStatus.OK_DIRECT || it.status == ServiceCheckStatus.OK_WITH_DESYNC
            }
            if (!hasPassingTarget) {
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
        // On partial success (some services still blocked), keep AUTO failover for unsolved hosts
        // while locking proven per-category winners into sniStrategyMap.
        val nextGlobal = if (effBlocked > 0) {
            TcpDesyncMode.AUTO
        } else {
            summary.recommendedDesyncMode ?: TcpDesyncMode.AUTO
        }
        val nextCats = summary.recommendedCategoryModes
        val nextMss = requiredTcpMssForMode(nextGlobal)
            ?: nextCats.values.firstNotNullOfOrNull(::requiredTcpMssForMode)
        val discoveredTgIps = summary.recommendedTelegramDcIps
        val statuses = summarizeCategoryStatuses(report)

        val nextNodes = profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val isMessengerOrGlobal = node.id.contains("messengers") || node.id.contains("global")
            node.copy(
                kind = compat.copy(
                    desyncMode = nextGlobal,
                    sniStrategyMap = nextCats,
                    tcpMss = nextMss,
                    telegramWsBridge = if (isMessengerOrGlobal) {
                        true
                    } else {
                        compat.telegramWsBridge
                    },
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

        return CORE_CATEGORIES.map { (cat, label) ->
            val fromReport = report?.targets
                ?.filter { it.category == cat }
                ?.let { pickBestTargetForCategory(cat, it) }

            if (fromReport != null) {
                val statusToken = when (fromReport.status) {
                    ServiceCheckStatus.OK_DIRECT -> if (fromReport.id.startsWith("telegram_ws")) "ws" else "ok"
                    ServiceCheckStatus.OK_WITH_DESYNC -> fromReport.bestDesync ?: "bypass"
                    ServiceCheckStatus.DPI_TLS_BLOCK -> "dpi_tls"
                    ServiceCheckStatus.DPI_THROTTLE_16K -> "dpi_16k"
                    ServiceCheckStatus.IP_TCP_BLOCKED -> "ip_block"
                    ServiceCheckStatus.DNS_BLOCKED -> "dns_block"
                    ServiceCheckStatus.CERT_MITM -> "mitm"
                    ServiceCheckStatus.NETWORK_OFFLINE -> "offline"
                }
                AutoTuneServiceBadge(
                    category = cat,
                    label = label,
                    status = statusToken,
                    strategy = fromReport.bestDesync,
                    rttMs = fromReport.tlsRttMs ?: fromReport.tcpRttMs,
                    isProbing = false,
                    detail = fromReport.detail,
                    gatewayIp = fromReport.resolvedIp,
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

    private fun summarizeCategoryStatuses(report: AvailabilityDiagReportDto): Map<String, String> {
        val out = linkedMapOf<String, String>()
        for ((cat, _) in CORE_CATEGORIES) {
            val targets = report.targets.filter { it.category == cat }
            val best = pickBestTargetForCategory(cat, targets) ?: continue
            out[cat] = when (best.status) {
                ServiceCheckStatus.OK_DIRECT -> if (best.id.startsWith("telegram_ws")) "ws" else "ok"
                ServiceCheckStatus.OK_WITH_DESYNC -> best.bestDesync ?: "bypass"
                ServiceCheckStatus.DPI_TLS_BLOCK -> "dpi_tls"
                ServiceCheckStatus.DPI_THROTTLE_16K -> "dpi_16k"
                ServiceCheckStatus.IP_TCP_BLOCKED -> "ip_block"
                ServiceCheckStatus.DNS_BLOCKED -> "dns_block"
                ServiceCheckStatus.CERT_MITM -> "mitm"
                ServiceCheckStatus.NETWORK_OFFLINE -> "offline"
            }
        }
        return out
    }

    private fun pickBestTargetForCategory(
        category: String,
        targets: List<ServiceTargetReportDto>,
    ): ServiceTargetReportDto? {
        if (targets.isEmpty()) return null
        if (category == "telegram") {
            val wsTargets = targets.filter { it.id.startsWith("telegram_ws") }
            val wsPassing = wsTargets.firstOrNull {
                it.status == ServiceCheckStatus.OK_DIRECT || it.status == ServiceCheckStatus.OK_WITH_DESYNC
            }
            if (wsPassing != null) return wsPassing
            if (wsTargets.isNotEmpty() && targets.all { isBlockedStatus(it.status) }) {
                return wsTargets.first()
            }
        }
        return targets.minByOrNull { targetPriority(it.status) }
    }

    private fun targetPriority(status: ServiceCheckStatus): Int = when (status) {
        ServiceCheckStatus.OK_DIRECT -> 0
        ServiceCheckStatus.OK_WITH_DESYNC -> 1
        ServiceCheckStatus.DPI_THROTTLE_16K -> 2
        ServiceCheckStatus.DPI_TLS_BLOCK -> 3
        ServiceCheckStatus.IP_TCP_BLOCKED -> 4
        ServiceCheckStatus.DNS_BLOCKED -> 5
        ServiceCheckStatus.CERT_MITM -> 6
        ServiceCheckStatus.NETWORK_OFFLINE -> 7
    }

    private fun isBlockedStatus(status: ServiceCheckStatus): Boolean = when (status) {
        ServiceCheckStatus.OK_DIRECT, ServiceCheckStatus.OK_WITH_DESYNC -> false
        else -> true
    }
}
