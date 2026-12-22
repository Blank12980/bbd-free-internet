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

    private val CORE_CATEGORIES = listOf(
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
        val cleanSuccessCounts = linkedMapOf<String, Int>()
        val reserveRoles = linkedSetOf<String>()
        var totalCleanSuccess = 0L

        for ((cat, cur) in curHealth) {
            // Rust clears the whole service record on a policy change. A stall
            // increments failure_count too, and the same flow can use a fallback.
            val prev = prevHealth[cat]?.takeIf {
                cur.failureCount >= it.failureCount && cur.stallCount >= it.stallCount &&
                    cur.fallbackCount >= it.fallbackCount &&
                    cur.fallbackSuccessCount >= it.fallbackSuccessCount &&
                    cur.successCount >= it.successCount
            } ?: ServiceRuntimeHealthDto()
            val reserves = (cur.fallbackSuccessCount - prev.fallbackSuccessCount).coerceAtLeast(0L)
            if (reserves > 0L) reserveRoles.add(cat)
            val dStall = (cur.stallCount - prev.stallCount).coerceAtLeast(0L)
            val dBad = maxOf(
                cur.failureCount - prev.failureCount,
                dStall,
            )
            val dCleanSucc = (cur.successCount - prev.successCount).coerceAtLeast(0L)
            val dSucc = dCleanSucc + reserves
            val isDegraded = dBad > 0L && (
                dStall > 0L ||
                    dBad / 2 >= dSucc ||
                    cur.consecutiveFailures >= AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD
                )
            if (isDegraded) {
                degraded.add(cat)
                val badTok = cur.lastFailedStrategy?.takeIf { it.isNotBlank() }
                    ?: cur.activeStrategy?.takeIf { it.isNotBlank() }
                if (badTok != null) {
                    penalized.getOrPut(cat) { mutableListOf() }.add(badTok)
                }
                failures[cat] = dBad.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            } else {
                if (reserves > 0L) {
                    cur.lastFailedStrategy?.takeIf { it.isNotBlank() }?.let { badTok ->
                        penalized.getOrPut(cat) { mutableListOf() }.add(badTok)
                    }
                }
                if (dCleanSucc > 0L && cur.consecutiveFailures == 0) {
                    recovered.add(cat)
                    val cleanInc = dCleanSucc.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    cleanSuccessCounts[cat] = cleanInc
                    successCounts[cat] = cleanInc
                    totalCleanSuccess = (totalCleanSuccess + cleanInc.toLong())
                        .coerceAtMost(Int.MAX_VALUE.toLong())
                } else if (dSucc > 0L && cur.consecutiveFailures == 0) {
                    val inc = dSucc.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    successCounts[cat] = inc
                    totalCleanSuccess = (totalCleanSuccess + inc.toLong())
                        .coerceAtMost(Int.MAX_VALUE.toLong())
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

        val nextPass = current.currentStage == "done" && ev.stage != "done" && ev.stage != "cancelled"
        val pass = if (nextPass) current.progressPass + 1 else current.progressPass
        val raw = ev.progressPct.coerceIn(0, 100)
        val percent = when {
            mode == AvailabilityDiagMode.VERIFY_ONLY -> raw * 35 / 100
            mode == AvailabilityDiagMode.FULL && pass > 0 -> 35 + raw * 60 / 100
            mode == AvailabilityDiagMode.FULL -> raw * 95 / 100
            else -> raw.coerceAtMost(99)
        }
        val offset = if (nextPass) current.probingElapsedMs else current.lastPassElapsedMs
        val targetCat = ev.category?.trim()?.lowercase()
        val updatedBadges = baseBadges.map { saved ->
            val badge = if (nextPass && !saved.confirmed) saved.copy(
                status = "probing", isProbing = true, strategy = null, rootCause = BlockRootCause.NONE,
            ) else saved
            if (targetCat == null && ev.stage == "done") {
                if (badge.isProbing || badge.status == "probing") {
                    badge.copy(isProbing = false, status = "unchecked", confirmed = false)
                } else {
                    badge.copy(isProbing = false)
                }
            } else if (targetCat == null && ev.stage == "cancelled") {
                if (badge.isProbing || badge.status == "probing") {
                    badge.copy(isProbing = false, status = "cancelled", confirmed = false)
                } else {
                    badge
                }
            } else if (targetCat == badge.category && (ev.profileId == null || badge.profileId == null || ev.profileId == badge.profileId)) {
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
                                confirmed = true,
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
                        val isRecoveryStage = ev.stage in setOf("alt_ip", "external_nodes", "wave1", "wave2", "cf_proxy")
                        if (targetCat != "telegram" && alreadyBlocked && !isRecoveryStage) {
                            badge.copy(isProbing = false)
                        } else {
                            badge.copy(
                                status = strat,
                                confirmed = true,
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
                            confirmed = true,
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
                            confirmed = true,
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
                            confirmed = true,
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
                                confirmed = false,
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
                            val token = when (parsedRootCause) {
                                BlockRootCause.SERVICE_RATE_LIMITED -> "rate_limit"
                                BlockRootCause.SERVICE_ACCESS_DENIED ->
                                    if (ev.detail?.contains("407") == true ||
                                        ev.detail?.contains("proxy", ignoreCase = true) == true
                                    ) "proxy_auth" else "denied"
                                else -> "outage"
                            }
                            badge.copy(
                                status = token,
                                confirmed = false,
                                isProbing = false,
                                detail = ev.detail ?: badge.detail,
                                profileId = ev.profileId ?: badge.profileId,
                                rootCause = parsedRootCause.takeIf { it != BlockRootCause.NONE }
                                    ?: BlockRootCause.SERVICE_OUTAGE,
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
                                confirmed = false,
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
                                confirmed = false,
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
            progressPass = pass,
            lastPassElapsedMs = offset,
            progressPct = maxOf(current.progressPct, percent),
            currentStage = ev.stage.ifBlank { current.currentStage },
            probingElapsedMs = (offset + ev.elapsedMs).coerceAtLeast(current.probingElapsedMs),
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
            target.host.equals("g.whatsapp.net", ignoreCase = true) ||
            target.host.equals("e1.whatsapp.net", ignoreCase = true) ||
            target.host.equals("chat.cdn.whatsapp.net", ignoreCase = true) ||
            target.host.equals("mmg.whatsapp.net", ignoreCase = true) ||
            target.host.equals("www.whatsapp.com", ignoreCase = true) ||
            target.id.contains("media", ignoreCase = true) ||
            (target.profileId != null && target.host.equals("gateway.discord.gg", ignoreCase = true))

    private fun isBypassStatus(status: ServiceCheckStatus): Boolean = status == ServiceCheckStatus.OK_WITH_DESYNC ||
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
        val nextMss = requiredTcpMssForMode(nextGlobal)
        val discoveredTgIps = summary.recommendedTelegramDcIps

        val nextNodes = profile.nodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            val nodeCat = dedicatedCategoryForNode(node.id)
            val isMessengersNode = node.id.contains("messengers", ignoreCase = true)
            val messengersNeedOverride = nextCats.containsKey("whatsapp") || nextCats.containsKey("telegram")
            val keepNodeAutoForDirect = (nodeCat != null && nodeCat in directOnlyCategories) ||
                (isMessengersNode && !messengersNeedOverride)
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
            whitelistActive = summary.whitelistActive,
            layeredUnlockCount = summary.layeredUnlockCount,
            preferredAddresses = verifiedAddresses(report),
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
            .distinctBy { (dp, rule) -> dp.id to rule.id }

        if (activeDomainServices.isNotEmpty()) {
            return activeDomainServices.map { (dp, rule) ->
                val matchingTargets = report?.targets?.filter {
                    (it.profileId == null || it.profileId == dp.id) && (it.serviceId ?: it.category) == rule.id
                }.orEmpty()
                val best = pickBestTargetForCategory(rule.id, matchingTargets)
                if (best != null) {
                    AutoTuneServiceBadge(
                        category = rule.id,
                        label = rule.label,
                        status = statusTokenForTarget(best),
                        confirmed = best.passed(),
                        httpCode = best.httpStatus,
                        role = ProbeScope.from(best)?.role,
                        strategy = best.bestDesync ?: best.winningMethod?.name?.lowercase(),
                        rttMs = best.tlsRttMs ?: best.tcpRttMs,
                        isProbing = false,
                        detail = best.detail,
                        gatewayIp = best.resolvedIp,
                        profileId = dp.id,
                        rootCause = best.rootCause,
                        lockDiagnosis = best.lockDiagnosis,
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
                    val cachedStatus = learned?.serviceStatuses?.get("${dp.id}:${rule.id}")
                        ?: learned?.serviceStatuses?.get(rule.id)
                    val cachedConfirmed = learned != null && learned.updatedAtMs > 0L &&
                        isPassingStatusToken(cachedStatus, learnedBinding)
                    val statusToken = when {
                        cachedStatus != null && cachedStatus != "smart_dns" -> cachedStatus
                        learnedBinding != null -> when (learnedBinding.method) {
                            DomainStrategyMethod.DIRECT -> if (learnedBinding.rootCause == BlockRootCause.NONE) {
                                "ok"
                            } else {
                                when (learnedBinding.rootCause) {
                                    BlockRootCause.PATH_DPI_TLS -> "dpi_tls"
                                    BlockRootCause.PATH_DPI_16K_THROTTLE -> "dpi_16k"
                                    BlockRootCause.PATH_IP_BLOCKED -> "ip_block"
                                    BlockRootCause.DNS_POISONED -> "dns_block"
                                    BlockRootCause.PATH_CERT_MITM -> "mitm"
                                    BlockRootCause.SERVICE_GEO_BLOCKED -> "geo_block"
                                    BlockRootCause.SERVICE_WAF_CHALLENGE -> "waf_block"
                                    BlockRootCause.BOTH_PATH_AND_SERVICE -> "both_block"
                                    BlockRootCause.NETWORK_OFFLINE -> "offline"
                                    else -> "blocked"
                                }
                            }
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
                        confirmed = cachedConfirmed,
                        checkedAtMs = learned?.updatedAtMs?.takeIf { it > 0L },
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
                    confirmed = fromReport.passed(),
                    httpCode = fromReport.httpStatus,
                    strategy = fromReport.bestDesync,
                    rttMs = fromReport.tlsRttMs ?: fromReport.tcpRttMs,
                    isProbing = false,
                    detail = fromReport.detail,
                    gatewayIp = fromReport.resolvedIp,
                    profileId = fromReport.profileId,
                    rootCause = fromReport.rootCause,
                    lockDiagnosis = fromReport.lockDiagnosis,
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
                val cachedConfirmed = learned != null && learned.updatedAtMs > 0L &&
                    isPassingStatusToken(cachedStatus, null)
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
                    confirmed = cachedConfirmed,
                    checkedAtMs = learned?.updatedAtMs?.takeIf { it > 0L },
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
        ServiceCheckStatus.SERVICE_UNAVAILABLE -> when (target.httpStatus) {
            429 -> "rate_limit"
            407 -> "proxy_auth"
            401 -> "auth"
            in 400..499 -> "denied"
            else -> "outage"
        }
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
            "service_access_denied" -> BlockRootCause.SERVICE_ACCESS_DENIED
            "service_rate_limited" -> BlockRootCause.SERVICE_RATE_LIMITED
            "inconclusive" -> BlockRootCause.INCONCLUSIVE
            "network_offline" -> BlockRootCause.NETWORK_OFFLINE
            else -> BlockRootCause.NONE
        }
    }

    private fun pickBestTargetForCategory(
        category: String,
        targets: List<ServiceTargetReportDto>,
    ): ServiceTargetReportDto? {
        if (targets.isEmpty()) return null
        if (category == "telegram") {
            val wsTargets = targets.filter { isTelegramWsReportTarget(it) }
            val wsPassing = wsTargets.firstOrNull { it.passed() }
            if (wsPassing != null) return wsPassing
            val transportTargets = targets.filter { isTelegramTransportTarget(it) }
            val transportPassing = transportTargets.firstOrNull { it.passed() }
            if (transportPassing != null) return transportPassing
            if (transportTargets.isNotEmpty()) {
                return wsTargets.firstOrNull() ?: transportTargets.first()
            }
            return targets.minByOrNull { targetPriority(it.status) }
        }
        val criticalBlocked = targets.filter { isCriticalServiceTarget(it) && !it.passed() }
        if (criticalBlocked.isNotEmpty()) {
            return criticalBlocked.minByOrNull { targetPriority(it.status) }
        }
        val bypassTargets = targets.filter { isBypassStatus(it.status) }
        val blockedTargets = targets.filter { isBlockedStatus(it.status) }
        val scopedBlocked = blockedTargets.filter { it.profileId != null }
        if (scopedBlocked.isNotEmpty()) {
            return scopedBlocked.minByOrNull { targetPriority(it.status) }
        }
        if (blockedTargets.isNotEmpty() && bypassTargets.isEmpty()) {
            return blockedTargets.minByOrNull { targetPriority(it.status) }
        }
        targets.firstOrNull { it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE }?.let { return it }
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

    internal fun isBlockedStatus(status: ServiceCheckStatus): Boolean = when (status) {
        ServiceCheckStatus.OK_DIRECT,
        ServiceCheckStatus.OK_WITH_DESYNC,
        ServiceCheckStatus.OK_VIA_SMART_DNS,
        ServiceCheckStatus.OK_VIA_PROXY,
        ServiceCheckStatus.OK_VIA_RELAY,
        ServiceCheckStatus.SERVICE_UNAVAILABLE,
        -> false
        else -> true
    }

    internal fun blockedCategoriesFromStatuses(statuses: Map<String, String>): Set<String> =
        statuses.mapNotNull { (category, status) ->
            val normCat = category.substringBefore('.').lowercase()
            val normStatus = status.trim().lowercase()
            val isBlocked = normStatus in setOf(
                "ip_block",
                "dpi_tls",
                "dpi_16k",
                "dns_block",
                "mitm",
                "geo_block",
                "waf_block",
                "both_block",
                "offline",
            )
            if (isBlocked && normCat.isNotBlank()) normCat else null
        }.toSet()

    internal fun blockedCategoriesFromReport(report: AvailabilityDiagReportDto): Set<String> =
        report.targets.filter { it.category != "reference" && isBlockedStatus(it.status) }
            .flatMap { target ->
                val role = ProbeScope.from(target)?.role ?: target.category
                if (target.category == "telegram") listOf(role, "telegram") else listOf(role)
            }.toSet()
}
