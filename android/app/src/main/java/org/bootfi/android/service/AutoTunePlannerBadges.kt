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

internal fun AutonomousStrategyPlanner.buildServiceBadgesImpl(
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
                    ttfbMs = best.ttfbMs,
                    throughputKbps = best.throughputKbps,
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
                ttfbMs = fromReport.ttfbMs,
                throughputKbps = fromReport.throughputKbps,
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

internal fun AutonomousStrategyPlanner.isTelegramWsProgressEvent(ev: DiagProgressEventDto): Boolean =
    ev.targetId?.startsWith("telegram_ws") == true ||
        ev.targetLabel?.contains("kws", ignoreCase = true) == true ||
        ev.targetLabel?.contains("ws", ignoreCase = true) == true ||
        ev.detail?.contains("WS 101", ignoreCase = true) == true

internal fun AutonomousStrategyPlanner.isTelegramWsReportTarget(target: ServiceTargetReportDto): Boolean =
    target.id.startsWith("telegram_ws") ||
        target.id.contains("_ws", ignoreCase = true) ||
        (target.host.startsWith("kws", ignoreCase = true) &&
            target.host.contains("web.telegram.org", ignoreCase = true)) ||
        target.detail?.contains("WS 101", ignoreCase = true) == true

internal fun AutonomousStrategyPlanner.statusTokenForTarget(target: ServiceTargetReportDto): String = when (target.status) {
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

internal fun AutonomousStrategyPlanner.parseRootCause(raw: String?): BlockRootCause {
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

internal fun AutonomousStrategyPlanner.pickBestTargetForCategory(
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

internal fun AutonomousStrategyPlanner.targetPriority(status: ServiceCheckStatus): Int = when (status) {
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

internal fun AutonomousStrategyPlanner.isBlockedStatusImpl(status: ServiceCheckStatus): Boolean = when (status) {
    ServiceCheckStatus.OK_DIRECT,
    ServiceCheckStatus.OK_WITH_DESYNC,
    ServiceCheckStatus.OK_VIA_SMART_DNS,
    ServiceCheckStatus.OK_VIA_PROXY,
    ServiceCheckStatus.OK_VIA_RELAY,
    ServiceCheckStatus.SERVICE_UNAVAILABLE,
    -> false
    else -> true
}

internal fun AutonomousStrategyPlanner.blockedCategoriesFromStatusesImpl(statuses: Map<String, String>): Set<String> =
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

internal fun AutonomousStrategyPlanner.blockedCategoriesFromReportImpl(report: AvailabilityDiagReportDto): Set<String> =
    report.targets.filter { it.category != "reference" && isBlockedStatus(it.status) }
        .flatMap { target ->
            val role = ProbeScope.from(target)?.role ?: target.category
            if (target.category == "telegram") listOf(role, "telegram") else listOf(role)
        }.toSet()
