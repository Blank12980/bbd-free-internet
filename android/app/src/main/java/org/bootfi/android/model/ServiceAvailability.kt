package org.bootfi.android.model

data class ServiceLockLayers(
    val whitelist: String = "clear",
    val tspu: String = "unchecked",
    val target: String = "clear",
)

data class ServiceAvailabilitySummary(
    val percent: Int,
    val passedChecks: Int,
    val totalChecks: Int,
    val layers: ServiceLockLayers,
    val hostChecks: List<ServiceTargetReportDto>,
    val avgRttMs: Int?,
)

object ServiceAvailabilityCalculator {
    fun compute(
        badge: AutoTuneServiceBadge,
        report: AvailabilityDiagReportDto?,
    ): ServiceAvailabilitySummary {
        val hosts = report?.targets.orEmpty().filter {
            (it.serviceId ?: it.category) == badge.category &&
                (it.profileId == null || badge.profileId == null || it.profileId == badge.profileId)
        }
        val whitelistActive = report?.summary?.whitelistActive == true

        if (hosts.isEmpty()) {
            val pct = when {
                badge.isProbing -> 35
                badge.status == "offline" || badge.status == "stopped" -> 0
                badge.runtimeDegraded -> 60
                badge.usingReserve -> 92
                badge.confirmed || badge.status == "working" || badge.status == "ok" -> 100
                badge.status == "route_checked" -> 85
                badge.status == "outage" || badge.status == "rate_limit" -> 50
                badge.status == "mitm" || badge.status == "auth" || badge.status == "proxy_auth" || badge.status == "denied" -> 25
                badge.status.contains("block") || badge.status.startsWith("dpi_") -> 15
                else -> 0
            }
            val layers = ServiceLockLayers(
                whitelist = if (whitelistActive && badge.rootCause == BlockRootCause.PATH_IP_BLOCKED) "active" else "clear",
                tspu = when {
                    badge.isProbing -> "probing"
                    badge.runtimeDegraded -> "blocked"
                    badge.confirmed -> "unlocked"
                    badge.usingReserve -> "reserve"
                    badge.status.contains("block") || badge.status.startsWith("dpi_") -> "blocked"
                    else -> "unchecked"
                },
                target = when (badge.status) {
                    "outage", "rate_limit" -> "degraded"
                    "auth", "proxy_auth", "denied" -> "auth"
                    else -> "clear"
                },
            )
            return ServiceAvailabilitySummary(
                percent = pct,
                passedChecks = if (pct >= 80) 1 else 0,
                totalChecks = if (pct > 0 || badge.status == "offline") 1 else 0,
                layers = layers,
                hostChecks = emptyList(),
                avgRttMs = badge.rttMs?.takeIf { it > 0 },
            )
        }

        fun isPassStatus(s: ServiceCheckStatus): Boolean = when (s) {
            ServiceCheckStatus.OK_DIRECT,
            ServiceCheckStatus.OK_WITH_DESYNC,
            ServiceCheckStatus.OK_VIA_SMART_DNS,
            ServiceCheckStatus.OK_VIA_PROXY,
            ServiceCheckStatus.OK_VIA_RELAY,
            -> true
            else -> false
        }

        val telegramWsPassing = badge.category == "telegram" && hosts.any {
            val h = it.host.trim().trimEnd('.').lowercase()
            (h.startsWith("kws") || h.startsWith("zws")) && h.endsWith(".web.telegram.org") && isPassStatus(it.status)
        }
        val scoredHosts = if (telegramWsPassing) {
            hosts.filterNot {
                isRawIpLiteral(it.host) && !isPassStatus(it.status)
            }.ifEmpty { hosts }
        } else {
            hosts
        }

        var weightedSum = 0.0
        var passed = 0
        val rtts = mutableListOf<Int>()
        for (h in scoredHosts) {
            val score = when (h.status) {
                ServiceCheckStatus.OK_DIRECT,
                ServiceCheckStatus.OK_WITH_DESYNC,
                ServiceCheckStatus.OK_VIA_SMART_DNS,
                ServiceCheckStatus.OK_VIA_PROXY,
                -> {
                    passed++
                    1.0
                }
                ServiceCheckStatus.OK_VIA_RELAY -> {
                    passed++
                    0.92
                }
                ServiceCheckStatus.DPI_THROTTLE_16K -> 0.45
                ServiceCheckStatus.SERVICE_UNAVAILABLE -> 0.35
                ServiceCheckStatus.WAF_BLOCKED,
                ServiceCheckStatus.GEO_BLOCKED,
                -> 0.25
                ServiceCheckStatus.CERT_MITM,
                ServiceCheckStatus.DNS_BLOCKED,
                ServiceCheckStatus.IP_TCP_BLOCKED,
                ServiceCheckStatus.DPI_TLS_BLOCK,
                ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED,
                ServiceCheckStatus.NETWORK_OFFLINE,
                -> 0.0
            }
            weightedSum += score
            (h.tlsRttMs ?: h.tcpRttMs)?.let { if (it > 0) rtts.add(it) }
        }
        var pct = ((weightedSum / scoredHosts.size) * 100.0).toInt().coerceIn(0, 100)
        if (badge.runtimeDegraded) {
            pct = minOf(pct, 60)
        }

        val withLock = scoredHosts.mapNotNull { it.lockDiagnosis }
        val hasWhitelistBlock = if (withLock.isNotEmpty()) {
            withLock.any { it.whitelistBlocked && !it.unlocked }
        } else {
            whitelistActive && scoredHosts.any { it.status == ServiceCheckStatus.IP_TCP_BLOCKED }
        }
        val hasTspuBlock = if (withLock.isNotEmpty()) {
            withLock.any { it.tspuBlocked && !it.unlocked }
        } else {
            scoredHosts.any {
                it.status == ServiceCheckStatus.DPI_TLS_BLOCK ||
                    it.status == ServiceCheckStatus.DPI_THROTTLE_16K ||
                    it.status == ServiceCheckStatus.DNS_BLOCKED ||
                    it.status == ServiceCheckStatus.CERT_MITM ||
                    it.status == ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED
            }
        }
        val hasTargetBlock = if (withLock.isNotEmpty()) {
            withLock.any { it.targetSiteBlocked && !it.unlocked }
        } else {
            scoredHosts.any {
                it.status == ServiceCheckStatus.GEO_BLOCKED ||
                    it.status == ServiceCheckStatus.WAF_BLOCKED ||
                    it.status == ServiceCheckStatus.BOTH_PATH_AND_GEO_BLOCKED ||
                    it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE
            }
        }
        val hasRelay = scoredHosts.any { it.status == ServiceCheckStatus.OK_VIA_RELAY }
        val layers = ServiceLockLayers(
            whitelist = if (hasWhitelistBlock) "active" else "clear",
            tspu = when {
                badge.isProbing -> "probing"
                badge.runtimeDegraded -> "blocked"
                hasTspuBlock -> "blocked"
                hasRelay -> "reserve"
                passed > 0 -> "unlocked"
                else -> "unchecked"
            },
            target = if (hasTargetBlock) "degraded" else "clear",
        )
        return ServiceAvailabilitySummary(
            percent = pct,
            passedChecks = passed,
            totalChecks = scoredHosts.size,
            layers = layers,
            hostChecks = scoredHosts,
            avgRttMs = if (rtts.isNotEmpty()) rtts.average().toInt() else badge.rttMs?.takeIf { it > 0 },
        )
    }

    internal fun isRawIpLiteral(raw: String): Boolean {
        val trimmed = raw.trim().removePrefix("[").removeSuffix("]")
        if (trimmed.isEmpty()) return false
        if (':' in trimmed) {
            return trimmed.all { ch -> ch.isDigit() || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.' }
        }
        val parts = trimmed.split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }
}
