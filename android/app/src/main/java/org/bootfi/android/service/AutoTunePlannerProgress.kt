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

internal fun AutonomousStrategyPlanner.applyProgressEventImpl(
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
