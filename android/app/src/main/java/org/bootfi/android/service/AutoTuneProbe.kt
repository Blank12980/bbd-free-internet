package org.bootfi.android.service

import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.AutonomousStrategyPlanner.VerifyOutcome

internal fun LearnedNetworkStrategy.overlay(
    context: AutoTuneContextFingerprint,
    networkKey: String?,
    source: AutoTuneOverlaySource,
    nowMs: Long,
) = AutoTuneRuntimeOverlay(
    desyncMode = desyncMode,
    categoryModes = categoryModes,
    tcpMss = tcpMss,
    telegramDcIps = telegramDcIps,
    source = source,
    appliedAtMs = nowMs,
    profileId = context.profileId,
    userRevision = context.userRevision,
    consentRevision = context.consentRevision,
    networkGeneration = context.networkGeneration,
    networkKey = networkKey,
    resolvedServiceStrategies = resolvedServiceStrategies,
    workingSmartDns = workingSmartDns,
)

/** One scheduler operation owns both passes. Only evidence of path failure escalates a verification. */
internal class AutoTuneProbe(
    profile: ProfileConfig,
    private val consents: PrivacyConsentState,
    private val learned: LearnedNetworkStrategy?,
    private val penalties: Map<String, List<String>>,
    private val launch: SchedulerEffect.LaunchProbe,
    networkKey: String?,
    controlMode: StrategyControlMode = StrategyControlMode.AUTONOMOUS,
) {
    private val effective = EffectiveConfigurationResolver.resolve(
        userProfile = profile,
        consents = consents,
        overlay = learned?.overlay(
            launch.context, networkKey, AutoTuneOverlaySource.SIMILAR_NETWORK_HYPOTHESIS, learned.updatedAtMs,
        ),
        strategyControlMode = controlMode,
        currentNetworkGeneration = launch.context.networkGeneration,
    ).runtimeProfile
    val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(effective, consents)

    fun run(
        isCurrent: () -> Boolean,
        diagnose: (AvailabilityDiagRequestDto) -> AvailabilityDiagReportDto,
    ): AutoTuneResult? {
        fun pass(mode: AvailabilityDiagMode): AutoTuneResult? {
            if (!isCurrent()) return null
            val request = AutonomousStrategyPlanner.buildDiagnosticsRequest(
                effective, consents, compat, mode, learned?.desyncMode, penalties,
            )
            val report = diagnose(request)
            if (!isCurrent()) return null
            return AutoTuneResult.from(report, mode)
        }

        if (learned != null && !launch.requireFullSearch) {
            val verification = pass(AvailabilityDiagMode.VERIFY_ONLY) ?: return null
            if (verification.outcome != ProbeOutcome.PARTIAL) return verification
        }
        return pass(AvailabilityDiagMode.FULL)
    }
}

internal enum class ProbeOutcome { VERIFIED, PASSED, PARTIAL, OFFLINE, ERROR, CANCELLED }

internal class AutoTuneResult private constructor(
    val report: AvailabilityDiagReportDto,
    val outcome: ProbeOutcome,
    val blocked: Int,
    private val hasWorkingService: Boolean,
) {
    fun completion(launch: SchedulerEffect.LaunchProbe) = SchedulerEvent.ProbeCompleted(
        operationId = launch.operationId,
        context = launch.context,
        baseInternetOk = report.summary.baseInternetOk,
        effectiveBlockedCount = blocked,
        isCancelled = outcome == ProbeOutcome.CANCELLED,
        diagnosticError = outcome == ProbeOutcome.ERROR,
        minSuccessCooldownMs = if (outcome == ProbeOutcome.VERIFIED) 5 * 60_000L
            else AutoTuneScheduler.MIN_RETRY_AFTER_FINISH_MS,
    )

    fun learn(profile: ProfileConfig, previous: LearnedNetworkStrategy?, nowMs: Long): LearnedNetworkStrategy? {
        if (outcome == ProbeOutcome.ERROR || outcome == ProbeOutcome.CANCELLED || outcome == ProbeOutcome.OFFLINE) return null
        // The reference endpoint and a remote service outage prove no working route.
        if (!hasWorkingService) return null
        if (outcome == ProbeOutcome.VERIFIED) {
            return requireNotNull(previous).copy(
                updatedAtMs = nowMs,
                elapsedMs = report.elapsedMs,
                directOkCount = report.summary.directOkCount,
                bypassOkCount = report.summary.bypassOkCount,
                blockedCount = 0,
                serviceStatuses = AutonomousStrategyPlanner.summarizeCategoryStatuses(report),
            )
        }
        val measured = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(profile, report, nowMs).second
        if (previous == null) return measured
        // A 5xx supplies no evidence against the last working binding for this service.
        val outages = measured.serviceStatuses.filterValues { it == "outage" }.keys
        if (outages.isEmpty()) return measured
        val hosts = report.targets.filter { (it.serviceId ?: it.category) in outages }.map { it.host.lowercase() }
        val keep = previous.categoryModes.filterKeys { it in outages || it in hosts }
        val bindings = previous.resolvedServiceStrategies.filterKeys { it.substringAfter(':') in outages }
        return measured.copy(
            categoryModes = keep + measured.categoryModes,
            resolvedServiceStrategies = measured.resolvedServiceStrategies + bindings,
            tcpMss = measured.tcpMss ?: previous.tcpMss.takeIf { keep.isNotEmpty() },
            telegramDcIps = if ("telegram" in outages) previous.telegramDcIps else measured.telegramDcIps,
        )
    }

    companion object {
        fun from(report: AvailabilityDiagReportDto, expected: AvailabilityDiagMode): AutoTuneResult {
            val services = AutonomousStrategyPlanner.serviceTargets(report).values
            val blocked = services.count { AutonomousStrategyPlanner.isBlockedStatus(it.status) }
            val outages = services.count { it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE }
            val outcome = when {
                report.error == "cancelled" -> ProbeOutcome.CANCELLED
                report.mode != expected || report.error != null -> ProbeOutcome.ERROR
                else -> when (AutonomousStrategyPlanner.evaluateVerifyReport(report, blocked)) {
                    VerifyOutcome.DEVICE_OFFLINE -> ProbeOutcome.OFFLINE
                    VerifyOutcome.INCONCLUSIVE -> ProbeOutcome.ERROR
                    VerifyOutcome.NEEDS_FULL_SEARCH -> ProbeOutcome.PARTIAL
                    VerifyOutcome.STILL_HEALTHY ->
                        if (expected == AvailabilityDiagMode.VERIFY_ONLY) ProbeOutcome.VERIFIED else ProbeOutcome.PASSED
                }
            }
            return AutoTuneResult(report, outcome, blocked, hasWorkingService = services.size > blocked + outages)
        }
    }
}
