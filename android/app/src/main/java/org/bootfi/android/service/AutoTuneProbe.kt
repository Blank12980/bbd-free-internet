package org.bootfi.android.service

import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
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
    preferredAddresses = if (source == AutoTuneOverlaySource.MEASURED_NOW) preferredAddresses else emptyMap(),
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
    private val nowMono: () -> Long = { 0L },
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
            val selected = ProbeLimits.shared.select(request, launch.scope, nowMono())
                ?: return AutoTuneResult.from(AvailabilityDiagReportDto(mode = mode, error = "no_selected_targets"), mode)
            val report = diagnose(selected)
            if (!isCurrent()) return null
            return AutoTuneResult.from(report, mode)
        }

        if (launch.scope != null && launch.scope.host != null && !launch.isOneShotManual &&
            launch.scope.host.let { ProbeLimits.shared.deadline(it, nowMono()) } != null
        ) return null
        if (learned != null && !launch.requireFullSearch) {
            val verification = pass(AvailabilityDiagMode.VERIFY_ONLY) ?: return null
            if (verification.outcome != ProbeOutcome.PARTIAL ||
                verification.report.targets.any { it.httpStatus == 429 || it.retryAfter != null } ||
                verification.report.targets.none { AutonomousStrategyPlanner.isBlockedStatus(it.status) &&
                    it.status != ServiceCheckStatus.CERT_MITM && it.status != ServiceCheckStatus.WAF_BLOCKED }
            ) return verification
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
        effectiveBlockedCount = if (report.summary.whitelistActive ||
            report.targets.any { it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE } ||
            !hasWorkingService
        ) blocked.coerceAtLeast(1) else blocked,
        isCancelled = outcome == ProbeOutcome.CANCELLED,
        diagnosticError = outcome == ProbeOutcome.ERROR,
        minSuccessCooldownMs = if (outcome == ProbeOutcome.VERIFIED) 5 * 60_000L
            else AutoTuneScheduler.MIN_RETRY_AFTER_FINISH_MS,
    )

    fun learn(
        profile: ProfileConfig,
        previous: LearnedNetworkStrategy?,
        nowMs: Long,
        scope: ProbeScope? = null,
    ): LearnedNetworkStrategy? {
        if (outcome == ProbeOutcome.ERROR || outcome == ProbeOutcome.CANCELLED || outcome == ProbeOutcome.OFFLINE) return null
        // The reference endpoint and a remote service outage prove no working route.
        if (!hasWorkingService) return null
        // A service homepage provides no evidence for an unmapped streaming or media endpoint.
        if (scope != null && scope.role != scope.service && scope.host == null) return null
        val measured = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(profile, report, nowMs).second
        if (scope != null) {
            val selected = report.targets.filter { scope.matches(it) && it.passed() }
            if (selected.isEmpty()) return null
            val key = "${scope.profile}:${scope.service}"
            val hosts = selected.map { it.host.lowercase() }.toSet()
            val bindings = measured.resolvedServiceStrategies.filterKeys { binding ->
                (scope.host == null && binding == key) ||
                    (binding.startsWith("$key@") && binding.substringAfter('@') in hosts)
            }.toMutableMap()
            if (scope.host != null) {
                measured.resolvedServiceStrategies[key]?.let { bindings.putIfAbsent("$key@${scope.host}", it) }
            }
            val baseline = previous ?: LearnedNetworkStrategy(
                org.bootfi.android.model.TcpDesyncMode.AUTO, updatedAtMs = nowMs,
            )
            return baseline.copy(
                categoryModes = baseline.categoryModes + measured.categoryModes.filterKeys {
                    it in hosts || (scope.host == null && it == scope.service)
                },
                resolvedServiceStrategies = baseline.resolvedServiceStrategies + bindings,
                preferredAddresses = baseline.preferredAddresses + measured.preferredAddresses,
                serviceStatuses = if (scope.host == null) baseline.serviceStatuses + measured.serviceStatuses
                    else baseline.serviceStatuses,
                elapsedMs = report.elapsedMs,
            )
        }
        if (outcome == ProbeOutcome.VERIFIED) {
            val prior = requireNotNull(previous)
            val verifiedKeys = report.targets.filter { it.passed() }.flatMap {
                val service = "${it.profileId}:${it.serviceId ?: it.category}"
                listOf(service, "$service@${it.host.lowercase()}")
            }.toSet()
            return prior.copy(
                resolvedServiceStrategies = prior.resolvedServiceStrategies +
                    measured.resolvedServiceStrategies.filterKeys { it in verifiedKeys },
                updatedAtMs = if (report.targets.any { it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE })
                    prior.updatedAtMs else nowMs,
                preferredAddresses = AutonomousStrategyPlanner.verifiedAddresses(report),
                elapsedMs = report.elapsedMs,
                directOkCount = report.summary.directOkCount,
                bypassOkCount = report.summary.bypassOkCount,
                blockedCount = 0,
                serviceStatuses = AutonomousStrategyPlanner.summarizeCategoryStatuses(report),
            )
        }
        if (previous == null) return measured
        // A partial outage cannot invalidate a sibling's binding or a known-good reserve.
        val unresolved = report.targets.filter {
            it.category != "reference" &&
                (it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE || AutonomousStrategyPlanner.isBlockedStatus(it.status))
        }
        if (unresolved.isEmpty()) return measured
        val services = unresolved.map { it.serviceId ?: it.category }.toSet()
        val hosts = unresolved.map { it.host.lowercase() }.toSet()
        val keep = previous.categoryModes.filterKeys { it in services || it in hosts }
        val priorBindings = previous.resolvedServiceStrategies.filterKeys { key ->
            val service = key.substringAfter(':').substringBefore('@')
            service in services && ('@' !in key || key.substringAfter('@') in hosts)
        }
        val newBindings = measured.resolvedServiceStrategies.filterValues {
            it.method != DomainStrategyMethod.DIRECT ||
                it.rootCause == BlockRootCause.NONE
        }
        return measured.copy(
            categoryModes = keep + measured.categoryModes,
            resolvedServiceStrategies = priorBindings + newBindings,
            tcpMss = measured.tcpMss ?: previous.tcpMss.takeIf { keep.isNotEmpty() },
            telegramDcIps = if ("telegram" in services) previous.telegramDcIps + measured.telegramDcIps else measured.telegramDcIps,
        )
    }

    companion object {
        fun from(report: AvailabilityDiagReportDto, expected: AvailabilityDiagMode): AutoTuneResult {
            val services = AutonomousStrategyPlanner.serviceTargets(report).values
            val blocked = services.count { AutonomousStrategyPlanner.isBlockedStatus(it.status) }
            fun working(target: ServiceTargetReportDto) =
                target.status != ServiceCheckStatus.SERVICE_UNAVAILABLE &&
                    !AutonomousStrategyPlanner.isBlockedStatus(target.status)
            // A generic web response cannot replace a failed critical API. Only accept
            // a partial service if it has an independently verified, exact-host binding.
            val hasWorkingTarget = services.any(::working) || report.targets.any { target ->
                val key = "${target.profileId}:${target.serviceId}@${target.host.lowercase()}"
                working(target) && target.tlsOk == true && target.category != "reference" &&
                    key in report.summary.resolvedServiceStrategies
            }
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
            return AutoTuneResult(report, outcome, blocked, hasWorkingService = hasWorkingTarget)
        }
    }
}
