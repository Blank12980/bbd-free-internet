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
    verifiedQuicServices = verifiedQuicServices,
    recommendedFakeSni = recommendedFakeSni,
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
    private val providerPriors: Map<String, List<Int>> = emptyMap(),
    private val researchExploration: Boolean = false,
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
                profile = effective,
                consents = consents,
                compat = compat,
                mode = mode,
                cachedHint = learned?.desyncMode,
                penalizedStrategies = penalties,
                strategyStats = learned?.strategyStats.orEmpty(),
                strategyStatsUpdatedMs = learned?.updatedAtMs?.takeIf { it > 0L },
                providerPriors = providerPriors,
                researchExploration = researchExploration,
            )
            val selected = ProbeLimits.shared.select(request, launch.scope, nowMono())
                ?: return AutoTuneResult.from(AvailabilityDiagReportDto(mode = mode, error = "no_selected_targets"), mode)
            val report = diagnose(selected)
            if (!isCurrent()) return null
            return AutoTuneResult.from(report, mode)
        }

        if (launch.scope != null && launch.scope.host != null && !launch.isOneShotManual &&
            launch.scope.host.let { ProbeLimits.shared.deadline(it, nowMono()) } != null
        ) {
            return AutoTuneResult.from(
                AvailabilityDiagReportDto(mode = AvailabilityDiagMode.VERIFY_ONLY, error = "no_selected_targets"),
                AvailabilityDiagMode.VERIFY_ONLY,
            )
        }
        if (learned != null && !launch.requireFullSearch) {
            val verification = pass(AvailabilityDiagMode.VERIFY_ONLY) ?: return null
            val hasExternalNodes = effective.nodes.any { it.enabled && it.kind.isExternalTunnel() }
            val hasRetryablePathBlock = verification.report.targets.any {
                AutonomousStrategyPlanner.isBlockedStatus(it.status) &&
                    it.status != ServiceCheckStatus.CERT_MITM &&
                    it.status != ServiceCheckStatus.WAF_BLOCKED &&
                    (it.status != ServiceCheckStatus.GEO_BLOCKED || hasExternalNodes) &&
                    ProbeLimits.shared.deadline(it.host, nowMono()) == null
            }
            if (verification.outcome != ProbeOutcome.PARTIAL || !hasRetryablePathBlock) {
                return verification
            }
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
                val normHost = scope.host.trim().trimEnd('.').lowercase()
                measured.resolvedServiceStrategies[key]?.let { bindings.putIfAbsent("$key@$normHost", it) }
            }
            val baseline = previous ?: LearnedNetworkStrategy(
                org.bootfi.android.model.TcpDesyncMode.AUTO, updatedAtMs = nowMs,
            )
            val nextModes = baseline.categoryModes.toMutableMap()
            for (target in selected) {
                val h = target.host.lowercase()
                val hostMode = bindings["$key@$h"]?.desyncMode
                    ?: target.bestDesync?.let { org.bootfi.android.model.TcpDesyncMode.fromRustStrategy(it) }
                    ?: measured.categoryModes[h]
                    ?: measured.categoryModes[scope.service]
                if (target.status == ServiceCheckStatus.OK_DIRECT) {
                    nextModes.remove(h)
                    if (scope.host == null) nextModes.remove(scope.service)
                } else if (hostMode != null && hostMode != org.bootfi.android.model.TcpDesyncMode.AUTO) {
                    nextModes[h] = hostMode
                }
            }
            if (scope.host == null) {
                measured.categoryModes[scope.service]?.let { nextModes[scope.service] = it }
            }
            val nextMss = AutonomousStrategyPlanner.requiredTcpMssForMode(baseline.desyncMode)
            val nextTgDc = if (scope.service == "telegram") {
                baseline.telegramDcIps + measured.telegramDcIps
            } else {
                baseline.telegramDcIps
            }
            return baseline.copy(
                categoryModes = nextModes,
                resolvedServiceStrategies = baseline.resolvedServiceStrategies + bindings,
                preferredAddresses = baseline.preferredAddresses + measured.preferredAddresses,
                tcpMss = nextMss,
                telegramDcIps = nextTgDc,
                serviceStatuses = if (scope.host == null) baseline.serviceStatuses + measured.serviceStatuses
                    else baseline.serviceStatuses,
                elapsedMs = report.elapsedMs,
                strategyStats = mergeStrategyStats(baseline.strategyStats, measured.strategyStats),
                verifiedQuicServices = (baseline.verifiedQuicServices + measured.verifiedQuicServices).distinct(),
                recommendedFakeSni = measured.recommendedFakeSni ?: baseline.recommendedFakeSni,
            )
        }
        if (outcome == ProbeOutcome.VERIFIED) {
            val prior = previous ?: return measured
            val testedHostsSet = report.targets.map { it.host.lowercase() }.toSet()
            val skippedHostsSet = profile.domainProfiles
                .filter { it.enabled }
                .flatMap { it.rules.filter { r -> r.enabled } }
                .flatMap { it.probes.map { p -> p.host.lowercase() } }
                .filter { it !in testedHostsSet }
                .toSet()
            val skippedServiceKeys = profile.domainProfiles
                .filter { it.enabled }
                .flatMap { dp ->
                    dp.rules.filter { r ->
                        r.enabled &&
                            r.action !is org.bootfi.android.model.DomainRouteAction.Block &&
                            r.probes.any { p -> p.host.lowercase() in skippedHostsSet }
                    }.map { r -> "${dp.id}:${r.id}" }
                }
                .toSet()
            val testedServices = report.targets.filter { it.category != "reference" }
                .groupBy { "${it.profileId}:${it.serviceId ?: it.category}" }
            val fullyPassedServices = testedServices.filter { (_, group) ->
                group.all { it.passed() }
            }.keys
            val verifiedKeys = report.targets.filter { it.passed() }.flatMap {
                val service = "${it.profileId}:${it.serviceId ?: it.category}"
                if (service in fullyPassedServices) {
                    listOf(service, "$service@${it.host.lowercase()}")
                } else {
                    listOf("$service@${it.host.lowercase()}")
                }
            }.toSet()
            val filteredMeasured = measured.resolvedServiceStrategies.filterKeys { k ->
                if (k !in verifiedKeys) return@filterKeys false
                val newB = measured.resolvedServiceStrategies[k]
                val oldB = prior.resolvedServiceStrategies[k]
                // Never overwrite a non-DIRECT service binding with DIRECT when another host wasn't cleanly verified.
                if ('@' !in k && newB?.method == DomainStrategyMethod.DIRECT &&
                    oldB != null && oldB.method != DomainStrategyMethod.DIRECT &&
                    (k !in fullyPassedServices || k in skippedServiceKeys)
                ) {
                    return@filterKeys false
                }
                true
            }
            return prior.copy(
                resolvedServiceStrategies = prior.resolvedServiceStrategies + filteredMeasured,
                updatedAtMs = if (report.targets.any { it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE })
                    prior.updatedAtMs else nowMs,
                preferredAddresses = prior.preferredAddresses + AutonomousStrategyPlanner.verifiedAddresses(report),
                elapsedMs = report.elapsedMs,
                directOkCount = report.summary.directOkCount,
                bypassOkCount = report.summary.bypassOkCount,
                blockedCount = 0,
                serviceStatuses = prior.serviceStatuses + AutonomousStrategyPlanner.summarizeCategoryStatuses(report),
                strategyStats = mergeStrategyStats(prior.strategyStats, measured.strategyStats),
                verifiedQuicServices = (prior.verifiedQuicServices + measured.verifiedQuicServices).distinct(),
                recommendedFakeSni = measured.recommendedFakeSni ?: prior.recommendedFakeSni,
            )
        }
        if (previous == null) return measured
        val testedHosts = report.targets.map { it.host.lowercase() }.toSet()
        val testedServices = report.targets.filter { it.category != "reference" }
            .map { it.serviceId ?: it.category }.toSet()
        val skippedServices = profile.domainProfiles
            .filter { it.enabled }
            .flatMap { it.rules.filter { r -> r.enabled && r.action !is org.bootfi.android.model.DomainRouteAction.Block } }
            .map { it.id }
            .filter { it !in testedServices }
            .toSet()
        val skippedHosts = profile.domainProfiles
            .filter { it.enabled }
            .flatMap { it.rules.filter { r -> r.enabled } }
            .flatMap { it.probes.map { p -> p.host.lowercase() } }
            .filter { it !in testedHosts }
            .toSet()
        val servicesWithSkippedHosts = profile.domainProfiles
            .filter { it.enabled }
            .flatMap { it.rules.filter { r -> r.enabled && r.action !is org.bootfi.android.model.DomainRouteAction.Block } }
            .filter { r -> r.probes.any { p -> p.host.lowercase() in skippedHosts } }
            .map { it.id }
            .toSet()
        // A partial outage or ProbeLimits skip cannot invalidate a sibling's binding or a known-good reserve.
        val unresolved = report.targets.filter {
            it.category != "reference" &&
                (it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE || AutonomousStrategyPlanner.isBlockedStatus(it.status))
        }
        if (unresolved.isEmpty() && skippedServices.isEmpty() && skippedHosts.isEmpty()) return measured
        val services = unresolved.map { it.serviceId ?: it.category }.toSet() + skippedServices + servicesWithSkippedHosts
        val hosts = unresolved.map { it.host.lowercase() }.toSet() + skippedHosts
        val keep = previous.categoryModes.filterKeys { it in services || it in hosts }
        val priorBindings = previous.resolvedServiceStrategies.filterKeys { key ->
            val service = key.substringAfter(':').substringBefore('@')
            service in services && ('@' !in key || key.substringAfter('@') in hosts)
        }
        val newBindings = measured.resolvedServiceStrategies.filter { (k, v) ->
            val ok = v.method != DomainStrategyMethod.DIRECT || v.rootCause == BlockRootCause.NONE
            if (!ok) return@filter false
            // Don't let a passing sibling overwrite a prior non-DIRECT service binding when another probe failed/skipped.
            val old = priorBindings[k]
            if ('@' !in k && k.substringAfter(':') in services &&
                v.method == DomainStrategyMethod.DIRECT &&
                old != null && old.method != DomainStrategyMethod.DIRECT
            ) {
                return@filter false
            }
            true
        }
        val keptStatuses = previous.serviceStatuses.filterKeys { k ->
            val svc = k.substringAfter(':')
            svc in skippedServices
        }
        val outageServices = report.targets
            .filter { it.category != "reference" && it.status == ServiceCheckStatus.SERVICE_UNAVAILABLE }
            .map { it.serviceId ?: it.category }
            .toSet()
        val protectedFromOverwrite = skippedServices + servicesWithSkippedHosts + outageServices
        val protectedKeep = keep.filterKeys { it in protectedFromOverwrite || it in skippedHosts }
        val mergedCategoryModes = (keep + measured.categoryModes) + protectedKeep
        return measured.copy(
            categoryModes = mergedCategoryModes,
            resolvedServiceStrategies = priorBindings + newBindings,
            serviceStatuses = keptStatuses + measured.serviceStatuses,
            tcpMss = measured.tcpMss ?: previous.tcpMss.takeIf { keep.isNotEmpty() },
            telegramDcIps = if ("telegram" in services) previous.telegramDcIps + measured.telegramDcIps else measured.telegramDcIps,
            strategyStats = mergeStrategyStats(previous.strategyStats, measured.strategyStats),
            verifiedQuicServices = (previous.verifiedQuicServices + measured.verifiedQuicServices).distinct(),
            recommendedFakeSni = measured.recommendedFakeSni ?: previous.recommendedFakeSni,
        )
    }

    private fun mergeStrategyStats(
        existing: Map<String, List<Int>>,
        delta: Map<String, List<Int>>,
    ): Map<String, List<Int>> {
        if (delta.isEmpty()) return existing
        if (existing.isEmpty()) return delta
        val out = linkedMapOf<String, List<Int>>()
        out.putAll(existing)
        for ((k, v) in delta) {
            if (v.size < 2) continue
            val prev = out[k]
            if (prev != null && prev.size >= 2) {
                out[k] = listOf(
                    (prev[0] + v[0]).coerceAtMost(1_000_000),
                    (prev[1] + v[1]).coerceAtMost(1_000_000),
                )
            } else {
                out[k] = listOf(v[0], v[1])
            }
        }
        return out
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
                report.mode != expected -> ProbeOutcome.ERROR
                report.partial && hasWorkingTarget -> ProbeOutcome.PARTIAL
                report.error != null -> ProbeOutcome.ERROR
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
