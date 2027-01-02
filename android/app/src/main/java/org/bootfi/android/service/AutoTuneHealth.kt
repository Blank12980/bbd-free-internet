package org.bootfi.android.service

import org.bootfi.android.model.ServiceRuntimeHealthDto

/** The service serializes observations and snapshots under runtimeHealthLock. */
internal class AutoTuneHealth {
    private var context: AutoTuneContextFingerprint? = null
    private var previous = emptyMap<String, ServiceRuntimeHealthDto>()
    private val streaks = mutableMapOf<String, Int>()
    private val penalties = mutableMapOf<String, LinkedHashMap<String, Long>>()
    private val blockedUntil = mutableMapOf<String, Long>()
    private val firstFailure = mutableMapOf<String, Long>()
    private val degradedRoles = mutableSetOf<String>()
    private val recoveryProgress = mutableMapOf<String, Int>()

    private fun align(current: AutoTuneContextFingerprint) {
        if (context == current) return
        context = current
        previous = emptyMap()
        streaks.clear()
        penalties.clear()
        blockedUntil.clear()
        firstFailure.clear()
        degradedRoles.clear()
        recoveryProgress.clear()
    }

    fun setKnownBlocked(
        current: AutoTuneContextFingerprint,
        categories: Set<String>,
        untilMs: Long = AutoTuneScheduler.PARTIAL_SUPPRESS_MS,
    ) {
        align(current)
        blockedUntil.keys.retainAll(categories)
        for (key in categories) {
            blockedUntil[key] = untilMs
            streaks.remove(key)
            firstFailure.remove(key)
            penalties.remove(key)
        }
    }

    fun observe(
        current: AutoTuneContextFingerprint,
        health: Map<String, ServiceRuntimeHealthDto>,
        nowMs: Long,
    ): AutonomousStrategyPlanner.ServiceHealthEvaluation {
        align(current)
        blockedUntil.entries.removeAll { it.value <= nowMs }
        firstFailure.entries.removeAll { (role, start) ->
            (nowMs - start !in 0L..20_000L || role !in health).also { if (it) streaks.remove(role) }
        }
        val stalls = health.filter { (role, sample) ->
            val old = previous[role]
            val reset = old != null && (
                sample.failureCount < old.failureCount || sample.successCount < old.successCount ||
                    sample.fallbackCount < old.fallbackCount ||
                    sample.fallbackSuccessCount < old.fallbackSuccessCount ||
                    sample.stallCount < old.stallCount ||
                    sample.suspectedBoundaryStallCount < old.suspectedBoundaryStallCount
                )
            val prevStalls = if (reset) 0L else old?.stallCount ?: 0L
            val prevSuspected = if (reset) 0L else old?.suspectedBoundaryStallCount ?: 0L
            sample.stallCount > prevStalls || sample.suspectedBoundaryStallCount > prevSuspected
        }.keys
        val delta = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(previous, health)
        streaks.keys.retainAll(health.keys)
        for ((category, counters) in health) {
            val old = previous[category] ?: continue
            if (counters.failureCount < old.failureCount || counters.successCount < old.successCount ||
                counters.fallbackCount < old.fallbackCount ||
                counters.fallbackSuccessCount < old.fallbackSuccessCount ||
                counters.stallCount < old.stallCount
            ) streaks.remove(category)
        }
        previous = health
        fun suppressed(role: String) = role in blockedUntil
        fun recordPenalty(role: String) {
            if (role.endsWith(".voice") || suppressed(role)) return
            for (name in delta.newlyPenalized[role].orEmpty()) {
                val recent = penalties.getOrPut(role) { linkedMapOf() }
                recent.remove(name)
                recent[name] = nowMs
                if (recent.size > MAX_PENALTIES) recent.remove(recent.keys.first())
            }
        }
        val confirmedRecovered = linkedSetOf<String>()
        for (category in delta.recoveredCategories) {
            if (category in delta.reserveRoles && (delta.successCountByRole[category] ?: 0) == 0) {
                continue
            }
            if (category in degradedRoles) {
                val total = (recoveryProgress[category] ?: 0) +
                    (delta.successCountByRole[category] ?: 1).coerceAtLeast(1)
                if (total >= RECOVERY_CONFIRM_TRANSFERS) {
                    degradedRoles.remove(category)
                    recoveryProgress.remove(category)
                    blockedUntil.remove(category)
                    firstFailure.remove(category)
                    streaks.remove(category)
                    penalties.remove(category)
                    confirmedRecovered.add(category)
                } else {
                    recoveryProgress[category] = total
                    firstFailure.remove(category)
                    streaks.remove(category)
                }
            } else {
                blockedUntil.remove(category)
                firstFailure.remove(category)
                streaks.remove(category)
                penalties.remove(category)
                confirmedRecovered.add(category)
            }
        }
        for (category in delta.reserveRoles) {
            recordPenalty(category)
        }
        for ((category, failures) in delta.failuresByCategory) {
            if (suppressed(category)) continue
            if (category !in streaks) firstFailure[category] = nowMs
            val limit = AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD
            streaks[category] = ((streaks[category] ?: 0) + failures.coerceAtMost(limit)).coerceAtMost(limit)
            if (category.endsWith(".voice")) continue
            recordPenalty(category)
        }
        // Only fresh observations trigger decisions. A healthy unrelated service
        // must neither clear a pending retry nor repeat a previously consumed signal.
        // Voice transport quality is handled by the UDP route selector. A TLS sweep
        // cannot establish whether an encrypted call is healthy.
        val affected = delta.degradedCategories.filter { role ->
            !suppressed(role) && !role.endsWith(".voice") &&
                ((streaks[role] ?: 0) >= 2 || role in stalls || role in delta.suspectedBoundaryStallRoles)
        }.toSet()
        for (role in affected) {
            degradedRoles.add(role)
            recoveryProgress.remove(role)
        }
        val active = (streaks.keys + degradedRoles).map { it.substringBefore('.') }.toSet()
        val degraded = delta.degradedCategories
            .filterNot(::suppressed)
            .map { it.substringBefore('.') }
            .toSet()
        return delta.copy(
            degradedCategories = degraded,
            affectedRoles = affected,
            recoveredRoles = delta.recoveredCategories,
            confirmedRecoveredRoles = confirmedRecovered,
            recoveredCategories = confirmedRecovered.map { it.substringBefore('.') }.toSet() - active,
            schedulerFailures = streaks.filterKeys {
                !it.endsWith(".voice") && !suppressed(it)
            }.values.maxOrNull() ?: 0,
        )
    }

    fun snapshot(current: AutoTuneContextFingerprint, nowMs: Long): Map<String, List<String>> {
        if (context != current) return emptyMap()
        return penalties.mapValues { (_, entries) ->
            entries.filterValues { nowMs - it in 0 until PENALTY_TTL_MS }.keys.toList()
        }.filterValues { it.isNotEmpty() }
    }

    fun onApplied(current: AutoTuneContextFingerprint) {
        if (current == context) {
            streaks.clear()
            degradedRoles.clear()
            recoveryProgress.clear()
        }
    }

    fun onScopeApplied(current: AutoTuneContextFingerprint, role: String, passed: Boolean) {
        if (current != context) return
        streaks.remove(role)
        firstFailure.remove(role)
        degradedRoles.remove(role)
        recoveryProgress.remove(role)
        if (passed) {
            blockedUntil.remove(role)
        }
    }

    private companion object {
        const val MAX_PENALTIES = 6
        const val PENALTY_TTL_MS = 30 * 60_000L
        const val RECOVERY_CONFIRM_TRANSFERS = 2
    }
}
