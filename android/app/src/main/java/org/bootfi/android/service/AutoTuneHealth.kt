package org.bootfi.android.service

import org.bootfi.android.model.ServiceRuntimeHealthDto

/** The service serializes observations and snapshots under runtimeHealthLock. */
internal class AutoTuneHealth {
    private var context: AutoTuneContextFingerprint? = null
    private var previous = emptyMap<String, ServiceRuntimeHealthDto>()
    private val streaks = mutableMapOf<String, Int>()
    private val penalties = mutableMapOf<String, LinkedHashMap<String, Long>>()
    private var knownBlocked: Set<String> = emptySet()

    private fun align(current: AutoTuneContextFingerprint) {
        if (context == current) return
        context = current
        previous = emptyMap()
        streaks.clear()
        penalties.clear()
        knownBlocked = emptySet()
    }

    fun setKnownBlocked(current: AutoTuneContextFingerprint, categories: Set<String>) {
        align(current)
        knownBlocked = categories.map { it.substringBefore('.').lowercase() }.toSet()
        if (knownBlocked.isNotEmpty()) {
            streaks.keys.removeAll { it.substringBefore('.').lowercase() in knownBlocked }
            penalties.keys.removeAll { it.substringBefore('.').lowercase() in knownBlocked }
        }
    }

    fun observe(
        current: AutoTuneContextFingerprint,
        health: Map<String, ServiceRuntimeHealthDto>,
        nowMs: Long,
    ): AutonomousStrategyPlanner.ServiceHealthEvaluation {
        align(current)
        val delta = AutonomousStrategyPlanner.evaluateServiceHealthDeltas(previous, health)
        streaks.keys.retainAll(health.keys)
        for ((category, counters) in health) {
            val old = previous[category] ?: continue
            if (counters.failureCount < old.failureCount || counters.successCount < old.successCount ||
                counters.fallbackCount < old.fallbackCount || counters.stallCount < old.stallCount
            ) streaks.remove(category)
        }
        previous = health
        val recoveredBases = delta.recoveredCategories
            .map { it.substringBefore('.').lowercase() }
            .toSet()
        if (recoveredBases.isNotEmpty() && knownBlocked.isNotEmpty()) {
            knownBlocked = knownBlocked - recoveredBases
        }
        for (category in delta.recoveredCategories) {
            streaks.remove(category)
            penalties.remove(category)
        }
        for ((category, failures) in delta.failuresByCategory) {
            val baseCategory = category.substringBefore('.').lowercase()
            if (baseCategory in knownBlocked) continue
            val limit = AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD
            streaks[category] = ((streaks[category] ?: 0) + failures.coerceAtMost(limit)).coerceAtMost(limit)
            if (category.endsWith(".voice")) continue
            for (name in delta.newlyPenalized[category].orEmpty()) {
                val recent = penalties.getOrPut(category) { linkedMapOf() }
                recent.remove(name)
                recent[name] = nowMs
                if (recent.size > MAX_PENALTIES) recent.remove(recent.keys.first())
            }
        }
        // Only fresh observations trigger decisions. A healthy unrelated service
        // must neither clear a pending retry nor repeat a previously consumed signal.
        // Voice transport quality is handled by the UDP route selector. A TLS sweep
        // cannot establish whether an encrypted call is healthy.
        val active = streaks.keys.map { it.substringBefore('.') }.toSet()
        val degraded = delta.degradedCategories
            .map { it.substringBefore('.') }
            .filter { it.lowercase() !in knownBlocked }
            .toSet()
        return delta.copy(
            degradedCategories = degraded,
            recoveredCategories = delta.recoveredCategories.map { it.substringBefore('.') }.toSet() - active,
            schedulerFailures = streaks.filterKeys {
                !it.endsWith(".voice") && it.substringBefore('.').lowercase() !in knownBlocked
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
        if (current == context) streaks.clear()
    }

    private companion object {
        const val MAX_PENALTIES = 6
        const val PENALTY_TTL_MS = 30 * 60_000L
    }
}
