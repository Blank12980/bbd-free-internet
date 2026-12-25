package org.bootfi.android.service

import org.bootfi.android.model.AutoTunePhase

data class AutoTuneContextFingerprint(
    val sessionId: Long,
    val networkGeneration: Long,
    val profileId: String,
    val userRevision: Long,
    val policyVersion: Long,
    val consentRevision: Long,
)

data class SchedulerBudget(
    val maxRetriesPerWindow: Int = 3,
    val windowMs: Long = 30 * 60_000L,
    val meteredAllowed: Boolean = false,
    val batterySaverActive: Boolean = false,
)

enum class RetryReason { EVALUATION, DEGRADATION, FAILURE }

data class SchedulerState(
    val phase: AutoTunePhase = AutoTunePhase.IDLE,
    val activeOperationId: Long? = null,
    val activeContext: AutoTuneContextFingerprint? = null,
    val operationStartedMonoMs: Long = 0L,
    val operationFinishedMonoMs: Long = 0L,
    val nextRetryAllowedMonoMs: Long = 0L,
    val partialSuppressUntilMonoMs: Long = 0L,
    val consecutivePartialCount: Int = 0,
    val retriesInWindow: Int = 0,
    val windowStartedMonoMs: Long = 0L,
    val retryReason: RetryReason? = null,
    val lastOperationId: Long = 0L,
    val pendingIsOneShotManual: Boolean = false,
    val degradedFailureStreak: Int = 0,
    val interruptedRetry: RetryReason? = null,
    val runningScope: ProbeScope? = null,
) {
    val retryScheduled: Boolean get() = retryReason != null
}

sealed interface SchedulerEvent {
    data class SignalEvaluate(
        val reason: String,
        val context: AutoTuneContextFingerprint,
        val hasNetwork: Boolean,
        val hasCaptivePortal: Boolean,
        val backgroundPermitted: Boolean,
        val hasFreshCache: Boolean,
        val isManualMode: Boolean,
        val isOneShotManual: Boolean = false,
        val isMetered: Boolean = false,
        val externalCooldownUntilMonoMs: Long = 0L,
        val initialPartialStreak: Int = 0,
        val scope: ProbeScope? = null,
    ) : SchedulerEvent

    data class DegradedObserved(
        val independentFailures: Int,
        val successes: Int,
        val isPolicyOrCancelOrOffline: Boolean,
        val context: AutoTuneContextFingerprint,
        val backgroundPermitted: Boolean,
        val isManualMode: Boolean,
        val isMetered: Boolean = false,
        val serviceFailureStreak: Int? = null,
    ) : SchedulerEvent

    data class TimerFired(
        val context: AutoTuneContextFingerprint,
        val hasNetwork: Boolean,
        val hasCaptivePortal: Boolean,
        val backgroundPermitted: Boolean,
        val isManualMode: Boolean,
        val isMetered: Boolean = false,
    ) : SchedulerEvent

    data class ProbeCompleted(
        val operationId: Long,
        val context: AutoTuneContextFingerprint,
        val baseInternetOk: Boolean,
        val effectiveBlockedCount: Int,
        val isCancelled: Boolean,
        val minSuccessCooldownMs: Long = AutoTuneScheduler.MIN_RETRY_AFTER_FINISH_MS,
        val diagnosticError: Boolean = false,
    ) : SchedulerEvent

    data object PauseScope : SchedulerEvent

    data class Invalidate(
        val reason: String,
    ) : SchedulerEvent
}

sealed interface SchedulerEffect {
    data class LaunchProbe(
        val operationId: Long,
        val context: AutoTuneContextFingerprint,
        val isOneShotManual: Boolean,
        val requireFullSearch: Boolean,
        val scope: ProbeScope? = null,
    ) : SchedulerEffect

    data class ScheduleRetryTimer(
        val delayMs: Long,
        val deadlineMonoMs: Long,
    ) : SchedulerEffect

    data object CancelRetryTimer : SchedulerEffect
    data object CancelActiveProbe : SchedulerEffect

    data class PublishOutcome(
        val operationId: Long,
        val context: AutoTuneContextFingerprint,
        val isPartial: Boolean,
    ) : SchedulerEffect

    data class DropStaleResult(
        val operationId: Long,
        val reason: String,
    ) : SchedulerEffect
}

/** The clock, budget and operation IDs are inputs so the same events always produce the same decisions. */
object AutoTuneScheduler {
    const val MIN_RETRY_AFTER_FINISH_MS = 60_000L
    const val MIN_RETRY_AFTER_START_MS = 90_000L
    const val PARTIAL_SUPPRESS_MS = 10L * 60_000L
    const val DEGRADATION_FAILURE_THRESHOLD = 6

    fun partialSuppressDurationMs(consecutivePartialCount: Int): Long = when {
        consecutivePartialCount <= 1 -> PARTIAL_SUPPRESS_MS
        consecutivePartialCount == 2 -> PARTIAL_SUPPRESS_MS * 2L
        else -> PARTIAL_SUPPRESS_MS * 3L
    }

    fun reduce(
        state: SchedulerState,
        event: SchedulerEvent,
        monotonicNowMs: Long,
        budget: SchedulerBudget = SchedulerBudget(),
        nextOperationId: Long = state.lastOperationId + 1,
    ): Pair<SchedulerState, List<SchedulerEffect>> {
        val effects = mutableListOf<SchedulerEffect>()
        val now = monotonicNowMs

        fun stop(phase: AutoTunePhase, context: AutoTuneContextFingerprint?): SchedulerState {
            if (state.activeOperationId != null) effects += SchedulerEffect.CancelActiveProbe
            if (state.retryScheduled) effects += SchedulerEffect.CancelRetryTimer
            return SchedulerState(phase = phase, activeContext = context, lastOperationId = state.lastOperationId)
        }

        fun evaluate(
            signal: SchedulerEvent.SignalEvaluate,
            fromTimer: Boolean = false,
            initial: SchedulerState = state,
        ): SchedulerState {
            val ctx = signal.context
            if (!signal.hasNetwork || signal.hasCaptivePortal) return stop(AutoTunePhase.OFFLINE, ctx)
            val sameContext = initial.activeContext == ctx
            val manual = signal.isOneShotManual
            if (sameContext && initial.pendingIsOneShotManual) return initial
            if (!manual && (signal.isManualMode || !signal.backgroundPermitted)) {
                return stop(if (signal.isManualMode) AutoTunePhase.MANUAL_OVERRIDE else AutoTunePhase.IDLE, ctx)
            }
            val current = if (sameContext) initial else stop(AutoTunePhase.IDLE, ctx)
            val seeded = if (!sameContext && !manual && signal.externalCooldownUntilMonoMs > now) {
                current.copy(
                    partialSuppressUntilMonoMs = signal.externalCooldownUntilMonoMs,
                    nextRetryAllowedMonoMs = maxOf(current.nextRetryAllowedMonoMs, signal.externalCooldownUntilMonoMs),
                    consecutivePartialCount = signal.initialPartialStreak.coerceAtLeast(1),
                )
            } else {
                current
            }
            if (!manual && (budget.batterySaverActive || (signal.isMetered && !budget.meteredAllowed))) {
                if (seeded.activeOperationId != null && !seeded.pendingIsOneShotManual) {
                    effects += SchedulerEffect.CancelActiveProbe
                    if (seeded.retryScheduled && !fromTimer) effects += SchedulerEffect.CancelRetryTimer
                    return seeded.copy(
                        phase = AutoTunePhase.IDLE,
                        activeOperationId = null,
                        runningScope = null,
                        pendingIsOneShotManual = false,
                        interruptedRetry = null,
                        retryReason = null,
                    )
                }
                if (seeded.activeOperationId != null) return seeded
                if (seeded.retryScheduled && !fromTimer) effects += SchedulerEffect.CancelRetryTimer
                return seeded.copy(phase = AutoTunePhase.IDLE, retryReason = null)
            }
            if (seeded.activeOperationId != null) {
                if (manual && signal.scope == null && seeded.runningScope != null && !seeded.pendingIsOneShotManual) {
                    effects += SchedulerEffect.CancelActiveProbe
                } else {
                    return seeded
                }
            }
            // Scoped probes own a separate, bounded retry budget. A suspended
            // global timer is restored after the probe, even on a failed manual check.
            val scoped = signal.scope != null
            val degraded = seeded.degradedFailureStreak >= DEGRADATION_FAILURE_THRESHOLD
            if (!scoped && !manual && !degraded && !fromTimer && now < seeded.partialSuppressUntilMonoMs) {
                return seeded.copy(phase = AutoTunePhase.PARTIAL, retryReason = null)
            }
            if (!scoped && !manual && signal.hasFreshCache && !degraded && !seeded.retryScheduled && seeded.retriesInWindow == 0) {
                return seeded.copy(phase = AutoTunePhase.RESTORED_CACHE)
            }
            if (!scoped && !manual && seeded.retriesInWindow > budget.maxRetriesPerWindow &&
                now - seeded.windowStartedMonoMs < budget.windowMs
            ) return seeded

            if (!scoped && !manual && now < seeded.nextRetryAllowedMonoMs) {
                if (seeded.retryScheduled && !fromTimer) return seeded
                val reason = seeded.retryReason ?: if (degraded) RetryReason.DEGRADATION else RetryReason.EVALUATION
                effects += SchedulerEffect.ScheduleRetryTimer(seeded.nextRetryAllowedMonoMs - now, seeded.nextRetryAllowedMonoMs)
                return seeded.copy(phase = AutoTunePhase.DEGRADED_RETRY, retryReason = reason)
            }
            if (seeded.retryScheduled && !fromTimer) effects += SchedulerEffect.CancelRetryTimer
            effects += SchedulerEffect.LaunchProbe(nextOperationId, ctx, manual, requireFullSearch = manual || degraded || scoped, scope = signal.scope)
            return seeded.copy(
                phase = AutoTunePhase.PROBING,
                activeOperationId = nextOperationId,
                lastOperationId = nextOperationId,
                operationStartedMonoMs = now,
                pendingIsOneShotManual = manual,
                interruptedRetry = (seeded.retryReason ?: seeded.interruptedRetry).takeIf { manual || scoped },
                runningScope = signal.scope,
                retryReason = null,
            )
        }

        val next = when (event) {
            is SchedulerEvent.Invalidate -> stop(AutoTunePhase.IDLE, null)
            SchedulerEvent.PauseScope -> if (state.runningScope == null) state else {
                effects += SchedulerEffect.CancelActiveProbe
                val deadline = if (state.interruptedRetry != null) {
                    if (state.nextRetryAllowedMonoMs > now) state.nextRetryAllowedMonoMs
                    else now + MIN_RETRY_AFTER_FINISH_MS
                } else {
                    state.nextRetryAllowedMonoMs
                }
                if (state.interruptedRetry != null) {
                    effects += SchedulerEffect.ScheduleRetryTimer(deadline - now, deadline)
                }
                state.copy(
                    phase = if (state.interruptedRetry != null) AutoTunePhase.DEGRADED_RETRY else AutoTunePhase.IDLE,
                    activeOperationId = null, runningScope = null,
                    pendingIsOneShotManual = false, interruptedRetry = null,
                    retryReason = state.interruptedRetry, nextRetryAllowedMonoMs = deadline,
                )
            }
            is SchedulerEvent.SignalEvaluate -> evaluate(event)
            is SchedulerEvent.TimerFired -> {
                if (!state.retryScheduled || state.activeContext != event.context) return state to emptyList()
                evaluate(
                    SchedulerEvent.SignalEvaluate(
                        "retry", event.context, event.hasNetwork, event.hasCaptivePortal, event.backgroundPermitted,
                        hasFreshCache = false, isManualMode = event.isManualMode, isMetered = event.isMetered,
                    ),
                    fromTimer = true,
                )
            }
            is SchedulerEvent.DegradedObserved -> {
                if (event.isPolicyOrCancelOrOffline || state.activeContext != event.context ||
                    state.activeOperationId != null || event.isManualMode || !event.backgroundPermitted
                ) return state to emptyList()

                val streak = event.serviceFailureStreak ?: if (event.successes > 0) 0 else {
                    (state.degradedFailureStreak.toLong() + event.independentFailures.coerceAtLeast(0))
                        .coerceAtMost(DEGRADATION_FAILURE_THRESHOLD.toLong()).toInt()
                }
                val updated = state.copy(degradedFailureStreak = streak)
                if (streak >= DEGRADATION_FAILURE_THRESHOLD) {
                    // All automatic starts go through the same gates, including power and retry limits.
                    evaluate(
                        SchedulerEvent.SignalEvaluate(
                            "degraded", event.context, hasNetwork = true, hasCaptivePortal = false,
                            backgroundPermitted = event.backgroundPermitted, hasFreshCache = false,
                            isManualMode = event.isManualMode, isMetered = event.isMetered,
                        ),
                        initial = updated,
                    )
                } else if (updated.retryReason == RetryReason.DEGRADATION) {
                    effects += SchedulerEffect.CancelRetryTimer
                    val phase = when {
                        now < updated.partialSuppressUntilMonoMs -> AutoTunePhase.PARTIAL
                        updated.operationFinishedMonoMs > 0 -> AutoTunePhase.APPLIED
                        else -> AutoTunePhase.RESTORED_CACHE
                    }
                    updated.copy(retryReason = null, phase = phase)
                } else updated
            }
            is SchedulerEvent.ProbeCompleted -> complete(state, event, now, budget, effects)
        }
        return next to effects
    }

    private fun complete(
        state: SchedulerState,
        event: SchedulerEvent.ProbeCompleted,
        now: Long,
        budget: SchedulerBudget,
        effects: MutableList<SchedulerEffect>,
    ): SchedulerState {
        if (event.operationId != state.activeOperationId || event.context != state.activeContext) {
            effects += SchedulerEffect.DropStaleResult(event.operationId, "context_or_operation_mismatch")
            return state
        }
        val manual = state.pendingIsOneShotManual
        val finished = state.copy(
            activeOperationId = null,
            operationFinishedMonoMs = now,
            pendingIsOneShotManual = false,
            interruptedRetry = null,
            runningScope = null,
        )
        if (event.isCancelled) {
            val reason = state.interruptedRetry
            if (reason != null && (manual || state.runningScope != null)) {
                val deadline = if (state.nextRetryAllowedMonoMs > now) {
                    state.nextRetryAllowedMonoMs
                } else {
                    maxOf(state.operationStartedMonoMs + MIN_RETRY_AFTER_START_MS, now + MIN_RETRY_AFTER_FINISH_MS)
                }
                effects += SchedulerEffect.ScheduleRetryTimer(deadline - now, deadline)
                return finished.copy(
                    phase = AutoTunePhase.DEGRADED_RETRY,
                    retryReason = reason,
                    nextRetryAllowedMonoMs = deadline,
                )
            }
            return finished.copy(phase = AutoTunePhase.IDLE)
        }
        if (state.runningScope != null || (manual && state.interruptedRetry != null &&
                (event.diagnosticError || !event.baseInternetOk))) {
            val publish = event.baseInternetOk && !event.diagnosticError
            val partial = event.effectiveBlockedCount > 0 || now < state.partialSuppressUntilMonoMs
            if (publish) effects += SchedulerEffect.PublishOutcome(event.operationId, event.context, partial)
            val reason = state.interruptedRetry
            val deadline = when {
                reason == null -> state.nextRetryAllowedMonoMs
                state.nextRetryAllowedMonoMs > now -> state.nextRetryAllowedMonoMs
                else -> maxOf(state.operationStartedMonoMs + MIN_RETRY_AFTER_START_MS, now + MIN_RETRY_AFTER_FINISH_MS)
            }
            if (reason != null) effects += SchedulerEffect.ScheduleRetryTimer(deadline - now, deadline)
            return finished.copy(
                phase = when {
                    reason != null && !event.baseInternetOk && !event.diagnosticError -> AutoTunePhase.OFFLINE
                    reason != null -> AutoTunePhase.DEGRADED_RETRY
                    !event.baseInternetOk && !event.diagnosticError -> AutoTunePhase.OFFLINE
                    event.diagnosticError -> AutoTunePhase.IDLE
                    partial -> AutoTunePhase.PARTIAL
                    else -> AutoTunePhase.APPLIED
                },
                retryReason = reason,
                nextRetryAllowedMonoMs = deadline,
            )
        }
        val earliest = state.operationStartedMonoMs + MIN_RETRY_AFTER_START_MS
        if (!event.baseInternetOk || event.diagnosticError) {
            val phase = if (event.diagnosticError) AutoTunePhase.DEGRADED_RETRY else AutoTunePhase.OFFLINE
            if (manual) return finished.copy(phase = if (event.diagnosticError) AutoTunePhase.IDLE else phase)
            val inWindow = state.retriesInWindow > 0 && now - state.windowStartedMonoMs < budget.windowMs
            val count = if (inWindow) state.retriesInWindow + 1 else 1
            val start = if (inWindow) state.windowStartedMonoMs else now
            val withinBudget = count <= budget.maxRetriesPerWindow
            val backoff = MIN_RETRY_AFTER_FINISH_MS shl (count - 1).coerceAtMost(3)
            val deadline = maxOf(earliest, now + backoff, if (withinBudget) 0L else start + budget.windowMs)
            if (withinBudget) effects += SchedulerEffect.ScheduleRetryTimer(deadline - now, deadline)
            return finished.copy(
                phase = if (!withinBudget && event.diagnosticError) AutoTunePhase.IDLE else phase,
                nextRetryAllowedMonoMs = deadline,
                retriesInWindow = count,
                windowStartedMonoMs = start,
                retryReason = if (withinBudget) RetryReason.FAILURE else null,
            )
        }

        val partial = event.effectiveBlockedCount > 0
        val nextPartialCount = if (partial) state.consecutivePartialCount + 1 else 0
        val suppressUntil = if (partial) now + partialSuppressDurationMs(nextPartialCount) else 0L
        effects += SchedulerEffect.PublishOutcome(event.operationId, event.context, partial)
        return finished.copy(
            phase = if (partial) AutoTunePhase.PARTIAL else AutoTunePhase.APPLIED,
            nextRetryAllowedMonoMs = when {
                partial -> maxOf(earliest, now + event.minSuccessCooldownMs, suppressUntil)
                manual -> 0L
                else -> maxOf(earliest, now + event.minSuccessCooldownMs)
            },
            partialSuppressUntilMonoMs = suppressUntil,
            consecutivePartialCount = nextPartialCount,
            retriesInWindow = 0,
            windowStartedMonoMs = 0,
            degradedFailureStreak = 0,
        )
    }
}

/** Process-scoped partial-unblocking cooldown registry surviving VPN restarts and network generation bumps. */
internal class NetworkPartialCooldownRegistry {
    data class Key(
        val networkKey: String,
        val profileId: String,
        val userRevision: Long,
        val consentRevision: Long,
    )

    data class Entry(
        val suppressUntilMonoMs: Long,
        val consecutivePartialCount: Int,
        val blockedCategories: Set<String>,
    )

    private val entries = mutableMapOf<Key, Entry>()

    @Synchronized
    fun recordPartial(
        key: Key,
        suppressUntilMonoMs: Long,
        consecutivePartialCount: Int,
        blockedCategories: Set<String>,
    ) {
        entries[key] = Entry(
            suppressUntilMonoMs = suppressUntilMonoMs,
            consecutivePartialCount = consecutivePartialCount.coerceAtLeast(1),
            blockedCategories = blockedCategories.map { it.lowercase() }.toSet(),
        )
    }

    @Synchronized
    fun activeEntry(key: Key, nowMonoMs: Long): Entry? {
        val entry = entries[key] ?: return null
        if (nowMonoMs >= entry.suppressUntilMonoMs) {
            entries.remove(key)
            return null
        }
        return entry
    }

    @Synchronized
    fun clear(key: Key) {
        entries.remove(key)
    }

    @Synchronized
    fun clearForNetwork(networkKey: String) {
        entries.keys.removeAll { it.networkKey == networkKey }
    }

    @Synchronized
    fun clearAll() {
        entries.clear()
    }
}
