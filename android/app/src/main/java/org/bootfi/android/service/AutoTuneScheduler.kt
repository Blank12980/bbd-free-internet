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

data class SchedulerState(
    val phase: AutoTunePhase = AutoTunePhase.IDLE,
    val activeOperationId: Long? = null,
    val activeContext: AutoTuneContextFingerprint? = null,
    val operationStartedMonoMs: Long = 0L,
    val operationFinishedMonoMs: Long = 0L,
    val nextRetryAllowedMonoMs: Long = 0L,
    val partialSuppressUntilMonoMs: Long = 0L,
    val retriesInWindow: Int = 0,
    val windowStartedMonoMs: Long = 0L,
    val retryScheduled: Boolean = false,
    val pendingIsOneShotManual: Boolean = false,
    val degradedFailureStreak: Int = 0,
    val pendingCoalescedReason: String? = null,
)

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
    ) : SchedulerEvent

    data class DegradedObserved(
        val independentFailures: Int,
        val successes: Int,
        val isPolicyOrCancelOrOffline: Boolean,
        val context: AutoTuneContextFingerprint,
        val backgroundPermitted: Boolean,
        val isManualMode: Boolean,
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
    ) : SchedulerEvent

    data class Invalidate(
        val reason: String,
    ) : SchedulerEvent
}

sealed interface SchedulerEffect {
    data class LaunchProbe(
        val operationId: Long,
        val context: AutoTuneContextFingerprint,
        val isOneShotManual: Boolean,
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

/**
 * Pure deterministic Auto-Tune scheduler state machine (`B11`, `T11`).
 * Guarantees:
 * 1. Fresh-cache short-circuit never hides active session degradation (`>= 6` independent failures, 0 successes).
 * 2. Monotonic retry timing respects `max(finished + 60s, started + 90s, partialSuppress, budget)`.
 * 3. Early wakeup reschedules the remaining interval instead of dropping retries.
 * 4. One-shot manual probe never escalates to background retries.
 * 5. Coalesces concurrent signals cleanly and rejects stale `(operationId, context)` completions.
 */
object AutoTuneScheduler {
    const val MIN_RETRY_AFTER_FINISH_MS = 60_000L
    const val MIN_RETRY_AFTER_START_MS = 90_000L
    const val PARTIAL_SUPPRESS_MS = 10L * 60L * 1000L
    const val DEGRADATION_FAILURE_THRESHOLD = 6

    fun reduce(
        state: SchedulerState,
        event: SchedulerEvent,
        monotonicNowMs: Long,
        budget: SchedulerBudget = SchedulerBudget(),
        nextOperationId: Long = (state.activeOperationId ?: 0L) + 1L,
    ): Pair<SchedulerState, List<SchedulerEffect>> = when (event) {
        is SchedulerEvent.Invalidate -> {
            val effects = buildList {
                if (state.activeOperationId != null) add(SchedulerEffect.CancelActiveProbe)
                if (state.retryScheduled) add(SchedulerEffect.CancelRetryTimer)
            }
            val next = state.copy(
                phase = AutoTunePhase.IDLE,
                activeOperationId = null,
                retryScheduled = false,
                pendingIsOneShotManual = false,
                degradedFailureStreak = 0,
                pendingCoalescedReason = null,
            )
            next to effects
        }

        is SchedulerEvent.SignalEvaluate -> {
            if (!event.hasNetwork || event.hasCaptivePortal) {
                val effects = buildList {
                    if (state.activeOperationId != null) add(SchedulerEffect.CancelActiveProbe)
                    if (state.retryScheduled) add(SchedulerEffect.CancelRetryTimer)
                }
                state.copy(
                    phase = AutoTunePhase.OFFLINE,
                    activeOperationId = null,
                    retryScheduled = false,
                ) to effects
            } else if (event.isManualMode && !event.isOneShotManual) {
                state.copy(phase = AutoTunePhase.MANUAL_OVERRIDE) to emptyList()
            } else if (!event.isOneShotManual && !event.backgroundPermitted) {
                state.copy(phase = AutoTunePhase.IDLE) to emptyList()
            } else if (!event.isOneShotManual && (budget.batterySaverActive || (event.isMetered && !budget.meteredAllowed))) {
                state.copy(phase = AutoTunePhase.IDLE) to emptyList()
            } else if (state.activeOperationId != null && state.activeContext == event.context) {
                // Single-flight coalescing: already probing the exact same context.
                state.copy(pendingCoalescedReason = event.reason) to emptyList()
            } else if (!event.isOneShotManual && event.hasFreshCache && state.degradedFailureStreak < DEGRADATION_FAILURE_THRESHOLD) {
                state.copy(
                    phase = AutoTunePhase.RESTORED_CACHE,
                    activeContext = event.context,
                ) to emptyList()
            } else if (!event.isOneShotManual && monotonicNowMs < state.nextRetryAllowedMonoMs) {
                val remaining = (state.nextRetryAllowedMonoMs - monotonicNowMs).coerceAtLeast(1L)
                state.copy(
                    phase = AutoTunePhase.DEGRADED_RETRY,
                    activeContext = event.context,
                    retryScheduled = true,
                ) to listOf(
                    SchedulerEffect.ScheduleRetryTimer(remaining, state.nextRetryAllowedMonoMs),
                )
            } else {
                val effects = buildList {
                    if (state.activeOperationId != null) add(SchedulerEffect.CancelActiveProbe)
                    if (state.retryScheduled) add(SchedulerEffect.CancelRetryTimer)
                    add(
                        SchedulerEffect.LaunchProbe(
                            operationId = nextOperationId,
                            context = event.context,
                            isOneShotManual = event.isOneShotManual,
                        ),
                    )
                }
                state.copy(
                    phase = AutoTunePhase.PROBING,
                    activeOperationId = nextOperationId,
                    activeContext = event.context,
                    operationStartedMonoMs = monotonicNowMs,
                    retryScheduled = false,
                    pendingIsOneShotManual = event.isOneShotManual,
                    pendingCoalescedReason = null,
                ) to effects
            }
        }

        is SchedulerEvent.DegradedObserved -> {
            if (event.isPolicyOrCancelOrOffline || event.context != state.activeContext) {
                state to emptyList()
            } else if (event.successes > 0) {
                state.copy(degradedFailureStreak = 0) to emptyList()
            } else {
                val nextStreak = state.degradedFailureStreak + event.independentFailures.coerceAtLeast(0)
                if (nextStreak >= DEGRADATION_FAILURE_THRESHOLD &&
                    !event.isManualMode &&
                    event.backgroundPermitted &&
                    state.activeOperationId == null
                ) {
                    if (monotonicNowMs < state.nextRetryAllowedMonoMs) {
                        val remaining = (state.nextRetryAllowedMonoMs - monotonicNowMs).coerceAtLeast(1L)
                        state.copy(
                            degradedFailureStreak = nextStreak,
                            phase = AutoTunePhase.DEGRADED_RETRY,
                            retryScheduled = true,
                        ) to listOf(
                            SchedulerEffect.ScheduleRetryTimer(remaining, state.nextRetryAllowedMonoMs),
                        )
                    } else {
                        state.copy(
                            degradedFailureStreak = nextStreak,
                            phase = AutoTunePhase.PROBING,
                            activeOperationId = nextOperationId,
                            operationStartedMonoMs = monotonicNowMs,
                            retryScheduled = false,
                            pendingIsOneShotManual = false,
                        ) to listOf(
                            SchedulerEffect.LaunchProbe(
                                operationId = nextOperationId,
                                context = event.context,
                                isOneShotManual = false,
                            ),
                        )
                    }
                } else {
                    state.copy(degradedFailureStreak = nextStreak) to emptyList()
                }
            }
        }

        is SchedulerEvent.TimerFired -> {
            if (!state.retryScheduled ||
                !event.hasNetwork ||
                event.hasCaptivePortal ||
                !event.backgroundPermitted ||
                event.isManualMode ||
                event.context != state.activeContext ||
                budget.batterySaverActive ||
                (event.isMetered && !budget.meteredAllowed)
            ) {
                state.copy(retryScheduled = false) to emptyList()
            } else if (monotonicNowMs < state.nextRetryAllowedMonoMs) {
                // Early wake-up: reschedule remaining interval rather than losing retry (`B11`, `T11`).
                val remaining = (state.nextRetryAllowedMonoMs - monotonicNowMs).coerceAtLeast(1L)
                state.copy(retryScheduled = true) to listOf(
                    SchedulerEffect.ScheduleRetryTimer(remaining, state.nextRetryAllowedMonoMs),
                )
            } else {
                state.copy(
                    phase = AutoTunePhase.PROBING,
                    activeOperationId = nextOperationId,
                    operationStartedMonoMs = monotonicNowMs,
                    retryScheduled = false,
                    pendingIsOneShotManual = false,
                ) to listOf(
                    SchedulerEffect.LaunchProbe(
                        operationId = nextOperationId,
                        context = event.context,
                        isOneShotManual = false,
                    ),
                )
            }
        }

        is SchedulerEvent.ProbeCompleted -> {
            if (state.activeOperationId != event.operationId || state.activeContext != event.context) {
                state to listOf(
                    SchedulerEffect.DropStaleResult(event.operationId, "context_or_operation_mismatch"),
                )
            } else if (event.isCancelled) {
                state.copy(
                    phase = AutoTunePhase.IDLE,
                    activeOperationId = null,
                    operationFinishedMonoMs = monotonicNowMs,
                    pendingIsOneShotManual = false,
                ) to emptyList()
            } else if (!event.baseInternetOk) {
                val windowActive = (monotonicNowMs - state.windowStartedMonoMs) < budget.windowMs
                val nextRetries = if (windowActive) state.retriesInWindow + 1 else 1
                val nextWindowStart = if (windowActive) state.windowStartedMonoMs else monotonicNowMs
                val deadline = maxOf(
                    monotonicNowMs + MIN_RETRY_AFTER_FINISH_MS,
                    state.operationStartedMonoMs + MIN_RETRY_AFTER_START_MS,
                )
                val shouldScheduleRetry = !state.pendingIsOneShotManual && nextRetries <= budget.maxRetriesPerWindow
                val effects = if (shouldScheduleRetry) {
                    listOf(SchedulerEffect.ScheduleRetryTimer(deadline - monotonicNowMs, deadline))
                } else {
                    emptyList()
                }
                state.copy(
                    phase = AutoTunePhase.OFFLINE,
                    activeOperationId = null,
                    operationFinishedMonoMs = monotonicNowMs,
                    nextRetryAllowedMonoMs = deadline,
                    retriesInWindow = nextRetries,
                    windowStartedMonoMs = nextWindowStart,
                    retryScheduled = shouldScheduleRetry,
                    pendingIsOneShotManual = false,
                ) to effects
            } else {
                val isPartial = event.effectiveBlockedCount > 0
                val partialCooldown = if (isPartial) monotonicNowMs + PARTIAL_SUPPRESS_MS else 0L
                val minCooldown = maxOf(
                    monotonicNowMs + event.minSuccessCooldownMs,
                    state.operationStartedMonoMs + MIN_RETRY_AFTER_START_MS,
                    partialCooldown,
                )
                state.copy(
                    phase = if (isPartial) AutoTunePhase.PARTIAL else AutoTunePhase.APPLIED,
                    activeOperationId = null,
                    operationFinishedMonoMs = monotonicNowMs,
                    nextRetryAllowedMonoMs = if (state.pendingIsOneShotManual) 0L else minCooldown,
                    partialSuppressUntilMonoMs = partialCooldown,
                    retriesInWindow = 0,
                    degradedFailureStreak = 0,
                    pendingIsOneShotManual = false,
                ) to listOf(
                    SchedulerEffect.PublishOutcome(
                        operationId = event.operationId,
                        context = event.context,
                        isPartial = isPartial,
                    ),
                )
            }
        }
    }
}
