package org.bootfi.android.service

import org.bootfi.android.model.ProfileConfig

enum class ApplyPhase {
    SAVED_STOPPED,
    APPLYING,
    APPLIED_UNVERIFIED,
    OBSERVING,
    CONFIRMED,
    APPLY_FAILED,
    RECOVERY_REQUIRED,
}

data class ApplyAttempt(
    val attemptId: Long,
    val sessionId: Long,
    val profileId: String,
    val desiredRevision: Long,
    val profileSnapshot: ProfileConfig,
    val networkGeneration: Long,
    val startedAtMonoMs: Long,
)

data class ApplyStatusSnapshot(
    val phase: ApplyPhase = ApplyPhase.SAVED_STOPPED,
    val desiredProfileId: String = "",
    val desiredRevision: Long = 0L,
    val appliedProfileId: String? = null,
    val appliedRevision: Long? = null,
    val confirmedProfileId: String? = null,
    val confirmedRevision: Long? = null,
    val policyVersion: Long = 0L,
    val lastApplyError: String? = null,
    val observationStartedAtMonoMs: Long? = null,
    val observationElapsedMs: Long = 0L,
    val hasRequiredEvidence: Boolean = false,
)

data class ObservationInput(
    val networkGeneration: Long,
    val baseNetworkAvailable: Boolean,
    val activeOrCompletedUsefulBytes: Long,
    val healthyOrWorkingNodes: Int,
    val criticalFailureCount: Int,
    val policyBlockCount: Long, // Explicit policy blocks do NOT fail observation!
    val unhealthyNodes: Int = 0, // Current point-in-time gauge of COOLDOWN/NEEDS_FIX nodes
)

sealed class ObservationDecision {
    data object NoChange : ObservationDecision()
    data class PromoteToConfirmed(val snapshot: ProfileConfig, val policyVersion: Long) : ObservationDecision()
}

/**
 * Pure JVM-testable state machine separating desired, applied, and confirmed profile revisions (`B04`).
 * Never promotes an applied snapshot to last-known-good until `OBSERVATION_CONFIRM_MS` passes
 * continuously without critical failure and with positive traffic/reachability evidence.
 */
class ProfileApplyTracker(
    private val monoClockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val confirmWindowMs: Long = OBSERVATION_CONFIRM_MS,
) {
    private var nextAttemptId = 1L
    private var activeAttempt: ApplyAttempt? = null
    private var baselineUsefulBytes: Long = 0L
    private var baselineCriticalFailures: Int = 0
    private var lastObservedCriticalFailures: Int = 0
    private var state = ApplyStatusSnapshot()

    @Synchronized
    fun snapshot(): ApplyStatusSnapshot = state

    @Synchronized
    fun onRecoveryRequired() {
        activeAttempt = null
        state = state.copy(
            phase = ApplyPhase.RECOVERY_REQUIRED,
            appliedProfileId = null,
            appliedRevision = null,
            observationStartedAtMonoMs = null,
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
    }

    @Synchronized
    fun onDesiredProfileChanged(
        profile: ProfileConfig,
        serviceRunning: Boolean,
    ) {
        val prevConfirmedId = if (state.confirmedProfileId == profile.profileId) state.confirmedProfileId else null
        val prevConfirmedRev = if (state.confirmedProfileId == profile.profileId) state.confirmedRevision else null
        val nextPhase = when {
            state.phase == ApplyPhase.RECOVERY_REQUIRED -> ApplyPhase.RECOVERY_REQUIRED
            !serviceRunning -> ApplyPhase.SAVED_STOPPED
            else -> state.phase
        }
        state = state.copy(
            phase = nextPhase,
            desiredProfileId = profile.profileId,
            desiredRevision = profile.revision,
            confirmedProfileId = prevConfirmedId,
            confirmedRevision = prevConfirmedRev,
            observationStartedAtMonoMs = if (serviceRunning && state.appliedRevision == profile.revision) {
                state.observationStartedAtMonoMs
            } else {
                null
            },
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
    }

    @Synchronized
    fun onLoadedConfirmed(profileId: String?, revision: Long?) {
        state = state.copy(
            confirmedProfileId = profileId,
            confirmedRevision = revision,
        )
    }

    @Synchronized
    fun beginApply(
        sessionId: Long,
        profile: ProfileConfig,
        networkGeneration: Long,
    ): ApplyAttempt {
        val attempt = ApplyAttempt(
            attemptId = nextAttemptId++,
            sessionId = sessionId,
            profileId = profile.profileId,
            desiredRevision = profile.revision,
            profileSnapshot = profile,
            networkGeneration = networkGeneration,
            startedAtMonoMs = monoClockMs(),
        )
        activeAttempt = attempt
        state = state.copy(
            phase = ApplyPhase.APPLYING,
            desiredProfileId = profile.profileId,
            desiredRevision = profile.revision,
            lastApplyError = null,
            observationStartedAtMonoMs = null,
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
        return attempt
    }

    @Synchronized
    fun onApplySucceeded(
        attempt: ApplyAttempt,
        policyVersion: Long,
        initialUsefulBytes: Long = 0L,
        initialCriticalFailures: Int = 0,
    ): Boolean {
        val cur = activeAttempt ?: return false
        if (cur.attemptId != attempt.attemptId) return false
        if (state.desiredProfileId != attempt.profileId || state.desiredRevision != attempt.desiredRevision) {
            // A newer desired revision superseded this apply attempt! Keep applied truth accurate,
            // do NOT confirm or overwrite desiredRevision.
            state = state.copy(
                phase = ApplyPhase.APPLIED_UNVERIFIED,
                appliedProfileId = attempt.profileId,
                appliedRevision = attempt.desiredRevision,
                policyVersion = policyVersion,
                observationStartedAtMonoMs = null,
                observationElapsedMs = 0L,
                hasRequiredEvidence = false,
            )
            return false
        }
        baselineUsefulBytes = initialUsefulBytes
        baselineCriticalFailures = initialCriticalFailures
        lastObservedCriticalFailures = initialCriticalFailures
        val now = monoClockMs()
        state = state.copy(
            phase = ApplyPhase.APPLIED_UNVERIFIED,
            appliedProfileId = attempt.profileId,
            appliedRevision = attempt.desiredRevision,
            policyVersion = policyVersion,
            lastApplyError = null,
            observationStartedAtMonoMs = now,
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
        return true
    }

    @Synchronized
    fun onApplyFailed(
        attempt: ApplyAttempt?,
        errorCode: String,
        previousInterfaceStillAlive: Boolean,
    ) {
        if (attempt != null && activeAttempt != null && activeAttempt?.attemptId != attempt.attemptId) {
            return
        }
        activeAttempt = null
        state = state.copy(
            phase = ApplyPhase.APPLY_FAILED,
            appliedProfileId = if (previousInterfaceStillAlive) state.appliedProfileId else null,
            appliedRevision = if (previousInterfaceStillAlive) state.appliedRevision else null,
            lastApplyError = errorCode,
            observationStartedAtMonoMs = null,
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
    }

    @Synchronized
    fun onSessionStopped() {
        activeAttempt = null
        state = state.copy(
            phase = if (state.phase == ApplyPhase.RECOVERY_REQUIRED) {
                ApplyPhase.RECOVERY_REQUIRED
            } else {
                ApplyPhase.SAVED_STOPPED
            },
            appliedProfileId = null,
            appliedRevision = null,
            policyVersion = 0L,
            observationStartedAtMonoMs = null,
            observationElapsedMs = 0L,
            hasRequiredEvidence = false,
        )
    }

    @Synchronized
    fun onObservationTick(input: ObservationInput): ObservationDecision {
        val cur = activeAttempt ?: return ObservationDecision.NoChange
        if (state.phase == ApplyPhase.CONFIRMED) return ObservationDecision.NoChange
        if (state.phase != ApplyPhase.APPLIED_UNVERIFIED && state.phase != ApplyPhase.OBSERVING) {
            return ObservationDecision.NoChange
        }
        if (state.appliedProfileId != state.desiredProfileId ||
            state.appliedRevision != state.desiredRevision ||
            cur.profileId != state.desiredProfileId ||
            cur.desiredRevision != state.desiredRevision
        ) {
            return ObservationDecision.NoChange
        }

        val now = monoClockMs()

        // Network change or offline resets the observation window without counting as a failure.
        if (!input.baseNetworkAvailable) {
            state = state.copy(
                phase = ApplyPhase.APPLIED_UNVERIFIED,
                observationStartedAtMonoMs = null,
                observationElapsedMs = 0L,
                hasRequiredEvidence = false,
            )
            return ObservationDecision.NoChange
        }
        if (input.networkGeneration != cur.networkGeneration) {
            activeAttempt = cur.copy(networkGeneration = input.networkGeneration)
            baselineUsefulBytes = input.activeOrCompletedUsefulBytes
            baselineCriticalFailures = input.criticalFailureCount
            lastObservedCriticalFailures = input.criticalFailureCount
            state = state.copy(
                phase = ApplyPhase.APPLIED_UNVERIFIED,
                observationStartedAtMonoMs = now,
                observationElapsedMs = 0L,
                hasRequiredEvidence = false,
            )
            return ObservationDecision.NoChange
        }

        // Critical failure or currently unhealthy node resets the continuous 60-second window (explicit policy blocks do NOT!).
        if (input.activeOrCompletedUsefulBytes < baselineUsefulBytes) {
            baselineUsefulBytes = 0L
        }
        val counterReset = input.criticalFailureCount < lastObservedCriticalFailures
        val newCriticalFailures = if (counterReset) {
            input.criticalFailureCount > 0
        } else {
            input.criticalFailureCount > lastObservedCriticalFailures
        }
        if (counterReset && !newCriticalFailures) {
            lastObservedCriticalFailures = input.criticalFailureCount
            baselineCriticalFailures = input.criticalFailureCount
        }
        if (input.unhealthyNodes > 0 || newCriticalFailures) {
            lastObservedCriticalFailures = input.criticalFailureCount
            baselineCriticalFailures = input.criticalFailureCount
            baselineUsefulBytes = input.activeOrCompletedUsefulBytes
            state = state.copy(
                phase = ApplyPhase.APPLIED_UNVERIFIED,
                observationStartedAtMonoMs = now,
                observationElapsedMs = 0L,
                hasRequiredEvidence = false,
            )
            return ObservationDecision.NoChange
        }

        val startMs = state.observationStartedAtMonoMs ?: run {
            baselineUsefulBytes = input.activeOrCompletedUsefulBytes
            baselineCriticalFailures = input.criticalFailureCount
            lastObservedCriticalFailures = input.criticalFailureCount
            val hasEvidenceNow = input.healthyOrWorkingNodes > 0
            state = state.copy(
                phase = if (hasEvidenceNow) ApplyPhase.OBSERVING else ApplyPhase.APPLIED_UNVERIFIED,
                observationStartedAtMonoMs = now,
                observationElapsedMs = 0L,
                hasRequiredEvidence = hasEvidenceNow,
            )
            return ObservationDecision.NoChange
        }

        val usefulDelta = (input.activeOrCompletedUsefulBytes - baselineUsefulBytes).coerceAtLeast(0L)
        val hasEvidence = usefulDelta > 0L || input.healthyOrWorkingNodes > 0

        val elapsed = (now - startMs).coerceAtLeast(0L)
        if (!hasEvidence) {
            state = state.copy(
                phase = ApplyPhase.APPLIED_UNVERIFIED,
                observationElapsedMs = elapsed,
                hasRequiredEvidence = false,
            )
            return ObservationDecision.NoChange
        }

        if (elapsed >= confirmWindowMs) {
            state = state.copy(
                phase = ApplyPhase.CONFIRMED,
                confirmedProfileId = cur.profileId,
                confirmedRevision = cur.desiredRevision,
                observationElapsedMs = elapsed,
                hasRequiredEvidence = true,
            )
            return ObservationDecision.PromoteToConfirmed(
                snapshot = cur.profileSnapshot,
                policyVersion = state.policyVersion,
            )
        }

        state = state.copy(
            phase = ApplyPhase.OBSERVING,
            observationElapsedMs = elapsed,
            hasRequiredEvidence = true,
        )
        return ObservationDecision.NoChange
    }

    companion object {
        const val OBSERVATION_CONFIRM_MS = 60_000L
    }
}
