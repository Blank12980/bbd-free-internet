package org.bootfi.android.service

enum class VpnRunState {
    STOPPED,
    AWAITING_PERMISSION,
    STARTING,
    RUNNING,
    RECONFIGURING,
    STOPPING,
    DEGRADED_BLOCKING,
    ERROR,
}

enum class VpnStopReason {
    NONE,
    USER_STOP,
    REVOKED_BY_SYSTEM,
    ERROR,
    RECOVERY_REQUIRED,
    KEYSTORE_LOCKED,
}

enum class LifecycleCommand {
    START,
    STOP_USER,
    REVOKE_SYSTEM,
    RELOAD_POLICY,
}

data class VpnLifecycleState(
    val runState: VpnRunState = VpnRunState.STOPPED,
    val stopReason: VpnStopReason = VpnStopReason.NONE,
    val sessionId: Long? = null,
    val activeCommandId: Long = 0L,
    val stopRequestedDuringStart: Boolean = false,
)

/**
 * Pure serialized state transition rules for `BootfiVpnService` (`B12`, `T12`).
 */
object VpnLifecycleStateMachine {
    fun isRunningOrTransitioning(state: VpnRunState): Boolean = when (state) {
        VpnRunState.STARTING,
        VpnRunState.RUNNING,
        VpnRunState.RECONFIGURING,
        VpnRunState.DEGRADED_BLOCKING,
        -> true
        VpnRunState.STOPPED,
        VpnRunState.AWAITING_PERMISSION,
        VpnRunState.STOPPING,
        VpnRunState.ERROR,
        -> false
    }

    fun onStartRequested(current: VpnLifecycleState, commandId: Long, hasConsent: Boolean): VpnLifecycleState {
        if (!hasConsent) {
            return current.copy(
                runState = VpnRunState.AWAITING_PERMISSION,
                stopReason = VpnStopReason.NONE,
                sessionId = null,
                activeCommandId = commandId,
                stopRequestedDuringStart = false,
            )
        }
        if (current.runState == VpnRunState.RUNNING ||
            current.runState == VpnRunState.DEGRADED_BLOCKING ||
            current.runState == VpnRunState.STARTING ||
            current.runState == VpnRunState.RECONFIGURING
        ) {
            // Idempotent start: never spawn a second concurrent session.
            return current
        }
        return current.copy(
            runState = VpnRunState.STARTING,
            stopReason = VpnStopReason.NONE,
            activeCommandId = commandId,
            stopRequestedDuringStart = false,
        )
    }

    fun onStartSucceeded(
        current: VpnLifecycleState,
        commandId: Long,
        sessionId: Long,
    ): VpnLifecycleState {
        if (current.stopRequestedDuringStart ||
            current.runState == VpnRunState.STOPPING ||
            current.runState == VpnRunState.STOPPED ||
            current.activeCommandId != commandId
        ) {
            return current.copy(
                runState = VpnRunState.STOPPED,
                sessionId = null,
                stopRequestedDuringStart = false,
            )
        }
        return current.copy(
            runState = VpnRunState.RUNNING,
            stopReason = VpnStopReason.NONE,
            sessionId = sessionId,
            stopRequestedDuringStart = false,
        )
    }

    fun onStopRequested(
        current: VpnLifecycleState,
        commandId: Long,
        revokedBySystem: Boolean,
    ): VpnLifecycleState {
        val reason = if (revokedBySystem) VpnStopReason.REVOKED_BY_SYSTEM else VpnStopReason.USER_STOP
        val cancelledStart = current.runState == VpnRunState.STARTING
        return current.copy(
            runState = VpnRunState.STOPPING,
            stopReason = reason,
            activeCommandId = commandId,
            stopRequestedDuringStart = cancelledStart,
        )
    }

    fun onStopCompleted(
        current: VpnLifecycleState,
        revokedBySystem: Boolean,
    ): VpnLifecycleState {
        val reason = if (revokedBySystem || current.stopReason == VpnStopReason.REVOKED_BY_SYSTEM) {
            VpnStopReason.REVOKED_BY_SYSTEM
        } else if (current.stopReason == VpnStopReason.NONE) {
            VpnStopReason.USER_STOP
        } else {
            current.stopReason
        }
        return current.copy(
            runState = if (reason == VpnStopReason.REVOKED_BY_SYSTEM) {
                VpnRunState.AWAITING_PERMISSION
            } else {
                VpnRunState.STOPPED
            },
            stopReason = reason,
            sessionId = null,
            stopRequestedDuringStart = false,
        )
    }

    fun onStartOrReconfigureError(
        current: VpnLifecycleState,
        reason: VpnStopReason,
    ): VpnLifecycleState = current.copy(
        runState = if (reason == VpnStopReason.REVOKED_BY_SYSTEM) {
            VpnRunState.AWAITING_PERMISSION
        } else {
            VpnRunState.ERROR
        },
        stopReason = reason,
        sessionId = null,
        stopRequestedDuringStart = false,
    )
}
