package org.bootfi.android.service

import org.bootfi.android.model.ProfileLoadResult

enum class SurfacePrimaryAction {
    START_VPN,
    STOP_VPN,
    REQUEST_VPN_CONSENT,
    OPEN_RECOVERY,
    UNLOCK_KEYSTORE_RETRY,
    NONE_BUSY,
}

data class SurfaceStatusProjection(
    val runState: VpnRunState,
    val stopReason: VpnStopReason,
    val isActiveOrTransitioning: Boolean,
    val hasPendingUnappliedRevision: Boolean,
    val desiredRevision: Long,
    val appliedRevision: Long?,
    val confirmedRevision: Long?,
    val primaryAction: SurfacePrimaryAction,
    val tileActive: Boolean,
    val tileClickable: Boolean,
    val lockScreenPublicSummaryKey: String,
)

/**
 * Single projection of `ServiceSnapshot` + `ProfileLoadResult` + VPN consent shared across
 * `HomeScreen`, `BootfiQuickTileService`, `BootfiVpnService` notifications, and `DeveloperSection` (`U13`).
 */
object BootfiSurfaceProjection {
    fun project(
        service: ServiceSnapshot,
        profileLoadResult: ProfileLoadResult,
        hasVpnConsent: Boolean,
    ): SurfaceStatusProjection {
        val needsRecovery = profileLoadResult is ProfileLoadResult.NeedsRecovery ||
            profileLoadResult is ProfileLoadResult.UnsupportedVersion ||
            profileLoadResult is ProfileLoadResult.StorageUnavailable ||
            service.stopReason == VpnStopReason.RECOVERY_REQUIRED

        val keystoreLocked = service.stopReason == VpnStopReason.KEYSTORE_LOCKED
        val isBusy = service.runState == VpnRunState.STARTING ||
            service.runState == VpnRunState.RECONFIGURING ||
            service.runState == VpnRunState.STOPPING

        val isRunning = service.runState == VpnRunState.RUNNING ||
            service.runState == VpnRunState.DEGRADED_BLOCKING

        val primaryAction = when {
            needsRecovery -> SurfacePrimaryAction.OPEN_RECOVERY
            keystoreLocked -> SurfacePrimaryAction.UNLOCK_KEYSTORE_RETRY
            isBusy -> SurfacePrimaryAction.NONE_BUSY
            isRunning -> SurfacePrimaryAction.STOP_VPN
            !hasVpnConsent || service.runState == VpnRunState.AWAITING_PERMISSION ||
                service.stopReason == VpnStopReason.REVOKED_BY_SYSTEM ->
                SurfacePrimaryAction.REQUEST_VPN_CONSENT
            else -> SurfacePrimaryAction.START_VPN
        }

        val apply = service.applyStatus
        val hasPendingRevision = isRunning &&
            apply.appliedRevision != null &&
            apply.desiredRevision > 0L &&
            (apply.appliedProfileId != apply.desiredProfileId || apply.appliedRevision != apply.desiredRevision)

        // Lock-screen public text must NEVER contain app names, node names, SSIDs, or IPs.
        val lockScreenKey = when {
            needsRecovery -> "recovery_needed"
            service.runState == VpnRunState.STARTING -> "starting"
            service.runState == VpnRunState.RECONFIGURING -> "reconfiguring"
            service.runState == VpnRunState.STOPPING -> "stopping"
            service.runState == VpnRunState.AWAITING_PERMISSION -> "permission_needed"
            service.networkState.captivePortal && isRunning -> "captive_portal"
            service.networkState.transport == "none" && isRunning -> "waiting_network"
            service.runState == VpnRunState.DEGRADED_BLOCKING -> "degraded"
            service.runState == VpnRunState.RUNNING -> "running"
            service.runState == VpnRunState.ERROR -> "error"
            else -> "stopped"
        }

        return SurfaceStatusProjection(
            runState = service.runState,
            stopReason = service.stopReason,
            isActiveOrTransitioning = VpnLifecycleStateMachine.isRunningOrTransitioning(service.runState),
            hasPendingUnappliedRevision = hasPendingRevision,
            desiredRevision = apply.desiredRevision,
            appliedRevision = apply.appliedRevision,
            confirmedRevision = apply.confirmedRevision,
            primaryAction = primaryAction,
            tileActive = isRunning,
            tileClickable = !isBusy,
            lockScreenPublicSummaryKey = lockScreenKey,
        )
    }
}
