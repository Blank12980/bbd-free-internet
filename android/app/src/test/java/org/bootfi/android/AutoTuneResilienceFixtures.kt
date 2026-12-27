package org.bootfi.android

import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.SchedulerBudget
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerEvent
import org.bootfi.android.service.SchedulerState
import org.junit.Test

abstract class AutoTuneResilienceFixture {
    internal val context = AutoTuneContextFingerprint(1, 2, "p", 3, 0, 4)
    internal val start = SchedulerEvent.SignalEvaluate(
        "start", context, hasNetwork = true, hasCaptivePortal = false,
        backgroundPermitted = true, hasFreshCache = false, isManualMode = false,
    )
    internal val degraded = SchedulerEvent.DegradedObserved(
        6, 0, isPolicyOrCancelOrOffline = false, context, backgroundPermitted = true, isManualMode = false,
    )
    internal val timer = SchedulerEvent.TimerFired(
        context, hasNetwork = true, hasCaptivePortal = false, backgroundPermitted = true, isManualMode = false,
    )
    internal val probing = AutoTuneScheduler.reduce(SchedulerState(), start, 0).first

    internal fun failed(state: SchedulerState, now: Long, budget: SchedulerBudget = SchedulerBudget()) =
        AutoTuneScheduler.reduce(
            state, SchedulerEvent.ProbeCompleted(requireNotNull(state.activeOperationId), context, false, 0, false),
            now, budget,
        ).first

    internal val profile = BootfiDefaultPresets.defaultServicesProfile().copy(profileId = "p", revision = 3)
    internal val consent = PrivacyConsentState(allowExternalCfProxyRelay = false, consentRevision = 4)
    internal val launch = SchedulerEffect.LaunchProbe(requireNotNull(probing.activeOperationId), context, false, false)
    internal val learned = LearnedNetworkStrategy(
        TcpDesyncMode.AUTO,
        categoryModes = mapOf("video.example" to TcpDesyncMode.SPLIT, "youtube" to TcpDesyncMode.MSS_SPLIT),
        tcpMss = 88,
        updatedAtMs = 500,
        blockedCount = 1,
        resolvedServiceStrategies = mapOf(
            "pack_base:youtube" to ResolvedDomainStrategy(DomainStrategyMethod.DPI_DESYNC, desyncMode = TcpDesyncMode.MSS_SPLIT),
        ),
    )
    internal val target = ServiceTargetReportDto(
        "video", "youtube", "Video", "video.example", 443, ServiceCheckStatus.OK_DIRECT,
        profileId = "pack_base", serviceId = "youtube",
    )
    internal val verified = AvailabilityDiagReportDto(
        true, AvailabilityDiagMode.VERIFY_ONLY, 120,
        AvailabilityDiagSummaryDto(baseInternetOk = true, directOkCount = 1), listOf(target),
    )
    internal val blocked = verified.copy(targets = listOf(target.copy(status = ServiceCheckStatus.DPI_TLS_BLOCK)))
}
