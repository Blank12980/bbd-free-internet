package org.bootfi.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.BootfiSharedStores
import org.bootfi.android.data.CanonicalTunSignature
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.EffectiveConfigurationResolver
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.QualityHistoryStore
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.TunReconfigAction
import org.bootfi.android.data.TunRebuildClassifier
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.data.requiresInTunLanEnforcement
import org.bootfi.android.model.AutoTuneOverlaySource
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneRuntimeOverlay
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.EffectiveFieldDiff
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceRuntimeHealthDto
import org.bootfi.android.model.StartSessionResponseDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.UpdatePolicyResponseDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.ui.MainActivity
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal fun BootfiVpnService.startDiagnosticsPolling() {
    diagPollJob?.cancel()
    diagPollJob = serviceScope.launch {
        while (isActive && activeSessionId != null) {
            val uiVisible = BootfiVpnService.uiSubscriberCount.get() > 0
            val powerCfg = activeSessionProfile?.powerSettings ?: org.bootfi.android.model.PowerSettings()
            if (VpnPowerPolicy.shouldSuspendDiagPolling(uiVisible, isDeviceIdle, isScreenOff, powerCfg.adaptiveSleepEnabled)) {
                diagWakeChannel.receive()
                continue
            }
            val intervalMs = VpnPowerPolicy.diagPollIntervalMs(uiVisible, powerCfg.mode)
            withTimeoutOrNull(intervalMs) { diagWakeChannel.receive() }
            if (!isActive || activeSessionId == null) break
            val wasSleeping = isDeviceIdle || isScreenOff
            if (refreshSystemPowerFlags()) {
                onPowerOrScreenStateChanged(wasSleeping)
            }
            if (!VpnPowerPolicy.shouldSuspendDiagPolling(
                    BootfiVpnService.uiSubscriberCount.get() > 0,
                    isDeviceIdle,
                    isScreenOff,
                    (activeSessionProfile?.powerSettings ?: org.bootfi.android.model.PowerSettings()).adaptiveSleepEnabled,
                )
            ) {
                refreshDiagnostics()
            }
        }
    }
}

internal fun BootfiVpnService.startPeriodicHealthMonitor() {
    periodicHealthJob?.cancel()
    periodicHealthJob = serviceScope.launch {
        val pollIntervalMs = 15L * 60L * 1000L
        while (isActive && activeSessionId != null) {
            delay(pollIntervalMs)
            if (!isActive || activeSessionId == null) break
            val consents = profileRepo.getPrivacyConsents()
            if (profileRepo.getStrategyControlMode() != StrategyControlMode.AUTONOMOUS ||
                !consents.backgroundAutoTuneProbes
            ) {
                continue
            }
            val profile = loadNormalizedReadyProfile()
            val pauseOnScreenOff = profile?.powerSettings?.pauseProbesOnScreenOff ?: true
            if (VpnPowerPolicy.shouldDeferAutoTuneProbes(isDeviceIdle, isScreenOff, pauseOnScreenOff)) {
                pendingAutoTuneOnWake = true
                continue
            }
            val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
            if (net.transport == "none" || (!net.hasIpv4 && !net.hasIpv6)) {
                continue
            }
            val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
            val nowMs = System.currentTimeMillis()
            val nowMono = SystemClock.elapsedRealtime()
            val underMemoryPressure = lastLowMemoryMonoMs > 0L &&
                (nowMono - lastLowMemoryMonoMs) < VpnPowerPolicy.LOW_MEMORY_PROBE_COOLDOWN_MS
            if (powerSave || underMemoryPressure) {
                continue
            }
            val suppressedByRegistry = netKey != null && profile != null &&
                BootfiVpnService.partialCooldownRegistry.activeEntry(
                    NetworkPartialCooldownRegistry.Key(netKey, profile.profileId, profile.revision, consents.consentRevision),
                    nowMono,
                ) != null
            val suppressedByScheduler = synchronized(schedulerLock) {
                nowMono < schedulerState.partialSuppressUntilMonoMs
            }
            if (suppressedByRegistry || suppressedByScheduler) {
                continue
            }
            val learned = loadLearnedForNetwork(netKey, consents, nowMs)
            val needsRecovery = synchronized(schedulerLock) {
                !schedulerState.retryScheduled && (schedulerState.retriesInWindow > 0 ||
                    schedulerState.degradedFailureStreak >= AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD)
            }
            val diagNow = BootfiVpnService.globalState.value.diagnostics
            val trafficFlowingHealthy = diagNow.active &&
                (diagNow.totalDownBytes + diagNow.totalUpBytes) > 0L &&
                diagNow.serviceHealth.values.none { it.consecutiveFailures > 0L }
            if (needsRecovery || learned == null ||
                (!trafficFlowingHealthy && AutonomousStrategyPlanner.shouldRefreshCachedStrategy(learned, nowMs))
            ) {
                scheduleAutonomousTune(forceProbe = false)
            }
        }
    }
}


internal fun BootfiVpnService.handleNativeEvent(eventJson: String) {
    val parsed = runCatching { BootfiJson.decodeFromString<EngineEventDto>(eventJson) }.getOrNull()
    if (parsed != null && parsed.sessionId != activeSessionId) return
    if (parsed?.eventType == "stopped") {
        val sid = activeSessionId
        if (sid != null && parsed.sessionId == sid && !cancelPendingStart.get()) {
            serviceScope.launch { handleDeadNativeSession(sid, "native_stopped") }
        }
        return
    }
    if (parsed?.eventType == "service_health_changed") {
        if (parsed.sessionId == activeSessionId && healthRefreshRequested.compareAndSet(false, true)) {
            serviceScope.launch {
                try {
                    delay(300L)
                    if (parsed.sessionId == activeSessionId) refreshDiagnostics()
                } finally {
                    healthRefreshRequested.set(false)
                }
            }
        }
        return
    }
    BootfiVpnService.updateGlobalState { current ->
        val updatedEvents = if (parsed != null) {
            (listOf(parsed) + current.recentEvents).take(40)
        } else {
            current.recentEvents
        }
        val updatedJsons = (listOf(eventJson) + current.recentEventJsons).take(40)
        val newRunState = when {
            parsed == null -> current.runState
            parsed.isBlockAction || parsed.eventType == "ingress_storm_suppressed" ||
                (parsed.eventType == "node_health_changed" && !parsed.isHealthyNodeEvent) -> {
                if (current.runState == VpnRunState.RUNNING) {
                    VpnRunState.DEGRADED_BLOCKING
                } else {
                    current.runState
                }
            }
            parsed.isHealthyNodeEvent || parsed.eventType == "policy_updated" -> {
                if (current.runState == VpnRunState.DEGRADED_BLOCKING) {
                    VpnRunState.RUNNING
                } else {
                    current.runState
                }
            }
            parsed.eventType == "network_changed" && !current.networkState.captivePortal -> {
                if (current.runState == VpnRunState.DEGRADED_BLOCKING) {
                    VpnRunState.RUNNING
                } else {
                    current.runState
                }
            }
            else -> current.runState
        }
        current.copy(
            recentEvents = updatedEvents,
            recentEventJsons = updatedJsons,
            runState = newRunState,
        )
    }
    val stateNow = BootfiVpnService.globalState.value
    val stateChanged = stateNow.runState != lastNotifiedRunState
    val nowMs = System.currentTimeMillis()
    val notifMsg = when (stateNow.runState) {
        VpnRunState.DEGRADED_BLOCKING -> getString(R.string.notif_degraded_fmt, stateNow.diagnostics.blockedFlows)
        VpnRunState.RUNNING -> getString(R.string.notif_running_flows_fmt, stateNow.diagnostics.activeFlows)
        VpnRunState.RECONFIGURING -> getString(R.string.notif_reconfiguring)
        VpnRunState.STOPPING -> getString(R.string.notif_stopping)
        else -> null
    }
    val publicText = when (stateNow.runState) {
        VpnRunState.RUNNING, VpnRunState.DEGRADED_BLOCKING -> getString(R.string.notif_public_active)
        VpnRunState.STARTING, VpnRunState.RECONFIGURING, VpnRunState.STOPPING -> getString(R.string.notif_public_transition)
        VpnRunState.ERROR, VpnRunState.AWAITING_PERMISSION -> getString(R.string.notif_public_attention)
        VpnRunState.STOPPED -> getString(R.string.notif_public_stopped)
    }
    if (notifMsg != null && activeSessionId != null &&
        !VpnPowerPolicy.shouldThrottleRoutineNotification(
            stateChanged = stateChanged,
            isDeviceIdle = isDeviceIdle,
            isScreenOff = isScreenOff,
            uiVisible = BootfiVpnService.uiSubscriberCount.get() > 0,
            elapsedSinceLastMs = nowMs - lastNotifUpdateMs,
        )
    ) {
        updateForegroundNotificationIfChanged(notifMsg, publicText, isLockdownEnabled)
        lastNotifUpdateMs = nowMs
    }
    if (stateChanged) {
        lastNotifiedRunState = stateNow.runState
        requestTileRefresh()
    }
}

internal fun BootfiVpnService.refreshDiagnostics() {
    val sid = activeSessionId ?: return
    val raw = NativeEngine.nativeGetStatus(sid)
    val snap = runCatching { BootfiJson.decodeFromString<DiagnosticSnapshotDto>(raw) }.getOrNull()
    if (snap != null) {
        if (activeSessionId != sid) return
        if (!snap.active) {
            handleDeadNativeSession(sid, "session_inactive")
            return
        }
        val wbConsents = profileRepo.getPrivacyConsents()
        if (wbConsents.allowDeviceActivityTracking) {
            val drainedJson = runCatching { NativeEngine.nativeDrainSiteVisits(sid) }.getOrNull()
            if (!drainedJson.isNullOrBlank() && drainedJson != "[]") {
                val records = runCatching {
                    BootfiJson.decodeFromString<List<org.bootfi.android.model.VpnSiteVisitDto>>(drainedJson)
                }.getOrDefault(emptyList())
                if (records.isNotEmpty()) {
                    BootfiSharedStores.wellbeingStore(applicationContext)
                        .ingestVpnSiteVisits(records, System.currentTimeMillis())
                }
            }
        }
        val netNow = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
        val unhealthyNodes = snap.nodes.values.count {
            val h = it.parsedHealth().first
            h == NodeHealthBadge.COOLDOWN || h == NodeHealthBadge.NEEDS_FIX
        }
        val healthyNodes = snap.nodes.values.count {
            it.parsedHealth().first == NodeHealthBadge.HEALTHY
        }
        val cumulativeFailures = snap.nodes.values.sumOf { it.failureCount }
            .coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val obsDecision = applyTracker.onObservationTick(
            ObservationInput(
                networkGeneration = netNow.generation,
                baseNetworkAvailable = netNow.transport != "none" && !netNow.captivePortal,
                activeOrCompletedUsefulBytes = snap.totalUpBytes + snap.totalDownBytes,
                healthyOrWorkingNodes = healthyNodes,
                criticalFailureCount = cumulativeFailures,
                policyBlockCount = snap.blockedFlows,
                unhealthyNodes = unhealthyNodes,
            ),
        )
        if (obsDecision is ObservationDecision.PromoteToConfirmed) {
            profileRepo.markProfileAsLastKnownGood(
                confirmedProfile = obsDecision.snapshot,
                policyVersion = obsDecision.policyVersion,
            )
        }

        var transitionFrom: VpnRunState? = null
        var transitionTo: VpnRunState? = null
        BootfiVpnService.updateGlobalState { current ->
            transitionFrom = null
            transitionTo = null
            if (current.sessionId != sid) {
                return@updateGlobalState current
            }
            val portalActive = current.networkState.captivePortal
            val hasUnhealthy = unhealthyNodes > 0
            val reconciledState = when {
                current.runState == VpnRunState.RUNNING && (portalActive || hasUnhealthy) ->
                    VpnRunState.DEGRADED_BLOCKING
                current.runState == VpnRunState.DEGRADED_BLOCKING && !portalActive && !hasUnhealthy && snap.active ->
                    VpnRunState.RUNNING
                else -> current.runState
            }
            if (reconciledState != current.runState) {
                transitionFrom = current.runState
                transitionTo = reconciledState
            }
            current.copy(
                diagnostics = snap,
                recentEvents = if (snap.recentEvents.isNotEmpty()) snap.recentEvents.reversed() else current.recentEvents,
                runState = reconciledState,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                applyStatus = applyTracker.snapshot(),
            )
        }
        if (transitionFrom != null && transitionTo != null && transitionTo != lastNotifiedRunState) {
            val stateNow = BootfiVpnService.globalState.value
            val notifMsg = when (transitionTo) {
                VpnRunState.DEGRADED_BLOCKING -> getString(R.string.notif_degraded_fmt, stateNow.diagnostics.blockedFlows)
                VpnRunState.RUNNING -> getString(R.string.notif_running_flows_fmt, stateNow.diagnostics.activeFlows)
                else -> null
            }
            if (notifMsg != null) {
                synchronized(foregroundLock) {
                    if (activeSessionId == sid) {
                        updateForegroundNotificationIfChanged(
                            notifMsg,
                            getString(R.string.notif_public_active),
                            isLockdownEnabled,
                        )
                        lastNotifUpdateMs = System.currentTimeMillis()
                    }
                }
            }
            lastNotifiedRunState = transitionTo
            requestTileRefresh()
        }
        checkRuntimeDegradationForAutoTune(snap)
    }
}

internal fun BootfiVpnService.checkRuntimeDegradationForAutoTune(snap: DiagnosticSnapshotDto) {
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    if (snap.sessionId != activeSessionId || snap.networkGeneration != net.generation ||
        net.transport == "none" || net.captivePortal || (!net.hasIpv4 && !net.hasIpv6)
    ) return
    if (heldForSession) return
    val profile = cachedUserProfileForHealth ?: loadNormalizedReadyProfile() ?: return
    if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile) &&
        !AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profile)
    ) return
    val consents = profileRepo.getPrivacyConsents()
    val context = buildAutoTuneContext(profile, consents, net)
    val health = snap.serviceHealth.ifEmpty {
        // Older sessions may expose only node counters. Count new failures,
        // never the number of polls for which the node stayed in cooldown.
        profile.nodes.filter { it.enabled && it.kind is NodeKind.LocalCompat }.mapNotNull { node ->
            val status = snap.nodes[node.id] ?: return@mapNotNull null
            node.id to ServiceRuntimeHealthDto(
                failureCount = status.failureCount,
                successCount = status.successCount,
                consecutiveFailures = status.consecutiveFailures,
            )
        }.toMap()
    }
    val delta = synchronized(runtimeHealthLock) {
        runtimeHealth.observe(context, health, SystemClock.elapsedRealtime())
    }
    val confirmedRecovered = delta.confirmedRecoveredRoles
    if (delta.degradedCategories.isEmpty() && confirmedRecovered.isEmpty() && delta.reserveRoles.isEmpty()) return
    val automatic = profileRepo.getStrategyControlMode() == StrategyControlMode.AUTONOMOUS &&
        consents.backgroundAutoTuneProbes
    val affected = delta.affectedRoles.mapNotNull { ProbeScope.forRole(profile, it) }
    val now = SystemClock.elapsedRealtime()
    synchronized(schedulerLock) {
        if (schedulerState.activeContext != context || pausedContext == context) return
        recovery.align(context)
        for (role in confirmedRecovered) {
            recovery.recovered(role)
            routeTrials.confirmed(role)
        }
        if (automatic) for (scope in affected) recovery.demand(scope, now)
    }
    BootfiVpnService.updateGlobalState { cur ->
        val badges = cur.autoTune.services.map { badge ->
            val key = affected.firstOrNull { it.profile == badge.profileId && it.service == badge.category }
            val recovered = confirmedRecovered.firstOrNull {
                !it.endsWith(".voice") &&
                    it.substringBefore('.') == badge.category &&
                    (badge.role == null || it == badge.role)
            }
            when {
                key != null -> badge.copy(runtimeDegraded = true, role = key.role, usingReserve = false)
                recovered != null && badge.category in delta.recoveredCategories -> badge.copy(
                    runtimeDegraded = false, usingReserve = recovered in delta.reserveRoles, confirmed = true,
                    role = recovered, status = "working", httpCode = null, checkedAtMs = System.currentTimeMillis(),
                    rootCause = org.bootfi.android.model.BlockRootCause.NONE,
                )
                else -> badge
            }
        }
        cur.copy(autoTune = cur.autoTune.copy(services = badges))
    }
    if (affected.isNotEmpty() || confirmedRecovered.isNotEmpty()) reconsiderRecovery()
    // Legacy sessions expose node totals only. Keep a conservative, global fallback.
    if (snap.serviceHealth.isEmpty() && delta.schedulerFailures >= AutoTuneScheduler.DEGRADATION_FAILURE_THRESHOLD) {
        dispatchScheduler(SchedulerEvent.DegradedObserved(
            delta.schedulerFailures, delta.schedulerSuccesses, false, context, automatic, !automatic,
            net.isMetered, delta.schedulerFailures,
        ))
    }
}
