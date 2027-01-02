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

internal fun BootfiVpnService.isPowerSaveMode(): Boolean =
    (getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isPowerSaveMode == true

internal fun BootfiVpnService.currentSchedulerBudget(): SchedulerBudget = SchedulerBudget(
    meteredAllowed = true,
    batterySaverActive = isPowerSaveMode() || VpnPowerPolicy.shouldDeferAutoTuneProbes(
        isDeviceIdle = isDeviceIdle,
        isScreenOff = isScreenOff,
        pauseProbesOnScreenOff = activeSessionProfile?.powerSettings?.pauseProbesOnScreenOff ?: true,
    ),
)

internal fun BootfiVpnService.buildAutoTuneContext(
    profile: ProfileConfig,
    consents: PrivacyConsentState,
    net: NetworkStateDto,
): AutoTuneContextFingerprint = AutoTuneContextFingerprint(
    sessionId = activeSessionId ?: 0L,
    networkGeneration = net.generation,
    profileId = profile.profileId,
    userRevision = profile.revision,
    policyVersion = 0L,
    consentRevision = consents.consentRevision,
)

internal fun BootfiVpnService.loadLearnedForNetwork(
    netKey: String?,
    consents: PrivacyConsentState,
    nowMs: Long,
): LearnedNetworkStrategy? {
    if (netKey == null) return null
    val knownV2 = knowledgeStore.get(netKey, consents.rememberNetworkStrategies, nowMs)
    val profile = loadNormalizedReadyProfile() ?: return null
    val key = AutonomousStrategyPlanner.tuningContext(profile, consents.consentRevision)
    if (knownV2 != null && knownV2.tuningContext != key) return null
    return knownV2?.let {
        LearnedNetworkStrategy(
            desyncMode = it.desyncMode,
            tuningContext = key,
            categoryModes = it.categoryModes,
            tcpMss = it.tcpMss,
            telegramDcIps = it.telegramDcIps,
            updatedAtMs = if (it.confidence == NetworkConfidence.UNVERIFIED) 0 else it.updatedAtMs,
            elapsedMs = it.elapsedMs.toInt(),
            directOkCount = it.directOkCount,
            bypassOkCount = it.bypassOkCount,
            blockedCount = it.blockedCount,
            serviceStatuses = it.serviceStatuses,
            resolvedServiceStrategies = it.resolvedServiceStrategies,
            workingSmartDns = it.workingSmartDns,
            strategyStats = it.strategyStats,
            verifiedQuicServices = it.verifiedQuicServices,
            recommendedFakeSni = it.recommendedFakeSni,
        )
    } ?: if (consents.rememberNetworkStrategies) {
        profileRepo.loadLearnedNetworkStrategy(netKey)?.takeIf {
            it.tuningContext == key && it.updatedAtMs > 0 && nowMs - it.updatedAtMs in 0 until NetworkKnowledgeStore.PERSISTENT_MAX_AGE_MS
        }
    } else {
        null
    }
}

internal fun BootfiVpnService.applyCachedOverlayIfNeeded(
    profile: ProfileConfig,
    consents: PrivacyConsentState,
    controlMode: StrategyControlMode,
    net: NetworkStateDto,
    netKey: String?,
    learned: LearnedNetworkStrategy?,
    nowMs: Long,
): ProfileConfig {
    val previous = synchronized(overlayLock) { currentAutoOverlay }
    val existing = previous?.takeIf {
        it.networkGeneration == net.generation && it.networkKey == netKey && it.profileId == profile.profileId &&
            it.userRevision == profile.revision && it.consentRevision == consents.consentRevision &&
            it.source == AutoTuneOverlaySource.MEASURED_NOW
    }
    val candidate = existing ?: learned?.overlay(
        buildAutoTuneContext(profile, consents, net), netKey, AutoTuneOverlaySource.SIMILAR_NETWORK_HYPOTHESIS, nowMs,
    )
    val effective = EffectiveConfigurationResolver.resolve(profile, consents, candidate, controlMode, net.generation)
    val next = effective.activeOverlay
    val updatedOverlay = synchronized(overlayLock) {
        if (currentAutoOverlay == previous &&
            previous?.copy(appliedAtMs = 0L) != next?.copy(appliedAtMs = 0L)
        ) {
            currentAutoOverlay = next
            true
        } else {
            false
        }
    }
    if (updatedOverlay) {
        commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
    }
    return effective.runtimeProfile
}

/** Schedule and install effects in order so a late cancellation cannot stop a newer job. */
internal fun BootfiVpnService.dispatchScheduler(event: SchedulerEvent): Pair<SchedulerState, List<SchedulerEffect>> {
    val budget = currentSchedulerBudget()
    return synchronized(schedulerLock) {
        val result = AutoTuneScheduler.reduce(
            schedulerState, event, SystemClock.elapsedRealtime(), budget, autoTuneOpCounter.incrementAndGet(),
        )
        schedulerState = result.first
        executeSchedulerSideEffects(result.second)
        result
    }
}

internal fun SchedulerState.retryWallTime(): Long? =
    if (retryScheduled) System.currentTimeMillis() + (nextRetryAllowedMonoMs - SystemClock.elapsedRealtime()).coerceAtLeast(0)
    else null

internal fun BootfiVpnService.executeSchedulerSideEffects(effects: List<SchedulerEffect>) {
    val nowMono = SystemClock.elapsedRealtime()
    for (eff in effects) {
        when (eff) {
            SchedulerEffect.CancelActiveProbe -> {
                autoTuneSeq.incrementAndGet()
                runCatching { diagnosticsSession.cancel() }
                autoTuneJob?.cancel()
                autoTuneJob = null
            }
            SchedulerEffect.CancelRetryTimer -> {
                retryTuneJob?.cancel()
                retryTuneJob = null
            }
            is SchedulerEffect.ScheduleRetryTimer -> {
                retryTuneJob?.cancel()
                val delayMs = (eff.deadlineMonoMs - nowMono).coerceAtLeast(1_000L)
                retryTuneJob = serviceScope.launch {
                    delay(delayMs)
                    if (isActive && activeSessionId != null) {
                        onAutoTuneRetryTimerFired()
                    }
                }
            }
            is SchedulerEffect.LaunchProbe -> launchAutonomousProbe(eff)
            is SchedulerEffect.PublishOutcome,
            is SchedulerEffect.DropStaleResult,
            -> {}
        }
    }
}

internal fun BootfiVpnService.onAutoTuneRetryTimerFired() {
    val profile = loadNormalizedReadyProfile() ?: return
    val consents = profileRepo.getPrivacyConsents()
    val controlMode = profileRepo.getStrategyControlMode()
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
    val hasManaged = AutonomousStrategyPlanner.hasManagedLocalCompat(profile) ||
        AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profile)
    if (!hasManaged) return

    val context = buildAutoTuneContext(profile, consents, net)
    val event = SchedulerEvent.TimerFired(
        context = context,
        hasNetwork = net.transport != "none" && (net.hasIpv4 || net.hasIpv6),
        hasCaptivePortal = net.captivePortal,
        backgroundPermitted = consents.backgroundAutoTuneProbes,
        isManualMode = controlMode == StrategyControlMode.MANUAL,
        isMetered = net.isMetered,
    )
    val (nextState, effects) = dispatchScheduler(event)
    if (nextState.activeContext == context && effects.none { it is SchedulerEffect.LaunchProbe }) {
        BootfiVpnService.updateGlobalState { cur ->
            cur.copy(
                autoTune = cur.autoTune.copy(
                    controlMode = controlMode,
                    phase = nextState.phase,
                    networkTransport = net.transport,
                    networkKey = netKey,
                    nextRetryAtMs = nextState.retryWallTime(),
                ),
            )
        }
        reconsiderRecovery()
    }
}

internal fun BootfiVpnService.syncAutoTuneSnapshotIdle() {
    val controlMode = profileRepo.getStrategyControlMode()
    val profile = loadNormalizedReadyProfile()
        ?: run {
            BootfiVpnService.updateGlobalState { cur ->
                cur.copy(autoTune = cur.autoTune.copy(controlMode = controlMode, phase = AutoTunePhase.IDLE))
            }
            return
        }
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
    val consents = profileRepo.getPrivacyConsents()
    val learned = loadLearnedForNetwork(netKey, consents, System.currentTimeMillis())
    val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
        it.kind as? NodeKind.LocalCompat
    }
    val phase = when {
        controlMode == StrategyControlMode.MANUAL -> AutoTunePhase.MANUAL_OVERRIDE
        !AutonomousStrategyPlanner.hasManagedLocalCompat(profile) &&
            !AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profile) -> AutoTunePhase.EXTERNAL_PROXY
        else -> AutoTunePhase.IDLE
    }
    val learnedCount = knowledgeStore.count(consents.rememberNetworkStrategies, System.currentTimeMillis())
        .coerceAtLeast(profileRepo.listLearnedNetworkStrategies().size)
    BootfiVpnService.updateGlobalState { cur ->
        val prevReport = cur.autoTune.lastReport
        cur.copy(
            autoTune = cur.autoTune.copy(
                controlMode = controlMode,
                phase = phase,
                networkTransport = net.transport,
                networkKey = netKey,
                activeGlobalMode = primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
                activeCategoryModes = primaryCompat?.sniStrategyMap.orEmpty(),
                services = AutonomousStrategyPlanner.buildServiceBadges(prevReport, learned, profile),
                lastUpdatedMs = learned?.updatedAtMs ?: cur.autoTune.lastUpdatedMs,
                lastRunElapsedMs = learned?.elapsedMs ?: cur.autoTune.lastRunElapsedMs,
                learnedNetworksCount = learnedCount,
            ),
        )
    }
}

/** Re-evaluate the nearest deadline after a health event, user action or completed job. */
internal fun BootfiVpnService.reconsiderRecovery(manual: ProbeScope? = null) {
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    if (activeSessionId == null) return
    val profile = loadNormalizedReadyProfile() ?: return
    val consents = profileRepo.getPrivacyConsents()
    val context = buildAutoTuneContext(profile, consents, net)
    val manualMode = profileRepo.getStrategyControlMode() == StrategyControlMode.MANUAL
    val background = !manualMode && consents.backgroundAutoTuneProbes && !isPowerSaveMode()
    val online = net.transport != "none" && (net.hasIpv4 || net.hasIpv6) && !net.captivePortal
    val now = SystemClock.elapsedRealtime()
    synchronized(schedulerLock) {
        if (context.sessionId != activeSessionId || schedulerState.activeContext?.let { it != context } == true) return
        recovery.align(context)
        if (manual != null) recovery.demand(manual, now, manual = true)
        recoveryJob?.cancel()
        recoveryJob = null
        if (schedulerState.activeOperationId != null || !online || heldForSession || pausedContext == context) return
        val candidate = recovery.next(now, net.isMetered, manual)
        if (candidate != null && (background || candidate.manual || manual == candidate.scope) && candidate.deadline <= now) {
            if (recovery.start(candidate, now)) {
                val event = SchedulerEvent.SignalEvaluate(
                    "service", context, true, false, background, false, manualMode,
                    isOneShotManual = candidate.manual || manual == candidate.scope, isMetered = net.isMetered,
                    scope = candidate.scope,
                )
                val (_, effects) = dispatchScheduler(event)
                if (effects.none { it is SchedulerEffect.LaunchProbe }) recovery.abandon()
                else return
            }
        }
        val next = recovery.next(now, net.isMetered, manualOnly = !background)
        val global = schedulerState.nextRetryAllowedMonoMs.takeIf { schedulerState.retryScheduled }
        // Exhaustion closes the retry series. Revisit the budget once at the
        // boundary rather than drifting to the next 15-minute monitor tick.
        val checkpoint = maxOf(
            schedulerState.nextRetryAllowedMonoMs, schedulerState.partialSuppressUntilMonoMs,
        ).takeIf {
            background && !schedulerState.retryScheduled &&
                schedulerState.retriesInWindow > SchedulerBudget().maxRetriesPerWindow
        }
        val wake = listOfNotNull(next?.deadline, checkpoint).minOrNull()
        if (wake != null) {
            recoveryJob = serviceScope.launch {
                while (isActive && SystemClock.elapsedRealtime() < wake) {
                    delay((wake - SystemClock.elapsedRealtime()).coerceAtLeast(50L))
                }
                if (!isActive || activeSessionId != context.sessionId ||
                    (networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState).generation != context.networkGeneration
                ) return@launch
                if (checkpoint == wake) scheduleAutonomousTune(false) else reconsiderRecovery()
            }
        }
        val soonest = listOfNotNull(global, wake).minOrNull()
        val task = next?.takeIf { it.deadline == soonest }
        val paused = recovery.pausedScope.takeIf { soonest == null }
        val visibleScope = task?.scope ?: paused
        BootfiVpnService.updateGlobalState { cur ->
            val auto = cur.autoTune
            cur.copy(autoTune = auto.copy(
                retryDeadlineMonoMs = soonest,
                nextRetryAtMs = soonest?.let { System.currentTimeMillis() + (it - now).coerceAtLeast(0) },
                retryAttempt = task?.attempt ?: 0,
                retryLimit = task?.maximum ?: 0,
                retryService = visibleScope?.service,
                retryProfile = visibleScope?.profile,
                retryRole = visibleScope?.role,
                retryHttpCode = task?.httpCode,
                pauseReason = when {
                    paused != null -> "user"
                    !background && !manualMode && consents.backgroundAutoTuneProbes -> "power"
                    !consents.backgroundAutoTuneProbes && !manualMode -> "disabled"
                    checkpoint != null && soonest == checkpoint -> "budget"
                    recovery.hasDeferred && soonest == null -> "demand"
                    recovery.hasExhausted(now) && soonest == null -> "exhausted"
                    else -> null
                },
            ))
        }
    }
}

internal fun BootfiVpnService.requestServiceCheck(intent: Intent) {
    val role = intent.getStringExtra(BootfiVpnService.EXTRA_ROLE)
    val pack = intent.getStringExtra(BootfiVpnService.EXTRA_PACK)
    val profile = loadNormalizedReadyProfile() ?: return
    val requested = role?.let { ProbeScope.forRole(profile, it, pack) ?: return }
    val scope = synchronized(schedulerLock) {
        pausedContext = null
        heldForSession = false
        if (requested == null) recovery.resumeAll()
        recovery.pausedScope?.takeIf { it.role == role && it.profile == pack } ?: requested
    }
    if (scope == null) scheduleAutonomousTune(true) else reconsiderRecovery(scope)
}

internal fun BootfiVpnService.cancelAutonomousTune(revert: Boolean = false) {
    synchronized(schedulerLock) {
        val snap = BootfiVpnService.globalState.value.autoTune
        val scope = schedulerState.runningScope ?: recovery.next(
            SystemClock.elapsedRealtime(), BootfiVpnService.globalState.value.networkState.isMetered,
        )?.scope?.takeIf { snap.retryService == it.service && snap.retryProfile == it.profile }
        autoTuneSeq.incrementAndGet()
        if (revert) {
            heldForSession = true
            routeTrials.clear()
        }
        recoveryJob?.cancel()
        recoveryJob = null
        if (scope != null && !revert) recovery.pause(scope) else {
            pausedContext = schedulerState.activeContext
            recovery.align(null)
        }
        val running = schedulerState.activeOperationId != null
        if (scope != null && !revert && running) {
            dispatchScheduler(SchedulerEvent.PauseScope)
        } else if (scope == null || revert) {
            val context = schedulerState.activeContext
            dispatchScheduler(SchedulerEvent.Invalidate("user_cancelled"))
            schedulerState = schedulerState.copy(activeContext = context)
        }
        val restore = beforeProbe.takeIf { running && it?.networkKey == snap.networkKey } ?: snap
        beforeProbe = null
        BootfiVpnService.updateGlobalState { cur ->
            cur.copy(autoTune = restore.copy(
                phase = AutoTunePhase.IDLE,
                currentStage = "cancelled",
                nextRetryAtMs = null,
                retryDeadlineMonoMs = null,
                pendingApply = revert,
                progressPct = 0,
                pauseReason = if (revert) "reverting" else "user",
                retryService = scope?.service,
                retryProfile = scope?.profile,
                retryRole = scope?.role,
                services = restore.services.map { badge ->
                    badge.copy(isProbing = false, status = if (badge.status == "probing") "unchecked" else badge.status)
                },
            ))
        }
    }
    if (!revert) reconsiderRecovery()
}

internal fun BootfiVpnService.scheduleAutonomousTune(forceProbe: Boolean) {
    val controlMode = profileRepo.getStrategyControlMode()
    val profile = loadNormalizedReadyProfile() ?: return
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
    val consents = profileRepo.getPrivacyConsents()
    val nowMs = System.currentTimeMillis()
    val ctx = buildAutoTuneContext(profile, consents, net)
    synchronized(schedulerLock) {
        if (heldForSession || (!forceProbe && pausedContext == ctx)) return
        recovery.align(ctx)
        if (schedulerState.activeContext == ctx && schedulerState.activeOperationId != null &&
            !(forceProbe && schedulerState.runningScope != null && !schedulerState.pendingIsOneShotManual) &&
            (forceProbe || (controlMode == StrategyControlMode.AUTONOMOUS && consents.backgroundAutoTuneProbes && !isPowerSaveMode()))
        ) return
    }
    val learnedCount = knowledgeStore.count(consents.rememberNetworkStrategies, nowMs)
        .coerceAtLeast(profileRepo.listLearnedNetworkStrategies().size)
    val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
        it.kind as? NodeKind.LocalCompat
    }

    if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile) &&
        !AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profile)
    ) {
        dispatchScheduler(SchedulerEvent.Invalidate("external_proxy_mode"))
        BootfiVpnService.updateGlobalState { cur ->
            cur.copy(
                autoTune = cur.autoTune.copy(
                    controlMode = controlMode,
                    phase = AutoTunePhase.EXTERNAL_PROXY,
                    networkTransport = net.transport,
                    networkKey = netKey,
                    nextRetryAtMs = null,
                    learnedNetworksCount = learnedCount,
                    workingSmartDns = emptyList(),
                ),
            )
        }
        return
    }

    val learned = loadLearnedForNetwork(netKey, consents, nowMs)
    val resolvedCached = if (!forceProbe) {
        applyCachedOverlayIfNeeded(
            profile = profile,
            consents = consents,
            controlMode = controlMode,
            net = net,
            netKey = netKey,
            learned = learned,
            nowMs = nowMs,
        )
    } else {
        profile
    }
    val hasFreshCache = learned != null &&
        !AutonomousStrategyPlanner.shouldRefreshCachedStrategy(learned, nowMs) &&
        AutonomousStrategyPlanner.coversActiveServices(learned, profile)
    val isManualMode = controlMode == StrategyControlMode.MANUAL
    val context = buildAutoTuneContext(profile, consents, net)
    val cooldownKey = netKey?.let {
        NetworkPartialCooldownRegistry.Key(it, profile.profileId, profile.revision, consents.consentRevision)
    }
    val activeCooldown = cooldownKey?.let { BootfiVpnService.partialCooldownRegistry.activeEntry(it, SystemClock.elapsedRealtime()) }
    synchronized(runtimeHealthLock) {
        runtimeHealth.setKnownBlocked(context, activeCooldown?.blockedCategories.orEmpty(), activeCooldown?.suppressUntilMonoMs ?: 0L)
    }
    val event = SchedulerEvent.SignalEvaluate(
        reason = if (forceProbe) "manual_force_probe" else "evaluate",
        context = context,
        hasNetwork = net.transport != "none" && (net.hasIpv4 || net.hasIpv6),
        hasCaptivePortal = net.captivePortal,
        backgroundPermitted = consents.backgroundAutoTuneProbes,
        hasFreshCache = hasFreshCache,
        isManualMode = isManualMode,
        isOneShotManual = forceProbe,
        isMetered = net.isMetered,
        externalCooldownUntilMonoMs = activeCooldown?.suppressUntilMonoMs ?: 0L,
        initialPartialStreak = activeCooldown?.consecutivePartialCount ?: 0,
    )

    val (nextState, _) = dispatchScheduler(event)
    if (nextState.activeOperationId != null) return
    val compatNow = resolvedCached.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
        it.kind as? NodeKind.LocalCompat
    } ?: primaryCompat
    BootfiVpnService.updateGlobalState { cur ->
        val previous = cur.autoTune.takeIf { it.networkKey == netKey }
        val report = previous?.lastReport?.takeIf { it.ok && it.summary.baseInternetOk }
        cur.copy(
            autoTune = AutoTuneSnapshot(
                controlMode = controlMode,
                phase = nextState.phase,
                networkTransport = net.transport,
                networkKey = netKey,
                activeGlobalMode = compatNow?.desyncMode ?: TcpDesyncMode.AUTO,
                activeCategoryModes = compatNow?.sniStrategyMap.orEmpty(),
                services = AutonomousStrategyPlanner.buildServiceBadges(report, learned, resolvedCached),
                lastReport = report,
                lastRunElapsedMs = learned?.elapsedMs?.takeIf { it > 0 } ?: previous?.lastRunElapsedMs,
                lastUpdatedMs = learned?.updatedAtMs ?: previous?.lastUpdatedMs ?: 0L,
                nextRetryAtMs = nextState.retryWallTime(),
                learnedNetworksCount = learnedCount,
                workingSmartDns = learned?.workingSmartDns.orEmpty(),
            ),
        )
    }
    reconsiderRecovery()
}
