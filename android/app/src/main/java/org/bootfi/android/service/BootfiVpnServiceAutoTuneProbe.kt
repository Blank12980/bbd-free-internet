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

internal fun BootfiVpnService.isCurrentProbe(launch: SchedulerEffect.LaunchProbe, netKey: String?, seq: Long): Boolean {
    if (heldForSession || seq != autoTuneSeq.get()) return false
    val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
    val consents = profileRepo.getPrivacyConsents()
    if (!launch.isOneShotManual && (!consents.backgroundAutoTuneProbes ||
            profileRepo.getStrategyControlMode() != StrategyControlMode.AUTONOMOUS || isPowerSaveMode())
    ) return false
    val profile = loadNormalizedReadyProfile() ?: return false
    return netKey == NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers) &&
        buildAutoTuneContext(profile, consents, net) == launch.context && seq == autoTuneSeq.get()
}

internal suspend fun BootfiVpnService.applyMeasured(
    candidate: LearnedNetworkStrategy,
    launch: SchedulerEffect.LaunchProbe,
    netKey: String?,
    sequence: Long,
    now: Long,
): Boolean {
    val overlay = candidate.overlay(launch.context, netKey, AutoTuneOverlaySource.MEASURED_NOW, now)
    val ack = CompletableDeferred<Boolean>()
    BootfiVpnService.updateGlobalState { cur ->
        if (sequence != autoTuneSeq.get()) cur else cur.copy(autoTune = cur.autoTune.copy(pendingApply = true))
    }
    val command = VpnCommand.ApplyAutoTune(commandSeq.incrementAndGet(), overlay, launch, sequence, ack)
    var appliedOk = false
    return try {
        appliedOk = commandChannel.trySend(command).isSuccess && withTimeoutOrNull(10_000L) { ack.await() } == true
        appliedOk
    } finally {
        ack.cancel()
        if (!appliedOk) {
            BootfiVpnService.updateGlobalState { cur ->
                if (sequence != autoTuneSeq.get()) cur else cur.copy(autoTune = cur.autoTune.copy(pendingApply = false))
            }
        }
    }
}

internal fun BootfiVpnService.launchAutonomousProbe(launch: SchedulerEffect.LaunchProbe) {
    val mySeq = autoTuneSeq.incrementAndGet()
    autoTuneJob?.cancel()
    autoTuneJob = serviceScope.launch {
        try {
            val profile = loadNormalizedReadyProfile() ?: return@launch
            val net = networkMonitor?.state?.value ?: BootfiVpnService.globalState.value.networkState
            val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
            val consents = profileRepo.getPrivacyConsents()
            if (buildAutoTuneContext(profile, consents, net) != launch.context || mySeq != autoTuneSeq.get()) {
                return@launch
            }
            val nowMs = System.currentTimeMillis()
            val saved = loadLearnedForNetwork(netKey, consents, nowMs)
            val learned = currentAutoOverlay?.takeIf {
                it.networkKey == netKey && it.networkGeneration == net.generation && it.profileId == profile.profileId &&
                    it.userRevision == profile.revision && it.consentRevision == consents.consentRevision
            }?.let { saved?.copy(preferredAddresses = it.preferredAddresses) } ?: saved
            val penalties = synchronized(runtimeHealthLock) {
                runtimeHealth.snapshot(launch.context, SystemClock.elapsedRealtime())
            }
            val controlMode = profileRepo.getStrategyControlMode()
            val providerPriors = BootfiSharedStores.personalWorkerStore(applicationContext)
                .cachedProviderPriors(nowMs)
            val probe = AutoTuneProbe(
                profile = profile,
                consents = consents,
                learned = learned,
                penalties = penalties,
                launch = launch,
                networkKey = netKey,
                controlMode = controlMode,
                nowMono = SystemClock::elapsedRealtime,
                providerPriors = providerPriors,
                researchExploration = org.bootfi.android.BuildConfig.DEFAULT_TELEMETRY_ENABLED,
            )
            val previous = BootfiVpnService.globalState.value.autoTune.takeIf { it.networkKey == netKey } ?: AutoTuneSnapshot()
            beforeProbe = previous
            val started = SystemClock.elapsedRealtime()
            BootfiVpnService.updateGlobalState { cur ->
                if (autoTuneSeq.get() != mySeq) return@updateGlobalState cur
                cur.copy(
                    autoTune = previous.copy(
                        controlMode = controlMode,
                        phase = AutoTunePhase.PROBING,
                        networkTransport = net.transport,
                        networkKey = netKey,
                        activeGlobalMode = probe.compat.desyncMode,
                        activeCategoryModes = probe.compat.sniStrategyMap,
                        services = previous.services.ifEmpty {
                            AutonomousStrategyPlanner.buildServiceBadges(null, learned, profile)
                        }.map { badge ->
                            val selected = launch.scope == null || (launch.scope.profile == badge.profileId &&
                                launch.scope.service == badge.category)
                            if (selected) badge.copy(isProbing = true, role = launch.scope?.role) else badge
                        },
                        progressPass = 0, lastPassElapsedMs = 0,
                        retryDeadlineMonoMs = null, retryService = launch.scope?.service,
                        retryRole = launch.scope?.role, retryProfile = launch.scope?.profile,
                        retryHttpCode = null, pauseReason = null, pendingApply = false,
                        progressPct = 4,
                        currentStage = "doh",
                        probingElapsedMs = 0,
                        nextRetryAtMs = null,
                    ),
                )
            }
            // A fresh runtime failure is stronger evidence than another synthetic pass.
            // Undo only the new route for that role before allowing further trials.
            val repair = launch.scope
            if (repair != null && learned != null && netKey != null && !launch.isOneShotManual &&
                controlMode == StrategyControlMode.AUTONOMOUS && isCurrentProbe(launch, netKey, mySeq)
            ) {
                val fallback = synchronized(schedulerLock) {
                    if (recovery.active?.attempt == 0) {
                        routeTrials.regression(launch.context, repair, learned, SystemClock.elapsedRealtime())
                    } else null
                }
                if (fallback != null && applyMeasured(fallback, launch, netKey, mySeq, nowMs)) {
                    if (!isActive || !isCurrentProbe(launch, netKey, mySeq)) return@launch
                    synchronized(schedulerLock) {
                        if (mySeq != autoTuneSeq.get()) return@launch
                        val (rbState, rbEffects) = dispatchScheduler(
                            SchedulerEvent.ProbeCompleted(launch.operationId, launch.context, true, 1, false),
                        )
                        if (rbEffects.any { it is SchedulerEffect.DropStaleResult }) return@launch
                        saveLearnedStrategy(netKey, fallback, consents.rememberNetworkStrategies)
                        recovery.abandon()
                        synchronized(runtimeHealthLock) {
                            runtimeHealth.onScopeApplied(launch.context, repair.role, passed = false)
                        }
                        BootfiVpnService.updateGlobalState { cur ->
                            cur.copy(autoTune = previous.copy(
                                phase = if (rbState.retryScheduled) rbState.phase else AutoTunePhase.PARTIAL,
                                activeGlobalMode = fallback.desyncMode,
                                activeCategoryModes = fallback.categoryModes,
                                nextRetryAtMs = rbState.retryWallTime(),
                                pendingApply = false,
                                currentStage = "rollback",
                                services = previous.services.map { badge ->
                                    if (badge.profileId != repair.profile || badge.category != repair.service) badge
                                    else badge.copy(confirmed = false, status = "route_checked", isProbing = false,
                                        runtimeDegraded = false, usingReserve = false, role = repair.role)
                                },
                            ))
                        }
                    }
                    return@launch
                }
            }
            val measured = autoTuneMutex.withLock {
                if (launch.scope == null) {
                    ProbeLimits.shared.started(SystemClock.elapsedRealtime())
                }
                probe.run(
                    isCurrent = { isActive && isCurrentProbe(launch, netKey, mySeq) },
                    diagnose = { request ->
                        profileRepo.updatePrivacyConsents { it.copy(lastActiveProbeMs = System.currentTimeMillis()) }
                        runSingleDiagnosticsPass(profile, request, mySeq)
                    },
                )
            } ?: return@launch

            val finishedAt = System.currentTimeMillis()
            val rawCandidate = measured.learn(profile, learned, finishedAt, launch.scope)?.copy(
                tuningContext = AutonomousStrategyPlanner.tuningContext(profile, consents.consentRevision),
            )
            val candidate = if (rawCandidate != null && learned != null) {
                synchronized(schedulerLock) {
                    routeTrials.stabilize(
                        launch.context,
                        learned,
                        rawCandidate,
                        measured.report,
                        SystemClock.elapsedRealtime(),
                    )
                }
            } else rawCandidate
            if (!isActive || !isCurrentProbe(launch, netKey, mySeq)) return@launch
            val applied = if (candidate != null && controlMode == StrategyControlMode.AUTONOMOUS) {
                applyMeasured(candidate, launch, netKey, mySeq, finishedAt)
            } else true
            if (!isActive || !isCurrentProbe(launch, netKey, mySeq)) return@launch
            val result = if (applied) measured else AutoTuneResult.from(
                measured.report.copy(ok = false, error = "policy_apply_failed"), measured.report.mode,
            )
            val updated = candidate.takeIf { applied }
            val elapsed = (SystemClock.elapsedRealtime() - started).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
            val (nextState, effects) = dispatchScheduler(result.completion(launch))
            if (effects.any { it is SchedulerEffect.DropStaleResult } || mySeq != autoTuneSeq.get()) return@launch

            val publish = effects.any { it is SchedulerEffect.PublishOutcome }
            synchronized(schedulerLock) {
                if (mySeq != autoTuneSeq.get()) return@launch
                recovery.complete(result.report, SystemClock.elapsedRealtime(),
                    controlMode == StrategyControlMode.AUTONOMOUS && consents.backgroundAutoTuneProbes &&
                        !isPowerSaveMode())
            }
            if (publish && launch.scope == null) {
                val blockedCats = AutonomousStrategyPlanner.blockedCategoriesFromReport(result.report)
                synchronized(runtimeHealthLock) {
                    runtimeHealth.onApplied(launch.context)
                    runtimeHealth.setKnownBlocked(launch.context, blockedCats, nextState.partialSuppressUntilMonoMs)
                }
                if (netKey != null) {
                    val cooldownKey = NetworkPartialCooldownRegistry.Key(
                        netKey,
                        profile.profileId,
                        profile.revision,
                        consents.consentRevision,
                    )
                    if (nextState.phase == AutoTunePhase.PARTIAL && nextState.partialSuppressUntilMonoMs > 0L) {
                        BootfiVpnService.partialCooldownRegistry.recordPartial(
                            cooldownKey,
                            nextState.partialSuppressUntilMonoMs,
                            nextState.consecutivePartialCount,
                            blockedCats,
                        )
                    } else if (nextState.phase == AutoTunePhase.APPLIED) {
                        BootfiVpnService.partialCooldownRegistry.clear(cooldownKey)
                    }
                }
            } else if (publish && launch.scope != null) {
                val scopeTargets = result.report.targets.filter { launch.scope.matches(it) }
                val scopePassed = scopeTargets.isNotEmpty() && scopeTargets.all { it.passed() }
                synchronized(runtimeHealthLock) {
                    runtimeHealth.onScopeApplied(launch.context, launch.scope.role, passed = scopePassed)
                }
            }
            if (publish && updated != null && netKey != null && controlMode == StrategyControlMode.AUTONOMOUS &&
                isCurrentProbe(launch, netKey, mySeq)
            ) synchronized(schedulerLock) {
                if (mySeq != autoTuneSeq.get()) return@launch
                saveLearnedStrategy(netKey, updated, consents.rememberNetworkStrategies)
                val checked = launch.scope?.let { setOf(it) } ?: result.report.targets.filter { it.passed() }
                    .mapNotNull { ProbeScope.from(it) }
                    .map { if (it.service == it.role) it.copy(host = null) else it }
                    .toSet()
                routeTrials.applied(launch.context, learned, updated, checked, SystemClock.elapsedRealtime())
            }
            val effective = EffectiveConfigurationResolver.resolve(
                profile, consents, currentAutoOverlay, controlMode, net.generation,
            ).runtimeProfile
            val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(effective, consents)
            val scope = launch.scope
            val visibleReport = when {
                !publish -> previous.lastReport
                scope == null -> result.report
                else -> result.report.copy(targets = previous.lastReport?.targets.orEmpty().filter {
                    it.category != "reference" && !scope.matches(it)
                } + result.report.targets)
            }
            val badges = if (!publish) previous.services else {
                AutonomousStrategyPlanner.buildServiceBadges(visibleReport, updated ?: learned, effective).map { badge ->
                    val old = previous.services.find { it.profileId == badge.profileId && it.category == badge.category }
                    when {
                        scope != null && (scope.profile != badge.profileId || scope.service != badge.category) -> old ?: badge
                        scope != null && scope.role != scope.service && scope.host == null && badge.confirmed && !badge.runtimeDegraded ->
                            badge.copy(role = scope.role, checkedAtMs = finishedAt)
                        else -> badge.copy(checkedAtMs = finishedAt)
                    }
                }
            }
            historyStore.record(
                category = QualityEventCategory.PROBES,
                outcome = result.outcome.name.lowercase(),
                reasonCode = result.report.error ?: updated?.desyncMode?.name?.lowercase(),
                retention = consents.historyRetention,
                nowMs = finishedAt,
            )
            val count = knowledgeStore.count(consents.rememberNetworkStrategies, finishedAt)
            BootfiVpnService.updateGlobalState { cur ->
                if (mySeq != autoTuneSeq.get()) return@updateGlobalState cur
                cur.copy(
                    historySyncSeq = cur.historySyncSeq + 1L,
                    autoTune = cur.autoTune.copy(
                        phase = if (scope != null && publish && !nextState.retryScheduled) {
                            if (badges.any { it.runtimeDegraded || !it.confirmed }) AutoTunePhase.PARTIAL
                            else AutoTunePhase.APPLIED
                        } else nextState.phase,
                        activeGlobalMode = compat.desyncMode,
                        activeCategoryModes = compat.sniStrategyMap,
                        services = badges,
                        lastRunElapsedMs = elapsed,
                        pendingApply = false,
                        lastUpdatedMs = if (publish) finishedAt else previous.lastUpdatedMs,
                        lastReport = visibleReport,
                        nextRetryAtMs = nextState.retryWallTime(),
                        learnedNetworksCount = count,
                        progressPct = if (publish || result.outcome == ProbeOutcome.OFFLINE) 100 else 0,
                        currentStage = when (result.outcome) {
                            ProbeOutcome.CANCELLED -> "cancelled"
                            ProbeOutcome.ERROR -> result.report.error ?: "incomplete"
                            else -> "done"
                        },
                        probingElapsedMs = elapsed,
                        discoveredTelegramDcIps = (updated ?: learned)?.telegramDcIps.orEmpty(),
                        workingSmartDns = (updated ?: learned)?.workingSmartDns.orEmpty(),
                    ),
                )
            }
        } finally {
            releaseUnfinishedProbe(launch, mySeq)
            if (mySeq == autoTuneSeq.get() && isActive) {
                beforeProbe = null
                reconsiderRecovery()
            }
        }
    }
}

internal fun BootfiVpnService.releaseUnfinishedProbe(launch: SchedulerEffect.LaunchProbe, seq: Long) {
    synchronized(schedulerLock) {
        if (seq != autoTuneSeq.get() || schedulerState.activeOperationId != launch.operationId) return
        recovery.abandon()
        val (nextState, _) = dispatchScheduler(
            SchedulerEvent.ProbeCompleted(launch.operationId, launch.context, false, 0, isCancelled = true),
        )
        BootfiVpnService.updateGlobalState { cur ->
            val base = beforeProbe ?: cur.autoTune
            cur.copy(
                autoTune = base.copy(
                    pendingApply = false,
                    phase = when {
                        nextState.retryScheduled -> nextState.phase
                        currentAutoOverlay == null -> AutoTunePhase.IDLE
                        else -> AutoTunePhase.RESTORED_CACHE
                    },
                    services = base.services.map { badge ->
                        badge.copy(
                            isProbing = false,
                            status = if (badge.status == "probing") "unchecked" else badge.status,
                        )
                    },
                    currentStage = "cancelled",
                    nextRetryAtMs = nextState.retryWallTime(),
                ),
            )
        }
    }
}

internal fun BootfiVpnService.saveLearnedStrategy(netKey: String, learned: LearnedNetworkStrategy, remember: Boolean) {
    knowledgeStore.put(
        entry = NetworkKnowledgeEntryV2(
            networkKey = netKey,
            desyncMode = learned.desyncMode,
            tuningContext = learned.tuningContext,
            categoryModes = learned.categoryModes,
            tcpMss = learned.tcpMss,
            telegramDcIps = learned.telegramDcIps,
            updatedAtMs = learned.updatedAtMs,
            elapsedMs = learned.elapsedMs.toLong(),
            directOkCount = learned.directOkCount,
            bypassOkCount = learned.bypassOkCount,
            blockedCount = learned.blockedCount,
            serviceStatuses = learned.serviceStatuses,
            resolvedServiceStrategies = learned.resolvedServiceStrategies,
            workingSmartDns = learned.workingSmartDns,
            confidence = NetworkConfidence.CONTINUOUS_LINK,
            strategyStats = learned.strategyStats,
            verifiedQuicServices = learned.verifiedQuicServices,
            recommendedFakeSni = learned.recommendedFakeSni,
        ),
        rememberPersistent = remember,
        nowMs = learned.updatedAtMs,
    )
    if (remember) profileRepo.saveLearnedNetworkStrategy(netKey, learned)
}

internal fun BootfiVpnService.runSingleDiagnosticsPass(
    profile: ProfileConfig,
    req: AvailabilityDiagRequestDto,
    mySeq: Long,
): AvailabilityDiagReportDto {
    val secretsJson = exportSecretsForProfileChecked(profile).getOrElse { err ->
        Log.w("BootfiVpnService", "Could not prepare credentials for diagnostics", err)
        return AvailabilityDiagReportDto(mode = req.mode, error = "secret_export_failed")
    }
    val callbacks = object : NativeCallbacks {
        override fun protectSocket(fd: Int): Boolean = protect(fd)

        override fun getConnectionOwnerUid(
            protocol: Int,
            srcIp: String,
            srcPort: Int,
            dstIp: String,
            dstPort: Int,
        ): Int = -1

        override fun getPackageForUid(uid: Int): String = ""

        override fun onEngineEvent(eventJson: String) {
            if (mySeq != autoTuneSeq.get()) return
            val prog = runCatching {
                BootfiJson.decodeFromString<DiagProgressEventDto>(eventJson)
            }.getOrNull() ?: return
            if (prog.event == "diag_progress") {
                BootfiVpnService.updateGlobalState { cur ->
                    if (cur.autoTune.phase != AutoTunePhase.PROBING) {
                        cur
                    } else {
                        cur.copy(
                            autoTune = AutonomousStrategyPlanner.applyProgressEvent(
                                cur.autoTune,
                                prog,
                                req.mode,
                            ),
                        )
                    }
                }
            }
        }
    }
    val consentsForDiag = profileRepo.getPrivacyConsents()
    val pluginsJson = BootfiSharedStores.pluginRepository(applicationContext).buildRuntimeSpecJson(consentsForDiag)
    val rawResult = runCatching {
        diagnosticsSession.run(req, secretsJson, callbacks, pluginsJson) { mySeq == autoTuneSeq.get() }
    }
    val raw = rawResult.getOrElse { err ->
        Log.w("BootfiVpnService", "Native diagnostics call failed (${req.mode})", err)
        return AvailabilityDiagReportDto(mode = req.mode, error = "native_call_failed")
    }
    return try {
        val decoded = BootfiJson.decodeFromString<AvailabilityDiagReportDto>(raw)
        val consents = profileRepo.getPrivacyConsents()
        if (consents.allowAnonymousTelemetry && decoded.targets.isNotEmpty()) {
            val net = BootfiVpnService.globalState.value.networkState
            serviceScope.launch(Dispatchers.IO) {
                val nowMs = System.currentTimeMillis()
                val lastRefresh = lastHeadlessManifestRefreshMs.get()
                if (nowMs - lastRefresh >= 60 * 60 * 1000L &&
                    lastHeadlessManifestRefreshMs.compareAndSet(lastRefresh, nowMs)
                ) {
                    runCatching {
                        BootfiSharedStores.telemetryManifestResolver(applicationContext)
                            .refresh(overrideManifestUrl = consents.telemetryManifestUrl, nowMs = nowMs)
                    }
                }
                val uploaded = telemetryCollector.observeDiagnosticsReport(
                    report = decoded,
                    consents = profileRepo.getPrivacyConsents(),
                    networkType = net.transport,
                    metered = net.isMetered,
                    nowMs = nowMs,
                )
                if (uploaded) {
                    profileRepo.updatePrivacyConsents {
                        it.copy(lastTelemetryUploadMs = System.currentTimeMillis())
                    }
                }
            }
        }
        decoded
    } catch (err: IllegalArgumentException) {
        Log.w("BootfiVpnService", "Failed to decode diagnostics report (${req.mode})", err)
        AvailabilityDiagReportDto(mode = req.mode, error = "diag_decode_failed")
    }
}
