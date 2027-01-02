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

class BootfiVpnService : VpnService() {
    internal val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    internal val commandChannel = Channel<VpnCommand>(Channel.UNLIMITED)
    internal val commandSeq = AtomicLong(1L)
    internal val foregroundLock = Any()
    internal val latestStartId = java.util.concurrent.atomic.AtomicInteger(0)
    internal val lastHeadlessManifestRefreshMs = AtomicLong(0L)
    internal val cancelPendingStart = AtomicBoolean(false)

    internal lateinit var profileRepo: ProfileRepository
    internal lateinit var secretStore: SecretStore
    internal lateinit var knowledgeStore: NetworkKnowledgeStore
    internal lateinit var historyStore: QualityHistoryStore
    internal lateinit var telemetryCollector: org.bootfi.android.data.TelemetryCollector
    internal lateinit var bankingAutoPauseMonitor: BankingAutoPauseMonitor

    @Volatile
    internal var networkMonitor: NetworkMonitor? = null

    internal val tunCloseLock = Any()

    @Volatile
    internal var ownedTun: OwnedTunFd<ParcelFileDescriptor>? = null
    internal val activeSessionIdRef = AtomicReference<Long?>(null)
    internal var activeSessionId: Long?
        get() = activeSessionIdRef.get()
        set(value) {
            activeSessionIdRef.set(value)
        }

    @Volatile
    internal var activeSessionProfile: ProfileConfig? = null

    @Volatile
    internal var cachedUserProfileForHealth: ProfileConfig? = null

    @Volatile
    internal var appliedOverlayActiveInRust: Boolean = false

    @Volatile
    internal var activeTunSignature: CanonicalTunSignature? = null

    @Volatile
    internal var lifecycleState = VpnLifecycleState()
    internal val applyTracker = ProfileApplyTracker()

    internal var commandActorJob: Job? = null
    internal var diagPollJob: Job? = null
    internal var periodicHealthJob: Job? = null

    @Volatile
    internal var autoTuneJob: Job? = null

    @Volatile
    internal var retryTuneJob: Job? = null
    internal val diagnosticsSession = DiagnosticSession()
    internal val recovery = ServiceRecovery()
    internal var recoveryJob: Job? = null
    internal var networkSettleJob: Job? = null
    internal var pausedContext: AutoTuneContextFingerprint? = null
    @Volatile internal var heldForSession = false
    @Volatile internal var beforeProbe: AutoTuneSnapshot? = null
    internal val healthRefreshRequested = AtomicBoolean()
    internal val diagWakeChannel = Channel<Unit>(Channel.CONFLATED)
    internal val reconnectAttempts = AtomicInteger(0)
    @Volatile internal var reconnectJob: Job? = null
    internal val userPausedRef = AtomicBoolean(false)
    @Volatile internal var pauseUntilEpochMs: Long? = null
    @Volatile internal var pauseReason: String? = null
    @Volatile internal var pauseResumeJob: Job? = null
    @Volatile internal var tunReconcileDebounceJob: Job? = null
    @Volatile internal var lastLowMemoryMonoMs: Long = 0L
    @Volatile internal var powerSave = false
    @Volatile internal var isDeviceIdle = false
    @Volatile internal var isScreenOff = false
    @Volatile internal var pendingAutoTuneOnWake = false
    @Volatile internal var pendingTunReconcileOnWake = false
    @Volatile internal var waitingForUserUnlock = false

    internal fun isUserPaused(): Boolean = userPausedRef.get()

    internal fun buildExitSummarySafe(): String? {
        val parts = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                val reasons = am?.getHistoricalProcessExitReasons(packageName, 0, 3).orEmpty()
                val latest = reasons.firstOrNull { it.reason != android.app.ApplicationExitInfo.REASON_EXIT_SELF }
                    ?: reasons.firstOrNull()
                if (latest != null) {
                    val label = when (latest.reason) {
                        android.app.ApplicationExitInfo.REASON_LOW_MEMORY -> "LOW_MEMORY"
                        android.app.ApplicationExitInfo.REASON_CRASH -> "CRASH"
                        android.app.ApplicationExitInfo.REASON_CRASH_NATIVE -> "CRASH_NATIVE"
                        android.app.ApplicationExitInfo.REASON_ANR -> "ANR"
                        android.app.ApplicationExitInfo.REASON_USER_REQUESTED -> "USER_REQUESTED"
                        android.app.ApplicationExitInfo.REASON_USER_STOPPED -> "USER_STOPPED"
                        android.app.ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "EXCESSIVE_RESOURCE_USAGE"
                        android.app.ApplicationExitInfo.REASON_FREEZER -> "FREEZER"
                        android.app.ApplicationExitInfo.REASON_SIGNALED -> "SIGNALED"
                        android.app.ApplicationExitInfo.REASON_OTHER -> "OTHER"
                        else -> "REASON_${latest.reason}"
                    }
                    val desc = latest.description?.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
                    parts += "$label$desc"
                }
            }
        }
        profileRepo.getLastLifecycleBreadcrumb()?.let { bc ->
            parts += "bc=$bc"
        }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(" · ")
    }
    internal val powerSaveReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            when (action) {
                Intent.ACTION_USER_UNLOCKED -> {
                    if (waitingForUserUnlock && !cancelPendingStart.get() && profileRepo.isVpnDesiredRunning()) {
                        waitingForUserUnlock = false
                        commandChannel.trySend(VpnCommand.Start(commandSeq.incrementAndGet(), startId = latestStartId.get()))
                    }
                }
                PowerManager.ACTION_POWER_SAVE_MODE_CHANGED,
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED,
                Intent.ACTION_SCREEN_OFF,
                Intent.ACTION_SCREEN_ON -> {
                    val wasSleeping = isDeviceIdle || isScreenOff
                    val changed = refreshSystemPowerFlags()
                    if (changed || action == Intent.ACTION_SCREEN_ON || action == Intent.ACTION_SCREEN_OFF) {
                        onPowerOrScreenStateChanged(wasSleeping)
                    }
                }
            }
        }
    }
    internal var powerSaveReceiverRegistered = false
    internal val autoTuneMutex = Mutex()
    internal val autoTuneSeq = AtomicLong(0L)
    internal val autoTuneOpCounter = AtomicLong(0L)
    internal val schedulerLock = Any()
    internal var schedulerState = SchedulerState()

    internal val runtimeHealthLock = Any()
    internal val runtimeHealth = AutoTuneHealth()
    internal val routeTrials = RouteTrials()

    internal val overlayLock = Any()

    @Volatile
    internal var currentAutoOverlay: AutoTuneRuntimeOverlay? = null

    internal val uidPackageCache = ConcurrentHashMap<Int, String>()

    @Volatile
    internal var activeRulePackages: Set<String> = emptySet()

    @Volatile
    internal var lastNotifiedRunState: VpnRunState? = null

    @Volatile
    internal var lastNotifContentText: String? = null

    @Volatile
    internal var lastNotifLockdown: Boolean? = null

    @Volatile
    internal var lastNotifUpdateMs: Long = 0L

    internal val networkGenNotifyLock = Any()

    @Volatile
    internal var lastNotifiedNetworkGen: Long = 0L


    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(BootfiLocaleHelper.wrapContextFromPrefs(newBase))
    }

    internal fun isRussianUi(): Boolean =
        if (!resources.configuration.locales.isEmpty) {
            resources.configuration.locales[0].language.equals("ru", ignoreCase = true)
        } else {
            java.util.Locale.getDefault().language.equals("ru", ignoreCase = true)
        }


    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        profileRepo = BootfiSharedStores.profileRepository(applicationContext)
        secretStore = BootfiSharedStores.secretStore(applicationContext)
        knowledgeStore = BootfiSharedStores.knowledgeStore(applicationContext)
        historyStore = BootfiSharedStores.qualityHistoryStore(applicationContext)
        telemetryCollector = BootfiSharedStores.telemetryCollector(applicationContext)
        createNotificationChannel()
        refreshSystemPowerFlags()
        runCatching {
            val filter = IntentFilter().apply {
                addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_USER_UNLOCKED)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(powerSaveReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(powerSaveReceiver, filter)
            }
            powerSaveReceiverRegistered = true
        }.onFailure { err ->
            Log.w("BootfiVpnService", "Could not register power-save receiver", err)
        }

        when (val loadRes = profileRepo.loadState(secretStore)) {
            is ProfileLoadResult.Ready -> {
                applyTracker.onDesiredProfileChanged(loadRes.activeProfile, serviceRunning = false)
                applyTracker.onLoadedConfirmed(
                    loadRes.lastKnownGood?.profileId,
                    loadRes.lastKnownGood?.userRevision,
                )
            }
            ProfileLoadResult.FirstRun -> {
                val initRes = profileRepo.initialize(secretStore)
                if (initRes is ProfileLoadResult.Ready) {
                    applyTracker.onDesiredProfileChanged(initRes.activeProfile, serviceRunning = false)
                }
            }
            else -> applyTracker.onRecoveryRequired()
        }
        updateGlobalState {
            it.copy(
                applyStatus = applyTracker.snapshot(),
                lastExitSummary = buildExitSummarySafe(),
            )
        }
        profileRepo.recordLifecycleBreadcrumb("service_onCreate")

        commandActorJob = serviceScope.launch {
            for (cmd in commandChannel) {
                when (cmd) {
                    is VpnCommand.Start -> handleStartCommand(cmd)
                    is VpnCommand.Stop -> handleStopCommand(cmd)
                    is VpnCommand.Pause -> handlePauseCommand(cmd)
                    is VpnCommand.Resume -> handleResumeCommand(cmd)
                    is VpnCommand.ApplyAutoTune -> {
                        if (cmd.result.isActive && !heldForSession &&
                            isCurrentProbe(cmd.launch, cmd.candidate.networkKey, cmd.sequence)
                        ) {
                            val previous = synchronized(overlayLock) {
                                val prev = currentAutoOverlay
                                currentAutoOverlay = cmd.candidate
                                prev
                            }
                            val applied = handleReloadCommand(automatic = true)
                            val stillMine = synchronized(overlayLock) { currentAutoOverlay == cmd.candidate }
                            val valid = cmd.result.isActive && !heldForSession && stillMine &&
                                isCurrentProbe(cmd.launch, cmd.candidate.networkKey, cmd.sequence)
                            if (!applied || !valid) {
                                val restored = synchronized(overlayLock) {
                                    if (currentAutoOverlay == cmd.candidate) {
                                        currentAutoOverlay = previous
                                        true
                                    } else {
                                        false
                                    }
                                }
                                if (applied && restored) handleReloadCommand(automatic = true)
                            }
                            cmd.result.complete(applied && valid)
                        } else {
                            cmd.result.complete(false)
                        }
                    }
                    is VpnCommand.RevertAutoTune -> if (heldForSession && cmd.sessionId == activeSessionId) {
                        val previous = synchronized(overlayLock) {
                            val prev = currentAutoOverlay
                            currentAutoOverlay = null
                            prev
                        }
                        val reverted = activeSessionId == null || handleReloadCommand(automatic = true)
                        if (!reverted) {
                            synchronized(overlayLock) {
                                if (currentAutoOverlay == null) currentAutoOverlay = previous
                            }
                        }
                        val userProfile = if (reverted) loadNormalizedReadyProfile() else null
                        val userCompat = userProfile?.nodes?.sortedBy { it.priority }
                            ?.firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat }
                        historyStore.record(
                            category = QualityEventCategory.OVERRIDE,
                            outcome = if (reverted) "reverted" else "revert_failed",
                            reasonCode = "user_action",
                            retention = profileRepo.getPrivacyConsents().historyRetention,
                            nowMs = System.currentTimeMillis(),
                        )
                        updateGlobalState { cur ->
                            cur.copy(
                                autoTune = cur.autoTune.copy(
                                    phase = if (reverted) AutoTunePhase.IDLE else cur.autoTune.phase,
                                    activeGlobalMode = if (reverted) userCompat?.desyncMode ?: TcpDesyncMode.AUTO else cur.autoTune.activeGlobalMode,
                                    activeCategoryModes = if (reverted) userCompat?.sniStrategyMap.orEmpty() else cur.autoTune.activeCategoryModes,
                                    services = if (reverted && userProfile != null) {
                                        AutonomousStrategyPlanner.buildServiceBadges(null, null, userProfile)
                                    } else cur.autoTune.services,
                                    lastReport = if (reverted) null else cur.autoTune.lastReport,
                                    pendingApply = false,
                                    pauseReason = if (reverted) "reverted" else "revert_failed",
                                ),
                                activeAutoOverride = currentAutoOverlay,
                                effectiveDiffs = if (reverted) emptyList() else cur.effectiveDiffs,
                                historySyncSeq = cur.historySyncSeq + 1L,
                            )
                        }
                    }
                    is VpnCommand.ReloadPolicy -> handleReloadCommand()
                    is VpnCommand.NetworkTunReconcile -> handleNetworkTunReconcile()
                }
            }
        }

        networkMonitor = NetworkMonitor(
            context = applicationContext,
            scope = serviceScope,
            isOwnVpnActive = { activeSessionId != null },
        ) { dto, _ ->
            handleNetworkUpdate(dto)
        }.also { monitor ->
            serviceScope.launch {
                monitor.hasOtherActiveVpn.collect { otherVpn ->
                    updateGlobalState {
                        it.copy(hasOtherActiveVpn = otherVpn && activeSessionId == null)
                    }
                }
            }
            monitor.start()
        }
        bankingAutoPauseMonitor = BankingAutoPauseMonitor(
            context = applicationContext,
            scope = serviceScope,
            isEnabled = {
                val prof = activeSessionProfile ?: cachedUserProfileForHealth
                    ?: (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)?.activeProfile
                prof?.powerSettings?.autoPauseOnBankApps == true &&
                    profileRepo.isVpnDesiredRunning() &&
                    !cancelPendingStart.get()
            },
            isScreenOff = { isScreenOff || isDeviceIdle },
            customBankPackages = {
                val prof = activeSessionProfile ?: cachedUserProfileForHealth
                    ?: (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)?.activeProfile
                prof?.powerSettings?.customBankPackages.orEmpty()
            },
            onPauseRequested = { bankPkg ->
                if (activeSessionId != null && !isUserPaused()) {
                    commandChannel.trySend(
                        VpnCommand.Pause(commandSeq.incrementAndGet(), null, "bank_app:$bankPkg"),
                    )
                }
            },
            onResumeRequested = {
                if (isUserPaused() && pauseReason?.startsWith("bank_app:") == true) {
                    commandChannel.trySend(
                        VpnCommand.Resume(commandSeq.incrementAndGet(), "bank_app_closed"),
                    )
                }
            },
        ).also { it.start() }
        syncAutoTuneSnapshotIdle()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                val cmdId = commandSeq.incrementAndGet()
                synchronized(foregroundLock) {
                    latestStartId.set(startId)
                    cancelPendingStart.set(true)
                }
                userPausedRef.set(false)
                pauseResumeJob?.cancel()
                pauseUntilEpochMs = null
                pauseReason = null
                reconnectJob?.cancel()
                reconnectAttempts.set(0)
                waitingForUserUnlock = false
                profileRepo.setVpnDesiredRunning(false)
                profileRepo.recordLifecycleBreadcrumb("action_stop")
                lifecycleState = VpnLifecycleStateMachine.onStopRequested(lifecycleState, cmdId, revokedBySystem = false)
                updateGlobalState {
                    it.copy(
                        runState = lifecycleState.runState,
                        stopReason = lifecycleState.stopReason,
                        isPaused = false,
                        pauseUntilEpochMs = null,
                        pauseReason = null,
                    )
                }
                requestTileRefresh()
                commandChannel.trySend(VpnCommand.Stop(cmdId, revokedBySystem = false, startId = startId))
            }
            ACTION_PAUSE_VPN -> {
                val rawDuration = intent.getLongExtra(EXTRA_PAUSE_DURATION_MS, DEFAULT_QUICK_PAUSE_MS)
                val durationMs = rawDuration.takeIf { it > 0L }
                val reason = intent.getStringExtra(EXTRA_PAUSE_REASON)?.takeIf { it.isNotBlank() } ?: "user_quick_pause"
                commandChannel.trySend(VpnCommand.Pause(commandSeq.incrementAndGet(), durationMs, reason))
            }
            ACTION_RESUME_VPN -> {
                val reason = intent.getStringExtra(EXTRA_PAUSE_REASON)?.takeIf { it.isNotBlank() } ?: "user_resume"
                commandChannel.trySend(VpnCommand.Resume(commandSeq.incrementAndGet(), reason))
            }
            ACTION_RELOAD_POLICY -> {
                commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
            }
            ACTION_AUTOTUNE_NOW -> {
                serviceScope.launch { requestServiceCheck(intent) }
            }
            ACTION_CANCEL_AUTOTUNE -> {
                cancelAutonomousTune()
            }
            ACTION_SYNC_STRATEGY_MODE -> {
                serviceScope.launch(Dispatchers.IO) {
                    if (activeSessionId != null) {
                        val consents = profileRepo.getPrivacyConsents()
                        val mode = profileRepo.getStrategyControlMode()
                        if (!consents.backgroundAutoTuneProbes || mode == StrategyControlMode.MANUAL) {
                            synchronized(schedulerLock) {
                                pausedContext = null
                                if (!schedulerState.pendingIsOneShotManual) {
                                    recoveryJob?.cancel()
                                    recoveryJob = null
                                    recovery.align(null)
                                    autoTuneSeq.incrementAndGet()
                                    runCatching { diagnosticsSession.cancel() }
                                    autoTuneJob?.cancel()
                                    autoTuneJob = null
                                }
                            }
                        } else {
                            synchronized(schedulerLock) { pausedContext = null }
                        }
                        scheduleAutonomousTune(forceProbe = false)
                    } else {
                        syncAutoTuneSnapshotIdle()
                    }
                }
            }
            ACTION_REVERT_AUTOTUNE_OVERRIDE -> {
                cancelAutonomousTune(revert = true)
                commandChannel.trySend(VpnCommand.RevertAutoTune(commandSeq.incrementAndGet(), activeSessionId))
            }
            ACTION_START, VpnService.SERVICE_INTERFACE, null -> {
                val isStickyRestart = intent == null
                if (isStickyRestart) {
                    if (!profileRepo.isVpnDesiredRunning() || VpnService.prepare(this) != null) {
                        profileRepo.recordLifecycleBreadcrumb("restart_sticky_skipped")
                        stopSelfSafely(startId)
                        return START_NOT_STICKY
                    }
                    profileRepo.recordLifecycleBreadcrumb("restart_sticky_intent_null")
                } else {
                    profileRepo.setVpnDesiredRunning(true)
                    profileRepo.recordLifecycleBreadcrumb("action_start")
                }
                userPausedRef.set(false)
                pauseResumeJob?.cancel()
                pauseUntilEpochMs = null
                pauseReason = null
                val promoted = synchronized(foregroundLock) {
                    latestStartId.set(startId)
                    cancelPendingStart.set(false)
                    if (activeSessionId != null) {
                        val stateNow = globalState.value
                        val notifMsg = when (stateNow.runState) {
                            VpnRunState.DEGRADED_BLOCKING -> getString(R.string.notif_degraded_fmt, stateNow.diagnostics.blockedFlows)
                            VpnRunState.RUNNING -> getString(R.string.notif_running_flows_fmt, stateNow.diagnostics.activeFlows)
                            VpnRunState.RECONFIGURING -> getString(R.string.notif_reconfiguring)
                            else -> getString(R.string.notif_starting)
                        }
                        val pubText = if (stateNow.runState == VpnRunState.RUNNING || stateNow.runState == VpnRunState.DEGRADED_BLOCKING) {
                            getString(R.string.notif_public_active)
                        } else {
                            getString(R.string.notif_public_transition)
                        }
                        promoteToForegroundSafely(
                            contentText = notifMsg,
                            publicSummaryText = pubText,
                            lockdown = isLockdownEnabled,
                        )
                    } else {
                        promoteToForegroundSafely(
                            contentText = getString(R.string.notif_starting),
                            publicSummaryText = getString(R.string.notif_public_transition),
                            lockdown = isLockdownEnabled,
                        )
                    }
                }
                if (!promoted && isStickyRestart) {
                    Log.w("BootfiVpnService", "Deferred foreground promotion during sticky restart; scheduling recovery start")
                    profileRepo.recordLifecycleBreadcrumb("restart_sticky_fgs_deferred")
                }
                commandChannel.trySend(
                    VpnCommand.Start(
                        commandSeq.incrementAndGet(),
                        startId = startId,
                        isRecovery = isStickyRestart,
                    ),
                )
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        synchronized(foregroundLock) {
            cancelPendingStart.set(true)
        }
        reconnectJob?.cancel()
        reconnectAttempts.set(0)
        waitingForUserUnlock = false
        profileRepo.setVpnDesiredRunning(false)
        val cmdId = commandSeq.incrementAndGet()
        lifecycleState = VpnLifecycleStateMachine.onStopRequested(lifecycleState, cmdId, revokedBySystem = true)
        updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = lifecycleState.stopReason,
            )
        }
        commandChannel.trySend(VpnCommand.Stop(cmdId, revokedBySystem = true))
        super.onRevoke()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= TRIM_MEMORY_BACKGROUND || level >= TRIM_MEMORY_RUNNING_LOW) {
            uidPackageCache.clear()
            lastLowMemoryMonoMs = SystemClock.elapsedRealtime()
            profileRepo.recordLifecycleBreadcrumb("trim_memory:$level")
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w("BootfiVpnService", "FGS timeout received (startId=$startId, fgsType=$fgsType)")
        profileRepo.recordLifecycleBreadcrumb("fgs_timeout_$fgsType")
        updateGlobalState {
            it.copy(lastExitSummary = buildExitSummarySafe())
        }
        stopSelfSafely(startId)
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (activeSessionId != null && !cancelPendingStart.get()) {
            val stateNow = globalState.value
            val msg = if (stateNow.runState == VpnRunState.DEGRADED_BLOCKING) {
                getString(R.string.notif_degraded_fmt, stateNow.diagnostics.blockedFlows)
            } else {
                getString(R.string.notif_running_flows_fmt, stateNow.diagnostics.activeFlows)
            }
            promoteToForegroundSafely(
                contentText = msg,
                publicSummaryText = getString(R.string.notif_public_active),
                lockdown = isLockdownEnabled,
            )
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        cancelPendingStart.set(true)
        activeInstance = null
        reconnectJob?.cancel()
        if (powerSaveReceiverRegistered) {
            runCatching { unregisterReceiver(powerSaveReceiver) }
            powerSaveReceiverRegistered = false
        }
        synchronized(schedulerLock) {
            schedulerState = AutoTuneScheduler.reduce(
                state = schedulerState,
                event = SchedulerEvent.Invalidate("service_destroyed"),
                monotonicNowMs = SystemClock.elapsedRealtime(),
                budget = currentSchedulerBudget(),
            ).first
        }
        autoTuneSeq.incrementAndGet()
        runCatching { diagnosticsSession.cancel() }
        diagPollJob?.cancel()
        periodicHealthJob?.cancel()
        autoTuneJob?.cancel()
        retryTuneJob?.cancel()
        pauseResumeJob?.cancel()
        tunReconcileDebounceJob?.cancel()
        if (::bankingAutoPauseMonitor.isInitialized) {
            bankingAutoPauseMonitor.stop()
        }
        networkMonitor?.stop()
        val stopCmdId = commandSeq.incrementAndGet()
        commandChannel.trySend(VpnCommand.Stop(stopCmdId, revokedBySystem = false))
        commandChannel.close()
        runCatching {
            runBlocking {
                withTimeoutOrNull(400L) {
                    commandActorJob?.join()
                }
            }
        }
        val sid = activeSessionIdRef.getAndSet(null)
        activeSessionProfile = null
        cachedUserProfileForHealth = null
        appliedOverlayActiveInRust = false
        activeTunSignature = null
        synchronized(networkGenNotifyLock) {
            lastNotifiedNetworkGen = 0L
        }
        if (sid != null) {
            Thread({ runCatching { NativeEngine.nativeStopSession(sid) } }, "bootfi-stop-bg").start()
        }
        closeOwnedTunSafely()
        applyTracker.onSessionStopped()
        lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
        updateGlobalState {
            it.copy(
                runState = VpnRunState.STOPPED,
                sessionId = null,
                diagnostics = DiagnosticSnapshotDto(active = false),
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()
        serviceScope.cancel()
        super.onDestroy()
    }

    internal fun promoteToForeground(contentText: String, publicSummaryText: String, lockdown: Boolean) {
        val notif = buildNotification(contentText, publicSummaryText, lockdown)
        lastNotifContentText = contentText
        lastNotifLockdown = lockdown
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(NOTIFICATION_ID, notif)
        }
    }

    internal fun updateForegroundNotificationIfChanged(
        contentText: String,
        publicSummaryText: String,
        lockdown: Boolean,
    ) {
        if (lastNotifContentText == contentText && lastNotifLockdown == lockdown) return
        lastNotifContentText = contentText
        lastNotifLockdown = lockdown
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(contentText, publicSummaryText, lockdown))
    }


    internal fun createNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        nm.createNotificationChannel(channel)
    }

    internal fun buildNotification(
        contentText: String,
        publicSummaryText: String,
        lockdown: Boolean,
    ): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopPendingIntent = if (lockdown) {
            PendingIntent.getActivity(
                this,
                2,
                Intent(this, MainActivity::class.java)
                    .putExtra(MainActivity.EXTRA_REQUEST_LOCKDOWN_STOP, true)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        } else {
            PendingIntent.getService(
                this,
                1,
                Intent(this, BootfiVpnService::class.java).setAction(ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val publicNotification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_bootfi_tile)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(publicSummaryText)
            .setOngoing(true)
            .build()

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_bootfi_tile)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setContentIntent(openIntent)
        if (isUserPaused()) {
            val resumePendingIntent = PendingIntent.getService(
                this,
                3,
                Intent(this, BootfiVpnService::class.java).setAction(ACTION_RESUME_VPN),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(0, getString(R.string.action_resume), resumePendingIntent)
        } else if (!lockdown && activeSessionId != null) {
            val pausePendingIntent = PendingIntent.getService(
                this,
                4,
                Intent(this, BootfiVpnService::class.java)
                    .setAction(ACTION_PAUSE_VPN)
                    .putExtra(EXTRA_PAUSE_DURATION_MS, DEFAULT_QUICK_PAUSE_MS),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(0, getString(R.string.action_pause_5m), pausePendingIntent)
        }
        return builder
            .addAction(0, getString(R.string.action_stop), stopPendingIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "org.bootfi.android.ACTION_START"
        const val ACTION_STOP = "org.bootfi.android.ACTION_STOP"
        const val ACTION_PAUSE_VPN = "org.bootfi.android.ACTION_PAUSE_VPN"
        const val ACTION_RESUME_VPN = "org.bootfi.android.ACTION_RESUME_VPN"
        const val EXTRA_PAUSE_DURATION_MS = "pause.duration_ms"
        const val EXTRA_PAUSE_REASON = "pause.reason"
        const val DEFAULT_QUICK_PAUSE_MS = 5L * 60L * 1000L
        const val ACTION_RELOAD_POLICY = "org.bootfi.android.ACTION_RELOAD_POLICY"
        const val EXTRA_ROLE = "autotune.role"
        const val EXTRA_PACK = "autotune.pack"
        const val ACTION_AUTOTUNE_NOW = "org.bootfi.android.ACTION_AUTOTUNE_NOW"
        const val ACTION_CANCEL_AUTOTUNE = "org.bootfi.android.ACTION_CANCEL_AUTOTUNE"
        const val ACTION_SYNC_STRATEGY_MODE = "org.bootfi.android.ACTION_SYNC_STRATEGY_MODE"
        const val ACTION_REVERT_AUTOTUNE_OVERRIDE = "org.bootfi.android.ACTION_REVERT_AUTOTUNE_OVERRIDE"
        internal const val CHANNEL_ID = "bootfi_vpn_status"
        internal const val NOTIFICATION_ID = 1001
        internal const val MAX_UID_PACKAGE_CACHE_ENTRIES = 512

        internal val uiSubscriberCount = AtomicInteger(0)
        internal val partialCooldownRegistry = NetworkPartialCooldownRegistry()

        fun registerUiSubscriber() {
            uiSubscriberCount.incrementAndGet()
            activeInstance?.diagWakeChannel?.trySend(Unit)
            activeInstance?.onUiResumed()
        }

        fun unregisterUiSubscriber() {
            uiSubscriberCount.updateAndGet { cur -> (cur - 1).coerceAtLeast(0) }
        }

        @Volatile
        internal var activeInstance: BootfiVpnService? = null

        internal val _globalState = MutableStateFlow(ServiceSnapshot())
        val globalState: StateFlow<ServiceSnapshot> = _globalState.asStateFlow()

        internal fun updateGlobalState(transform: (ServiceSnapshot) -> ServiceSnapshot) {
            _globalState.update(transform)
        }

        fun refreshOtherActiveVpn(context: Context) {
            val ownActive = activeInstance?.activeSessionId != null
            val other = NetworkMonitor.detectOtherActiveVpn(context.applicationContext, ownActive)
            updateGlobalState { it.copy(hasOtherActiveVpn = other) }
        }

        fun currentAppliedProfile(): ProfileConfig? = activeInstance?.activeSessionProfile

        fun protectSocketIfRunning(fd: Int): Boolean {
            val svc = activeInstance ?: return true
            if (svc.activeSessionId == null || svc.ownedTun == null || svc.isUserPaused()) {
                return true
            }
            return runCatching { svc.protect(fd) }.getOrDefault(false)
        }

        /**
         * Returns raw JNI diagnostic JSON ONLY when a native session is live; returns `null` when
         * stopped or when JNI fails/is unavailable (never substitutes profile data).
         */
        fun exportDiagnosticsReportRaw(): String? {
            val sid = _globalState.value.sessionId ?: return null
            return runCatching { NativeEngine.nativeExportDiagnostics(sid) }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
        }
    }
}
