package org.bootfi.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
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

data class ServiceSnapshot(
    val runState: VpnRunState = VpnRunState.STOPPED,
    val stopReason: VpnStopReason = VpnStopReason.NONE,
    val sessionId: Long? = null,
    val isAlwaysOn: Boolean = false,
    val isLockdownEnabled: Boolean = false,
    val hasOtherActiveVpn: Boolean = false,
    val networkState: NetworkStateDto = NetworkStateDto(),
    val diagnostics: DiagnosticSnapshotDto = DiagnosticSnapshotDto(),
    val recentEvents: List<EngineEventDto> = emptyList(),
    val recentEventJsons: List<String> = emptyList(),
    val lastError: String? = null,
    val profileSyncSeq: Long = 0L,
    val autoTune: AutoTuneSnapshot = AutoTuneSnapshot(),
    val applyStatus: ApplyStatusSnapshot = ApplyStatusSnapshot(),
    val missingScopePackages: Int = 0,
    val activeAutoOverride: AutoTuneRuntimeOverlay? = null,
    val effectiveDiffs: List<EffectiveFieldDiff> = emptyList(),
    val historySyncSeq: Long = 0L,
)

private sealed class VpnCommand(val commandId: Long) {
    class Start(commandId: Long) : VpnCommand(commandId)
    class Stop(commandId: Long, val revokedBySystem: Boolean) : VpnCommand(commandId)
    class ReloadPolicy(commandId: Long) : VpnCommand(commandId)
    class NetworkTunReconcile(commandId: Long) : VpnCommand(commandId)
}

/**
 * Sole owner of the Android `VpnService` lifecycle, single-owner TUN descriptor, serialized command
 * actor, revisioned apply/confirm tracker, and Rust session bridge.
 */
class BootfiVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val commandChannel = Channel<VpnCommand>(Channel.UNLIMITED)
    private val commandSeq = AtomicLong(1L)
    private val cancelPendingStart = AtomicBoolean(false)

    private lateinit var profileRepo: ProfileRepository
    private lateinit var secretStore: SecretStore
    private lateinit var knowledgeStore: NetworkKnowledgeStore
    private lateinit var historyStore: QualityHistoryStore

    @Volatile
    private var networkMonitor: NetworkMonitor? = null

    @Volatile
    private var ownedTun: OwnedTunFd<ParcelFileDescriptor>? = null
    private val activeSessionIdRef = AtomicReference<Long?>(null)
    private var activeSessionId: Long?
        get() = activeSessionIdRef.get()
        set(value) {
            activeSessionIdRef.set(value)
        }

    @Volatile
    private var activeSessionProfile: ProfileConfig? = null

    @Volatile
    private var activeTunSignature: CanonicalTunSignature? = null

    @Volatile
    private var lifecycleState = VpnLifecycleState()
    private val applyTracker = ProfileApplyTracker()

    private var commandActorJob: Job? = null
    private var diagPollJob: Job? = null
    private var periodicHealthJob: Job? = null

    @Volatile
    private var autoTuneJob: Job? = null

    @Volatile
    private var retryTuneJob: Job? = null
    private val autoTuneMutex = Mutex()
    private val autoTuneSeq = AtomicLong(0L)
    private val autoTuneOpCounter = AtomicLong(0L)
    private val schedulerLock = Any()
    private var schedulerState = SchedulerState()

    private val runtimeHealthLock = Any()
    private val runtimeHealth = AutoTuneHealth()

    @Volatile
    private var currentAutoOverlay: AutoTuneRuntimeOverlay? = null

    private val uidPackageCache = ConcurrentHashMap<Int, String>()

    @Volatile
    private var activeRulePackages: Set<String> = emptySet()

    @Volatile
    private var lastNotifiedRunState: VpnRunState? = null

    @Volatile
    private var lastNotifContentText: String? = null

    @Volatile
    private var lastNotifLockdown: Boolean? = null

    @Volatile
    private var lastNotifUpdateMs: Long = 0L

    private fun computeEffectiveIpv6(profile: ProfileConfig): Boolean {
        if (!profile.allowIpv6) return false
        val physicalV6 = networkMonitor?.state?.value?.hasIpv6 == true
        val wgV6 = profile.nodes.any {
            it.enabled && it.kind is NodeKind.WireGuard && !it.kind.localIpv6.isNullOrBlank()
        }
        return physicalV6 || wgV6
    }

    private fun computeEffectiveTunMtu(profile: ProfileConfig): Int {
        val net = networkMonitor?.state?.value ?: NetworkStateDto()
        return AdaptiveMtuPolicy.effectiveTunMtu(
            configuredMtu = profile.mtu.tunMtu,
            transport = net.transport,
            hasIpv6 = net.hasIpv6,
            hasNat64 = net.hasNat64,
        )
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(BootfiLocaleHelper.wrapContextFromPrefs(newBase))
    }

    private fun isRussianUi(): Boolean =
        resources.configuration.locales[0].language.equals("ru", ignoreCase = true)

    private fun updateRulePackageCache(profile: ProfileConfig) {
        activeRulePackages = profile.appRules.keys.toSet()
        uidPackageCache.clear()
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        profileRepo = BootfiSharedStores.profileRepository(applicationContext)
        secretStore = SecretStore(EncryptedSecretBackend(applicationContext))
        knowledgeStore = BootfiSharedStores.knowledgeStore(applicationContext)
        historyStore = BootfiSharedStores.qualityHistoryStore(applicationContext)
        createNotificationChannel()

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
        updateGlobalState { it.copy(applyStatus = applyTracker.snapshot()) }

        commandActorJob = serviceScope.launch {
            for (cmd in commandChannel) {
                when (cmd) {
                    is VpnCommand.Start -> handleStartCommand(cmd)
                    is VpnCommand.Stop -> handleStopCommand(cmd)
                    is VpnCommand.ReloadPolicy -> handleReloadCommand()
                    is VpnCommand.NetworkTunReconcile -> handleNetworkTunReconcile()
                }
            }
        }

        networkMonitor = NetworkMonitor(
            context = applicationContext,
            scope = serviceScope,
            isOwnVpnActive = { activeSessionId != null },
        ) { dto, underlying ->
            handleNetworkUpdate(dto, underlying)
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
        syncAutoTuneSnapshotIdle()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                cancelPendingStart.set(true)
                val cmdId = commandSeq.incrementAndGet()
                lifecycleState = VpnLifecycleStateMachine.onStopRequested(lifecycleState, cmdId, revokedBySystem = false)
                updateGlobalState {
                    it.copy(
                        runState = lifecycleState.runState,
                        stopReason = lifecycleState.stopReason,
                    )
                }
                requestTileRefresh()
                commandChannel.trySend(VpnCommand.Stop(cmdId, revokedBySystem = false))
            }
            ACTION_RELOAD_POLICY -> {
                commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
            }
            ACTION_AUTOTUNE_NOW -> {
                scheduleAutonomousTune(forceProbe = true)
            }
            ACTION_CANCEL_AUTOTUNE -> {
                cancelAutonomousTune()
            }
            ACTION_SYNC_STRATEGY_MODE -> {
                if (activeSessionId != null) {
                    scheduleAutonomousTune(forceProbe = false)
                } else {
                    syncAutoTuneSnapshotIdle()
                }
            }
            ACTION_REVERT_AUTOTUNE_OVERRIDE -> {
                currentAutoOverlay = null
                val retention = profileRepo.getPrivacyConsents().historyRetention
                historyStore.record(
                    category = QualityEventCategory.OVERRIDE,
                    outcome = "reverted",
                    reasonCode = "user_action",
                    retention = retention,
                    nowMs = System.currentTimeMillis(),
                )
                updateGlobalState {
                    it.copy(
                        activeAutoOverride = null,
                        effectiveDiffs = emptyList(),
                        historySyncSeq = it.historySyncSeq + 1L,
                    )
                }
                if (activeSessionId != null) {
                    commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
                }
            }
            ACTION_START, null -> {
                cancelPendingStart.set(false)
                promoteToForeground(
                    contentText = getString(R.string.notif_starting),
                    publicSummaryText = getString(R.string.notif_public_transition),
                    lockdown = isLockdownEnabled,
                )
                commandChannel.trySend(VpnCommand.Start(commandSeq.incrementAndGet()))
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        cancelPendingStart.set(true)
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

    override fun onDestroy() {
        cancelPendingStart.set(true)
        activeInstance = null
        synchronized(schedulerLock) {
            schedulerState = AutoTuneScheduler.reduce(
                state = schedulerState,
                event = SchedulerEvent.Invalidate("service_destroyed"),
                monotonicNowMs = SystemClock.elapsedRealtime(),
                budget = currentSchedulerBudget(),
            ).first
        }
        autoTuneSeq.incrementAndGet()
        runCatching { NativeEngine.nativeCancelDiagnostics() }
        diagPollJob?.cancel()
        periodicHealthJob?.cancel()
        autoTuneJob?.cancel()
        retryTuneJob?.cancel()
        networkMonitor?.stop()
        val stopCmdId = commandSeq.incrementAndGet()
        commandChannel.trySend(VpnCommand.Stop(stopCmdId, revokedBySystem = false))
        commandChannel.close()
        runCatching {
            runBlocking {
                withTimeoutOrNull(2_000L) {
                    commandActorJob?.join()
                }
            }
        }
        val sid = activeSessionIdRef.getAndSet(null)
        activeSessionProfile = null
        activeTunSignature = null
        if (sid != null) {
            runCatching { NativeEngine.nativeStopSession(sid) }
        }
        ownedTun?.closeAllOwned()
        ownedTun = null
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

    private fun promoteToForeground(contentText: String, publicSummaryText: String, lockdown: Boolean) {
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

    private fun updateForegroundNotificationIfChanged(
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

    private fun loadNormalizedReadyProfile(): ProfileConfig? =
        (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)
            ?.activeProfile
            ?.let(DomainProfileDefaults::seedDefaultsIfEmpty)

    private fun loadReadyProfileForVpn(): Result<ProfileConfig> {
        val state = when (val s = profileRepo.loadState(secretStore)) {
            ProfileLoadResult.FirstRun -> profileRepo.initialize(secretStore)
            else -> s
        }
        return when (state) {
            is ProfileLoadResult.Ready -> Result.success(DomainProfileDefaults.seedDefaultsIfEmpty(state.activeProfile))
            is ProfileLoadResult.NeedsRecovery,
            is ProfileLoadResult.UnsupportedVersion,
            is ProfileLoadResult.StorageUnavailable,
            -> Result.failure(VpnPreflightException(VpnStopReason.RECOVERY_REQUIRED, getString(R.string.error_recovery_required)))
            ProfileLoadResult.FirstRun ->
                Result.failure(VpnPreflightException(VpnStopReason.RECOVERY_REQUIRED, getString(R.string.error_recovery_required)))
        }
    }

    private class VpnPreflightException(val stopReason: VpnStopReason, message: String) : Exception(message)

    private fun exportSecretsForProfileChecked(profile: ProfileConfig): Result<String> {
        val refs = ProfileSanitizer.collectSecretRefs(profile)
        return when (val res = secretStore.exportForNativeChecked(refs)) {
            is SecretExportResult.Ok -> Result.success(BootfiJson.encodeToString(res.bundle))
            is SecretExportResult.Incomplete -> {
                if (res.temporarilyUnavailableRefs.isNotEmpty()) {
                    Result.failure(VpnPreflightException(VpnStopReason.KEYSTORE_LOCKED, getString(R.string.error_keystore_locked)))
                } else {
                    Result.failure(VpnPreflightException(VpnStopReason.ERROR, getString(R.string.secret_missing_badge)))
                }
            }
        }
    }

    private fun handleStartCommand(cmd: VpnCommand.Start) {
        if (activeSessionId != null) {
            refreshDiagnostics()
            return
        }
        val hasConsent = prepare(this) == null
        lifecycleState = VpnLifecycleStateMachine.onStartRequested(lifecycleState, cmd.commandId, hasConsent)
        if (!hasConsent) {
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.AWAITING_PERMISSION,
                    stopReason = VpnStopReason.REVOKED_BY_SYSTEM,
                    lastError = getString(R.string.error_vpn_revoked),
                    isAlwaysOn = isAlwaysOn,
                    isLockdownEnabled = isLockdownEnabled,
                )
            }
            requestTileRefresh()
            stopSelf()
            return
        }

        val profile = loadReadyProfileForVpn().getOrElse { err ->
            val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.RECOVERY_REQUIRED
            applyTracker.onRecoveryRequired()
            lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, reason)
            updateGlobalState {
                it.copy(
                    runState = lifecycleState.runState,
                    stopReason = reason,
                    lastError = err.message,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return
        }

        val secJson = exportSecretsForProfileChecked(profile).getOrElse { err ->
            val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.ERROR
            lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, reason)
            updateGlobalState {
                it.copy(
                    runState = lifecycleState.runState,
                    stopReason = reason,
                    lastError = err.message,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return
        }

        startSessionInternal(cmd.commandId, profile, secJson, isReconfigure = false)
    }

    private fun startSessionInternal(
        commandId: Long,
        profile: ProfileConfig,
        secJson: String,
        isReconfigure: Boolean,
    ): Boolean {
        val netGen = networkMonitor?.state?.value?.generation ?: 1L
        val attempt = applyTracker.beginApply(sessionId = 0L, profile = profile, networkGeneration = netGen)

        updateGlobalState {
            it.copy(
                runState = if (isReconfigure) VpnRunState.RECONFIGURING else VpnRunState.STARTING,
                stopReason = VpnStopReason.NONE,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                lastError = null,
                applyStatus = applyTracker.snapshot(),
            )
        }
        requestTileRefresh()

        if (cancelPendingStart.get()) {
            applyTracker.onSessionStopped()
            lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
            updateGlobalState {
                it.copy(
                    runState = lifecycleState.runState,
                    stopReason = lifecycleState.stopReason,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return false
        }

        updateRulePackageCache(profile)
        val pfd = establishTun(profile)
        if (pfd == null) {
            applyTracker.onApplyFailed(attempt, "tun_establish_failed", previousInterfaceStillAlive = false)
            lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    stopReason = VpnStopReason.ERROR,
                    lastError = getString(R.string.error_tun_establish),
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return false
        }

        val tunTracker = OwnedTunFd(
            originalPfd = pfd,
            closeOriginal = { handle -> handle.close() },
            closeRawFd = { fd -> runCatching { ParcelFileDescriptor.adoptFd(fd).close() } },
        )
        ownedTun = tunTracker

        val effMtu = computeEffectiveTunMtu(profile)
        val effV6 = computeEffectiveIpv6(profile)
        val tunSig = TunSignatureHash.buildCanonicalSignature(
            profile = profile,
            effectiveTunMtu = effMtu,
            effectiveIpv6 = effV6,
            apiLevel = Build.VERSION.SDK_INT,
        )

        val dupFd = runCatching { pfd.dup().detachFd() }.getOrElse { -1 }
        if (dupFd < 0) {
            tunTracker.closeAllOwned()
            ownedTun = null
            applyTracker.onApplyFailed(attempt, "tun_dup_failed", previousInterfaceStillAlive = false)
            lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    stopReason = VpnStopReason.ERROR,
                    lastError = getString(R.string.error_tun_dup),
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return false
        }
        tunTracker.attachDupBeforeNative(dupFd)

        if (cancelPendingStart.get()) {
            tunTracker.closeAllOwned()
            ownedTun = null
            applyTracker.onSessionStopped()
            lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
            updateGlobalState {
                it.copy(
                    runState = lifecycleState.runState,
                    stopReason = lifecycleState.stopReason,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return false
        }

        val consents = profileRepo.getPrivacyConsents()
        val effective = EffectiveConfigurationResolver.resolve(
            userProfile = profile,
            consents = consents,
            overlay = currentAutoOverlay,
            strategyControlMode = profileRepo.getStrategyControlMode(),
            currentNetworkGeneration = netGen,
        )
        currentAutoOverlay = effective.activeOverlay
        val runtimeProfile = effective.runtimeProfile
        val cfgJson = BootfiJson.encodeToString(runtimeProfile)
        val callbacks = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean = protect(fd)

            override fun getConnectionOwnerUid(
                protocol: Int,
                srcIp: String,
                srcPort: Int,
                dstIp: String,
                dstPort: Int,
            ): Int = resolveOwnerUid(protocol, srcIp, srcPort, dstIp, dstPort)

            override fun getPackageForUid(uid: Int): String = resolvePackageForUid(uid)

            override fun onEngineEvent(eventJson: String) {
                handleNativeEvent(eventJson)
            }
        }

        // Rust takes ownership of dupFd and closes it on both success and failure inside nativeStartSession.
        tunTracker.markDupTransferredToRust()
        val respRaw = NativeEngine.nativeStartSession(
            dupFd,
            cfgJson,
            secJson,
            packageName,
            callbacks,
        )
        val resp = runCatching { BootfiJson.decodeFromString<StartSessionResponseDto>(respRaw) }
            .getOrNull()

        if (resp?.ok == true && resp.sessionId != null) {
            if (cancelPendingStart.get() || (!isReconfigure && lifecycleState.stopRequestedDuringStart)) {
                runCatching { NativeEngine.nativeStopSession(resp.sessionId) }
                tunTracker.closeOriginalOnce()
                ownedTun = null
                activeSessionId = null
                activeSessionProfile = null
                activeTunSignature = null
                applyTracker.onSessionStopped()
                lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = false)
                updateGlobalState {
                    it.copy(
                        runState = lifecycleState.runState,
                        stopReason = lifecycleState.stopReason,
                        sessionId = null,
                        applyStatus = applyTracker.snapshot(),
                    )
                }
                requestTileRefresh()
                stopSelf()
                return false
            }

            activeSessionId = resp.sessionId
            activeSessionProfile = runtimeProfile
            activeTunSignature = tunSig
            synchronized(schedulerLock) {
                schedulerState = SchedulerState()
            }
            applyTracker.onApplySucceeded(attempt, policyVersion = 1L)
            historyStore.record(
                category = QualityEventCategory.LIFECYCLE,
                outcome = "started",
                reasonCode = "policy_applied",
                retention = consents.historyRetention,
                nowMs = System.currentTimeMillis(),
            )
            lifecycleState = if (isReconfigure) {
                lifecycleState.copy(runState = VpnRunState.RUNNING, sessionId = resp.sessionId, stopReason = VpnStopReason.NONE)
            } else {
                VpnLifecycleStateMachine.onStartSucceeded(lifecycleState, commandId, resp.sessionId)
            }

            networkMonitor?.state?.value?.let { net ->
                NativeEngine.nativeNotifyNetworkChange(resp.sessionId, BootfiJson.encodeToString(net))
            }
            promoteToForeground(
                contentText = getString(R.string.notif_running),
                publicSummaryText = getString(R.string.notif_public_active),
                lockdown = isLockdownEnabled,
            )
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.RUNNING,
                    stopReason = VpnStopReason.NONE,
                    sessionId = resp.sessionId,
                    isAlwaysOn = isAlwaysOn,
                    isLockdownEnabled = isLockdownEnabled,
                    hasOtherActiveVpn = false,
                    lastError = null,
                    applyStatus = applyTracker.snapshot(),
                    activeAutoOverride = currentAutoOverlay,
                    effectiveDiffs = effective.diffs,
                    historySyncSeq = it.historySyncSeq + 1L,
                )
            }
            requestTileRefresh()
            refreshDiagnostics()
            startDiagnosticsPolling()
            startPeriodicHealthMonitor()
            scheduleAutonomousTune(forceProbe = false)
            return true
        } else {
            tunTracker.closeOriginalOnce()
            ownedTun = null
            activeSessionId = null
            activeSessionProfile = null
            activeTunSignature = null
            val errMsg = BootfiErrorTranslator.translateError(
                resp?.error ?: "Native startup failed",
                isRussianUi(),
            )
            applyTracker.onApplyFailed(attempt, resp?.error ?: "native_startup_failed", previousInterfaceStillAlive = false)
            lifecycleState = VpnLifecycleStateMachine.onStartOrReconfigureError(lifecycleState, VpnStopReason.ERROR)
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    stopReason = VpnStopReason.ERROR,
                    sessionId = null,
                    lastError = errMsg,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            requestTileRefresh()
            stopSelf()
            return false
        }
    }

    private fun handleStopCommand(cmd: VpnCommand.Stop) {
        stopSessionInternal(revokedBySystem = cmd.revokedBySystem, stopServiceAfter = true)
    }

    private fun stopSessionInternal(revokedBySystem: Boolean, stopServiceAfter: Boolean) {
        diagPollJob?.cancel()
        diagPollJob = null
        periodicHealthJob?.cancel()
        periodicHealthJob = null
        autoTuneSeq.incrementAndGet()
        runCatching { NativeEngine.nativeCancelDiagnostics() }
        autoTuneJob?.cancel()
        autoTuneJob = null
        retryTuneJob?.cancel()
        retryTuneJob = null
        synchronized(schedulerLock) {
            schedulerState = AutoTuneScheduler.reduce(
                state = schedulerState,
                event = SchedulerEvent.Invalidate("session_stopped"),
                monotonicNowMs = SystemClock.elapsedRealtime(),
                budget = currentSchedulerBudget(),
            ).first
        }
        lastNotifiedRunState = null
        lastNotifContentText = null
        lastNotifLockdown = null
        lastNotifUpdateMs = 0L

        val sid = activeSessionIdRef.getAndSet(null)
        activeSessionProfile = null
        activeTunSignature = null
        if (sid != null) {
            runCatching { NativeEngine.nativeStopSession(sid) }
        }
        ownedTun?.closeAllOwned()
        ownedTun = null
        applyTracker.onSessionStopped()
        lifecycleState = VpnLifecycleStateMachine.onStopCompleted(lifecycleState, revokedBySystem = revokedBySystem)

        updateGlobalState {
            it.copy(
                runState = lifecycleState.runState,
                stopReason = lifecycleState.stopReason,
                sessionId = null,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                lastError = if (revokedBySystem) getString(R.string.error_vpn_revoked) else null,
                diagnostics = DiagnosticSnapshotDto(active = false),
                applyStatus = applyTracker.snapshot(),
            )
        }
        syncAutoTuneSnapshotIdle()
        requestTileRefresh()
        if (stopServiceAfter) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun handleReloadCommand() {
        val sid = activeSessionId
        val readyProfileRaw = loadReadyProfileForVpn().getOrElse { err ->
            val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.RECOVERY_REQUIRED
            applyTracker.onRecoveryRequired()
            updateGlobalState {
                it.copy(
                    lastError = err.message,
                    stopReason = reason,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            return
        }
        val consents = profileRepo.getPrivacyConsents()
        val netGenNow = networkMonitor?.state?.value?.generation ?: 1L
        val effective = EffectiveConfigurationResolver.resolve(
            userProfile = readyProfileRaw,
            consents = consents,
            overlay = currentAutoOverlay,
            strategyControlMode = profileRepo.getStrategyControlMode(),
            currentNetworkGeneration = netGenNow,
        )
        currentAutoOverlay = effective.activeOverlay
        val readyProfile = effective.runtimeProfile

        if (sid == null) {
            applyTracker.onDesiredProfileChanged(readyProfileRaw, serviceRunning = false)
            updateGlobalState {
                it.copy(
                    applyStatus = applyTracker.snapshot(),
                    activeAutoOverride = currentAutoOverlay,
                    effectiveDiffs = effective.diffs,
                )
            }
            return
        }

        applyTracker.onDesiredProfileChanged(readyProfileRaw, serviceRunning = true)
        val secJson = exportSecretsForProfileChecked(readyProfile).getOrElse { err ->
            val reason = (err as? VpnPreflightException)?.stopReason ?: VpnStopReason.ERROR
            applyTracker.onApplyFailed(null, err.message ?: "secret_unavailable", previousInterfaceStillAlive = true)
            updateGlobalState {
                it.copy(
                    lastError = err.message,
                    stopReason = reason,
                    applyStatus = applyTracker.snapshot(),
                )
            }
            return
        }

        val action = TunRebuildClassifier.classify(
            activeTunSignature = activeTunSignature,
            activeProfile = activeSessionProfile,
            candidateProfile = readyProfile,
            candidateEffectiveMtu = computeEffectiveTunMtu(readyProfile),
            candidateEffectiveIpv6 = computeEffectiveIpv6(readyProfile),
            apiLevel = Build.VERSION.SDK_INT,
        )

        fun reconcileAutoTune() {
            val net = networkMonitor?.state?.value ?: globalState.value.networkState
            val context = buildAutoTuneContext(readyProfileRaw, consents, net)
            val previous = synchronized(schedulerLock) { schedulerState.activeContext }
            if (previous != null && previous != context) scheduleAutonomousTune(forceProbe = false)
        }

        when (action) {
            TunReconfigAction.NO_OP -> {
                updateGlobalState {
                    it.copy(
                        applyStatus = applyTracker.snapshot(),
                        activeAutoOverride = currentAutoOverlay,
                        effectiveDiffs = effective.diffs,
                    )
                }
                reconcileAutoTune()
                refreshDiagnostics()
            }
            TunReconfigAction.ENGINE_POLICY_ONLY -> {
                updateRulePackageCache(readyProfile)
                val netGen = networkMonitor?.state?.value?.generation ?: 1L
                val attempt = applyTracker.beginApply(sid, readyProfileRaw, netGen)
                updateGlobalState { it.copy(applyStatus = applyTracker.snapshot()) }

                val cfgJson = BootfiJson.encodeToString(readyProfile)
                val raw = NativeEngine.nativeUpdatePolicy(sid, cfgJson, secJson, packageName)
                val parsed = runCatching { BootfiJson.decodeFromString<UpdatePolicyResponseDto>(raw) }
                    .getOrNull()
                if (parsed?.ok == true) {
                    activeSessionProfile = readyProfile
                    val diagSnap = globalState.value.diagnostics
                    applyTracker.onApplySucceeded(
                        attempt = attempt,
                        policyVersion = parsed.policyVersion ?: (diagSnap.policyVersion + 1L),
                        initialUsefulBytes = diagSnap.totalUpBytes + diagSnap.totalDownBytes,
                    )
                    historyStore.record(
                        category = QualityEventCategory.POLICY,
                        outcome = "applied",
                        reasonCode = "engine_policy_only",
                        retention = consents.historyRetention,
                        nowMs = System.currentTimeMillis(),
                    )
                    updateGlobalState {
                        it.copy(
                            lastError = null,
                            applyStatus = applyTracker.snapshot(),
                            activeAutoOverride = currentAutoOverlay,
                            effectiveDiffs = effective.diffs,
                            historySyncSeq = it.historySyncSeq + 1L,
                        )
                    }
                    reconcileAutoTune()
                    refreshDiagnostics()
                } else {
                    val errMsg = parsed?.error?.let { BootfiErrorTranslator.translateError(it, isRussianUi()) }
                        ?: getString(R.string.apply_phase_failed)
                    applyTracker.onApplyFailed(
                        attempt = attempt,
                        errorCode = parsed?.error ?: "policy_update_failed",
                        previousInterfaceStillAlive = true,
                    )
                    updateGlobalState {
                        it.copy(
                            lastError = errMsg,
                            applyStatus = applyTracker.snapshot(),
                        )
                    }
                }
            }
            TunReconfigAction.REBUILD_TUN -> {
                if (prepare(this) != null) {
                    stopSessionInternal(revokedBySystem = true, stopServiceAfter = true)
                    return
                }
                lifecycleState = lifecycleState.copy(runState = VpnRunState.RECONFIGURING)
                updateForegroundNotificationIfChanged(
                    contentText = getString(R.string.notif_reconfiguring),
                    publicSummaryText = getString(R.string.notif_public_transition),
                    lockdown = isLockdownEnabled,
                )
                stopSessionInternal(revokedBySystem = false, stopServiceAfter = false)
                startSessionInternal(commandSeq.incrementAndGet(), readyProfile, secJson, isReconfigure = true)
            }
        }
    }

    private fun handleNetworkTunReconcile() {
        val sid = activeSessionId ?: return
        val prof = (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)?.activeProfile ?: return
        val prevSig = activeTunSignature ?: return
        val newSig = TunSignatureHash.buildCanonicalSignature(
            profile = prof,
            effectiveTunMtu = computeEffectiveTunMtu(prof),
            effectiveIpv6 = computeEffectiveIpv6(prof),
            apiLevel = Build.VERSION.SDK_INT,
        )
        if (newSig != prevSig) {
            handleReloadCommand()
        } else {
            val net = networkMonitor?.state?.value ?: return
            NativeEngine.nativeNotifyNetworkChange(sid, BootfiJson.encodeToString(net))
            refreshDiagnostics()
        }
    }

    private fun startDiagnosticsPolling() {
        diagPollJob?.cancel()
        diagPollJob = serviceScope.launch {
            while (isActive && activeSessionId != null) {
                val intervalMs = if (uiSubscriberCount.get() > 0) 2_500L else 15_000L
                delay(intervalMs)
                refreshDiagnostics()
            }
        }
    }

    private fun startPeriodicHealthMonitor() {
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
                val net = networkMonitor?.state?.value ?: globalState.value.networkState
                if (net.transport == "none" || (!net.hasIpv4 && !net.hasIpv6)) {
                    continue
                }
                val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
                val nowMs = System.currentTimeMillis()
                val nowMono = SystemClock.elapsedRealtime()
                val profile = loadNormalizedReadyProfile()
                val suppressedByRegistry = netKey != null && profile != null &&
                    partialCooldownRegistry.activeEntry(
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
                if (needsRecovery || learned == null || AutonomousStrategyPlanner.shouldRefreshCachedStrategy(learned, nowMs)) {
                    scheduleAutonomousTune(forceProbe = false)
                }
            }
        }
    }

    private fun establishTun(profile: ProfileConfig): ParcelFileDescriptor? {
        val effectiveIpv6 = computeEffectiveIpv6(profile)
        val effectiveMtu = computeEffectiveTunMtu(profile)
        val builder = Builder()
            .setSession("BootFI")
            .setMtu(effectiveMtu)
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")

        if (effectiveIpv6) {
            builder.addAddress("fd00:b007::1", 64)
            builder.addRoute("::", 0)
            builder.addDnsServer("fd00:b007::2")
        }

        // Exclude LAN subnets ONLY when no in-TUN rule requires Rust interception (D4).
        if (profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
            !profile.requiresInTunLanEnforcement() &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
        ) {
            val lanPrefixes = buildList {
                addAll(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"))
                if (effectiveIpv6) {
                    addAll(listOf("fc00::/7", "fe80::/10"))
                }
            }
            lanPrefixes.forEach { cidr ->
                runCatching {
                    val parts = cidr.split("/")
                    builder.excludeRoute(
                        IpPrefix(InetAddress.getByName(parts[0]), parts[1].toInt()),
                    )
                }
            }
            if (effectiveIpv6) {
                runCatching {
                    builder.addRoute("fd00:b007::2", 128)
                }
            }
        }

        networkMonitor?.currentUnderlyingNetworks()?.let { nets ->
            runCatching { builder.setUnderlyingNetworks(nets) }
        }

        var missingCount = 0
        when (val scope = profile.scope) {
            ScopeConfig.AllApps -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            is ScopeConfig.DenyList -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                scope.packages.filter { it != packageName }.forEach { pkg ->
                    if (runCatching { builder.addDisallowedApplication(pkg) }.isFailure) {
                        missingCount += 1
                    }
                }
            }
            is ScopeConfig.AllowList -> {
                val allowedTargets = scope.packages.filter { it != packageName }
                if (allowedTargets.isEmpty()) {
                    updateGlobalState { it.copy(missingScopePackages = scope.packages.size) }
                    return null
                }
                var appliedCount = 0
                allowedTargets.forEach { pkg ->
                    if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                        appliedCount += 1
                    } else {
                        missingCount += 1
                    }
                }
                if (appliedCount == 0) {
                    updateGlobalState { it.copy(missingScopePackages = missingCount) }
                    // Fail closed: never let an empty AllowList quietly fall back to AllApps!
                    return null
                }
            }
        }
        updateGlobalState { it.copy(missingScopePackages = missingCount) }

        return runCatching { builder.establish() }.getOrNull()
    }

    private fun handleNetworkUpdate(dto: NetworkStateDto, underlying: Array<Network>?) {
        val retention = profileRepo.getPrivacyConsents().historyRetention
        historyStore.record(
            category = QualityEventCategory.NETWORK,
            outcome = "changed",
            reasonCode = dto.transport,
            retention = retention,
            nowMs = System.currentTimeMillis(),
        )
        updateGlobalState {
            it.copy(
                networkState = dto,
                autoTune = AutoTuneSnapshot(controlMode = it.autoTune.controlMode),
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                activeAutoOverride = null,
                effectiveDiffs = emptyList(),
                historySyncSeq = it.historySyncSeq + 1L,
            )
        }
        if (underlying != null && ownedTun?.hasOpenOriginal() == true) {
            runCatching { setUnderlyingNetworks(underlying) }
        }
        val sid = activeSessionId ?: return
        NativeEngine.nativeNotifyNetworkChange(sid, BootfiJson.encodeToString(dto))
        refreshDiagnostics()
        commandChannel.trySend(VpnCommand.NetworkTunReconcile(commandSeq.incrementAndGet()))
        scheduleAutonomousTune(forceProbe = false)
    }

    private fun isPowerSaveMode(): Boolean =
        (getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isPowerSaveMode == true

    private fun currentSchedulerBudget(): SchedulerBudget = SchedulerBudget(
        meteredAllowed = true,
        batterySaverActive = isPowerSaveMode(),
    )

    private fun buildAutoTuneContext(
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

    private fun loadLearnedForNetwork(
        netKey: String?,
        consents: PrivacyConsentState,
        nowMs: Long,
    ): LearnedNetworkStrategy? {
        if (netKey == null) return null
        val knownV2 = knowledgeStore.get(netKey, consents.rememberNetworkStrategies, nowMs)
        return knownV2?.let {
            LearnedNetworkStrategy(
                desyncMode = it.desyncMode,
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
            )
        } ?: if (consents.rememberNetworkStrategies) {
            profileRepo.loadLearnedNetworkStrategy(netKey)?.takeIf {
                it.updatedAtMs > 0 && nowMs - it.updatedAtMs in 0 until NetworkKnowledgeStore.PERSISTENT_MAX_AGE_MS
            }
        } else {
            null
        }
    }

    private fun applyCachedOverlayIfNeeded(
        profile: ProfileConfig,
        consents: PrivacyConsentState,
        controlMode: StrategyControlMode,
        net: NetworkStateDto,
        netKey: String?,
        learned: LearnedNetworkStrategy?,
        nowMs: Long,
    ): ProfileConfig {
        val candidate = learned?.overlay(
            buildAutoTuneContext(profile, consents, net), netKey, AutoTuneOverlaySource.SIMILAR_NETWORK_HYPOTHESIS, nowMs,
        )
        val effective = EffectiveConfigurationResolver.resolve(profile, consents, candidate, controlMode, net.generation)
        val next = effective.activeOverlay
        val previous = currentAutoOverlay
        if (previous?.copy(appliedAtMs = 0L, source = AutoTuneOverlaySource.SIMILAR_NETWORK_HYPOTHESIS) !=
            next?.copy(appliedAtMs = 0L)
        ) {
            currentAutoOverlay = next
            commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
        }
        return effective.runtimeProfile
    }

    /** Schedule and install effects in order so a late cancellation cannot stop a newer job. */
    private fun dispatchScheduler(event: SchedulerEvent): Pair<SchedulerState, List<SchedulerEffect>> {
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

    private fun SchedulerState.retryWallTime(): Long? =
        if (retryScheduled) System.currentTimeMillis() + (nextRetryAllowedMonoMs - SystemClock.elapsedRealtime()).coerceAtLeast(0)
        else null

    private fun executeSchedulerSideEffects(effects: List<SchedulerEffect>) {
        val nowMono = SystemClock.elapsedRealtime()
        for (eff in effects) {
            when (eff) {
                SchedulerEffect.CancelActiveProbe -> {
                    autoTuneSeq.incrementAndGet()
                    runCatching { NativeEngine.nativeCancelDiagnostics() }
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

    private fun onAutoTuneRetryTimerFired() {
        val profile = loadNormalizedReadyProfile() ?: return
        val consents = profileRepo.getPrivacyConsents()
        val controlMode = profileRepo.getStrategyControlMode()
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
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
            updateGlobalState { cur ->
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
        }
    }

    private fun syncAutoTuneSnapshotIdle() {
        val controlMode = profileRepo.getStrategyControlMode()
        val profile = loadNormalizedReadyProfile()
            ?: run {
                updateGlobalState { cur ->
                    cur.copy(autoTune = cur.autoTune.copy(controlMode = controlMode, phase = AutoTunePhase.IDLE))
                }
                return
            }
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
        val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
        val consents = profileRepo.getPrivacyConsents()
        val learned = loadLearnedForNetwork(netKey, consents, System.currentTimeMillis())
        val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
            it.kind as? NodeKind.LocalCompat
        }
        val phase = when {
            controlMode == StrategyControlMode.MANUAL -> AutoTunePhase.MANUAL_OVERRIDE
            !AutonomousStrategyPlanner.hasManagedLocalCompat(profile) -> AutoTunePhase.EXTERNAL_PROXY
            else -> AutoTunePhase.IDLE
        }
        val learnedCount = knowledgeStore.count(consents.rememberNetworkStrategies, System.currentTimeMillis())
            .coerceAtLeast(profileRepo.listLearnedNetworkStrategies().size)
        updateGlobalState { cur ->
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

    private fun cancelAutonomousTune() {
        dispatchScheduler(SchedulerEvent.Invalidate("user_cancelled"))
        updateGlobalState { cur ->
            cur.copy(
                autoTune = cur.autoTune.copy(
                    phase = if (cur.autoTune.services.any {
                            it.strategy != null || it.status == "ok" || it.status == "ws"
                        }
                    ) {
                        AutoTunePhase.PARTIAL
                    } else {
                        AutoTunePhase.IDLE
                    },
                    currentStage = "cancelled",
                    nextRetryAtMs = null,
                    progressPct = 0,
                    services = cur.autoTune.services.map { it.copy(isProbing = false) },
                ),
            )
        }
    }

    private fun scheduleAutonomousTune(forceProbe: Boolean) {
        val controlMode = profileRepo.getStrategyControlMode()
        val profile = loadNormalizedReadyProfile() ?: return
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
        val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
        val consents = profileRepo.getPrivacyConsents()
        val nowMs = System.currentTimeMillis()
        val learnedCount = knowledgeStore.count(consents.rememberNetworkStrategies, nowMs)
            .coerceAtLeast(profileRepo.listLearnedNetworkStrategies().size)
        val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
            it.kind as? NodeKind.LocalCompat
        }

        if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile) &&
            !AutonomousStrategyPlanner.hasDomainProfilesToCalibrate(profile)
        ) {
            dispatchScheduler(SchedulerEvent.Invalidate("external_proxy_mode"))
            updateGlobalState { cur ->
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
        val activeCooldown = cooldownKey?.let { partialCooldownRegistry.activeEntry(it, SystemClock.elapsedRealtime()) }
        val knownBlocked = activeCooldown?.blockedCategories.orEmpty() +
            AutonomousStrategyPlanner.blockedCategoriesFromStatuses(learned?.serviceStatuses.orEmpty())
        synchronized(runtimeHealthLock) {
            runtimeHealth.setKnownBlocked(context, knownBlocked)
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
        updateGlobalState { cur ->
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
    }

    private fun isCurrentProbe(launch: SchedulerEffect.LaunchProbe, netKey: String?, seq: Long): Boolean {
        if (seq != autoTuneSeq.get()) return false
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
        val consents = profileRepo.getPrivacyConsents()
        if (!launch.isOneShotManual && (!consents.backgroundAutoTuneProbes ||
                profileRepo.getStrategyControlMode() != StrategyControlMode.AUTONOMOUS || isPowerSaveMode())
        ) return false
        val profile = loadNormalizedReadyProfile() ?: return false
        return netKey == NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers) &&
            buildAutoTuneContext(profile, consents, net) == launch.context && seq == autoTuneSeq.get()
    }

    private fun launchAutonomousProbe(launch: SchedulerEffect.LaunchProbe) {
        val mySeq = autoTuneSeq.incrementAndGet()
        autoTuneJob?.cancel()
        autoTuneJob = serviceScope.launch {
            try {
                val profile = loadNormalizedReadyProfile() ?: return@launch
                val net = networkMonitor?.state?.value ?: globalState.value.networkState
                val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
                val consents = profileRepo.getPrivacyConsents()
                if (buildAutoTuneContext(profile, consents, net) != launch.context || mySeq != autoTuneSeq.get()) {
                    return@launch
                }
                val nowMs = System.currentTimeMillis()
                val learned = loadLearnedForNetwork(netKey, consents, nowMs)
                val penalties = synchronized(runtimeHealthLock) {
                    runtimeHealth.snapshot(launch.context, SystemClock.elapsedRealtime())
                }
                val controlMode = profileRepo.getStrategyControlMode()
                val probe = AutoTuneProbe(profile, consents, learned, penalties, launch, netKey, controlMode)
                val previous = globalState.value.autoTune.takeIf { it.networkKey == netKey } ?: AutoTuneSnapshot()
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = previous.copy(
                            controlMode = controlMode,
                            phase = AutoTunePhase.PROBING,
                            networkTransport = net.transport,
                            networkKey = netKey,
                            activeGlobalMode = probe.compat.desyncMode,
                            activeCategoryModes = probe.compat.sniStrategyMap,
                            services = AutonomousStrategyPlanner.buildServiceBadges(null, learned, profile, isProbing = true),
                            progressPct = 4,
                            currentStage = "doh",
                            probingElapsedMs = 0,
                            nextRetryAtMs = null,
                        ),
                    )
                }
                val result = autoTuneMutex.withLock {
                    probe.run(
                        isCurrent = { isActive && isCurrentProbe(launch, netKey, mySeq) },
                        diagnose = { request ->
                            profileRepo.updatePrivacyConsents { it.copy(lastActiveProbeMs = System.currentTimeMillis()) }
                            runSingleDiagnosticsPass(profile, request, mySeq)
                        },
                    )
                } ?: return@launch

                val finishedAt = System.currentTimeMillis()
                val updated = result.learn(profile, learned, finishedAt)
                if (!isActive || !isCurrentProbe(launch, netKey, mySeq)) return@launch
                val (nextState, effects) = dispatchScheduler(result.completion(launch))
                if (effects.any { it is SchedulerEffect.DropStaleResult } || mySeq != autoTuneSeq.get()) return@launch

                val publish = effects.any { it is SchedulerEffect.PublishOutcome }
                if (publish) {
                    val blockedCats = AutonomousStrategyPlanner.blockedCategoriesFromReport(result.report)
                    synchronized(runtimeHealthLock) {
                        runtimeHealth.onApplied(launch.context)
                        runtimeHealth.setKnownBlocked(launch.context, blockedCats)
                    }
                    if (netKey != null) {
                        val cooldownKey = NetworkPartialCooldownRegistry.Key(
                            netKey,
                            profile.profileId,
                            profile.revision,
                            consents.consentRevision,
                        )
                        if (nextState.phase == AutoTunePhase.PARTIAL && nextState.partialSuppressUntilMonoMs > 0L) {
                            partialCooldownRegistry.recordPartial(
                                cooldownKey,
                                nextState.partialSuppressUntilMonoMs,
                                nextState.consecutivePartialCount,
                                blockedCats,
                            )
                        } else if (nextState.phase == AutoTunePhase.APPLIED) {
                            partialCooldownRegistry.clear(cooldownKey)
                        }
                    }
                }
                if (publish && updated != null) {
                    if (netKey != null) saveLearnedStrategy(netKey, updated, consents.rememberNetworkStrategies)
                    val newAddressOrder = updated.preferredAddresses != currentAutoOverlay?.preferredAddresses.orEmpty()
                    if ((result.outcome != ProbeOutcome.VERIFIED || newAddressOrder) &&
                        controlMode == StrategyControlMode.AUTONOMOUS
                    ) {
                        currentAutoOverlay = updated.overlay(launch.context, netKey, AutoTuneOverlaySource.MEASURED_NOW, finishedAt)
                        commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
                    }
                }
                val effective = EffectiveConfigurationResolver.resolve(
                    profile, consents, currentAutoOverlay, controlMode, net.generation,
                ).runtimeProfile
                val compat = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(effective, consents)
                val badges = if (publish) {
                    AutonomousStrategyPlanner.buildServiceBadges(result.report, updated ?: learned, effective)
                } else {
                    AutonomousStrategyPlanner.buildServiceBadges(previous.lastReport?.takeIf { it.ok }, learned, effective)
                }
                historyStore.record(
                    category = QualityEventCategory.PROBES,
                    outcome = result.outcome.name.lowercase(),
                    reasonCode = result.report.error ?: updated?.desyncMode?.name?.lowercase(),
                    retention = consents.historyRetention,
                    nowMs = finishedAt,
                )
                val count = knowledgeStore.count(consents.rememberNetworkStrategies, finishedAt)
                updateGlobalState { cur ->
                    if (mySeq != autoTuneSeq.get()) return@updateGlobalState cur
                    cur.copy(
                        historySyncSeq = cur.historySyncSeq + 1L,
                        autoTune = cur.autoTune.copy(
                            phase = nextState.phase,
                            activeGlobalMode = compat.desyncMode,
                            activeCategoryModes = compat.sniStrategyMap,
                            services = badges,
                            lastRunElapsedMs = result.report.elapsedMs,
                            lastUpdatedMs = updated?.updatedAtMs ?: previous.lastUpdatedMs,
                            lastReport = result.report,
                            nextRetryAtMs = nextState.retryWallTime(),
                            learnedNetworksCount = count,
                            progressPct = if (publish || result.outcome == ProbeOutcome.OFFLINE) 100 else 0,
                            currentStage = if (result.outcome == ProbeOutcome.CANCELLED) "cancelled" else "done",
                            probingElapsedMs = result.report.elapsedMs,
                            discoveredTelegramDcIps = (updated ?: learned)?.telegramDcIps.orEmpty(),
                            workingSmartDns = (updated ?: learned)?.workingSmartDns.orEmpty(),
                        ),
                    )
                }
            } finally {
                releaseUnfinishedProbe(launch, mySeq)
            }
        }
    }

    private fun releaseUnfinishedProbe(launch: SchedulerEffect.LaunchProbe, seq: Long) {
        synchronized(schedulerLock) {
            if (seq != autoTuneSeq.get() || schedulerState.activeOperationId != launch.operationId) return
            schedulerState = AutoTuneScheduler.reduce(
                schedulerState,
                SchedulerEvent.ProbeCompleted(launch.operationId, launch.context, false, 0, isCancelled = true),
                SystemClock.elapsedRealtime(),
            ).first
            updateGlobalState { cur ->
                cur.copy(
                    autoTune = cur.autoTune.copy(
                        phase = if (currentAutoOverlay == null) AutoTunePhase.IDLE else AutoTunePhase.RESTORED_CACHE,
                        services = cur.autoTune.services.map { it.copy(isProbing = false) },
                        currentStage = "cancelled",
                        nextRetryAtMs = null,
                    ),
                )
            }
        }
    }

    private fun saveLearnedStrategy(netKey: String, learned: LearnedNetworkStrategy, remember: Boolean) {
        knowledgeStore.put(
            entry = NetworkKnowledgeEntryV2(
                networkKey = netKey,
                desyncMode = learned.desyncMode,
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
            ),
            rememberPersistent = remember,
            nowMs = learned.updatedAtMs,
        )
        if (remember) profileRepo.saveLearnedNetworkStrategy(netKey, learned)
    }

    private fun runSingleDiagnosticsPass(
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
                    updateGlobalState { cur ->
                        if (cur.autoTune.phase != AutoTunePhase.PROBING) {
                            cur
                        } else {
                            cur.copy(
                                autoTune = AutonomousStrategyPlanner.applyProgressEvent(
                                    cur.autoTune,
                                    prog,
                                ),
                            )
                        }
                    }
                }
            }
        }
        val rawResult = runCatching {
            NativeEngine.nativeRunDiagnosticsWithSecrets(
                BootfiJson.encodeToString(req),
                secretsJson,
                callbacks,
            )
        }
        val raw = rawResult.getOrElse { err ->
            Log.w("BootfiVpnService", "Native diagnostics call failed (${req.mode})", err)
            return AvailabilityDiagReportDto(mode = req.mode, error = "native_call_failed")
        }
        return try {
            BootfiJson.decodeFromString<AvailabilityDiagReportDto>(raw)
        } catch (err: IllegalArgumentException) {
            Log.w("BootfiVpnService", "Failed to decode diagnostics report (${req.mode})", err)
            AvailabilityDiagReportDto(mode = req.mode, error = "diag_decode_failed")
        }
    }

    private fun resolveOwnerUid(
        protocol: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        return runCatching {
            val srcAddr = InetSocketAddress(InetAddress.getByName(srcIp), srcPort)
            val dstAddr = InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
            var uid = cm.getConnectionOwnerUid(protocol, srcAddr, dstAddr)
            if (protocol == 17 && (uid == Process.INVALID_UID || uid < 0)) {
                val wildcard = InetAddress.getByName(if (srcIp.contains(':')) "::" else "0.0.0.0")
                uid = cm.getConnectionOwnerUid(17, srcAddr, InetSocketAddress(wildcard, 0))
            }
            if (uid == Process.INVALID_UID) -1 else uid
        }.getOrDefault(-1)
    }

    private fun resolvePackageForUid(uid: Int): String {
        if (uid < 0) return ""
        return uidPackageCache.getOrPut(uid) {
            val pkgs = runCatching { packageManager.getPackagesForUid(uid)?.toList().orEmpty() }
                .getOrDefault(emptyList())
            pkgs.firstOrNull { it in activeRulePackages } ?: pkgs.firstOrNull().orEmpty()
        }
    }

    private fun handleNativeEvent(eventJson: String) {
        val parsed = runCatching { BootfiJson.decodeFromString<EngineEventDto>(eventJson) }.getOrNull()
        updateGlobalState { current ->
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
        val stateNow = globalState.value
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
        if (notifMsg != null && activeSessionId != null && (stateChanged || nowMs - lastNotifUpdateMs >= 2_000L)) {
            updateForegroundNotificationIfChanged(notifMsg, publicText, isLockdownEnabled)
            lastNotifUpdateMs = nowMs
        }
        if (stateChanged) {
            lastNotifiedRunState = stateNow.runState
            requestTileRefresh()
        }
    }

    private fun refreshDiagnostics() {
        val sid = activeSessionId ?: return
        val raw = NativeEngine.nativeGetStatus(sid)
        val snap = runCatching { BootfiJson.decodeFromString<DiagnosticSnapshotDto>(raw) }.getOrNull()
        if (snap != null) {
            val netNow = networkMonitor?.state?.value ?: globalState.value.networkState
            val unhealthyNodes = snap.nodes.values.count {
                val h = it.parsedHealth().first
                h == NodeHealthBadge.COOLDOWN || h == NodeHealthBadge.NEEDS_FIX
            }
            val healthyNodes = snap.nodes.values.count {
                it.parsedHealth().first == NodeHealthBadge.HEALTHY
            }
            val obsDecision = applyTracker.onObservationTick(
                ObservationInput(
                    networkGeneration = netNow.generation,
                    baseNetworkAvailable = netNow.transport != "none" && !netNow.captivePortal,
                    activeOrCompletedUsefulBytes = snap.totalUpBytes + snap.totalDownBytes,
                    healthyOrWorkingNodes = healthyNodes,
                    criticalFailureCount = unhealthyNodes,
                    policyBlockCount = snap.blockedFlows,
                ),
            )
            if (obsDecision is ObservationDecision.PromoteToConfirmed) {
                profileRepo.markProfileAsLastKnownGood(
                    confirmedProfile = obsDecision.snapshot,
                    policyVersion = obsDecision.policyVersion,
                )
            }

            updateGlobalState { current ->
                val portalActive = current.networkState.captivePortal
                val hasUnhealthy = unhealthyNodes > 0
                val reconciledState = when {
                    current.runState == VpnRunState.RUNNING && (portalActive || hasUnhealthy) ->
                        VpnRunState.DEGRADED_BLOCKING
                    current.runState == VpnRunState.DEGRADED_BLOCKING && !portalActive && !hasUnhealthy && snap.active ->
                        VpnRunState.RUNNING
                    else -> current.runState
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
            checkRuntimeDegradationForAutoTune(snap)
        }
    }

    private fun checkRuntimeDegradationForAutoTune(snap: DiagnosticSnapshotDto) {
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
        if (snap.sessionId != activeSessionId || snap.networkGeneration != net.generation ||
            net.transport == "none" || net.captivePortal || (!net.hasIpv4 && !net.hasIpv6)
        ) return
        val current = globalState.value.autoTune
        if (current.phase == AutoTunePhase.PROBING || current.phase == AutoTunePhase.OFFLINE) return
        val profile = loadNormalizedReadyProfile() ?: return
        if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile)) return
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
        if (delta.degradedCategories.isEmpty() && delta.recoveredCategories.isEmpty()) return
        updateGlobalState { cur ->
            val badges = cur.autoTune.services.map { badge ->
                when (badge.category) {
                    in delta.degradedCategories -> badge.copy(runtimeDegraded = true)
                    in delta.recoveredCategories -> badge.copy(runtimeDegraded = false)
                    else -> badge
                }
            }
            cur.copy(autoTune = cur.autoTune.copy(services = badges))
        }

        val (next, effects) = dispatchScheduler(
            SchedulerEvent.DegradedObserved(
                independentFailures = delta.schedulerFailures,
                successes = delta.schedulerSuccesses,
                isPolicyOrCancelOrOffline = false,
                context = context,
                backgroundPermitted = consents.backgroundAutoTuneProbes,
                isManualMode = profileRepo.getStrategyControlMode() == StrategyControlMode.MANUAL,
                isMetered = net.isMetered,
                serviceFailureStreak = delta.schedulerFailures,
            ),
        )
        if (effects.isNotEmpty() && effects.none { it is SchedulerEffect.LaunchProbe }) {
            updateGlobalState { cur ->
                cur.copy(autoTune = cur.autoTune.copy(phase = next.phase, nextRetryAtMs = next.retryWallTime()))
            }
        }
    }

    private fun requestTileRefresh() {
        runCatching {
            TileService.requestListeningState(
                applicationContext,
                ComponentName(applicationContext, BootfiQuickTileService::class.java),
            )
        }
    }

    private fun createNotificationChannel() {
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

    private fun buildNotification(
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

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_bootfi_tile)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicNotification)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.action_stop), stopPendingIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "org.bootfi.android.ACTION_START"
        const val ACTION_STOP = "org.bootfi.android.ACTION_STOP"
        const val ACTION_RELOAD_POLICY = "org.bootfi.android.ACTION_RELOAD_POLICY"
        const val ACTION_AUTOTUNE_NOW = "org.bootfi.android.ACTION_AUTOTUNE_NOW"
        const val ACTION_CANCEL_AUTOTUNE = "org.bootfi.android.ACTION_CANCEL_AUTOTUNE"
        const val ACTION_SYNC_STRATEGY_MODE = "org.bootfi.android.ACTION_SYNC_STRATEGY_MODE"
        const val ACTION_REVERT_AUTOTUNE_OVERRIDE = "org.bootfi.android.ACTION_REVERT_AUTOTUNE_OVERRIDE"
        private const val CHANNEL_ID = "bootfi_vpn_status"
        private const val NOTIFICATION_ID = 1001

        private val uiSubscriberCount = AtomicInteger(0)
        internal val partialCooldownRegistry = NetworkPartialCooldownRegistry()

        fun registerUiSubscriber() {
            uiSubscriberCount.incrementAndGet()
        }

        fun unregisterUiSubscriber() {
            uiSubscriberCount.updateAndGet { cur -> (cur - 1).coerceAtLeast(0) }
        }

        @Volatile
        private var activeInstance: BootfiVpnService? = null

        private val _globalState = MutableStateFlow(ServiceSnapshot())
        val globalState: StateFlow<ServiceSnapshot> = _globalState.asStateFlow()

        private fun updateGlobalState(transform: (ServiceSnapshot) -> ServiceSnapshot) {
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
