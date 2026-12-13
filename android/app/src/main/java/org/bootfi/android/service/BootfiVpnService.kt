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
import android.os.Process
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretStore
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeHealthBadge
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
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
import java.util.concurrent.atomic.AtomicLong

enum class VpnRunState {
    STOPPED,
    STARTING,
    RUNNING,
    DEGRADED_BLOCKING,
    ERROR,
}

data class ServiceSnapshot(
    val runState: VpnRunState = VpnRunState.STOPPED,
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
)

private data class TunSignature(
    val scope: ScopeConfig,
    val tunMtu: Int,
    val effectiveIpv6: Boolean,
    val lanPolicy: LanPolicy,
    val strictKillSwitch: Boolean,
)

/**
 * Sole owner of the Android `VpnService` lifecycle, duplicated TUN descriptor, and Rust session bridge.
 */
class BootfiVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private lateinit var profileRepo: ProfileRepository
    private lateinit var secretStore: SecretStore
    private var networkMonitor: NetworkMonitor? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var activeSessionId: Long? = null
    private var activeTunSignature: TunSignature? = null
    private var diagPollJob: Job? = null
    private var autoTuneJob: Job? = null
    private var retryTuneJob: Job? = null
    private val autoTuneMutex = Mutex()
    private val autoTuneSeq = AtomicLong(0L)
    private val lastAutoProbeMsByKey = ConcurrentHashMap<String, Long>()
    @Volatile
    private var consecutiveDegradedRetries = 0
    @Volatile
    private var prevCompatFailCount = 0L
    @Volatile
    private var prevCompatSuccessCount = 0L
    @Volatile
    private var lastMonitoredNetKey: String? = null
    @Volatile
    private var inFlightProbeNetKey: String? = null
    @Volatile
    private var lastPartialAtByNetKey: Pair<String, Long>? = null
    private val uidPackageCache = ConcurrentHashMap<Int, String>()
    @Volatile
    private var activeRulePackages: Set<String> = emptySet()
    @Volatile
    private var lastNotifiedRunState: VpnRunState? = null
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
        profileRepo = ProfileRepository(applicationContext)
        secretStore = SecretStore(EncryptedSecretBackend(applicationContext))
        createNotificationChannel()

        networkMonitor = NetworkMonitor(applicationContext, serviceScope) { dto, underlying ->
            handleNetworkUpdate(dto, underlying)
        }.also { monitor ->
            serviceScope.launch {
                monitor.hasOtherActiveVpn.collect { otherVpn ->
                    updateGlobalState { it.copy(hasOtherActiveVpn = otherVpn) }
                }
            }
            monitor.start()
        }
        syncAutoTuneSnapshotIdle()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        stopVpnSessionLocked()
                    }
                    stopSelf()
                }
            }
            ACTION_RELOAD_POLICY -> {
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        reloadPolicyLocked()
                    }
                }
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
            ACTION_START, null -> {
                promoteToForeground(getString(R.string.notif_starting), isLockdownEnabled)
                serviceScope.launch {
                    lifecycleMutex.withLock {
                        startVpnSessionLocked()
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // OS already deactivated TUN before invoking onRevoke(); clean up without delay.
        serviceScope.launch {
            lifecycleMutex.withLock {
                stopVpnSessionLocked()
            }
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        activeInstance = null
        diagPollJob?.cancel()
        autoTuneJob?.cancel()
        retryTuneJob?.cancel()
        networkMonitor?.stop()
        val sid = activeSessionId
        activeSessionId = null
        activeTunSignature = null
        if (sid != null) {
            runCatching { NativeEngine.nativeStopSession(sid) }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        updateGlobalState {
            it.copy(
                runState = VpnRunState.STOPPED,
                sessionId = null,
                diagnostics = DiagnosticSnapshotDto(active = false),
            )
        }
        requestTileRefresh()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun promoteToForeground(text: String, lockdown: Boolean) {
        val notif = buildNotification(text, lockdown)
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

    private fun updateForegroundNotification(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(text, isLockdownEnabled))
    }

    private fun startVpnSessionLocked() {
        if (activeSessionId != null) {
            refreshDiagnostics()
            return
        }
        updateGlobalState {
            it.copy(
                runState = VpnRunState.STARTING,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                lastError = null,
            )
        }
        requestTileRefresh()

        val profile = profileRepo.loadActive()
        updateRulePackageCache(profile)
        val pfd = establishTun(profile)
        if (pfd == null) {
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    lastError = getString(R.string.error_tun_establish),
                )
            }
            requestTileRefresh()
            stopSelf()
            return
        }
        tunInterface = pfd
        activeTunSignature = TunSignature(
            scope = profile.scope,
            tunMtu = computeEffectiveTunMtu(profile),
            effectiveIpv6 = computeEffectiveIpv6(profile),
            lanPolicy = profile.lanPolicy,
            strictKillSwitch = profile.killSwitch == KillSwitchMode.STRICT,
        )

        // Pass a dedicated duplicated FD to Rust; Kotlin retains and closes `tunInterface`.
        val dupFd = runCatching { pfd.dup().detachFd() }.getOrElse { -1 }
        if (dupFd < 0) {
            runCatching { pfd.close() }
            tunInterface = null
            activeTunSignature = null
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    lastError = getString(R.string.error_tun_dup),
                )
            }
            requestTileRefresh()
            stopSelf()
            return
        }

        val cfgJson = BootfiJson.encodeToString(profile)
        val secretsDto = secretStore.exportForNative(ProfileSanitizer.collectSecretRefs(profile))
        val secJson = BootfiJson.encodeToString(secretsDto)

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
            activeSessionId = resp.sessionId
            profileRepo.markCurrentAsLastKnownGood()
            networkMonitor?.state?.value?.let { net ->
                NativeEngine.nativeNotifyNetworkChange(resp.sessionId, BootfiJson.encodeToString(net))
            }
            promoteToForeground(getString(R.string.notif_running), isLockdownEnabled)
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.RUNNING,
                    sessionId = resp.sessionId,
                    isAlwaysOn = isAlwaysOn,
                    isLockdownEnabled = isLockdownEnabled,
                    lastError = null,
                )
            }
            requestTileRefresh()
            refreshDiagnostics()
            startDiagnosticsPolling()
            scheduleAutonomousTune(forceProbe = false)
        } else {
            runCatching { pfd.close() }
            tunInterface = null
            activeTunSignature = null
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    lastError = BootfiErrorTranslator.translateError(
                        resp?.error ?: "Native startup failed",
                        isRussianUi(),
                    ),
                )
            }
            requestTileRefresh()
            stopSelf()
        }
    }

    private fun stopVpnSessionLocked() {
        diagPollJob?.cancel()
        diagPollJob = null
        autoTuneJob?.cancel()
        autoTuneJob = null
        retryTuneJob?.cancel()
        retryTuneJob = null
        lastNotifiedRunState = null
        lastNotifUpdateMs = 0L
        val sid = activeSessionId
        activeSessionId = null
        activeTunSignature = null
        if (sid != null) {
            runCatching { NativeEngine.nativeStopSession(sid) }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        updateGlobalState {
            it.copy(
                runState = VpnRunState.STOPPED,
                sessionId = null,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
                diagnostics = DiagnosticSnapshotDto(active = false),
            )
        }
        syncAutoTuneSnapshotIdle()
        requestTileRefresh()
    }

    private fun reloadPolicyLocked() {
        val sid = activeSessionId ?: return
        val profile = profileRepo.loadActive()
        updateRulePackageCache(profile)
        val newSig = TunSignature(
            scope = profile.scope,
            tunMtu = computeEffectiveTunMtu(profile),
            effectiveIpv6 = computeEffectiveIpv6(profile),
            lanPolicy = profile.lanPolicy,
            strictKillSwitch = profile.killSwitch == KillSwitchMode.STRICT,
        )
        // TUN parameters (scope, MTU, IPv6, LAN excludeRoutes) require re-establishing the interface.
        if (activeTunSignature != null && newSig != activeTunSignature) {
            stopVpnSessionLocked()
            startVpnSessionLocked()
            return
        }

        val cfgJson = BootfiJson.encodeToString(profile)
        val secJson = BootfiJson.encodeToString(
            secretStore.exportForNative(ProfileSanitizer.collectSecretRefs(profile)),
        )
        val raw = NativeEngine.nativeUpdatePolicy(sid, cfgJson, secJson, packageName)
        val parsed = runCatching { BootfiJson.decodeFromString<UpdatePolicyResponseDto>(raw) }
            .getOrNull()
        if (parsed?.ok == true) {
            profileRepo.markCurrentAsLastKnownGood()
            refreshDiagnostics()
        } else if (parsed?.error != null) {
            updateGlobalState {
                it.copy(lastError = BootfiErrorTranslator.translateError(parsed.error, isRussianUi()))
            }
        }
    }

    private fun startDiagnosticsPolling() {
        diagPollJob?.cancel()
        diagPollJob = serviceScope.launch {
            while (isActive && activeSessionId != null) {
                delay(2_500L)
                refreshDiagnostics()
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

        // Never exclude LAN subnets when KillSwitchMode.STRICT is enabled.
        if (profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
            profile.killSwitch != KillSwitchMode.STRICT &&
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

        when (val scope = profile.scope) {
            ScopeConfig.AllApps -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            is ScopeConfig.DenyList -> {
                (scope.packages + packageName).forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            is ScopeConfig.AllowList -> {
                scope.packages.filter { it != packageName }.forEach { pkg ->
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            }
        }

        return runCatching { builder.establish() }.getOrNull()
    }

    private fun handleNetworkUpdate(dto: NetworkStateDto, underlying: Array<Network>?) {
        updateGlobalState {
            it.copy(
                networkState = dto,
                isAlwaysOn = isAlwaysOn,
                isLockdownEnabled = isLockdownEnabled,
            )
        }
        if (underlying != null && tunInterface != null) {
            runCatching { setUnderlyingNetworks(underlying) }
        }
        val sid = activeSessionId ?: return
        NativeEngine.nativeNotifyNetworkChange(sid, BootfiJson.encodeToString(dto))
        refreshDiagnostics()
        val prof = profileRepo.loadActive()
        val prevSig = activeTunSignature
        val tunChanged = prevSig != null &&
            (computeEffectiveIpv6(prof) != prevSig.effectiveIpv6 || computeEffectiveTunMtu(prof) != prevSig.tunMtu)
        if (tunChanged) {
            serviceScope.launch {
                lifecycleMutex.withLock {
                    reloadPolicyLocked()
                }
            }
        }
        scheduleAutonomousTune(forceProbe = false)
    }

    private fun syncAutoTuneSnapshotIdle() {
        val controlMode = profileRepo.getStrategyControlMode()
        val profile = profileRepo.loadActive()
        val net = networkMonitor?.state?.value ?: globalState.value.networkState
        val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
        val learned = netKey?.let { profileRepo.loadLearnedNetworkStrategy(it) }
        val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
            it.kind as? NodeKind.LocalCompat
        }
        val phase = when {
            controlMode == StrategyControlMode.MANUAL -> AutoTunePhase.MANUAL_OVERRIDE
            !AutonomousStrategyPlanner.hasManagedLocalCompat(profile) -> AutoTunePhase.EXTERNAL_PROXY
            else -> AutoTunePhase.IDLE
        }
        val learnedCount = profileRepo.listLearnedNetworkStrategies().size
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
        autoTuneSeq.incrementAndGet()
        inFlightProbeNetKey = null
        retryTuneJob?.cancel()
        retryTuneJob = null
        autoTuneJob?.cancel()
        autoTuneJob = null
        runCatching { NativeEngine.nativeCancelDiagnostics() }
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
                    progressPct = 0,
                    services = cur.autoTune.services.map { it.copy(isProbing = false) },
                ),
            )
        }
    }

    private fun scheduleAutonomousTune(forceProbe: Boolean) {
        if (!forceProbe) {
            val netNow = networkMonitor?.state?.value ?: globalState.value.networkState
            val keyNow = NetworkStrategyKey.fromNetworkState(netNow.transport, netNow.dnsServers)
            val curAuto = globalState.value.autoTune
            if (curAuto.phase == AutoTunePhase.PROBING && inFlightProbeNetKey == keyNow) {
                return
            }
        } else {
            runCatching { NativeEngine.nativeCancelDiagnostics() }
        }

        retryTuneJob?.cancel()
        retryTuneJob = null

        val mySeq = autoTuneSeq.incrementAndGet()
        autoTuneJob?.cancel()
        autoTuneJob = serviceScope.launch {
            val controlMode = profileRepo.getStrategyControlMode()
            val profile = profileRepo.loadActive()
            val net = networkMonitor?.state?.value ?: globalState.value.networkState
            val netKey = NetworkStrategyKey.fromNetworkState(net.transport, net.dnsServers)
            val learnedCount = profileRepo.listLearnedNetworkStrategies().size
            val primaryCompat = profile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
                it.kind as? NodeKind.LocalCompat
            }

            if (controlMode == StrategyControlMode.MANUAL) {
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = cur.autoTune.copy(
                            controlMode = controlMode,
                            phase = AutoTunePhase.MANUAL_OVERRIDE,
                            networkTransport = net.transport,
                            networkKey = netKey,
                            activeGlobalMode = primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
                            activeCategoryModes = primaryCompat?.sniStrategyMap.orEmpty(),
                            services = AutonomousStrategyPlanner.buildServiceBadges(
                                cur.autoTune.lastReport,
                                netKey?.let { profileRepo.loadLearnedNetworkStrategy(it) },
                                profile,
                            ),
                            nextRetryAtMs = null,
                            learnedNetworksCount = learnedCount,
                        ),
                    )
                }
                return@launch
            }

            if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile)) {
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = cur.autoTune.copy(
                            controlMode = controlMode,
                            phase = AutoTunePhase.EXTERNAL_PROXY,
                            networkTransport = net.transport,
                            networkKey = netKey,
                            nextRetryAtMs = null,
                            learnedNetworksCount = learnedCount,
                        ),
                    )
                }
                return@launch
            }

            if (net.transport == "none" || (!net.hasIpv4 && !net.hasIpv6)) {
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = cur.autoTune.copy(
                            controlMode = controlMode,
                            phase = AutoTunePhase.OFFLINE,
                            networkTransport = net.transport,
                            networkKey = netKey,
                            activeGlobalMode = primaryCompat?.desyncMode ?: TcpDesyncMode.AUTO,
                            activeCategoryModes = primaryCompat?.sniStrategyMap.orEmpty(),
                            nextRetryAtMs = null,
                            learnedNetworksCount = learnedCount,
                        ),
                    )
                }
                return@launch
            }

            if (netKey != lastMonitoredNetKey) {
                lastMonitoredNetKey = netKey
                consecutiveDegradedRetries = 0
                prevCompatFailCount = 0L
                prevCompatSuccessCount = 0L
            }

            val learned = netKey?.let { profileRepo.loadLearnedNetworkStrategy(it) }
            val nowMs = System.currentTimeMillis()
            var workingProfile = profile

            // 1. Instant phase: apply learned strategy for known network, or reset stale foreign mode to AUTO.
            if (!forceProbe && learned != null) {
                val restoredNodes = AutonomousStrategyPlanner.applyLearnedStrategy(workingProfile, learned)
                if (restoredNodes != workingProfile.nodes) {
                    val saved = profileRepo.saveActive(workingProfile.copy(nodes = restoredNodes))
                    profileRepo.saveNamedProfile(saved)
                    updateRulePackageCache(saved)
                    workingProfile = saved
                    updateGlobalState { it.copy(profileSyncSeq = it.profileSyncSeq + 1L) }
                    lifecycleMutex.withLock { reloadPolicyLocked() }
                }
                val compatNow = workingProfile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
                    it.kind as? NodeKind.LocalCompat
                }
                val needsBgRefresh = AutonomousStrategyPlanner.shouldRefreshCachedStrategy(learned, nowMs)
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = cur.autoTune.copy(
                            controlMode = controlMode,
                            phase = if (needsBgRefresh) AutoTunePhase.PROBING else AutoTunePhase.RESTORED_CACHE,
                            networkTransport = net.transport,
                            networkKey = netKey,
                            activeGlobalMode = compatNow?.desyncMode ?: TcpDesyncMode.AUTO,
                            activeCategoryModes = compatNow?.sniStrategyMap.orEmpty(),
                            services = AutonomousStrategyPlanner.buildServiceBadges(null, learned, workingProfile),
                            lastRunElapsedMs = learned.elapsedMs.takeIf { it > 0 },
                            lastUpdatedMs = learned.updatedAtMs,
                            nextRetryAtMs = null,
                            learnedNetworksCount = learnedCount,
                        ),
                    )
                }
                if (!needsBgRefresh) {
                    return@launch
                }
            } else if (!forceProbe && learned == null && primaryCompat != null &&
                (primaryCompat.desyncMode != TcpDesyncMode.AUTO || primaryCompat.sniStrategyMap.isNotEmpty())
            ) {
                val resetNodes = AutonomousStrategyPlanner.resetLocalCompatToAuto(workingProfile)
                val saved = profileRepo.saveActive(workingProfile.copy(nodes = resetNodes))
                profileRepo.saveNamedProfile(saved)
                updateRulePackageCache(saved)
                workingProfile = saved
                updateGlobalState { it.copy(profileSyncSeq = it.profileSyncSeq + 1L) }
                lifecycleMutex.withLock { reloadPolicyLocked() }
            }

            if (!forceProbe && netKey != null) {
                val lastProbeAt = lastAutoProbeMsByKey[netKey] ?: 0L
                if (nowMs - lastProbeAt < AutonomousStrategyPlanner.MIN_RETUNE_COOLDOWN_MS) {
                    return@launch
                }
            }

            // 2. Single-flight background FULL DPI probing & autonomous strategy update.
            val probeCompat = workingProfile.nodes.sortedBy { it.priority }
                .firstNotNullOfOrNull { it.kind as? NodeKind.LocalCompat } ?: NodeKind.LocalCompat()

            updateGlobalState { cur ->
                cur.copy(
                    autoTune = cur.autoTune.copy(
                        controlMode = controlMode,
                        phase = AutoTunePhase.PROBING,
                        networkTransport = net.transport,
                        networkKey = netKey,
                        activeGlobalMode = probeCompat.desyncMode,
                        activeCategoryModes = probeCompat.sniStrategyMap,
                        services = AutonomousStrategyPlanner.buildServiceBadges(
                            report = null,
                            learned = learned,
                            profile = workingProfile,
                            isProbing = true,
                        ),
                        progressPct = 4,
                        currentStage = "doh",
                        probingElapsedMs = 0,
                        nextRetryAtMs = null,
                        learnedNetworksCount = learnedCount,
                    ),
                )
            }

            inFlightProbeNetKey = netKey
            val parsed: AvailabilityDiagReportDto? = try {
                autoTuneMutex.withLock {
                    if (!isActive || mySeq != autoTuneSeq.get()) return@withLock null
                    if (netKey != null) {
                        lastAutoProbeMsByKey[netKey] = System.currentTimeMillis()
                    }
                    val req = AvailabilityDiagRequestDto(
                        mode = AvailabilityDiagMode.FULL,
                        compatProfile = probeCompat,
                    )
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
                    val raw = runCatching {
                        NativeEngine.nativeRunDiagnostics(BootfiJson.encodeToString(req), callbacks)
                    }.getOrNull()
                    raw?.let {
                        runCatching { BootfiJson.decodeFromString<AvailabilityDiagReportDto>(it) }.getOrNull()
                    }
                }
            } finally {
                if (inFlightProbeNetKey == netKey) {
                    inFlightProbeNetKey = null
                }
            }

            if (!isActive || mySeq != autoTuneSeq.get()) return@launch
            if (profileRepo.getStrategyControlMode() != StrategyControlMode.AUTONOMOUS) return@launch
            val currentNet = networkMonitor?.state?.value ?: globalState.value.networkState
            val currentNetKey = NetworkStrategyKey.fromNetworkState(currentNet.transport, currentNet.dnsServers)
            if (currentNetKey != netKey) return@launch

            val finishedAtMs = System.currentTimeMillis()
            if (parsed == null || !parsed.ok || !parsed.summary.baseInternetOk) {
                val retryOffline = parsed != null && AutonomousStrategyPlanner.shouldAutoRetryAfterReport(parsed)
                updateGlobalState { cur ->
                    cur.copy(
                        autoTune = cur.autoTune.copy(
                            phase = if (parsed?.summary?.baseInternetOk == false) AutoTunePhase.OFFLINE else AutoTunePhase.IDLE,
                            services = cur.autoTune.services.map { it.copy(isProbing = false) },
                            progressPct = if (parsed?.error == "cancelled") 0 else 100,
                            currentStage = if (parsed?.error == "cancelled") "cancelled" else "done",
                            lastReport = parsed ?: cur.autoTune.lastReport,
                            lastUpdatedMs = finishedAtMs,
                            lastRunElapsedMs = parsed?.elapsedMs ?: cur.autoTune.lastRunElapsedMs,
                            nextRetryAtMs = if (retryOffline) {
                                finishedAtMs + AutonomousStrategyPlanner.DEGRADED_RETRY_BASE_MS
                            } else {
                                null
                            },
                        ),
                    )
                }
                if (retryOffline && consecutiveDegradedRetries < 1) {
                    consecutiveDegradedRetries += 1
                    scheduleAutonomousRetryLocked(mySeq, AutonomousStrategyPlanner.DEGRADED_RETRY_BASE_MS)
                }
                return@launch
            }

            val latestProfile = profileRepo.loadActive()
            val (nextNodes, newLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
                profile = latestProfile,
                report = parsed,
                nowMs = finishedAtMs,
            )
            if (netKey != null) {
                profileRepo.saveLearnedNetworkStrategy(netKey, newLearned)
            }
            var finalProfile = latestProfile
            if (nextNodes != latestProfile.nodes) {
                val saved = profileRepo.saveActive(latestProfile.copy(nodes = nextNodes))
                profileRepo.saveNamedProfile(saved)
                updateRulePackageCache(saved)
                finalProfile = saved
                updateGlobalState { it.copy(profileSyncSeq = it.profileSyncSeq + 1L) }
                lifecycleMutex.withLock { reloadPolicyLocked() }
            }

            val updatedCount = profileRepo.listLearnedNetworkStrategies().size
            val compatFinal = finalProfile.nodes.sortedBy { it.priority }.firstNotNullOfOrNull {
                it.kind as? NodeKind.LocalCompat
            }
            val effBlocked = AutonomousStrategyPlanner.effectiveBlockedCount(parsed)
            consecutiveDegradedRetries = 0
            val nextPhase = if (effBlocked == 0) {
                lastPartialAtByNetKey = null
                AutoTunePhase.APPLIED
            } else {
                if (netKey != null) {
                    lastPartialAtByNetKey = netKey to finishedAtMs
                }
                AutoTunePhase.PARTIAL
            }

            updateGlobalState { cur ->
                cur.copy(
                    autoTune = AutoTuneSnapshot(
                        controlMode = StrategyControlMode.AUTONOMOUS,
                        phase = nextPhase,
                        networkTransport = currentNet.transport,
                        networkKey = netKey,
                        activeGlobalMode = compatFinal?.desyncMode ?: newLearned.desyncMode,
                        activeCategoryModes = compatFinal?.sniStrategyMap ?: newLearned.categoryModes,
                        services = AutonomousStrategyPlanner.buildServiceBadges(parsed, newLearned, finalProfile),
                        lastRunElapsedMs = parsed.elapsedMs,
                        lastUpdatedMs = finishedAtMs,
                        lastReport = parsed,
                        nextRetryAtMs = null,
                        learnedNetworksCount = updatedCount,
                        progressPct = 100,
                        currentStage = "done",
                        probingElapsedMs = parsed.elapsedMs,
                        discoveredTelegramDcIps = newLearned.telegramDcIps,
                    ),
                )
            }
        }
    }

    private fun scheduleAutonomousRetryLocked(expectedSeq: Long, delayMs: Long) {
        retryTuneJob?.cancel()
        retryTuneJob = serviceScope.launch {
            delay(delayMs)
            if (isActive && expectedSeq == autoTuneSeq.get() && activeSessionId != null) {
                scheduleAutonomousTune(forceProbe = false)
            }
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
            else -> null
        }
        if (notifMsg != null && activeSessionId != null && (stateChanged || nowMs - lastNotifUpdateMs >= 2_000L)) {
            updateForegroundNotification(notifMsg)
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
            updateGlobalState { current ->
                val portalActive = current.networkState.captivePortal
                val hasUnhealthy = snap.nodes.values.any {
                    val h = it.parsedHealth().first
                    h == org.bootfi.android.model.NodeHealthBadge.COOLDOWN ||
                        h == org.bootfi.android.model.NodeHealthBadge.NEEDS_FIX
                }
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
                )
            }
            checkRuntimeDegradationForAutoTune(snap)
        }
    }

    private fun checkRuntimeDegradationForAutoTune(snap: DiagnosticSnapshotDto) {
        if (profileRepo.getStrategyControlMode() != StrategyControlMode.AUTONOMOUS) return
        val currentAuto = globalState.value.autoTune
        if (currentAuto.phase == AutoTunePhase.PROBING || currentAuto.phase == AutoTunePhase.OFFLINE) return
        if (currentAuto.phase == AutoTunePhase.PARTIAL) {
            val prev = lastPartialAtByNetKey
            if (prev != null && prev.first == currentAuto.networkKey &&
                (System.currentTimeMillis() - prev.second) < AutonomousStrategyPlanner.PARTIAL_SUPPRESS_MS
            ) {
                return
            }
        }

        val profile = profileRepo.loadActive()
        if (!AutonomousStrategyPlanner.hasManagedLocalCompat(profile)) return
        val compatIds = profile.nodes.filter { it.enabled && it.kind is NodeKind.LocalCompat }.map { it.id }.toSet()
        if (compatIds.isEmpty()) return

        var totalFail = 0L
        var totalSuccess = 0L
        var anyUnhealthy = false
        for (id in compatIds) {
            val nodeSnap = snap.nodes[id] ?: continue
            totalFail += nodeSnap.failureCount
            totalSuccess += nodeSnap.successCount
            val h = nodeSnap.parsedHealth().first
            if (h == NodeHealthBadge.COOLDOWN || h == NodeHealthBadge.NEEDS_FIX) {
                anyUnhealthy = true
            }
        }
        val deltaFail = (totalFail - prevCompatFailCount).coerceAtLeast(0L)
        val deltaSuccess = (totalSuccess - prevCompatSuccessCount).coerceAtLeast(0L)
        prevCompatFailCount = totalFail
        prevCompatSuccessCount = totalSuccess

        if (anyUnhealthy || (deltaFail >= 6L && deltaSuccess == 0L)) {
            scheduleAutonomousTune(forceProbe = false)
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
        )
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(contentText: String, lockdown: Boolean): Notification {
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
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_bootfi_tile)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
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
        private const val CHANNEL_ID = "bootfi_vpn_status"
        private const val NOTIFICATION_ID = 1001

        @Volatile
        private var activeInstance: BootfiVpnService? = null

        private val _globalState = MutableStateFlow(ServiceSnapshot())
        val globalState: StateFlow<ServiceSnapshot> = _globalState.asStateFlow()

        private fun updateGlobalState(transform: (ServiceSnapshot) -> ServiceSnapshot) {
            _globalState.value = transform(_globalState.value)
        }

        fun protectSocketIfRunning(fd: Int): Boolean {
            val svc = activeInstance ?: return true
            return runCatching { svc.protect(fd) }.getOrDefault(false)
        }

        fun exportDiagnosticsReport(): String {
            val sid = _globalState.value.sessionId
            return if (sid != null) {
                NativeEngine.nativeExportDiagnostics(sid)
            } else {
                BootfiJson.encodeToString(_globalState.value.diagnostics)
            }
        }
    }
}
