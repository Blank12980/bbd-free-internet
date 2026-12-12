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
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretStore
import org.bootfi.android.model.DiagnosticSnapshotDto
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StartSessionResponseDto
import org.bootfi.android.model.UpdatePolicyResponseDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.ui.MainActivity
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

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
)

private data class TunSignature(
    val scope: ScopeConfig,
    val tunMtu: Int,
    val allowIpv6: Boolean,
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
    private val uidPackageCache = ConcurrentHashMap<Int, String>()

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
            tunMtu = profile.mtu.tunMtu,
            allowIpv6 = profile.allowIpv6,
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
        } else {
            runCatching { pfd.close() }
            tunInterface = null
            activeTunSignature = null
            updateGlobalState {
                it.copy(
                    runState = VpnRunState.ERROR,
                    lastError = resp?.error ?: "Native startup failed",
                )
            }
            requestTileRefresh()
            stopSelf()
        }
    }

    private fun stopVpnSessionLocked() {
        diagPollJob?.cancel()
        diagPollJob = null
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
        requestTileRefresh()
    }

    private fun reloadPolicyLocked() {
        val sid = activeSessionId ?: return
        val profile = profileRepo.loadActive()
        val newSig = TunSignature(
            scope = profile.scope,
            tunMtu = profile.mtu.tunMtu,
            allowIpv6 = profile.allowIpv6,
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
            updateGlobalState { it.copy(lastError = parsed.error) }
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
        val builder = Builder()
            .setSession("BootFI")
            .setMtu(profile.mtu.tunMtu)
            .addAddress("10.88.0.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.88.0.2")

        if (profile.allowIpv6) {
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
                if (profile.allowIpv6) {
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
            val uid = cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(InetAddress.getByName(srcIp), srcPort),
                InetSocketAddress(InetAddress.getByName(dstIp), dstPort),
            )
            if (uid == Process.INVALID_UID) -1 else uid
        }.getOrDefault(-1)
    }

    private fun resolvePackageForUid(uid: Int): String {
        if (uid < 0) return ""
        return uidPackageCache.getOrPut(uid) {
            runCatching { packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty() }
                .getOrDefault("")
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
        val notifMsg = when (stateNow.runState) {
            VpnRunState.DEGRADED_BLOCKING -> getString(R.string.notif_degraded_fmt, stateNow.diagnostics.blockedFlows)
            VpnRunState.RUNNING -> getString(R.string.notif_running_flows_fmt, stateNow.diagnostics.activeFlows)
            else -> null
        }
        if (notifMsg != null && activeSessionId != null) {
            updateForegroundNotification(notifMsg)
        }
        requestTileRefresh()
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
