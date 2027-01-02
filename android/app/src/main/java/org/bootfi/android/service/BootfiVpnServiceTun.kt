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

internal fun BootfiVpnService.closeOwnedTunSafely() {
    synchronized(tunCloseLock) {
        ownedTun?.closeAllOwned()
        ownedTun = null
    }
}

internal fun BootfiVpnService.notifyNativeNetworkChangeIfNewer(sid: Long, net: NetworkStateDto, tag: String) {
    synchronized(networkGenNotifyLock) {
        if (activeSessionId != sid) return
        if (VpnNetworkPolicy.shouldNotifyNativeNetworkChange(lastNotifiedNetworkGen, net.generation)) {
            if (!NativeEngine.nativeNotifyNetworkChange(sid, BootfiJson.encodeToString(net))) {
                android.util.Log.w("BootfiVpnService", "nativeNotifyNetworkChange returned false on $tag (sid=$sid, gen=${net.generation})")
            } else {
                lastNotifiedNetworkGen = net.generation
            }
        }
    }
}

internal fun BootfiVpnService.computeEffectiveIpv6(profile: ProfileConfig): Boolean {
    if (!profile.allowIpv6) return false
    val physicalV6 = networkMonitor?.state?.value?.hasIpv6 == true
    val wgV6 = profile.nodes.any {
        it.enabled && (
            (it.kind is NodeKind.WireGuard && !it.kind.localIpv6.isNullOrBlank()) ||
                (it.kind is NodeKind.Warp && !it.kind.localIpv6.isNullOrBlank())
            )
    }
    return physicalV6 || wgV6
}

internal fun BootfiVpnService.computeEffectiveTunMtu(profile: ProfileConfig): Int {
    val net = networkMonitor?.state?.value ?: NetworkStateDto()
    return AdaptiveMtuPolicy.effectiveTunMtu(
        configuredMtu = profile.mtu.tunMtu,
        transport = net.transport,
        hasIpv6 = net.hasIpv6,
        hasNat64 = net.hasNat64,
    )
}

internal fun BootfiVpnService.updateRulePackageCache(profile: ProfileConfig) {
    activeRulePackages = profile.appRules.keys.toSet()
    uidPackageCache.clear()
}

internal fun BootfiVpnService.loadNormalizedReadyProfile(): ProfileConfig? =
    (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)
        ?.activeProfile
        ?.let(DomainProfileDefaults::seedDefaultsIfEmpty)

internal fun BootfiVpnService.loadReadyProfileForVpn(): Result<ProfileConfig> {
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

internal fun BootfiVpnService.exportSecretsForProfileChecked(profile: ProfileConfig): Result<String> {
    val refs = ProfileSanitizer.collectEnabledSecretRefs(profile)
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

internal fun BootfiVpnService.stopSelfSafely(startId: Int = latestStartId.get()) {
    if (startId > 0) {
        stopSelfResult(startId)
    } else {
        stopSelf()
    }
}


internal fun BootfiVpnService.handleNetworkTunReconcile() {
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
        if (isDeviceIdle) {
            pendingTunReconcileOnWake = true
            val net = networkMonitor?.state?.value ?: return
            notifyNativeNetworkChangeIfNewer(sid, net, "reconcile_deferred_doze")
            return
        }
        tunReconcileDebounceJob?.cancel()
        tunReconcileDebounceJob = serviceScope.launch {
            delay(1_500L)
            if (!isActive || activeSessionId != sid || isUserPaused()) return@launch
            val latestProf = (profileRepo.loadState(secretStore) as? ProfileLoadResult.Ready)?.activeProfile ?: return@launch
            val currentSig = activeTunSignature ?: return@launch
            val stableSig = TunSignatureHash.buildCanonicalSignature(
                profile = latestProf,
                effectiveTunMtu = computeEffectiveTunMtu(latestProf),
                effectiveIpv6 = computeEffectiveIpv6(latestProf),
                apiLevel = Build.VERSION.SDK_INT,
            )
            if (stableSig != currentSig) {
                commandChannel.trySend(VpnCommand.ReloadPolicy(commandSeq.incrementAndGet()))
            }
        }
    } else {
        tunReconcileDebounceJob?.cancel()
        if (appliedOverlayActiveInRust && currentAutoOverlay == null) {
            handleReloadCommand(automatic = true)
        }
        val net = networkMonitor?.state?.value ?: return
        notifyNativeNetworkChangeIfNewer(sid, net, "reconcile")
        refreshDiagnostics()
    }
}


internal fun BootfiVpnService.establishTun(profile: ProfileConfig): ParcelFileDescriptor? {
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

    // Inherit metered state from the underlying physical network instead of forcing metered=false on cellular.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        val isPhysicalMetered = networkMonitor?.state?.value?.isMetered == true
        builder.setMetered(isPhysicalMetered)
    }
    // Track the system default network automatically so ConnectivityService never holds a stale/unvalidated handle.
    runCatching { builder.setUnderlyingNetworks(null) }

    val excludeSystemConnectivity = VpnNetworkPolicy.shouldExcludeSystemConnectivityPackages(profile)
    val ecoExcluded = VpnPowerPolicy.ecoExcludedPackages(profile, packageName)
    val bankExcluded = if (profile.powerSettings.excludeBankingApps &&
        profile.scope !is ScopeConfig.AllowList &&
        profile.killSwitch != KillSwitchMode.STRICT
    ) {
        val protectedByUserRule = profile.appRules.filterValues { rule ->
            rule.kind == org.bootfi.android.model.AppRuleKind.MANDATORY_NODE ||
                rule.kind == org.bootfi.android.model.AppRuleKind.MANDATORY_TUNNEL ||
                rule.kind == org.bootfi.android.model.AppRuleKind.BLOCKED
        }.keys
        org.bootfi.android.data.BankingAppsCatalog.resolveInstalledBankingPackages(
            pm = packageManager,
            customPackages = profile.powerSettings.customBankPackages,
            ownPackage = packageName,
        ).filterNotTo(linkedSetOf()) { it in protectedByUserRule }
    } else {
        emptySet()
    }
    var missingCount = 0
    when (val scope = profile.scope) {
        ScopeConfig.AllApps -> {
            runCatching { builder.addDisallowedApplication(packageName) }
            if (excludeSystemConnectivity) {
                VpnNetworkPolicy.SYSTEM_CONNECTIVITY_BYPASS_PACKAGES.forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            (ecoExcluded + bankExcluded).forEach { pkg ->
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }
        is ScopeConfig.DenyList -> {
            runCatching { builder.addDisallowedApplication(packageName) }
            if (excludeSystemConnectivity) {
                VpnNetworkPolicy.SYSTEM_CONNECTIVITY_BYPASS_PACKAGES.forEach { pkg ->
                    runCatching { builder.addDisallowedApplication(pkg) }
                }
            }
            (scope.packages + ecoExcluded + bankExcluded).filter { it != packageName }.forEach { pkg ->
                if (runCatching { builder.addDisallowedApplication(pkg) }.isFailure) {
                    missingCount += 1
                }
            }
        }
        is ScopeConfig.AllowList -> {
            val allowedTargets = scope.packages.filter { it != packageName }
            if (allowedTargets.isEmpty()) {
                BootfiVpnService.updateGlobalState { it.copy(missingScopePackages = scope.packages.size) }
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
                BootfiVpnService.updateGlobalState { it.copy(missingScopePackages = missingCount) }
                // Fail closed: never let an empty AllowList quietly fall back to AllApps!
                return null
            }
        }
    }
    BootfiVpnService.updateGlobalState { it.copy(missingScopePackages = missingCount) }

    return runCatching { builder.establish() }.getOrNull()
}

internal fun BootfiVpnService.handleNetworkUpdate(dto: NetworkStateDto) {
    val currentGen = BootfiVpnService.globalState.value.networkState.generation
    if (dto.generation < currentGen) return
    val retention = profileRepo.getPrivacyConsents().historyRetention
    historyStore.record(
        category = QualityEventCategory.NETWORK,
        outcome = "changed",
        reasonCode = dto.transport,
        retention = retention,
        nowMs = System.currentTimeMillis(),
    )
    val changed = BootfiVpnService.globalState.value.networkState.generation != dto.generation
    if (changed) {
        synchronized(overlayLock) { currentAutoOverlay = null }
    }
    val sid = activeSessionId
    BootfiVpnService.updateGlobalState {
        it.copy(
            networkState = dto,
            autoTune = if (!changed) it.autoTune else AutoTuneSnapshot(
                controlMode = it.autoTune.controlMode, networkTransport = dto.transport,
                phase = if (dto.captivePortal || dto.transport == "none") AutoTunePhase.OFFLINE else AutoTunePhase.IDLE,
                pauseReason = when {
                    heldForSession -> it.autoTune.pauseReason
                    sid != null && dto.transport != "none" && !dto.captivePortal -> "network"
                    else -> null
                },
            ),
            isAlwaysOn = isAlwaysOn,
            isLockdownEnabled = isLockdownEnabled,
            activeAutoOverride = if (changed) null else it.activeAutoOverride,
            effectiveDiffs = if (changed) emptyList() else it.effectiveDiffs,
            historySyncSeq = it.historySyncSeq + 1L,
        )
    }
    if (sid == null) {
        syncAutoTuneSnapshotIdle()
        if (!cancelPendingStart.get() && !isUserPaused() && profileRepo.isVpnDesiredRunning() &&
            dto.transport != "none" && !dto.captivePortal && (dto.hasIpv4 || dto.hasIpv6) &&
            VpnService.prepare(this) == null
        ) {
            reconnectJob?.cancel()
            commandChannel.trySend(
                VpnCommand.Start(
                    commandSeq.incrementAndGet(),
                    startId = latestStartId.get(),
                    isRecovery = true,
                ),
            )
        }
        return
    }
    networkSettleJob?.cancel()
    synchronized(schedulerLock) {
        if (schedulerState.activeContext?.networkGeneration != dto.generation) {
            recoveryJob?.cancel()
            recovery.align(null)
            dispatchScheduler(SchedulerEvent.Invalidate("network_changed"))
        }
    }
    notifyNativeNetworkChangeIfNewer(sid, dto, "network change")
    refreshDiagnostics()
    commandChannel.trySend(VpnCommand.NetworkTunReconcile(commandSeq.incrementAndGet()))
    networkSettleJob = serviceScope.launch {
        if (!dto.captivePortal && dto.transport != "none") delay(1_200L)
        if (activeSessionId == sid && isActive) scheduleAutonomousTune(false)
    }
}


internal fun BootfiVpnService.resolveOwnerUid(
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

internal fun BootfiVpnService.resolvePackageForUid(uid: Int): String {
    if (uid < 0) return ""
    uidPackageCache[uid]?.let { return it }
    val pkgs = runCatching { packageManager.getPackagesForUid(uid)?.toList().orEmpty() }
        .getOrDefault(emptyList())
    val resolved = pkgs.firstOrNull { it in activeRulePackages } ?: pkgs.firstOrNull().orEmpty()
    if (uidPackageCache.size >= BootfiVpnService.MAX_UID_PACKAGE_CACHE_ENTRIES) {
        uidPackageCache.clear()
    }
    uidPackageCache[uid] = resolved
    return resolved
}


internal fun BootfiVpnService.onUiResumed() {
    if (activeSessionId == null) return
    serviceScope.launch {
        val saver = isPowerSaveMode()
        if (powerSave != saver) {
            powerSave = saver
            scheduleAutonomousTune(false)
            return@launch
        }
        val overdue = synchronized(schedulerLock) {
            schedulerState.retryScheduled &&
                SystemClock.elapsedRealtime() >= schedulerState.nextRetryAllowedMonoMs
        }
        if (overdue) onAutoTuneRetryTimerFired() else reconsiderRecovery()
    }
}

internal fun BootfiVpnService.requestTileRefresh() {
    runCatching {
        TileService.requestListeningState(
            applicationContext,
            ComponentName(applicationContext, BootfiQuickTileService::class.java),
        )
    }
}
