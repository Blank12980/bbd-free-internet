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
    val isPaused: Boolean = false,
    val pauseUntilEpochMs: Long? = null,
    val pauseReason: String? = null,
    val lastExitSummary: String? = null,
)


internal sealed class VpnCommand(val commandId: Long) {
    class Start(commandId: Long, val startId: Int = 0, val isRecovery: Boolean = false) : VpnCommand(commandId)
    class Stop(commandId: Long, val revokedBySystem: Boolean, val startId: Int = 0) : VpnCommand(commandId)
    class Pause(commandId: Long, val durationMs: Long?, val reason: String) : VpnCommand(commandId)
    class Resume(commandId: Long, val reason: String) : VpnCommand(commandId)
    class ApplyAutoTune(
        commandId: Long,
        val candidate: AutoTuneRuntimeOverlay,
        val launch: SchedulerEffect.LaunchProbe,
        val sequence: Long,
        val result: CompletableDeferred<Boolean>,
    ) : VpnCommand(commandId)
    class RevertAutoTune(commandId: Long, val sessionId: Long?) : VpnCommand(commandId)
    class ReloadPolicy(commandId: Long) : VpnCommand(commandId)
    class NetworkTunReconcile(commandId: Long) : VpnCommand(commandId)
}

/**
 * Sole owner of the Android `VpnService` lifecycle, single-owner TUN descriptor, serialized command
 * actor, revisioned apply/confirm tracker, and Rust session bridge.
 */
internal class VpnPreflightException(val stopReason: VpnStopReason, message: String) : Exception(message)


/**
 * Pure JVM-testable helper governing Android VPN connectivity validation exclusions
 * and deduplicated network-generation notifications to Rust.
 */
object VpnNetworkPolicy {
    val SYSTEM_CONNECTIVITY_BYPASS_PACKAGES: List<String> = listOf(
        "com.android.captiveportallogin",
        "com.google.android.captiveportallogin",
        "com.android.networkstack",
        "com.google.android.networkstack",
        "com.android.networkstack.inprocess",
        "com.google.android.networkstack.inprocess",
    )

    fun shouldExcludeSystemConnectivityPackages(profile: ProfileConfig): Boolean =
        profile.killSwitch == KillSwitchMode.AUTO_DIRECT_ALLOWED &&
            (profile.scope is ScopeConfig.AllApps || profile.scope is ScopeConfig.DenyList)

    fun shouldNotifyNativeNetworkChange(lastNotifiedGen: Long, currentGen: Long): Boolean =
        currentGen > 0L && currentGen > lastNotifiedGen
}
