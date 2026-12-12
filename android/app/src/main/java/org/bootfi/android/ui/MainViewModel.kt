package org.bootfi.android.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.EncryptedSecretBackend
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.InstalledAppEntry
import org.bootfi.android.data.InstalledAppsRepository
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.UpdateCheckResult
import org.bootfi.android.data.UpdateDownloadResult
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.ServiceController
import org.bootfi.android.service.ServiceSnapshot
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

data class DevUiSettings(
    val devModeEnabled: Boolean = BuildConfig.DEBUG,
    val forceSkeleton: Boolean = false,
    val timedSkeleton: Boolean = false,
    val forceTopLoader: Boolean = false,
    val artificialDelayMs: Long = 0L,
    val slowMotion: Boolean = false,
    val reducedMotion: Boolean = false,
    val debugTouchTargets: Boolean = false,
    val pinAndroidShade: Boolean = false,
    val simulateOffline: Boolean = false,
)

data class ProbeAllProgress(
    val done: Int,
    val total: Int,
    val currentNodeName: String,
)

data class UpdateDownloadProgress(
    val stage: String,
    val fraction: Float,
    val downloadedBytes: Long,
    val totalBytes: Long,
)

data class MainUiState(
    val onboardingDone: Boolean = false,
    val profile: ProfileConfig = ProfileConfig(),
    val savedProfiles: List<ProfileConfig> = emptyList(),
    val service: ServiceSnapshot = ServiceSnapshot(),
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val appsLoading: Boolean = true,
    val includeSystemApps: Boolean = false,
    val probeResults: Map<String, ProbeNodeResponseDto> = emptyMap(),
    val probingNodes: Set<String> = emptySet(),
    val probeAllProgress: ProbeAllProgress? = null,
    val startOnBoot: Boolean = false,
    val autoCheckUpdates: Boolean = false,
    val showLockdownStopDialog: Boolean = false,
    val validationBanner: String? = null,
    val infoBanner: String? = null,
    val importPreview: ProfileConfig? = null,
    val importPreviewValidation: ValidationReportDto? = null,
    val diagnosticsPreview: String = "",
    val diagnosticsLoading: Boolean = false,
    val updateChecking: Boolean = false,
    val updateDownloading: Boolean = false,
    val updateProgress: UpdateDownloadProgress? = null,
    val updateInfo: AppUpdateInfo? = null,
    val updateStatusMessage: String? = null,
    val themeMode: BootfiThemeMode = BootfiThemeMode.DARK,
    val accentHex: String = "#2563EB",
    val toasts: List<BootfiToast> = emptyList(),
    val dev: DevUiSettings = DevUiSettings(),
) {
    val isTopProgressActive: Boolean
        get() = dev.forceTopLoader ||
            dev.timedSkeleton ||
            service.runState == VpnRunState.STARTING ||
            probingNodes.isNotEmpty() ||
            probeAllProgress != null ||
            diagnosticsLoading ||
            updateChecking ||
            updateDownloading

    val isSkeletonForced: Boolean
        get() = dev.forceSkeleton || dev.timedSkeleton
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val profileRepo = ProfileRepository(application)
    private val secretStore = SecretStore(EncryptedSecretBackend(application))
    private val appsRepo = InstalledAppsRepository(application)
    private val controller = ServiceController(application)
    private val ownPackage = application.packageName
    private val toastSeq = AtomicLong(1L)

    private val _profile = MutableStateFlow(profileRepo.loadActive())
    private val _savedProfiles = MutableStateFlow(profileRepo.listSavedProfiles())
    private val _onboardingDone = MutableStateFlow(profileRepo.isOnboardingDone())
    private val _startOnBoot = MutableStateFlow(profileRepo.isStartOnBootEnabled())
    private val _autoCheckUpdates = MutableStateFlow(profileRepo.isAutoCheckUpdatesEnabled())
    private val _apps = MutableStateFlow<List<InstalledAppEntry>>(emptyList())
    private val _appsLoading = MutableStateFlow(true)
    private val _includeSystemApps = MutableStateFlow(false)
    private val _probeResults = MutableStateFlow<Map<String, ProbeNodeResponseDto>>(emptyMap())
    private val _probingNodes = MutableStateFlow<Set<String>>(emptySet())
    private val _probeAllProgress = MutableStateFlow<ProbeAllProgress?>(null)
    private val _showLockdownDialog = MutableStateFlow(false)
    private val _validationBanner = MutableStateFlow<String?>(null)
    private val _infoBanner = MutableStateFlow<String?>(null)
    private val _importPreview = MutableStateFlow<ProfileConfig?>(null)
    private val _importValidation = MutableStateFlow<ValidationReportDto?>(null)
    private val _diagPreview = MutableStateFlow("")
    private val _diagLoading = MutableStateFlow(false)
    private val _updateChecking = MutableStateFlow(false)
    private val _updateDownloading = MutableStateFlow(false)
    private val _updateProgress = MutableStateFlow<UpdateDownloadProgress?>(null)
    private val _updateInfo = MutableStateFlow<AppUpdateInfo?>(null)
    private val _updateStatusMsg = MutableStateFlow<String?>(null)
    private val _themeMode = MutableStateFlow(BootfiThemeMode.fromId(profileRepo.getThemeMode()))
    private val _accentHex = MutableStateFlow(BootfiContrastSolver.normalizeHex(profileRepo.getAccentHex()))
    private val _toasts = MutableStateFlow<List<BootfiToast>>(emptyList())
    private val _dev = MutableStateFlow(
        DevUiSettings(devModeEnabled = profileRepo.isDevModeEnabled(BuildConfig.DEBUG)),
    )

    private var timedSkelJob: Job? = null
    private var versionTapCount = 0

    private data class AppsExtra(
        val savedProfiles: List<ProfileConfig>,
        val apps: List<InstalledAppEntry>,
        val appsLoading: Boolean,
        val includeSystem: Boolean,
        val probes: Map<String, ProbeNodeResponseDto>,
        val probing: Set<String>,
        val probeAll: ProbeAllProgress?,
    )

    private data class SettingsExtra(
        val startOnBoot: Boolean,
        val autoUpdates: Boolean,
        val showLockdown: Boolean,
        val banner: String?,
        val infoBanner: String?,
        val importPreview: ProfileConfig?,
        val importVal: ValidationReportDto?,
    )

    private data class DiagUpdateExtra(
        val diagPreview: String,
        val diagLoading: Boolean,
        val updateChecking: Boolean,
        val updateDownloading: Boolean,
        val updateProgress: UpdateDownloadProgress?,
        val updateInfo: AppUpdateInfo?,
        val updateMsg: String?,
    )

    private data class VisualExtra(
        val themeMode: BootfiThemeMode,
        val accentHex: String,
        val toasts: List<BootfiToast>,
        val dev: DevUiSettings,
    )

    private val appsExtraFlow = combine(
        combine(_savedProfiles, _apps, _appsLoading) { sp, a, al -> Triple(sp, a, al) },
        combine(_includeSystemApps, _probeResults, _probingNodes) { sys, p, pr -> Triple(sys, p, pr) },
        _probeAllProgress,
    ) { g1, g2, pa ->
        AppsExtra(
            savedProfiles = g1.first,
            apps = g1.second,
            appsLoading = g1.third,
            includeSystem = g2.first,
            probes = g2.second,
            probing = g2.third,
            probeAll = pa,
        )
    }

    private val settingsExtraFlow = combine(
        combine(_startOnBoot, _autoCheckUpdates, _showLockdownDialog) { b, au, l -> Triple(b, au, l) },
        combine(_validationBanner, _infoBanner) { vb, ib -> vb to ib },
        combine(_importPreview, _importValidation) { ip, iv -> ip to iv },
    ) { g1, g2, g3 ->
        SettingsExtra(
            startOnBoot = g1.first,
            autoUpdates = g1.second,
            showLockdown = g1.third,
            banner = g2.first,
            infoBanner = g2.second,
            importPreview = g3.first,
            importVal = g3.second,
        )
    }

    private val diagUpdateExtraFlow = combine(
        combine(_diagPreview, _diagLoading, _updateChecking) { dp, dl, uc -> Triple(dp, dl, uc) },
        combine(_updateDownloading, _updateProgress) { ud, up -> ud to up },
        combine(_updateInfo, _updateStatusMsg) { ui, um -> ui to um },
    ) { g1, g2, g3 ->
        DiagUpdateExtra(
            diagPreview = g1.first,
            diagLoading = g1.second,
            updateChecking = g1.third,
            updateDownloading = g2.first,
            updateProgress = g2.second,
            updateInfo = g3.first,
            updateMsg = g3.second,
        )
    }

    private val visualExtraFlow = combine(
        _themeMode,
        _accentHex,
        _toasts,
        _dev,
    ) { mode, accent, toasts, dev ->
        VisualExtra(mode, accent, toasts, dev)
    }

    val uiState: StateFlow<MainUiState> = combine(
        combine(_onboardingDone, _profile, BootfiVpnService.globalState) { o, p, s -> Triple(o, p, s) },
        appsExtraFlow,
        settingsExtraFlow,
        diagUpdateExtraFlow,
        visualExtraFlow,
    ) { base, apps, settings, diagUpd, visual ->
        MainUiState(
            onboardingDone = base.first,
            profile = base.second,
            savedProfiles = apps.savedProfiles,
            service = base.third,
            installedApps = apps.apps,
            appsLoading = apps.appsLoading,
            includeSystemApps = apps.includeSystem,
            probeResults = apps.probes,
            probingNodes = apps.probing,
            probeAllProgress = apps.probeAll,
            startOnBoot = settings.startOnBoot,
            autoCheckUpdates = settings.autoUpdates,
            showLockdownStopDialog = settings.showLockdown,
            validationBanner = settings.banner,
            infoBanner = settings.infoBanner,
            importPreview = settings.importPreview,
            importPreviewValidation = settings.importVal,
            diagnosticsPreview = diagUpd.diagPreview,
            diagnosticsLoading = diagUpd.diagLoading,
            updateChecking = diagUpd.updateChecking,
            updateDownloading = diagUpd.updateDownloading,
            updateProgress = diagUpd.updateProgress,
            updateInfo = diagUpd.updateInfo,
            updateStatusMessage = diagUpd.updateMsg,
            themeMode = visual.themeMode,
            accentHex = visual.accentHex,
            toasts = visual.toasts,
            dev = visual.dev,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = MainUiState(
            onboardingDone = _onboardingDone.value,
            profile = _profile.value,
            savedProfiles = _savedProfiles.value,
            startOnBoot = _startOnBoot.value,
            autoCheckUpdates = _autoCheckUpdates.value,
            themeMode = _themeMode.value,
            accentHex = _accentHex.value,
            dev = _dev.value,
        ),
    )

    init {
        reloadApps()
        if (_autoCheckUpdates.value) {
            checkForUpdates(quiet = true)
        }
    }

    private fun appStr(resId: Int, vararg args: Any): String =
        getApplication<Application>().getString(resId, *args)

    fun setThemeMode(mode: BootfiThemeMode) {
        _themeMode.value = mode
        profileRepo.setThemeMode(mode.id)
    }

    fun setAccentHex(hex: String) {
        val norm = BootfiContrastSolver.normalizeHex(hex)
        _accentHex.value = norm
        profileRepo.setAccentHex(norm)
    }

    fun pushToast(
        title: String,
        detail: String? = null,
        tone: ToastTone = ToastTone.NEUTRAL,
        actionLabel: String? = null,
        onAction: (() -> Unit)? = null,
        durationMs: Long = if (actionLabel != null) 5000L else 3400L,
    ) {
        val next = BootfiToast(
            id = toastSeq.getAndIncrement(),
            title = title,
            detail = detail,
            tone = tone,
            actionLabel = actionLabel,
            onAction = onAction,
            durationMs = durationMs,
        )
        _toasts.value = (_toasts.value + next).takeLast(3)
    }

    fun dismissToast(id: Long) {
        _toasts.value = _toasts.value.filterNot { it.id == id }
    }

    private fun reloadApps() {
        val incSys = _includeSystemApps.value
        _appsLoading.value = true
        viewModelScope.launch {
            val delayMs = _dev.value.artificialDelayMs
            if (delayMs > 0L) delay(delayMs)
            _apps.value = appsRepo.loadApps(includeSystem = incSys)
            _appsLoading.value = false
        }
    }

    fun setIncludeSystemApps(include: Boolean) {
        if (_includeSystemApps.value != include) {
            _includeSystemApps.value = include
            reloadApps()
        }
    }

    fun completeOnboarding() {
        profileRepo.setOnboardingDone(true)
        _onboardingDone.value = true
    }

    fun reopenOnboarding() {
        profileRepo.setOnboardingDone(false)
        _onboardingDone.value = false
    }

    fun onVersionTapped(): Boolean {
        versionTapCount += 1
        if (versionTapCount >= 7) {
            versionTapCount = 0
            val nextEnabled = !_dev.value.devModeEnabled
            setDevModeEnabled(nextEnabled)
            pushToast(
                title = appStr(
                    if (nextEnabled) R.string.dev_mode_unlocked else R.string.dev_mode_hidden,
                ),
                tone = if (nextEnabled) ToastTone.OK else ToastTone.NEUTRAL,
            )
            return nextEnabled
        }
        val remaining = 7 - versionTapCount
        if (remaining <= 4) {
            pushToast(
                title = appStr(R.string.dev_taps_left_fmt, remaining),
                tone = ToastTone.NEUTRAL,
                durationMs = 1500L,
            )
        }
        return _dev.value.devModeEnabled
    }

    fun setDevModeEnabled(enabled: Boolean) {
        profileRepo.setDevModeEnabled(enabled)
        _dev.value = _dev.value.copy(devModeEnabled = enabled)
    }

    fun updateDevSettings(transform: (DevUiSettings) -> DevUiSettings) {
        _dev.value = transform(_dev.value)
    }

    fun triggerTimedSkeleton(durationMs: Long = 3000L) {
        timedSkelJob?.cancel()
        _dev.value = _dev.value.copy(timedSkeleton = true)
        timedSkelJob = viewModelScope.launch {
            delay(durationMs)
            _dev.value = _dev.value.copy(timedSkeleton = false)
            pushToast(appStr(R.string.dev_skeleton_done), tone = ToastTone.OK)
        }
    }

    fun hasVpnConsent(): Boolean = controller.prepareVpnIntent() == null

    fun requestStartOrToggleVpn(onRequestPermission: (Intent) -> Unit) {
        toggleVpn(onRequestPermission)
    }

    fun toggleVpn(onRequestPermission: (Intent) -> Unit) {
        val snap = BootfiVpnService.globalState.value
        val active = snap.runState == VpnRunState.RUNNING ||
            snap.runState == VpnRunState.DEGRADED_BLOCKING ||
            snap.runState == VpnRunState.STARTING

        if (active) {
            if (snap.isLockdownEnabled) {
                _showLockdownDialog.value = true
            } else {
                controller.stopVpn()
                pushToast(
                    title = appStr(R.string.toast_vpn_stopped),
                    tone = ToastTone.NEUTRAL,
                    actionLabel = appStr(R.string.action_start),
                    onAction = {
                        val prep = controller.prepareVpnIntent()
                        if (prep != null) onRequestPermission(prep) else controller.startVpn()
                    },
                )
            }
            return
        }

        val validation = validateProfileWithCore(_profile.value)
        if (!validation.valid) {
            val msg = validation.errors.firstOrNull()?.message ?: "Profile validation failed"
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            return
        }

        val prep = controller.prepareVpnIntent()
        if (prep != null) {
            onRequestPermission(prep)
        } else {
            controller.startVpn()
            pushToast(appStr(R.string.toast_vpn_started), tone = ToastTone.OK)
        }
    }

    fun onVpnConsentGranted() {
        controller.startVpn()
        pushToast(appStr(R.string.toast_vpn_started), tone = ToastTone.OK)
    }

    fun requestLockdownStopDialog() {
        _showLockdownDialog.value = true
    }

    fun confirmLockdownStop() {
        _showLockdownDialog.value = false
        controller.stopVpn()
        pushToast(appStr(R.string.toast_vpn_stopped), tone = ToastTone.WARN)
    }

    fun dismissLockdownDialog() {
        _showLockdownDialog.value = false
    }

    fun clearBanner() {
        _validationBanner.value = null
    }

    fun clearInfoBanner() {
        _infoBanner.value = null
    }

    fun postInfoBanner(message: String) {
        pushToast(title = message, tone = ToastTone.OK)
    }

    fun refreshNetworkCheck() {
        viewModelScope.launch {
            val delayMs = _dev.value.artificialDelayMs.coerceAtLeast(350L)
            delay(delayMs)
            _dev.value = _dev.value.copy(simulateOffline = false)
            controller.reloadPolicy()
            pushToast(appStr(R.string.toast_network_checked), tone = ToastTone.OK)
        }
    }

    fun setScope(scope: ScopeConfig) {
        applyProfileUpdate(_profile.value.copy(scope = scope))
    }

    fun toggleScopePackage(packageName: String, checked: Boolean) {
        if (packageName == ownPackage) return
        val nextScope = when (val cur = _profile.value.scope) {
            is ScopeConfig.DenyList -> {
                val pkgs = if (checked) cur.packages + packageName else cur.packages - packageName
                ScopeConfig.DenyList(pkgs)
            }
            is ScopeConfig.AllowList -> {
                val pkgs = if (checked) cur.packages + packageName else cur.packages - packageName
                ScopeConfig.AllowList(pkgs)
            }
            ScopeConfig.AllApps -> return
        }
        applyProfileUpdate(_profile.value.copy(scope = nextScope))
    }

    fun setAppRule(packageName: String, rule: AppRule?) {
        val previous = _profile.value.appRules[packageName]
        val next = _profile.value.appRules.toMutableMap()
        if (rule == null) {
            next.remove(packageName)
        } else {
            next[packageName] = rule
        }
        if (applyProfileUpdate(_profile.value.copy(appRules = next)) &&
            rule?.kind == AppRuleKind.BLOCKED &&
            previous?.kind != AppRuleKind.BLOCKED
        ) {
            val label = _apps.value.firstOrNull { it.packageName == packageName }?.label ?: packageName
            pushToast(
                title = appStr(R.string.toast_app_blocked_fmt, label),
                tone = ToastTone.WARN,
                actionLabel = appStr(R.string.action_undo),
                onAction = { setAppRule(packageName, previous) },
            )
        }
    }

    fun setKillSwitch(mode: KillSwitchMode) {
        applyProfileUpdate(_profile.value.copy(killSwitch = mode))
    }

    fun setDns(dns: DnsConfig) {
        applyProfileUpdate(_profile.value.copy(dns = dns))
    }

    fun setLanPolicy(policy: LanPolicy) {
        applyProfileUpdate(_profile.value.copy(lanPolicy = policy))
    }

    fun setAllowIpv6(allow: Boolean) {
        applyProfileUpdate(_profile.value.copy(allowIpv6 = allow))
    }

    fun setAutoRouting(auto: Boolean) {
        applyProfileUpdate(_profile.value.copy(autoRouting = auto))
    }

    fun setMtu(tunMtu: Int, wgMtu: Int) {
        if (applyProfileUpdate(
                _profile.value.copy(
                    mtu = MtuConfig(
                        tunMtu = tunMtu.coerceIn(1280, 9000),
                        wireguardMtu = wgMtu.coerceIn(1280, tunMtu.coerceAtLeast(1280)),
                    ),
                ),
            )
        ) {
            pushToast(appStr(R.string.feedback_saved), detail = "MTU $tunMtu / $wgMtu", tone = ToastTone.OK)
        }
    }

    fun grantTemporaryCaptiveBypass(durationMinutes: Int = 5) {
        val expiresAt = System.currentTimeMillis() + durationMinutes * 60_000L
        applyProfileUpdate(
            _profile.value.copy(
                captivePortalPolicy = CaptivePortalPolicy.TemporaryBypass(expiresAt),
            ),
        )
    }

    fun restoreCaptiveBlockPolicy() {
        applyProfileUpdate(
            _profile.value.copy(captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction),
        )
    }

    fun addOrUpdateNode(node: NodeConfig, secretsMap: Map<String, String> = emptyMap()) {
        for ((k, v) in secretsMap) {
            if (v.isNotEmpty()) {
                secretStore.saveSecret(k, v)
            }
        }
        val list = _profile.value.nodes.toMutableList()
        val idx = list.indexOfFirst { it.id == node.id }
        if (idx >= 0) {
            list[idx] = node
        } else {
            list.add(node)
        }
        if (applyProfileUpdate(_profile.value.copy(nodes = list))) {
            pushToast(appStr(R.string.toast_node_saved), detail = node.name, tone = ToastTone.OK)
        }
    }

    fun getSecretValue(ref: String?): String =
        if (ref.isNullOrBlank()) "" else secretStore.getSecret(ref).orEmpty()

    fun moveNodePriority(nodeId: String, delta: Int) {
        val list = _profile.value.nodes.sortedBy { it.priority }.toMutableList()
        val idx = list.indexOfFirst { it.id == nodeId }
        val targetIdx = idx + delta
        if (idx < 0 || targetIdx !in list.indices) return
        val item = list.removeAt(idx)
        list.add(targetIdx, item)
        val renumbered = list.mapIndexed { i, n ->
            n.copy(priority = (i + 1) * 10)
        }
        applyProfileUpdate(_profile.value.copy(nodes = renumbered))
    }

    fun toggleNodeEnabled(nodeId: String) {
        val list = _profile.value.nodes.map {
            if (it.id == nodeId) it.copy(enabled = !it.enabled) else it
        }
        applyProfileUpdate(_profile.value.copy(nodes = list))
    }

    fun deleteNode(nodeId: String) {
        if (nodeId == "direct") return
        val snapshot = _profile.value.nodes.firstOrNull { it.id == nodeId } ?: return
        val nodeSecretRefs = ProfileSanitizer.collectSecretRefs(ProfileConfig(nodes = listOf(snapshot)))
        val capturedSecrets = nodeSecretRefs.associateWith { secretStore.getSecret(it).orEmpty() }
            .filterValues { it.isNotEmpty() }

        val nextNodes = _profile.value.nodes.filterNot { it.id == nodeId }
        val updated = _profile.value.copy(nodes = nextNodes)
        if (applyProfileUpdate(updated)) {
            secretStore.pruneUnreferenced(ProfileSanitizer.collectSecretRefs(updated))
            pushToast(
                title = appStr(R.string.toast_node_deleted),
                detail = snapshot.name,
                tone = ToastTone.WARN,
                actionLabel = appStr(R.string.action_undo),
                onAction = {
                    addOrUpdateNode(snapshot, capturedSecrets)
                },
            )
        }
    }

    fun importNodeFromText(rawText: String): Boolean {
        val parsed = ConfigParsers.parseImportText(rawText)
        return parsed.fold(
            onSuccess = { res ->
                addOrUpdateNode(res.node, res.secrets)
                true
            },
            onFailure = { err ->
                val msg = err.message ?: "Import failed"
                _validationBanner.value = msg
                pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
                false
            },
        )
    }

    private fun runProbeBlocking(node: NodeConfig): ProbeNodeResponseDto {
        val secretsDto = secretStore.exportForNative(ProfileSanitizer.collectSecretRefs(_profile.value))
        val callbacks = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean =
                BootfiVpnService.protectSocketIfRunning(fd)

            override fun getConnectionOwnerUid(
                protocol: Int,
                srcIp: String,
                srcPort: Int,
                dstIp: String,
                dstPort: Int,
            ): Int = -1

            override fun getPackageForUid(uid: Int): String = ""

            override fun onEngineEvent(eventJson: String) {}
        }
        val raw = runCatching {
            NativeEngine.nativeProbeNode(
                BootfiJson.encodeToString(node),
                BootfiJson.encodeToString(secretsDto),
                callbacks,
            )
        }.getOrElse {
            """{"ok":false,"error":"${it.message ?: "Probe failed"}"}"""
        }
        return runCatching { BootfiJson.decodeFromString<ProbeNodeResponseDto>(raw) }
            .getOrElse { ProbeNodeResponseDto(ok = false, error = "Invalid probe response") }
    }

    fun probeNode(node: NodeConfig) {
        _probingNodes.value = _probingNodes.value + node.id
        viewModelScope.launch(Dispatchers.IO) {
            val delayMs = _dev.value.artificialDelayMs
            if (delayMs > 0L) delay(delayMs)
            val parsed = runProbeBlocking(node)
            _probeResults.value = _probeResults.value + (node.id to parsed)
            _probingNodes.value = _probingNodes.value - node.id
            if (parsed.ok) {
                pushToast(
                    title = "${node.name}: ${appStr(R.string.health_healthy)}",
                    detail = "${parsed.rttMs ?: 0} ms",
                    tone = ToastTone.OK,
                )
            } else {
                pushToast(
                    title = node.name,
                    detail = parsed.error ?: appStr(R.string.probe_failed),
                    tone = ToastTone.ERR,
                )
            }
        }
    }

    fun probeAllNodes() {
        if (_probeAllProgress.value != null) return
        val enabledNodes = _profile.value.nodes.filter { it.enabled }.sortedBy { it.priority }
        if (enabledNodes.isEmpty()) {
            pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val total = enabledNodes.size
            val delayMs = _dev.value.artificialDelayMs
            enabledNodes.forEachIndexed { idx, node ->
                _probeAllProgress.value = ProbeAllProgress(idx, total, node.name)
                _probingNodes.value = _probingNodes.value + node.id
                if (delayMs > 0L) delay(delayMs / 2)
                val parsed = runProbeBlocking(node)
                _probeResults.value = _probeResults.value + (node.id to parsed)
                _probingNodes.value = _probingNodes.value - node.id
                _probeAllProgress.value = ProbeAllProgress(idx + 1, total, node.name)
            }
            delay(150L)
            _probeAllProgress.value = null
            pushToast(
                title = appStr(R.string.toast_probe_all_done),
                detail = appStr(R.string.toast_probe_count_fmt, total),
                tone = ToastTone.OK,
            )
        }
    }

    fun clearProbeResults() {
        _probeResults.value = emptyMap()
        pushToast(appStr(R.string.dev_probes_cleared), tone = ToastTone.OK)
    }

    fun reloadPolicyNow() {
        controller.reloadPolicy()
        pushToast(appStr(R.string.dev_policy_reloaded), tone = ToastTone.OK)
    }

    fun validateActiveProfileNow() {
        val report = validateProfileWithCore(_profile.value)
        if (report.valid) {
            _validationBanner.value = null
            pushToast(appStr(R.string.dev_validate_ok), tone = ToastTone.OK)
        } else {
            val msg = report.errors.firstOrNull()?.message ?: "Invalid profile"
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
        }
    }

    fun setStartOnBoot(enabled: Boolean) {
        profileRepo.setStartOnBootEnabled(enabled)
        _startOnBoot.value = enabled
    }

    fun setAutoCheckUpdates(enabled: Boolean) {
        profileRepo.setAutoCheckUpdatesEnabled(enabled)
        _autoCheckUpdates.value = enabled
    }

    fun updateLocalCompatConfig(
        enabled: Boolean,
        splitPos: Int?,
        tlsSplit: Boolean,
        quicV2: Boolean,
        udpDecoyCount: Int,
        udplenPadding: Int,
        preferIpv4: Boolean,
    ) {
        val existing = _profile.value.nodes.firstOrNull { it.kind is NodeKind.LocalCompat }
        val node = NodeConfig(
            id = existing?.id ?: "local_compat",
            name = existing?.name ?: "Local Compatibility",
            enabled = enabled,
            priority = existing?.priority ?: 90,
            kind = NodeKind.LocalCompat(
                tcpSplitPos = splitPos,
                tlsRecordSplit = tlsSplit,
                udpDecoyCount = udpDecoyCount.coerceIn(0, 8),
                quicUpgradeV2 = quicV2,
                udplenPadding = udplenPadding.coerceIn(0, 512),
                preferIpv4 = preferIpv4,
            ),
        )
        addOrUpdateNode(node)
    }

    fun saveCurrentAsNamedProfile(name: String) {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return
        val newProf = _profile.value.copy(
            profileId = "prof_" + UUID.randomUUID().toString().take(8),
            name = trimmed,
            revision = 1L,
        )
        profileRepo.saveNamedProfile(newProf)
        val switched = profileRepo.switchToProfile(newProf.profileId) ?: newProf
        _profile.value = switched
        _savedProfiles.value = profileRepo.listSavedProfiles()
        controller.reloadPolicy()
        pushToast(appStr(R.string.feedback_saved), detail = trimmed, tone = ToastTone.OK)
    }

    fun switchNamedProfile(profileId: String) {
        val switched = profileRepo.switchToProfile(profileId) ?: return
        _profile.value = switched
        _savedProfiles.value = profileRepo.listSavedProfiles()
        controller.reloadPolicy()
        pushToast(appStr(R.string.toast_profile_applied), detail = switched.name, tone = ToastTone.OK)
    }

    fun deleteNamedProfile(profileId: String) {
        val snapshot = _savedProfiles.value.firstOrNull { it.profileId == profileId } ?: return
        profileRepo.deleteSavedProfile(profileId)
        _savedProfiles.value = profileRepo.listSavedProfiles()
        pushToast(
            title = appStr(R.string.toast_profile_deleted),
            detail = snapshot.name,
            tone = ToastTone.WARN,
            actionLabel = appStr(R.string.action_undo),
            onAction = {
                profileRepo.saveNamedProfile(snapshot)
                _savedProfiles.value = profileRepo.listSavedProfiles()
                pushToast(appStr(R.string.toast_profile_restored), detail = snapshot.name, tone = ToastTone.OK)
            },
        )
    }

    fun previewImportJson(rawJson: String) {
        val parsed = profileRepo.parseImportedProfile(rawJson)
        parsed.onSuccess { prof ->
            _importPreview.value = prof
            _importValidation.value = validateProfileWithCore(prof)
        }.onFailure { err ->
            _importPreview.value = null
            val msg = "Import parse failed: ${err.message}"
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
        }
    }

    fun applyImportedPreview() {
        val prof = _importPreview.value ?: return
        if (_importValidation.value?.valid != true) return
        _importPreview.value = null
        _importValidation.value = null
        if (applyProfileUpdate(prof)) {
            pushToast(appStr(R.string.toast_profile_applied), detail = prof.name, tone = ToastTone.OK)
        }
    }

    fun dismissImportPreview() {
        _importPreview.value = null
        _importValidation.value = null
    }

    fun rollbackLastKnownGood(): Boolean {
        val good = profileRepo.rollbackToLastKnownGood() ?: return false
        _profile.value = good
        _savedProfiles.value = profileRepo.listSavedProfiles()
        _validationBanner.value = null
        controller.reloadPolicy()
        return true
    }

    fun exportProfileJson(): String = profileRepo.exportProfileJson(_profile.value)

    fun refreshDiagnosticsPreview() {
        _diagLoading.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val delayMs = _dev.value.artificialDelayMs
            if (delayMs > 0L) delay(delayMs)
            _diagPreview.value = runCatching {
                BootfiVpnService.exportDiagnosticsReport()
            }.getOrElse {
                BootfiJson.encodeToString(BootfiVpnService.globalState.value.diagnostics)
            }
            _diagLoading.value = false
        }
    }

    fun setMandatoryTunnelDefault(enabled: Boolean) {
        val nextKind = if (enabled) AppRuleKind.MANDATORY_TUNNEL else AppRuleKind.AUTO
        val nextRule = _profile.value.defaultRule.copy(
            kind = nextKind,
            allowDirect = !enabled,
        )
        applyProfileUpdate(_profile.value.copy(defaultRule = nextRule))
    }

    fun checkForUpdates(quiet: Boolean = false) {
        if (_updateChecking.value) return
        _updateChecking.value = true
        if (!quiet) _updateStatusMsg.value = null
        viewModelScope.launch(Dispatchers.IO) {
            val delayMs = _dev.value.artificialDelayMs
            if (!quiet && delayMs > 0L) delay(delayMs)
            when (val res = GitHubUpdater.fetchLatestRelease()) {
                is UpdateCheckResult.Success -> {
                    _updateInfo.value = res.info
                    if (!res.info.isUpdateAvailable && !quiet) {
                        _updateStatusMsg.value = "UP_TO_DATE"
                    } else if (res.info.isUpdateAvailable && !quiet) {
                        pushToast(appStr(R.string.adv_update_available, res.info.latestTag), tone = ToastTone.OK)
                    }
                }
                is UpdateCheckResult.Failure -> {
                    if (!quiet) {
                        _updateStatusMsg.value = res.message
                        pushToast(appStr(R.string.adv_updates_title), res.message, ToastTone.ERR)
                    }
                }
            }
            _updateChecking.value = false
        }
    }

    fun downloadAndInstallUpdate() {
        val info = _updateInfo.value ?: return
        if (_updateDownloading.value) return
        _updateDownloading.value = true
        _updateProgress.value = UpdateDownloadProgress("download", 0f, 0L, info.apkAsset?.size ?: 0L)
        _updateStatusMsg.value = null
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val dl = GitHubUpdater.downloadAndVerifyApk(ctx, info) { bytes, total, stage ->
                val frac = if (total > 0L) (bytes.toFloat() / total.toFloat()).coerceIn(0f, 1f) else 0f
                _updateProgress.value = UpdateDownloadProgress(stage, frac, bytes, total)
            }
            when (dl) {
                is UpdateDownloadResult.VerifiedApk -> {
                    val launched = runCatching {
                        GitHubUpdater.launchApkInstallOrPermissionSettings(ctx, dl.file)
                    }.getOrDefault(false)
                    _updateStatusMsg.value = if (launched) "INSTALL_LAUNCHED" else "INSTALL_PERM_NEEDED"
                    pushToast(
                        title = appStr(R.string.adv_update_verified),
                        detail = "SHA-256: ${dl.sha256Hex.take(12)}…",
                        tone = ToastTone.OK,
                    )
                }
                is UpdateDownloadResult.Failure -> {
                    _updateStatusMsg.value = dl.message
                    pushToast(appStr(R.string.adv_updates_title), dl.message, ToastTone.ERR)
                }
            }
            _updateProgress.value = null
            _updateDownloading.value = false
        }
    }

    private fun applyProfileUpdate(candidate: ProfileConfig): Boolean {
        val clean = ProfileSanitizer.stripOwnPackage(candidate, ownPackage)
        val report = validateProfileWithCore(clean)
        if (!report.valid) {
            val msg = report.errors.firstOrNull()?.message ?: "Invalid rule"
            _validationBanner.value = msg
            pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
            return false
        }
        _validationBanner.value = null
        val saved = profileRepo.saveActive(clean)
        profileRepo.saveNamedProfile(saved)
        _profile.value = saved
        _savedProfiles.value = profileRepo.listSavedProfiles()
        controller.reloadPolicy()
        return true
    }

    private fun validateProfileWithCore(profile: ProfileConfig): ValidationReportDto {
        val raw = runCatching {
            NativeEngine.nativeValidateConfig(BootfiJson.encodeToString(profile), ownPackage)
        }.getOrNull() ?: return ValidationReportDto(
            valid = false,
            errors = listOf(
                org.bootfi.android.model.ValidationErrorDto(
                    path = "native",
                    code = "native_unavailable",
                    message = "Native config validator unavailable",
                ),
            ),
        )
        return runCatching { BootfiJson.decodeFromString<ValidationReportDto>(raw) }
            .getOrElse { ValidationReportDto(valid = false) }
    }
}
