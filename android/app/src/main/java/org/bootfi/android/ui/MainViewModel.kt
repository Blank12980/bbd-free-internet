package org.bootfi.android.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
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
import java.util.UUID

data class MainUiState(
    val onboardingDone: Boolean = false,
    val profile: ProfileConfig = ProfileConfig(),
    val savedProfiles: List<ProfileConfig> = emptyList(),
    val service: ServiceSnapshot = ServiceSnapshot(),
    val installedApps: List<InstalledAppEntry> = emptyList(),
    val includeSystemApps: Boolean = false,
    val probeResults: Map<String, ProbeNodeResponseDto> = emptyMap(),
    val probingNodes: Set<String> = emptySet(),
    val startOnBoot: Boolean = false,
    val autoCheckUpdates: Boolean = false,
    val showLockdownStopDialog: Boolean = false,
    val validationBanner: String? = null,
    val infoBanner: String? = null,
    val importPreview: ProfileConfig? = null,
    val importPreviewValidation: ValidationReportDto? = null,
    val diagnosticsPreview: String = "",
    val updateChecking: Boolean = false,
    val updateDownloading: Boolean = false,
    val updateInfo: AppUpdateInfo? = null,
    val updateStatusMessage: String? = null,
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val profileRepo = ProfileRepository(application)
    private val secretStore = SecretStore(EncryptedSecretBackend(application))
    private val appsRepo = InstalledAppsRepository(application)
    private val controller = ServiceController(application)
    private val ownPackage = application.packageName

    private val _profile = MutableStateFlow(profileRepo.loadActive())
    private val _savedProfiles = MutableStateFlow(profileRepo.listSavedProfiles())
    private val _onboardingDone = MutableStateFlow(profileRepo.isOnboardingDone())
    private val _startOnBoot = MutableStateFlow(profileRepo.isStartOnBootEnabled())
    private val _autoCheckUpdates = MutableStateFlow(profileRepo.isAutoCheckUpdatesEnabled())
    private val _apps = MutableStateFlow<List<InstalledAppEntry>>(emptyList())
    private val _includeSystemApps = MutableStateFlow(false)
    private val _probeResults = MutableStateFlow<Map<String, ProbeNodeResponseDto>>(emptyMap())
    private val _probingNodes = MutableStateFlow<Set<String>>(emptySet())
    private val _showLockdownDialog = MutableStateFlow(false)
    private val _validationBanner = MutableStateFlow<String?>(null)
    private val _infoBanner = MutableStateFlow<String?>(null)
    private val _importPreview = MutableStateFlow<ProfileConfig?>(null)
    private val _importValidation = MutableStateFlow<ValidationReportDto?>(null)
    private val _diagPreview = MutableStateFlow("")
    private val _updateChecking = MutableStateFlow(false)
    private val _updateDownloading = MutableStateFlow(false)
    private val _updateInfo = MutableStateFlow<AppUpdateInfo?>(null)
    private val _updateStatusMsg = MutableStateFlow<String?>(null)

    private data class CoreExtra(
        val savedProfiles: List<ProfileConfig>,
        val apps: List<InstalledAppEntry>,
        val includeSystem: Boolean,
        val probes: Map<String, ProbeNodeResponseDto>,
        val probing: Set<String>,
        val startOnBoot: Boolean,
        val autoUpdates: Boolean,
        val showLockdown: Boolean,
        val banner: String?,
        val infoBanner: String?,
    )

    private data class AuxExtra(
        val importPreview: ProfileConfig?,
        val importVal: ValidationReportDto?,
        val diagPreview: String,
        val updateChecking: Boolean,
        val updateDownloading: Boolean,
        val updateInfo: AppUpdateInfo?,
        val updateMsg: String?,
    )

    private val coreExtraFlow = combine(
        combine(_savedProfiles, _apps, _includeSystemApps) { sp, a, sys -> Triple(sp, a, sys) },
        combine(_probeResults, _probingNodes, _startOnBoot) { p, pr, b -> Triple(p, pr, b) },
        combine(_autoCheckUpdates, _showLockdownDialog, _validationBanner) { au, l, v -> Triple(au, l, v) },
        _infoBanner,
    ) { g1, g2, g3, info ->
        CoreExtra(
            savedProfiles = g1.first,
            apps = g1.second,
            includeSystem = g1.third,
            probes = g2.first,
            probing = g2.second,
            startOnBoot = g2.third,
            autoUpdates = g3.first,
            showLockdown = g3.second,
            banner = g3.third,
            infoBanner = info,
        )
    }

    private val auxExtraFlow = combine(
        combine(_importPreview, _importValidation, _diagPreview) { ip, iv, dp -> Triple(ip, iv, dp) },
        combine(_updateChecking, _updateDownloading) { c, d -> c to d },
        combine(_updateInfo, _updateStatusMsg) { i, m -> i to m },
    ) { g1, g2, g3 ->
        AuxExtra(
            importPreview = g1.first,
            importVal = g1.second,
            diagPreview = g1.third,
            updateChecking = g2.first,
            updateDownloading = g2.second,
            updateInfo = g3.first,
            updateMsg = g3.second,
        )
    }

    val uiState: StateFlow<MainUiState> = combine(
        _onboardingDone,
        _profile,
        BootfiVpnService.globalState,
        coreExtraFlow,
        auxExtraFlow,
    ) { onboarding, profile, service, core, aux ->
        MainUiState(
            onboardingDone = onboarding,
            profile = profile,
            savedProfiles = core.savedProfiles,
            service = service,
            installedApps = core.apps,
            includeSystemApps = core.includeSystem,
            probeResults = core.probes,
            probingNodes = core.probing,
            startOnBoot = core.startOnBoot,
            autoCheckUpdates = core.autoUpdates,
            showLockdownStopDialog = core.showLockdown,
            validationBanner = core.banner,
            infoBanner = core.infoBanner,
            importPreview = aux.importPreview,
            importPreviewValidation = aux.importVal,
            diagnosticsPreview = aux.diagPreview,
            updateChecking = aux.updateChecking,
            updateDownloading = aux.updateDownloading,
            updateInfo = aux.updateInfo,
            updateStatusMessage = aux.updateMsg,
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
        ),
    )

    init {
        reloadApps()
        if (_autoCheckUpdates.value) {
            checkForUpdates(quiet = true)
        }
    }

    private fun reloadApps() {
        val incSys = _includeSystemApps.value
        viewModelScope.launch {
            _apps.value = appsRepo.loadApps(includeSystem = incSys)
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
            }
            return
        }

        val validation = validateProfileWithCore(_profile.value)
        if (!validation.valid) {
            _validationBanner.value = validation.errors.firstOrNull()?.message
                ?: "Profile validation failed"
            return
        }

        val prep = controller.prepareVpnIntent()
        if (prep != null) {
            onRequestPermission(prep)
        } else {
            controller.startVpn()
        }
    }

    fun onVpnConsentGranted() {
        controller.startVpn()
    }

    fun requestLockdownStopDialog() {
        _showLockdownDialog.value = true
    }

    fun confirmLockdownStop() {
        _showLockdownDialog.value = false
        controller.stopVpn()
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
        _infoBanner.value = message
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
        val next = _profile.value.appRules.toMutableMap()
        if (rule == null) {
            next.remove(packageName)
        } else {
            next[packageName] = rule
        }
        applyProfileUpdate(_profile.value.copy(appRules = next))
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
        applyProfileUpdate(
            _profile.value.copy(
                mtu = MtuConfig(
                    tunMtu = tunMtu.coerceIn(1280, 9000),
                    wireguardMtu = wgMtu.coerceIn(1280, tunMtu.coerceAtLeast(1280)),
                ),
            ),
        )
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
        applyProfileUpdate(_profile.value.copy(nodes = list))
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
        val nextNodes = _profile.value.nodes.filterNot { it.id == nodeId }
        val updated = _profile.value.copy(nodes = nextNodes)
        applyProfileUpdate(updated)
        secretStore.pruneUnreferenced(ProfileSanitizer.collectSecretRefs(updated))
    }

    fun importNodeFromText(rawText: String): Boolean {
        val parsed = ConfigParsers.parseImportText(rawText)
        return parsed.fold(
            onSuccess = { res ->
                addOrUpdateNode(res.node, res.secrets)
                true
            },
            onFailure = { err ->
                _validationBanner.value = err.message ?: "Import failed"
                false
            },
        )
    }

    fun probeNode(node: NodeConfig) {
        _probingNodes.value = _probingNodes.value + node.id
        viewModelScope.launch(Dispatchers.IO) {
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
            val parsed = runCatching { BootfiJson.decodeFromString<ProbeNodeResponseDto>(raw) }
                .getOrElse { ProbeNodeResponseDto(ok = false, error = "Invalid probe response") }
            _probeResults.value = _probeResults.value + (node.id to parsed)
            _probingNodes.value = _probingNodes.value - node.id
        }
    }

    fun probeAllNodes() {
        _profile.value.nodes.filter { it.enabled }.forEach { probeNode(it) }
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
    }

    fun switchNamedProfile(profileId: String) {
        val switched = profileRepo.switchToProfile(profileId) ?: return
        _profile.value = switched
        _savedProfiles.value = profileRepo.listSavedProfiles()
        controller.reloadPolicy()
    }

    fun deleteNamedProfile(profileId: String) {
        profileRepo.deleteSavedProfile(profileId)
        _savedProfiles.value = profileRepo.listSavedProfiles()
    }

    fun previewImportJson(rawJson: String) {
        val parsed = profileRepo.parseImportedProfile(rawJson)
        parsed.onSuccess { prof ->
            _importPreview.value = prof
            _importValidation.value = validateProfileWithCore(prof)
        }.onFailure { err ->
            _importPreview.value = null
            _validationBanner.value = "Import parse failed: ${err.message}"
        }
    }

    fun applyImportedPreview() {
        val prof = _importPreview.value ?: return
        if (_importValidation.value?.valid != true) return
        _importPreview.value = null
        _importValidation.value = null
        applyProfileUpdate(prof)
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
        viewModelScope.launch(Dispatchers.IO) {
            _diagPreview.value = runCatching {
                BootfiVpnService.exportDiagnosticsReport()
            }.getOrElse {
                BootfiJson.encodeToString(BootfiVpnService.globalState.value.diagnostics)
            }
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
            when (val res = GitHubUpdater.fetchLatestRelease()) {
                is UpdateCheckResult.Success -> {
                    _updateInfo.value = res.info
                    if (!res.info.isUpdateAvailable && !quiet) {
                        _updateStatusMsg.value = "UP_TO_DATE"
                    }
                }
                is UpdateCheckResult.Failure -> {
                    if (!quiet) {
                        _updateStatusMsg.value = res.message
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
        _updateStatusMsg.value = null
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            when (val dl = GitHubUpdater.downloadAndVerifyApk(ctx, info)) {
                is UpdateDownloadResult.VerifiedApk -> {
                    val launched = runCatching {
                        GitHubUpdater.launchApkInstallOrPermissionSettings(ctx, dl.file)
                    }.getOrDefault(false)
                    _updateStatusMsg.value = if (launched) "INSTALL_LAUNCHED" else "INSTALL_PERM_NEEDED"
                }
                is UpdateDownloadResult.Failure -> {
                    _updateStatusMsg.value = dl.message
                }
            }
            _updateDownloading.value = false
        }
    }

    private fun applyProfileUpdate(candidate: ProfileConfig) {
        val clean = ProfileSanitizer.stripOwnPackage(candidate, ownPackage)
        val report = validateProfileWithCore(clean)
        if (!report.valid) {
            _validationBanner.value = report.errors.firstOrNull()?.message ?: "Invalid rule"
            return
        }
        _validationBanner.value = null
        val saved = profileRepo.saveActive(clean)
        profileRepo.saveNamedProfile(saved)
        _profile.value = saved
        _savedProfiles.value = profileRepo.listSavedProfiles()
        controller.reloadPolicy()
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
