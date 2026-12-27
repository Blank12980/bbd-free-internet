package org.bootfi.android.ui

import android.content.Context
import android.content.Intent
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.bootfi.android.R
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiLocaleHelper
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.VpnRunState
import org.bootfi.android.data.SeasonalCalendarResolver
import org.bootfi.android.ui.components.BootfiToast
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import java.util.UUID

internal fun MainViewModel.currentDiagContextFingerprint(): String {
    val svc = BootfiVpnService.globalState.value
    val prof = _profile.value
    return "${prof.profileId}:${prof.revision}:${svc.sessionId}:${svc.runState.name}:${svc.diagnostics.policyVersion}:${svc.networkState.generation}:${_selectedDiagLevel.value.name}"
}

internal fun MainViewModel.localizedContext(): Context =
    BootfiLocaleHelper.wrapContext(getApplication(), _appLanguage.value)

internal fun MainViewModel.isRussianUi(): Boolean {
    val locales = localizedContext().resources.configuration.locales
    val loc = if (!locales.isEmpty) locales[0] else java.util.Locale.getDefault()
    return loc.language.equals("ru", ignoreCase = true)
}

internal fun MainViewModel.appStr(resId: Int, vararg args: Any): String =
    localizedContext().getString(resId, *args)

internal fun MainViewModel.setAppLanguageImpl(lang: AppLanguage) {
    if (_appLanguage.value == lang) return
    profileRepo.setAppLanguage(lang)
    _appLanguage.value = lang
    val curCal = _calendar.value
    _calendar.value = SeasonalCalendarResolver.resolve(
        date = curCal.date,
        source = curCal.source,
        isRussian = isRussianUi(),
    )
}

internal fun MainViewModel.setThemeModeImpl(mode: BootfiThemeMode) {
    _themeMode.value = mode
    profileRepo.setThemeMode(mode.id)
}

internal fun MainViewModel.setAccentHexImpl(hex: String) {
    val norm = BootfiContrastSolver.normalizeHex(hex)
    _accentHex.value = norm
    profileRepo.setAccentHex(norm)
}

internal fun MainViewModel.setColorBlindModeImpl(mode: org.bootfi.android.ui.theme.ColorBlindMode) {
    _colorBlindMode.value = mode
    uiPrefs.setColorBlindMode(mode)
}

internal fun MainViewModel.pushToastImpl(title: String, detail: String?, tone: ToastTone, actionLabel: String?, onAction: (() -> Unit)?, durationMs: Long) {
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

internal fun MainViewModel.dismissToastImpl(id: Long) {
    _toasts.value = _toasts.value.filterNot { it.id == id }
}

private var appsLoadedOnce = false

internal fun MainViewModel.ensureAppsLoadedImpl() {
    if (!appsLoadedOnce) {
        appsLoadedOnce = true
        reloadApps()
    }
}

internal fun MainViewModel.reloadApps() {
    val incSys = _includeSystemApps.value
    _appsLoading.value = true
    viewModelScope.launch {
        val delayMs = _dev.value.artificialDelayMs
        if (delayMs > 0L) delay(delayMs)
        _apps.value = appsRepo.loadApps(includeSystem = incSys)
        _appsLoading.value = false
    }
}

internal fun MainViewModel.setIncludeSystemAppsImpl(include: Boolean) {
    if (_includeSystemApps.value != include) {
        _includeSystemApps.value = include
        reloadApps()
    }
}

internal fun MainViewModel.completeOnboardingImpl() {
    profileRepo.setOnboardingDone(true)
    _onboardingDone.value = true
    evaluateEphemeralDatePopup()
}

internal fun MainViewModel.completeOnboardingDraftImpl(draftProfile: ProfileConfig, draftConsents: PrivacyConsentState, startVpn: Boolean, onRequestPermission: (Intent) -> Unit,) {
    val currentRev = _profile.value.revision
    val toSave = draftProfile.copy(revision = currentRev)
    if (!applyProfileUpdate(toSave)) {
        return
    }
    val savedConsents = profileRepo.updatePrivacyConsents { prev ->
        draftConsents.copy(consentRevision = prev.consentRevision)
    }
    _privacyConsents.value = savedConsents
    _autoCheckUpdates.value = savedConsents.autoCheckUpdates
    knowledgeStore.setPersistenceEnabled(savedConsents.rememberNetworkStrategies)
    if (!savedConsents.rememberNetworkStrategies) {
        profileRepo.clearLearnedNetworkStrategies()
        knowledgeStore.clearAll()
        _learnedNetworksCount.value = 0
    }
    // Sync anonymous telemetry state from onboarding choice
    if (!draftConsents.allowAnonymousTelemetry) {
        telemetryCollector.clear()
    } else if (draftConsents.telemetryEndpointUrl.isBlank()) {
        refreshTelemetryManifest()
    }
    refreshTelemetryUiStats()
    profileRepo.setOnboardingDone(true)
    _onboardingDone.value = true
    evaluateEphemeralDatePopup()
    if (startVpn) {
        toggleVpn(onRequestPermission)
    }
}

internal fun MainViewModel.skipOnboardingImpl() {
    profileRepo.setOnboardingDone(true)
    _onboardingDone.value = true
    evaluateEphemeralDatePopup()
}

internal fun MainViewModel.reopenOnboardingImpl() {
    profileRepo.setOnboardingDone(false)
    _onboardingDone.value = false
}

internal fun MainViewModel.onVersionTappedImpl() : Boolean {
    val nextTap = _versionTapCount.value + 1
    if (nextTap >= 7) {
        _versionTapCount.value = 0
        val nextEnabled = !_dev.value.devModeEnabled
        setDevModeEnabled(nextEnabled)
        if (nextEnabled) {
            _easterEggsFound.value = _easterEggsFound.value + "dev_7x"
        }
        pushToast(
            title = appStr(
                if (nextEnabled) R.string.dev_mode_unlocked else R.string.dev_mode_hidden,
            ),
            tone = if (nextEnabled) ToastTone.OK else ToastTone.NEUTRAL,
        )
        return nextEnabled
    }
    _versionTapCount.value = nextTap
    val remaining = 7 - nextTap
    if (remaining <= 4) {
        pushToast(
            title = appStr(R.string.dev_taps_left_fmt, remaining),
            tone = ToastTone.NEUTRAL,
            durationMs = 1500L,
        )
    }
    return false
}

internal fun MainViewModel.setDevModeEnabledImpl(enabled: Boolean) {
    profileRepo.setDevModeEnabled(enabled)
    _dev.value = _dev.value.copy(devModeEnabled = enabled)
}

internal fun MainViewModel.updateDevSettingsImpl(transform: (DevUiSettings) -> DevUiSettings) {
    _dev.value = transform(_dev.value)
}

internal fun MainViewModel.triggerTimedSkeletonImpl(durationMs: Long) {
    timedSkelJob?.cancel()
    _dev.value = _dev.value.copy(timedSkeleton = true)
    timedSkelJob = viewModelScope.launch {
        delay(durationMs)
        _dev.value = _dev.value.copy(timedSkeleton = false)
        pushToast(appStr(R.string.dev_skeleton_done), tone = ToastTone.OK)
    }
}

internal fun MainViewModel.hasVpnConsentImpl() : Boolean = controller.prepareVpnIntent() == null

internal fun MainViewModel.refreshVpnConsentImpl() {
    viewModelScope.launch(Dispatchers.IO) {
        _hasVpnConsent.value = controller.prepareVpnIntent() == null
    }
}

internal fun MainViewModel.requestStartOrToggleVpnImpl(onRequestPermission: (Intent) -> Unit) {
    toggleVpn(onRequestPermission)
}

internal fun MainViewModel.toggleVpnImpl(onRequestPermission: (Intent) -> Unit) {
    val snap = BootfiVpnService.globalState.value
    val active = snap.runState == VpnRunState.RUNNING ||
        snap.runState == VpnRunState.DEGRADED_BLOCKING ||
        snap.runState == VpnRunState.STARTING ||
        snap.runState == VpnRunState.RECONFIGURING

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
                    if (_profileLoadResult.value is ProfileLoadResult.Ready) {
                        val validation = validateProfileWithCore(_profile.value)
                        if (validation.valid) {
                            val prep = controller.prepareVpnIntent()
                            if (prep != null) onRequestPermission(prep) else controller.startVpn()
                        } else {
                            pushToast(appStr(R.string.banner_validation_title), tone = ToastTone.ERR)
                        }
                    }
                },
            )
        }
        return
    }

    if (_profileLoadResult.value !is ProfileLoadResult.Ready) {
        _recoveryDismissed.value = false
        pushToast(appStr(R.string.error_recovery_required), tone = ToastTone.ERR)
        return
    }

    val validation = validateProfileWithCore(_profile.value)
    if (!validation.valid) {
        val firstErr = validation.errors.firstOrNull()
        val msg = if (firstErr != null) {
            BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
        } else {
            BootfiErrorTranslator.translateError("Profile validation failed", isRussianUi())
        }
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

internal fun MainViewModel.onVpnConsentGrantedImpl() {
    if (_profileLoadResult.value !is ProfileLoadResult.Ready) {
        _recoveryDismissed.value = false
        return
    }
    controller.startVpn()
    pushToast(appStr(R.string.toast_vpn_started), tone = ToastTone.OK)
}

internal fun MainViewModel.requestLockdownStopDialogImpl() {
    _showLockdownDialog.value = true
}

internal fun MainViewModel.confirmLockdownStopImpl() {
    _showLockdownDialog.value = false
    controller.stopVpn()
    pushToast(appStr(R.string.toast_vpn_stopped), tone = ToastTone.WARN)
}

internal fun MainViewModel.dismissLockdownDialogImpl() {
    _showLockdownDialog.value = false
}

internal fun MainViewModel.clearBannerImpl() {
    _validationBanner.value = null
}

internal fun MainViewModel.clearInfoBannerImpl() {
    _infoBanner.value = null
}

internal fun MainViewModel.postInfoBannerImpl(message: String) {
    pushToast(title = message, tone = ToastTone.OK)
}

internal fun MainViewModel.refreshNetworkCheckImpl() {
    viewModelScope.launch {
        val delayMs = _dev.value.artificialDelayMs.coerceAtLeast(350L)
        delay(delayMs)
        _dev.value = _dev.value.copy(simulateOffline = false)
        controller.reloadPolicy()
        pushToast(appStr(R.string.toast_network_checked), tone = ToastTone.OK)
    }
}

internal fun MainViewModel.openRecoveryScreenImpl() {
    _recoveryDismissed.value = false
    retryProfileLoad()
}

internal fun MainViewModel.retryProfileLoadImpl() {
    viewModelScope.launch(Dispatchers.IO) {
        commandExecutor.recoverPendingJournal()
        val res = profileRepo.loadState(secretStore)
        applyLoadedState(res)
        if (res is ProfileLoadResult.Ready) {
            _recoveryDismissed.value = false
        }
    }
}

internal fun MainViewModel.restoreRecoveryCandidateImpl(candidate: ProfileConfig) {
    viewModelScope.launch(Dispatchers.IO) {
        val res = profileRepo.restoreCandidateAfterCorruption(candidate)
        res.fold(
            onSuccess = {
                val refreshed = profileRepo.loadState(secretStore)
                applyLoadedState(refreshed)
                _recoveryDismissed.value = false
                pushToast(appStr(R.string.toast_profile_restored), candidate.name, ToastTone.OK)
            },
            onFailure = {
                pushToast(appStr(R.string.banner_validation_title), it.message, ToastTone.ERR)
            },
        )
    }
}

internal fun MainViewModel.createFreshProfileAfterRecoveryImpl() {
    val fresh = ProfileSanitizer.stripOwnPackage(
        BootfiDefaultPresets.defaultServicesProfile().copy(
            profileId = "prof_" + UUID.randomUUID().toString().take(8),
            revision = 1L,
        ),
        ownPackage,
    )
    restoreRecoveryCandidate(fresh)
}

internal fun MainViewModel.leaveVpnOffFromRecoveryImpl() {
    _recoveryDismissed.value = true
}

internal fun MainViewModel.acceptPresetUpgradeProposalImpl() {
    val proposal = _presetUpgradeProposal.value ?: return
    applyProfileUpdate(proposal.proposedProfile)
    profileRepo.dismissUpgradeProposal()
    _presetUpgradeProposal.value = null
}

internal fun MainViewModel.keepMinePresetProposalImpl() {
    profileRepo.dismissUpgradeProposal()
    _presetUpgradeProposal.value = null
}

internal fun MainViewModel.setScopeImpl(scope: ScopeConfig) {
    applyProfileUpdate(_profile.value.copy(scope = scope))
}

internal fun MainViewModel.toggleScopePackageImpl(packageName: String, checked: Boolean) {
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

internal fun MainViewModel.setAppRuleImpl(packageName: String, rule: AppRule?) {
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

internal fun MainViewModel.setKillSwitchImpl(mode: KillSwitchMode) {
    applyProfileUpdate(_profile.value.copy(killSwitch = mode))
}

internal fun MainViewModel.setPowerSettingsImpl(settings: org.bootfi.android.model.PowerSettings) {
    applyProfileUpdate(_profile.value.copy(powerSettings = settings))
}

internal fun MainViewModel.setAppPowerPolicyImpl(
    packageName: String,
    policy: org.bootfi.android.model.AppPowerPolicy,
) {
    if (packageName == ownPackage) return
    val current = _profile.value.powerSettings
    val nextMap = current.appPolicies.toMutableMap()
    if (policy == org.bootfi.android.model.AppPowerPolicy.BALANCED) {
        nextMap.remove(packageName)
    } else {
        nextMap[packageName] = policy
    }
    applyProfileUpdate(_profile.value.copy(powerSettings = current.copy(appPolicies = nextMap)))
}

internal fun MainViewModel.setDnsImpl(dns: DnsConfig) {
    applyProfileUpdate(_profile.value.copy(dns = dns))
}

internal fun MainViewModel.setLanPolicyImpl(policy: LanPolicy) {
    applyProfileUpdate(_profile.value.copy(lanPolicy = policy))
}

internal fun MainViewModel.setAllowIpv6Impl(allow: Boolean) {
    applyProfileUpdate(_profile.value.copy(allowIpv6 = allow))
}

internal fun MainViewModel.setAutoRoutingImpl(auto: Boolean) {
    applyProfileUpdate(_profile.value.copy(autoRouting = auto))
}

internal fun MainViewModel.setMtuImpl(tunMtu: Int, wgMtu: Int) {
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

internal fun MainViewModel.grantTemporaryCaptiveBypassImpl(durationMinutes: Int) {
    val expiresAt = System.currentTimeMillis() + durationMinutes * 60_000L
    applyProfileUpdate(
        _profile.value.copy(
            captivePortalPolicy = CaptivePortalPolicy.TemporaryBypass(expiresAt),
        ),
    )
}

internal fun MainViewModel.restoreCaptiveBlockPolicyImpl() {
    applyProfileUpdate(
        _profile.value.copy(captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction),
    )
}

internal fun MainViewModel.refreshOtherActiveVpnImpl() {
    BootfiVpnService.refreshOtherActiveVpn(getApplication())
}
