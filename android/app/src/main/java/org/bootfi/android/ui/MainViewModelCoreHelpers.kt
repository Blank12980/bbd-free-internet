package org.bootfi.android.ui

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.service.NetworkMonitor
import org.bootfi.android.ui.components.ToastTone

internal fun MainViewModel.applyLoadedState(res: ProfileLoadResult) {
    _profileLoadResult.value = res
    when (res) {
        is ProfileLoadResult.Ready -> {
            _profile.value = res.activeProfile
            _savedProfiles.value = res.allProfiles.map { it.profile }
            _missingSecretRefs.value = res.missingSecretRefs
            _presetUpgradeProposal.value = res.upgradeProposal
        }
        is ProfileLoadResult.NeedsRecovery -> {
            _savedProfiles.value = res.availableSavedProfiles
        }
        else -> Unit
    }
}

internal fun MainViewModel.applyProfileUpdate(candidate: ProfileConfig): Boolean {
    val expectedRev = _profile.value.revision
    val res = commandExecutor.editActiveProfile(expectedRevision = expectedRev) { candidate }
    return handleCommandResult(res)
}

internal fun MainViewModel.handleCommandResult(res: ProfileCommandResult): Boolean = when (res) {
    is ProfileCommandResult.Success -> {
        _validationBanner.value = null
        _profile.value = res.activeProfile
        _savedProfiles.value = res.savedProfiles
        val refreshed = profileRepo.loadState(secretStore)
        _profileLoadResult.value = refreshed
        if (refreshed is ProfileLoadResult.Ready) {
            _missingSecretRefs.value = refreshed.missingSecretRefs
        }
        diagCoordinator.invalidateForContext(currentDiagContextFingerprint())
        _routePreview.value = RoutePreviewState.Idle
        controller.reloadPolicy()
        true
    }
    is ProfileCommandResult.ValidationFailed -> {
        val firstErr = res.errors.firstOrNull()
        val msg = if (firstErr != null) {
            BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
        } else {
            BootfiErrorTranslator.translateError("Invalid rule", isRussianUi())
        }
        _validationBanner.value = msg
        pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
        false
    }
    is ProfileCommandResult.RevisionConflict -> {
        val refreshed = profileRepo.loadState(secretStore)
        applyLoadedState(refreshed)
        pushToast(appStr(R.string.cf_draft_stale), tone = ToastTone.WARN)
        false
    }
    ProfileCommandResult.UndoExpired,
    is ProfileCommandResult.UndoConflict,
    -> {
        pushToast(appStr(R.string.banner_validation_title), tone = ToastTone.WARN)
        false
    }
    is ProfileCommandResult.StorageOrSecretError -> {
        val msg = BootfiErrorTranslator.translateError(res.message, isRussianUi())
        _validationBanner.value = msg
        pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
        false
    }
}

internal fun MainViewModel.validateProfileWithCore(profile: ProfileConfig): ValidationReportDto {
    testProfileValidatorOverride?.invoke(profile)?.let { return it }
    val trustedSignedIds = _installedPlugins.value
        .filter { it.enabled && it.isSigned }
        .map { it.id }
    val raw = runCatching {
        NativeEngine.nativeValidateConfigWithTrustedPlugins(
            BootfiJson.encodeToString(profile),
            ownPackage,
            BootfiJson.encodeToString(trustedSignedIds),
        )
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

// --- Stacked Domain Profiles, Smart DNS, Manual App DNS, WSS Relay & Live Calibration ---

internal fun MainViewModel.detectPhysicalNetworkNow(): LivePhysicalNetwork {
    val svcState = BootfiVpnService.globalState.value
    if (svcState.sessionId != null && svcState.networkState.generation > 0L) {
        val net = svcState.networkState
        val kind = when (net.transport.lowercase()) {
            "wifi" -> PhysicalNetworkKind.WIFI
            "cellular" -> PhysicalNetworkKind.CELLULAR
            "none" -> PhysicalNetworkKind.NONE
            else -> PhysicalNetworkKind.OTHER
        }
        val dns = net.dnsServers
        val key = if (kind == PhysicalNetworkKind.NONE) {
            null
        } else {
            NetworkStrategyKey.fromNetworkState(net.transport, dns)
        }
        return LivePhysicalNetwork(
            kind = kind,
            transport = net.transport,
            networkKey = key,
            dnsServers = dns,
        )
    }
    val cm = getApplication<Application>()
        .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
    val physical = NetworkMonitor.selectPhysicalNetwork(cm)
        ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
    val caps = cm.getNetworkCapabilities(physical)
        ?: return LivePhysicalNetwork(kind = PhysicalNetworkKind.NONE, transport = "none")
    val kind = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalNetworkKind.WIFI
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalNetworkKind.CELLULAR
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) -> PhysicalNetworkKind.OTHER
        else -> PhysicalNetworkKind.NONE
    }
    val transportStr = when (kind) {
        PhysicalNetworkKind.WIFI -> "wifi"
        PhysicalNetworkKind.CELLULAR -> "cellular"
        PhysicalNetworkKind.OTHER -> "other"
        PhysicalNetworkKind.NONE -> "none"
    }
    val dns = if (kind == PhysicalNetworkKind.NONE) {
        emptyList()
    } else {
        cm.getLinkProperties(physical)?.dnsServers
            ?.mapNotNull { it.hostAddress?.substringBefore('%') }
            .orEmpty()
    }
    val key = if (kind == PhysicalNetworkKind.NONE) {
        null
    } else {
        NetworkStrategyKey.fromNetworkState(transportStr, dns)
    }
    return LivePhysicalNetwork(
        kind = kind,
        transport = transportStr,
        networkKey = key,
        dnsServers = dns,
    )
}

internal fun MainViewModel.registerPhysicalNetworkCallback() {
    val cm = getApplication<Application>()
        .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
    val cb = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            _livePhysicalNetwork.value = detectPhysicalNetworkNow()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            _livePhysicalNetwork.value = detectPhysicalNetworkNow()
        }

        override fun onLost(network: Network) {
            _livePhysicalNetwork.value = detectPhysicalNetworkNow()
        }
    }
    runCatching {
        cm.registerDefaultNetworkCallback(cb)
        networkCallback = cb
    }
}
