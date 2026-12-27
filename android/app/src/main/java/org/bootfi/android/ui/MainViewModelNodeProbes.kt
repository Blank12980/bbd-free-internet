package org.bootfi.android.ui

import android.app.Application
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.encodeToString
import org.bootfi.android.R
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.NativeRoutePreviewBridge
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.RoutePreviewEvaluator
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.ui.components.ToastTone
import java.util.concurrent.atomic.AtomicInteger

internal fun MainViewModel.isNodeConsentDenied(node: NodeConfig): Boolean {
    val consents = _privacyConsents.value
    return when (node.kind) {
        is NodeKind.WasmTransport -> !consents.allowSignedWasmTransports
        is NodeKind.Plugin -> !consents.allowRustPlugins
        is NodeKind.ProxyPool -> !consents.allowExternalProxyScrapers
        is NodeKind.DnsTunnel -> !consents.allowDnsTunneling
        else -> false
    }
}

internal fun MainViewModel.runProbeBlocking(node: NodeConfig): ProbeNodeResponseDto {
    if (isNodeConsentDenied(node)) {
        return ProbeNodeResponseDto(ok = false, error = "privacy_consent_required")
    }
    val maskedProfile = ProfileSanitizer.applyConsentMask(_profile.value, _privacyConsents.value)
    val effectiveNode = BootfiVpnService.currentAppliedProfile()
        ?.nodes
        ?.firstOrNull { it.id == node.id }
        ?: maskedProfile.nodes.firstOrNull { it.id == node.id }
        ?: node
    val secretsDto = secretStore.exportForNative(ProfileSanitizer.collectSecretRefsForNode(effectiveNode))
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
        val pluginsJson = pluginRepo.buildRuntimeSpecJson(_privacyConsents.value)
        if (effectiveNode.kind is NodeKind.Plugin) {
            NativeEngine.nativeProbeNodeWithPlugins(
                BootfiJson.encodeToString(effectiveNode),
                BootfiJson.encodeToString(secretsDto),
                pluginsJson,
                callbacks,
            )
        } else {
            NativeEngine.nativeProbeNode(
                BootfiJson.encodeToString(effectiveNode),
                BootfiJson.encodeToString(secretsDto),
                callbacks,
            )
        }
    }.getOrElse {
        BootfiJson.encodeToString(
            ProbeNodeResponseDto(ok = false, error = it.message ?: "Probe failed"),
        )
    }
    return runCatching { BootfiJson.decodeFromString<ProbeNodeResponseDto>(raw) }
        .getOrElse { ProbeNodeResponseDto(ok = false, error = "Invalid probe response") }
}

internal fun MainViewModel.probeNodeImpl(node: NodeConfig) {
    _probingNodes.value = _probingNodes.value + node.id
    viewModelScope.launch(Dispatchers.IO) {
        val delayMs = _dev.value.artificialDelayMs
        if (delayMs > 0L) delay(delayMs)
        val parsed = runProbeBlocking(node)
        _probeResults.value = _probeResults.value + (node.id to parsed)
        _probingNodes.value = _probingNodes.value - node.id
        if (parsed.ok && parsed.error.isNullOrBlank()) {
            pushToast(
                title = "${node.name}: ${appStr(R.string.health_healthy)}",
                detail = "${parsed.rttMs ?: 0} ms",
                tone = ToastTone.OK,
            )
        } else if (parsed.ok && !parsed.error.isNullOrBlank()) {
            pushToast(
                title = node.name,
                detail = BootfiErrorTranslator.translateError(parsed.error, isRussianUi()),
                tone = ToastTone.WARN,
            )
        } else {
            pushToast(
                title = node.name,
                detail = parsed.error?.let { BootfiErrorTranslator.translateError(it, isRussianUi()) }
                    ?: appStr(R.string.probe_failed),
                tone = ToastTone.ERR,
            )
        }
    }
}

internal fun MainViewModel.probeAllNodesImpl() {
    if (_probeAllProgress.value != null) return
    val allNodes = _profile.value.nodes.sortedBy { it.priority }
    if (allNodes.isEmpty()) {
        pushToast(appStr(R.string.nodes_empty_title), tone = ToastTone.WARN)
        return
    }
    val missingKeys = _missingSecretRefs.value
    viewModelScope.launch(Dispatchers.IO) {
        val total = allNodes.size
        val doneCount = AtomicInteger(0)
        val delayMs = _dev.value.artificialDelayMs
        val sem = Semaphore(3)
        _probeAllProgress.value = ProbeAllProgress(0, total, allNodes.first().name)
        coroutineScope {
            allNodes.map { node ->
                async {
                    sem.withPermit {
                        _probingNodes.value = _probingNodes.value + node.id
                        if (delayMs > 0L) delay(delayMs / 2)
                        val missingForNode = when (val k = node.kind) {
                            is NodeKind.WireGuard -> k.privateKeyRef in missingKeys || (k.presharedKeyRef != null && k.presharedKeyRef in missingKeys)
                            is NodeKind.Socks5 -> k.passwordRef != null && k.passwordRef in missingKeys
                            is NodeKind.HttpProxy -> k.passwordRef != null && k.passwordRef in missingKeys
                            is NodeKind.HttpsProxy -> k.passwordRef != null && k.passwordRef in missingKeys
                            is NodeKind.WssRelay -> k.authTokenRef != null && k.authTokenRef in missingKeys
                            is NodeKind.Vless -> k.uuidRef in missingKeys
                            is NodeKind.Hysteria2 -> k.passwordRef in missingKeys || (k.salamanderPasswordRef != null && k.salamanderPasswordRef in missingKeys)
                            is NodeKind.Warp -> k.privateKeyRef != null && k.privateKeyRef in missingKeys
                            is NodeKind.TrustTunnel -> k.passwordRef != null && k.passwordRef in missingKeys
                            is NodeKind.AnyTls -> k.passwordRef in missingKeys
                            is NodeKind.TurnRelay -> k.passwordRef in missingKeys
                            is NodeKind.WebRtcSfu -> k.authTokenRef != null && k.authTokenRef in missingKeys
                            is NodeKind.XhttpRelay -> k.authTokenRef != null && k.authTokenRef in missingKeys
                            is NodeKind.XdriveRelay -> (k.authTokenRef != null && k.authTokenRef in missingKeys) || (k.s3SecretKeyRef != null && k.s3SecretKeyRef in missingKeys)
                            is NodeKind.WasmTransport -> k.authTokenRef != null && k.authTokenRef in missingKeys
                            is NodeKind.Plugin -> k.secretRefs.values.any { it in missingKeys }
                            is NodeKind.ProxyPool -> (k.authTokenRef != null && k.authTokenRef in missingKeys) || (k.vlessUuidRef != null && k.vlessUuidRef in missingKeys)
                            is NodeKind.DnsTunnel -> false
                            else -> false
                        }
                        val parsed = when {
                            isNodeConsentDenied(node) -> ProbeNodeResponseDto(ok = false, error = "privacy_consent_required")
                            missingForNode -> ProbeNodeResponseDto(ok = false, error = "missing_secret_key")
                            else -> runProbeBlocking(node)
                        }
                        _probeResults.value = _probeResults.value + (node.id to parsed)
                        _probingNodes.value = _probingNodes.value - node.id
                        val completed = doneCount.incrementAndGet()
                        _probeAllProgress.value = ProbeAllProgress(completed, total, node.name)
                    }
                }
            }.awaitAll()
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

internal fun MainViewModel.clearProbeResultsImpl() {
    _probeResults.value = emptyMap()
    pushToast(appStr(R.string.dev_probes_cleared), tone = ToastTone.OK)
}

internal fun MainViewModel.reloadPolicyNowImpl() {
    controller.reloadPolicy()
    pushToast(appStr(R.string.dev_policy_reloaded), tone = ToastTone.OK)
}

internal fun MainViewModel.clearRoutePreviewImpl() {
    _routePreview.value = RoutePreviewState.Idle
}

internal fun MainViewModel.previewRouteImpl(packageName: String?, proto: String, destination: PreviewDestinationKindDto, useActiveSession: Boolean) {
    val svc = BootfiVpnService.globalState.value
    val source = if (useActiveSession && svc.sessionId != null) {
        PreviewSourceDto.ACTIVE_SESSION
    } else {
        PreviewSourceDto.DRAFT_PROFILE
    }
    val capturedProfile = _profile.value
    val netState = if (_dev.value.simulateOffline) {
        svc.networkState.copy(transport = "none", hasIpv4 = false, hasIpv6 = false)
    } else {
        svc.networkState
    }
    viewModelScope.launch(Dispatchers.IO) {
        val owner = if (packageName == null) {
            PreviewOwnerKindDto.UnknownUid
        } else {
            val installed = packageName in _apps.value.map { it.packageName } ||
                runCatching {
                    @Suppress("DEPRECATION")
                    getApplication<Application>().packageManager.getPackageInfo(packageName, 0)
                }.isSuccess
            PreviewOwnerKindDto.KnownApp(packageName = packageName, installed = installed)
        }
        val result = RoutePreviewEvaluator.preview(
            bridge = NativeRoutePreviewBridge,
            sessionId = svc.sessionId,
            ownPackageName = ownPackage,
            source = source,
            profile = capturedProfile,
            networkState = netState,
            owner = owner,
            protocol = proto,
            destination = destination,
        )
        _routePreview.value = result
    }
}

internal fun MainViewModel.validateActiveProfileNowImpl() {
    val report = validateProfileWithCore(_profile.value)
    if (report.valid) {
        _validationBanner.value = null
        pushToast(appStr(R.string.dev_validate_ok), tone = ToastTone.OK)
    } else {
        val firstErr = report.errors.firstOrNull()
        val msg = if (firstErr != null) {
            BootfiErrorTranslator.translateValidation(firstErr.code, firstErr.message, isRussianUi())
        } else {
            BootfiErrorTranslator.translateError("Invalid profile", isRussianUi())
        }
        _validationBanner.value = msg
        pushToast(appStr(R.string.banner_validation_title), msg, ToastTone.ERR)
    }
}
