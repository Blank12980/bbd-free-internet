package org.bootfi.android.ui

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.PersonalWorkerClient
import org.bootfi.android.data.PersonalWorkerReconciler
import org.bootfi.android.data.PersonalWorkerSyncCrypto
import org.bootfi.android.data.PersonalWorkerUrlValidator
import org.bootfi.android.model.AsnStrategyPriorDto
import org.bootfi.android.model.EncryptedProfileEnvelopeDto
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.components.ToastTone
import java.net.URI

internal fun MainViewModel.personalWorkerClient(): PersonalWorkerClient =
    PersonalWorkerClient(appVersion = BuildConfig.VERSION_NAME)

internal fun MainViewModel.currentPersonalWorkerToken(cfg: PersonalWorkerConfig = personalWorkerStore.load()): String? =
    secretStore.getSecret(cfg.tokenSecretRef)?.trim()?.takeIf { it.isNotEmpty() }

internal fun MainViewModel.personalWorkerMirrorCredentials(): Pair<String, String?>? {
    val cfg = personalWorkerStore.load()
    if (!cfg.enabled || !cfg.isConfigured() || !cfg.roles.enableUpdateMirror) return null
    val base = PersonalWorkerUrlValidator.normalizeBaseUrl(cfg.baseUrl) ?: return null
    val token = currentPersonalWorkerToken(cfg)
    return base to token
}

internal fun MainViewModel.loadPersonalWorkerStateNow(): PersonalWorkerUiState {
    val cfg = personalWorkerStore.load()
    val hasToken = !currentPersonalWorkerToken(cfg).isNullOrBlank()
    return _personalWorkerState.value.copy(
        config = cfg,
        hasStoredToken = hasToken,
    )
}

internal fun MainViewModel.applyPersonalWorkerReconcile(
    nextConfig: PersonalWorkerConfig,
    tokenOverride: String? = null,
    clearToken: Boolean = false,
): Boolean {
    val ref = nextConfig.tokenSecretRef.ifBlank { PersonalWorkerConfig.DEFAULT_TOKEN_SECRET_REF }
    val normalizedUrl = PersonalWorkerUrlValidator.normalizeBaseUrl(nextConfig.baseUrl)
    if (normalizedUrl == null) {
        _personalWorkerState.value = _personalWorkerState.value.copy(
            lastErrorMessage = appStr(R.string.pw_err_invalid_url),
        )
        pushToast(appStr(R.string.pw_title), appStr(R.string.pw_err_invalid_url), ToastTone.ERR)
        return false
    }

    val effectiveToken = when {
        clearToken -> {
            secretStore.deleteSecret(ref)
            null
        }
        !tokenOverride.isNullOrBlank() -> {
            val clean = tokenOverride.trim()
            secretStore.saveSecret(ref, clean)
            clean
        }
        else -> secretStore.getSecret(ref)?.trim()?.takeIf { it.isNotEmpty() }
    }

    val cleanedProxyIp = nextConfig.proxyIpFallback?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
        val valid = PersonalWorkerUrlValidator.validateProxyIpFallback(raw)
        if (valid == null) {
            val msg = appStr(R.string.pw_err_invalid_proxyip)
            _personalWorkerState.value = _personalWorkerState.value.copy(lastErrorMessage = msg)
            pushToast(appStr(R.string.pw_title), msg, ToastTone.ERR)
            return false
        }
        valid
    }

    val result = PersonalWorkerReconciler.reconcile(
        worker = nextConfig.copy(
            baseUrl = normalizedUrl,
            tokenSecretRef = ref,
            proxyIpFallback = cleanedProxyIp,
        ),
        token = effectiveToken,
        profile = _profile.value,
        consents = _privacyConsents.value,
    )
    if (result.derivedVlessUuidToStore != null) {
        secretStore.saveSecret(PersonalWorkerConfig.VLESS_UUID_SECRET_REF, result.derivedVlessUuidToStore)
    }

    personalWorkerStore.save(result.worker)
    if (result.consents != _privacyConsents.value) {
        val savedConsents = profileRepo.updatePrivacyConsents { result.consents }
        _privacyConsents.value = savedConsents
    }
    val profileOk = if (result.profile != _profile.value) {
        applyProfileUpdate(result.profile)
    } else {
        true
    }
    _personalWorkerState.value = _personalWorkerState.value.copy(
        config = result.worker,
        hasStoredToken = !effectiveToken.isNullOrBlank(),
        lastErrorMessage = null,
        lastStatusMessage = if (profileOk) appStr(R.string.pw_saved_ok) else null,
    )
    if (profileOk) {
        refreshTelemetryUiStats()
    }
    return profileOk
}

internal fun MainViewModel.savePersonalWorkerImpl(
    baseUrl: String,
    token: String?,
    clearToken: Boolean = false,
    proxyIpFallback: String? = null,
    sniOverride: String? = null,
    desyncMode: TcpDesyncMode? = null,
    allowIpv6: Boolean? = null,
    useHttp2: Boolean? = null,
    backupBaseUrls: List<String>? = null,
    roles: PersonalWorkerRoles? = null,
    enabled: Boolean? = null,
): Boolean {
    val cur = personalWorkerStore.load()
    val next = cur.copy(
        enabled = enabled ?: cur.enabled,
        baseUrl = baseUrl.trim(),
        proxyIpFallback = proxyIpFallback ?: cur.proxyIpFallback,
        sniOverride = sniOverride?.trim()?.takeIf { it.isNotEmpty() } ?: if (sniOverride != null) null else cur.sniOverride,
        desyncMode = desyncMode ?: cur.desyncMode,
        allowIpv6 = allowIpv6 ?: cur.allowIpv6,
        useHttp2 = useHttp2 ?: cur.useHttp2,
        backupBaseUrls = backupBaseUrls ?: cur.backupBaseUrls,
        roles = roles ?: cur.roles,
    )
    return applyPersonalWorkerReconcile(
        nextConfig = next,
        tokenOverride = token,
        clearToken = clearToken,
    )
}

internal fun MainViewModel.updatePersonalWorkerRolesImpl(
    transform: (PersonalWorkerRoles) -> PersonalWorkerRoles,
) {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    val next = cur.copy(roles = transform(cur.roles))
    applyPersonalWorkerReconcile(nextConfig = next)
}

internal fun MainViewModel.togglePersonalWorkerEnabledImpl(enabled: Boolean) {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    applyPersonalWorkerReconcile(nextConfig = cur.copy(enabled = enabled))
}

internal fun MainViewModel.deletePersonalWorkerImpl() {
    val cur = personalWorkerStore.load()
    val res = PersonalWorkerReconciler.removeWorker(cur, _profile.value, _privacyConsents.value)
    personalWorkerStore.clear()
    secretStore.deleteSecret(cur.tokenSecretRef.ifBlank { PersonalWorkerConfig.DEFAULT_TOKEN_SECRET_REF })
    secretStore.deleteSecret(PersonalWorkerConfig.VLESS_UUID_SECRET_REF)
    secretStore.deleteSecret(PersonalWorkerConfig.TURN_PASSWORD_SECRET_REF)
    if (res.consents != _privacyConsents.value) {
        val saved = profileRepo.updatePrivacyConsents { res.consents }
        _privacyConsents.value = saved
    }
    if (res.profile != _profile.value) {
        applyProfileUpdate(res.profile)
    }
    _personalWorkerState.value = PersonalWorkerUiState(
        config = PersonalWorkerConfig(),
        hasStoredToken = false,
        lastStatusMessage = appStr(R.string.pw_deleted_ok),
    )
    refreshTelemetryUiStats()
    pushToast(appStr(R.string.pw_title), appStr(R.string.pw_deleted_ok), ToastTone.OK)
}

internal fun MainViewModel.probePersonalWorkerCapabilitiesImpl(
    baseUrlOverride: String? = null,
    tokenOverride: String? = null,
) {
    val cur = personalWorkerStore.load()
    val rawUrl = baseUrlOverride?.trim()?.takeIf { it.isNotEmpty() } ?: cur.baseUrl
    val normalized = PersonalWorkerUrlValidator.normalizeBaseUrl(rawUrl)
    if (normalized == null) {
        val msg = appStr(R.string.pw_err_invalid_url)
        _personalWorkerState.value = _personalWorkerState.value.copy(lastErrorMessage = msg)
        pushToast(appStr(R.string.pw_title), msg, ToastTone.ERR)
        return
    }
    val tok = tokenOverride?.trim()?.takeIf { it.isNotEmpty() } ?: currentPersonalWorkerToken(cur)
    _personalWorkerState.value = _personalWorkerState.value.copy(probing = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val res = personalWorkerClient().probeCapabilities(normalized, tok)
        withContext(Dispatchers.Main) {
            res.onSuccess { caps ->
                val latest = personalWorkerStore.load()
                val updated = if (latest.isConfigured() &&
                    PersonalWorkerUrlValidator.normalizeBaseUrl(latest.baseUrl) == normalized
                ) {
                    latest.copy(lastCapabilities = caps).also { personalWorkerStore.save(it) }
                } else {
                    latest.copy(lastCapabilities = caps)
                }
                val edgeTxt = listOfNotNull(caps.edge.colo, caps.edge.asn?.let { "AS$it" }, caps.rttMs?.let { "${it} ms" })
                    .joinToString(" · ")
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    config = updated,
                    probing = false,
                    lastStatusMessage = if (edgeTxt.isNotEmpty()) edgeTxt else appStr(R.string.pw_probe_ok),
                    lastErrorMessage = null,
                )
                pushToast(appStr(R.string.pw_probe_ok), edgeTxt.ifEmpty { null }, ToastTone.OK)
            }.onFailure { err ->
                val msg = err.message ?: appStr(R.string.pw_probe_failed)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    probing = false,
                    lastErrorMessage = msg,
                )
                pushToast(appStr(R.string.pw_probe_failed), msg, ToastTone.ERR)
            }
        }
    }
}

internal fun MainViewModel.runPersonalWorkerDiagBeaconImpl() {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    val tok = currentPersonalWorkerToken(cur)
    _personalWorkerState.value = _personalWorkerState.value.copy(diagRunning = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val diag = personalWorkerClient().runDiagBeacon(cur.baseUrl, tok)
        withContext(Dispatchers.Main) {
            _personalWorkerState.value = _personalWorkerState.value.copy(
                diagRunning = false,
                lastDiagResult = diag,
                lastErrorMessage = if (!diag.ok) diag.error else null,
            )
            if (diag.ok) {
                pushToast(
                    appStr(R.string.pw_diag_ok),
                    "${diag.bytesRead} B · ${diag.rttMs ?: 0} ms",
                    ToastTone.OK,
                )
            } else if (diag.throttle16kDetected) {
                pushToast(
                    appStr(R.string.pw_diag_throttle_16k),
                    "${diag.bytesRead} / ${diag.expectedBytes} B",
                    ToastTone.WARN,
                )
            } else {
                pushToast(appStr(R.string.pw_diag_failed), diag.error, ToastTone.ERR)
            }
        }
    }
}

internal fun MainViewModel.fetchPersonalWorkerAsnPriorsImpl() {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    val tok = currentPersonalWorkerToken(cur)
    val transport = when (_livePhysicalNetwork.value.kind) {
        PhysicalNetworkKind.WIFI -> "wifi"
        PhysicalNetworkKind.CELLULAR -> "cellular"
        PhysicalNetworkKind.OTHER -> "other"
        PhysicalNetworkKind.NONE -> null
    }
    _personalWorkerState.value = _personalWorkerState.value.copy(priorsLoading = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val res = personalWorkerClient().fetchAsnPriors(
            baseUrl = cur.baseUrl,
            token = tok,
            asn = cur.lastCapabilities?.edge?.asn,
            transportType = transport,
        )
        withContext(Dispatchers.Main) {
            res.onSuccess { dto ->
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    priorsLoading = false,
                    lastPriors = dto,
                    lastStatusMessage = dto.asn?.let { "ASN $it" } ?: appStr(R.string.pw_priors_loaded),
                )
                pushToast(appStr(R.string.pw_priors_loaded), dto.asn?.let { "AS$it" }, ToastTone.OK)
            }.onFailure { err ->
                val msg = err.message ?: "priors_failed"
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    priorsLoading = false,
                    lastErrorMessage = msg,
                )
                pushToast(appStr(R.string.pw_title), msg, ToastTone.ERR)
            }
        }
    }
}

internal fun MainViewModel.applyAsnPriorStrategyImpl(prior: AsnStrategyPriorDto) {
    val mapped = prior.legacyName?.let { TcpDesyncMode.fromRustStrategy(it) }
    if (mapped != null) {
        applyRecommendedDesync(mapped)
        pushToast(appStr(R.string.pw_prior_applied), mapped.wireName(), ToastTone.OK)
    } else {
        pushToast(appStr(R.string.pw_prior_ir_only), prior.strategyIr, ToastTone.NEUTRAL)
    }
}

internal fun MainViewModel.refreshPersonalWorkerTurnImpl(peerAddr: String? = null) {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    val tok = currentPersonalWorkerToken(cur)
    _personalWorkerState.value = _personalWorkerState.value.copy(turnRefreshing = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val res = personalWorkerClient().fetchTurnCredentials(cur.baseUrl, tok)
        withContext(Dispatchers.Main) {
            res.onSuccess { creds ->
                val fallbackFromUrl = creds.urls
                    .firstOrNull { it.startsWith("turn:", ignoreCase = true) || it.startsWith("turns:", ignoreCase = true) }
                    ?.let { parseTurnHostPort(it) }
                val resolvedHost = creds.host.trim().ifBlank { fallbackFromUrl?.first ?: "turn.cloudflare.com" }
                val resolvedPort = creds.udpPort.takeIf { it in 1..65535 } ?: fallbackFromUrl?.second ?: 443
                if (creds.credential.isNotBlank()) {
                    secretStore.saveSecret(PersonalWorkerConfig.TURN_PASSWORD_SECRET_REF, creds.credential)
                }
                val cleanPeer = peerAddr?.trim()?.takeIf { it.isNotEmpty() } ?: cur.lastTurnPeerAddr
                val updated = cur.copy(
                    lastTurnFetchedAtMs = creds.fetchedAtMs,
                    lastTurnHost = resolvedHost,
                    lastTurnPort = resolvedPort,
                    lastTurnUsername = creds.username.takeIf { it.isNotBlank() },
                    lastTurnPeerAddr = cleanPeer,
                )
                applyPersonalWorkerReconcile(updated)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    turnRefreshing = false,
                    lastStatusMessage = appStr(R.string.pw_turn_refreshed),
                )
                pushToast(appStr(R.string.pw_turn_refreshed), updated.lastTurnHost, ToastTone.OK)
            }.onFailure { err ->
                val msg = err.message ?: "turn_failed"
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    turnRefreshing = false,
                    lastErrorMessage = msg,
                )
                pushToast(appStr(R.string.pw_title), msg, ToastTone.ERR)
            }
        }
    }
}

private fun parseTurnHostPort(turnUrl: String): Pair<String, Int>? {
    val clean = turnUrl.substringBefore('?')
    val scheme = clean.substringBefore(':').lowercase()
    val rest = clean.substringAfter(':', "")
    if (rest.isBlank()) return null
    val colon = rest.lastIndexOf(':')
    return if (colon > 0) {
        val h = rest.substring(0, colon)
        val p = rest.substring(colon + 1).toIntOrNull() ?: if (scheme == "turns") 5349 else 443
        h to p
    } else {
        rest to if (scheme == "turns") 5349 else 443
    }
}

internal fun MainViewModel.pushEncryptedProfileToWorkerImpl(passphrase: String) {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    if (passphrase.length < 6) {
        val msg = appStr(R.string.pw_sync_pass_short)
        _personalWorkerState.value = _personalWorkerState.value.copy(lastErrorMessage = msg)
        pushToast(appStr(R.string.pw_title), msg, ToastTone.WARN)
        return
    }
    val tok = currentPersonalWorkerToken(cur)
    val json = exportProfileJson()
    _personalWorkerState.value = _personalWorkerState.value.copy(syncBusy = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val pushRes = runCatching {
            val env = PersonalWorkerSyncCrypto.encrypt(json, passphrase)
            personalWorkerClient().pushEncryptedProfile(cur.baseUrl, tok, env).getOrThrow()
            env.updatedAtMs
        }
        withContext(Dispatchers.Main) {
            pushRes.onSuccess { ts ->
                val updated = personalWorkerStore.load().copy(lastSyncAtMs = ts)
                personalWorkerStore.save(updated)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    config = updated,
                    syncBusy = false,
                    lastStatusMessage = appStr(R.string.pw_sync_push_ok),
                    lastErrorMessage = null,
                )
                pushToast(appStr(R.string.pw_sync_push_ok), null, ToastTone.OK)
            }.onFailure { err ->
                val msg = err.message ?: "sync_push_failed"
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    syncBusy = false,
                    lastErrorMessage = msg,
                )
                pushToast(appStr(R.string.pw_title), msg, ToastTone.ERR)
            }
        }
    }
}

internal fun MainViewModel.pullEncryptedProfileFromWorkerImpl(
    passphrase: String,
    onLoaded: (() -> Unit)? = null,
) {
    val cur = personalWorkerStore.load()
    if (!cur.isConfigured()) return
    if (passphrase.length < 6) {
        val msg = appStr(R.string.pw_sync_pass_short)
        _personalWorkerState.value = _personalWorkerState.value.copy(lastErrorMessage = msg)
        pushToast(appStr(R.string.pw_title), msg, ToastTone.WARN)
        return
    }
    val tok = currentPersonalWorkerToken(cur)
    _personalWorkerState.value = _personalWorkerState.value.copy(syncBusy = true, lastErrorMessage = null)
    viewModelScope.launch(Dispatchers.IO) {
        val pullRes = runCatching {
            val env = personalWorkerClient().pullEncryptedProfile(cur.baseUrl, tok).getOrThrow()
            val plain = PersonalWorkerSyncCrypto.decrypt(env, passphrase).getOrThrow()
            env.updatedAtMs to plain
        }
        withContext(Dispatchers.Main) {
            pullRes.onSuccess { (ts, plain) ->
                val updated = personalWorkerStore.load().copy(lastSyncAtMs = ts)
                personalWorkerStore.save(updated)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    config = updated,
                    syncBusy = false,
                    lastStatusMessage = appStr(R.string.pw_sync_pull_ok),
                    lastErrorMessage = null,
                )
                previewImportJson(plain)
                pushToast(appStr(R.string.pw_sync_pull_ok), null, ToastTone.OK)
                onLoaded?.invoke()
            }.onFailure { err ->
                val msg = err.message ?: appStr(R.string.pw_sync_decrypt_failed)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    syncBusy = false,
                    lastErrorMessage = msg,
                )
                pushToast(appStr(R.string.pw_sync_decrypt_failed), msg, ToastTone.ERR)
            }
        }
    }
}
