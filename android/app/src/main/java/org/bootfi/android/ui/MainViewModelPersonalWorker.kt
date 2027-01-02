package org.bootfi.android.ui

import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.CloudflareApiProvisioner
import org.bootfi.android.data.CloudflareProvisionRequest
import org.bootfi.android.data.NativeBootfiHttpTransport
import org.bootfi.android.data.PersonalWorkerClient
import org.bootfi.android.data.PersonalWorkerReconciler
import org.bootfi.android.data.PersonalWorkerSyncCrypto
import org.bootfi.android.data.PersonalWorkerUrlValidator
import org.bootfi.android.data.UrlConnectionPersonalWorkerTransport
import org.bootfi.android.service.BootfiVpnService
import org.bootfi.android.model.AsnStrategyPriorDto
import org.bootfi.android.model.CloudflareAutoDeployUiState
import org.bootfi.android.model.CloudflareProvisionOutcome
import org.bootfi.android.model.EncryptedProfileEnvelopeDto
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.ProvisionStepStatus
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.ui.components.ToastTone
import org.bootfi.android.ui.components.generateRelayToken
import java.net.URI

internal fun MainViewModel.resilientHttpTransport(): NativeBootfiHttpTransport =
    NativeBootfiHttpTransport(
        profileProvider = { BootfiVpnService.currentAppliedProfile() ?: _profile.value },
        secretsExporter = { refs -> secretStore.exportForNative(refs) },
    )

internal fun MainViewModel.personalWorkerClient(): PersonalWorkerClient =
    PersonalWorkerClient(
        transport = resilientHttpTransport(),
        appVersion = BuildConfig.VERSION_NAME,
        diagTransport = UrlConnectionPersonalWorkerTransport,
    )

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
                // Stage 3.3: automatically persist provider priors so AutoTune uses them as
                // soft Bayesian priors (capped <= 6 weight on the Rust side) without manual taps.
                val compactPriors = linkedMapOf<String, List<Int>>()
                for (entries in dto.priors.values) {
                    for (item in entries) {
                        val name = item.legacyName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: continue
                        val prev = compactPriors[name]
                        val ok = (prev?.getOrNull(0) ?: 0) + item.okCount.coerceAtLeast(0)
                        val total = (prev?.getOrNull(1) ?: 0) +
                            (item.okCount.coerceAtLeast(0) + item.failCount.coerceAtLeast(0))
                        if (total > 0) {
                            compactPriors[name] = listOf(ok, total)
                        }
                    }
                }
                if (compactPriors.isNotEmpty()) {
                    personalWorkerStore.saveProviderPriors(compactPriors)
                }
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

internal fun MainViewModel.resetCloudflareAutoDeployStateImpl(isUpdateMode: Boolean = false) {
    autoDeployCancelled.set(true)
    autoDeployJob?.cancel()
    autoDeployJob = null
    _personalWorkerState.value = _personalWorkerState.value.copy(
        autoDeploy = CloudflareAutoDeployUiState(isUpdateMode = isUpdateMode),
    )
}

internal fun MainViewModel.cancelCloudflareAutoDeployImpl() {
    autoDeployCancelled.set(true)
    autoDeployJob?.cancel()
    autoDeployJob = null
    val cur = _personalWorkerState.value.autoDeploy
    _personalWorkerState.value = _personalWorkerState.value.copy(
        autoDeploy = cur.copy(
            inProgress = false,
            errorMessage = appStr(R.string.cf_auto_cancelled),
        ),
    )
}

internal fun MainViewModel.startCloudflareAutoDeployImpl(
    cfApiToken: String,
    scriptName: String,
    proxyIpFallback: String?,
    createKvForSync: Boolean,
    roles: PersonalWorkerRoles?,
    selectedAccountId: String?,
    desiredSubdomain: String?,
    isUpdateMode: Boolean,
) {
    val ephemeralToken = cfApiToken.trim()
    if (ephemeralToken.isEmpty()) {
        val msg = appStr(R.string.cf_auto_err_token_empty)
        _personalWorkerState.value = _personalWorkerState.value.copy(
            autoDeploy = _personalWorkerState.value.autoDeploy.copy(
                inProgress = false,
                errorMessage = msg,
            ),
        )
        return
    }
    autoDeployCancelled.set(false)
    autoDeployJob?.cancel()

    val existingCfg = personalWorkerStore.load()
    val effectiveRelayToken = if (isUpdateMode) {
        currentPersonalWorkerToken(existingCfg) ?: generateRelayToken()
    } else {
        generateRelayToken()
    }
    val cleanScriptName = scriptName.trim().lowercase().ifEmpty {
        existingCfg.managedScriptName?.takeIf { it.isNotBlank() }
            ?: CloudflareApiProvisioner.generateNeutralScriptName()
    }
    val effectiveAccountId = selectedAccountId?.trim()?.takeIf { it.isNotEmpty() }
        ?: if (isUpdateMode) existingCfg.managedAccountId?.takeIf { it.isNotBlank() } else null
    val initialStages = CloudflareAutoDeployUiState.defaultStages()
    _personalWorkerState.value = _personalWorkerState.value.copy(
        autoDeploy = CloudflareAutoDeployUiState(
            inProgress = true,
            isUpdateMode = isUpdateMode,
            stages = initialStages,
            selectedAccountId = effectiveAccountId,
        ),
    )

    val appCtx = getApplication<android.app.Application>()
    autoDeployJob = viewModelScope.launch(Dispatchers.IO) {
        val modulesRes = runCatching { CloudflareApiProvisioner.loadBundledModules(appCtx) }
        val modules = modulesRes.getOrElse { err ->
            withContext(Dispatchers.Main) {
                val msg = err.message ?: appStr(R.string.cf_auto_err_missing_assets)
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    autoDeploy = _personalWorkerState.value.autoDeploy.copy(
                        inProgress = false,
                        errorMessage = msg,
                    ),
                )
            }
            return@launch
        }

        val transport = resilientHttpTransport()
        val provisioner = CloudflareApiProvisioner(
            transport = transport,
            workerClient = PersonalWorkerClient(
                transport = transport,
                appVersion = BuildConfig.VERSION_NAME,
                diagTransport = UrlConnectionPersonalWorkerTransport,
            ),
        )
        val req = CloudflareProvisionRequest(
            apiToken = ephemeralToken,
            scriptName = cleanScriptName,
            relayToken = effectiveRelayToken,
            proxyIpFallback = proxyIpFallback?.trim()?.ifBlank { null },
            createKvForSync = createKvForSync,
            accountId = effectiveAccountId,
            desiredSubdomain = desiredSubdomain?.trim()?.ifBlank { null },
            enableTrafficRelay = roles?.enableTrafficRelay ?: false,
            modules = modules,
        )

        val outcome = provisioner.provision(
            req = req,
            isCancelled = { autoDeployCancelled.get() },
            onStageUpdate = { nextStage ->
                val curDeploy = _personalWorkerState.value.autoDeploy
                val nextStages = curDeploy.stages.map { st ->
                    if (st.stage == nextStage.stage) nextStage else st
                }
                _personalWorkerState.value = _personalWorkerState.value.copy(
                    autoDeploy = curDeploy.copy(stages = nextStages),
                )
            },
        )

        withContext(Dispatchers.Main) {
            when (outcome) {
                is CloudflareProvisionOutcome.Success -> {
                    val baseRoles = roles ?: existingCfg.roles
                    val updatedRoles = if (outcome.kvNamespaceId != null && !isUpdateMode) {
                        baseRoles.copy(enableProfileSync = true)
                    } else {
                        baseRoles
                    }
                    val curCfg = personalWorkerStore.load()
                    val nextCfg = curCfg.copy(
                        enabled = true,
                        baseUrl = outcome.workerBaseUrl,
                        proxyIpFallback = proxyIpFallback?.trim()?.takeIf { it.isNotEmpty() } ?: curCfg.proxyIpFallback,
                        roles = updatedRoles,
                        lastCapabilities = outcome.capabilities ?: curCfg.lastCapabilities,
                        managedScriptName = outcome.scriptName,
                        managedAccountId = outcome.accountId,
                    )
                    applyPersonalWorkerReconcile(
                        nextConfig = nextCfg,
                        tokenOverride = outcome.relayToken,
                    )
                    val edgeSummary = outcome.capabilities?.let { c ->
                        listOfNotNull(c.edge.colo, c.edge.asn?.let { "AS$it" }, c.rttMs?.let { "${it} ms" })
                            .joinToString(" · ")
                            .ifEmpty { null }
                    }
                    val curDeploy = _personalWorkerState.value.autoDeploy
                    _personalWorkerState.value = _personalWorkerState.value.copy(
                        lastDiagResult = outcome.diagResult ?: _personalWorkerState.value.lastDiagResult,
                        autoDeploy = curDeploy.copy(
                            inProgress = false,
                            needsSubdomain = false,
                            availableAccounts = emptyList(),
                            selectedAccountId = outcome.accountId,
                            deployedUrl = outcome.workerBaseUrl,
                            deployedEdgeSummary = edgeSummary,
                            deployedDiagOk = outcome.diagResult?.ok,
                            deployedDiagThrottle16k = outcome.diagResult?.throttle16kDetected == true,
                            kvCreated = outcome.kvNamespaceId != null,
                            tokenClearedFromMemory = true,
                            errorMessage = null,
                            failedStage = null,
                        ),
                    )
                    pushToast(
                        appStr(if (isUpdateMode) R.string.cf_auto_updated_toast else R.string.cf_auto_done_toast),
                        outcome.workerBaseUrl.removePrefix("https://"),
                        ToastTone.OK,
                    )
                }
                is CloudflareProvisionOutcome.NeedsAccountSelection -> {
                    val curDeploy = _personalWorkerState.value.autoDeploy
                    _personalWorkerState.value = _personalWorkerState.value.copy(
                        autoDeploy = curDeploy.copy(
                            inProgress = false,
                            availableAccounts = outcome.accounts,
                            selectedAccountId = outcome.accounts.firstOrNull()?.id,
                            needsSubdomain = false,
                            errorMessage = null,
                        ),
                    )
                }
                is CloudflareProvisionOutcome.NeedsSubdomain -> {
                    val curDeploy = _personalWorkerState.value.autoDeploy
                    _personalWorkerState.value = _personalWorkerState.value.copy(
                        autoDeploy = curDeploy.copy(
                            inProgress = false,
                            selectedAccountId = outcome.accountId,
                            needsSubdomain = true,
                            errorMessage = null,
                        ),
                    )
                }
                is CloudflareProvisionOutcome.Cancelled -> {
                    val curDeploy = _personalWorkerState.value.autoDeploy
                    _personalWorkerState.value = _personalWorkerState.value.copy(
                        autoDeploy = curDeploy.copy(
                            inProgress = false,
                            errorMessage = appStr(R.string.cf_auto_cancelled),
                        ),
                    )
                }
                is CloudflareProvisionOutcome.Failure -> {
                    val msg = if (isRussianUi()) outcome.messageRu else outcome.messageEn
                    val curDeploy = _personalWorkerState.value.autoDeploy
                    val patchedStages = curDeploy.stages.map { st ->
                        if (st.stage == outcome.stage) {
                            st.copy(status = ProvisionStepStatus.FAILED, detail = msg)
                        } else {
                            st
                        }
                    }
                    _personalWorkerState.value = _personalWorkerState.value.copy(
                        autoDeploy = curDeploy.copy(
                            inProgress = false,
                            stages = patchedStages,
                            errorMessage = msg,
                            failedStage = outcome.stage,
                        ),
                    )
                    pushToast(appStr(R.string.cf_auto_title), msg, ToastTone.ERR)
                }
            }
        }
    }
}
