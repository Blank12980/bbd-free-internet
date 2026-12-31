package org.bootfi.android.data

import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DnsFallbackMode
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerTransportMode
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.defaultBackupDohEndpoints

object PersonalWorkerReconciler {
    const val MANAGED_RELAY_NODE_ID = "pw_cf_relay"
    const val MANAGED_TURN_NODE_ID = "pw_cf_turn"
    private val CLOUDFLARE_BOOTSTRAP_IPS = listOf("104.16.0.1", "172.67.0.1", "162.159.135.42")

    data class ReconcileResult(
        val worker: PersonalWorkerConfig,
        val profile: ProfileConfig,
        val consents: PrivacyConsentState,
        val derivedVlessUuidToStore: String? = null,
    )

    fun reconcile(
        worker: PersonalWorkerConfig,
        token: String?,
        profile: ProfileConfig,
        consents: PrivacyConsentState,
    ): ReconcileResult {
        val baseUrl = PersonalWorkerUrlValidator.normalizeBaseUrl(worker.baseUrl)
        if (baseUrl == null || !worker.enabled) {
            return disableManagedBindings(
                worker = worker,
                profile = profile,
                consents = consents,
                clearBackups = false,
            )
        }

        val host = PersonalWorkerUrlValidator.extractHost(baseUrl)
            ?: return disableManagedBindings(worker, profile, consents, clearBackups = false)
        val cleanToken = token?.trim().orEmpty()
        val hasToken = cleanToken.isNotEmpty()
        val validProxyIp = PersonalWorkerUrlValidator.validateProxyIpFallback(worker.proxyIpFallback)
        val validBackups = worker.backupBaseUrls
            .mapNotNull { PersonalWorkerUrlValidator.normalizeBaseUrl(it) }
            .distinct()
            .filter { it != baseUrl }

        var nextWorker = worker.copy(
            baseUrl = baseUrl,
            backupBaseUrls = validBackups,
            proxyIpFallback = validProxyIp,
        )
        var nextNodes = profile.nodes.filterNot {
            it.id == MANAGED_RELAY_NODE_ID || it.id == MANAGED_TURN_NODE_ID
        }
        var derivedUuid: String? = null

        // 1. Traffic Relay managed node (WSS / XHTTP / XDRIVE / VLESS-WS)
        if (nextWorker.roles.enableTrafficRelay) {
            val relayKind = buildRelayNodeKind(nextWorker, baseUrl, host, validBackups, validProxyIp, hasToken, cleanToken)
            if (relayKind.second != null) derivedUuid = relayKind.second
            nextNodes = nextNodes + NodeConfig(
                id = MANAGED_RELAY_NODE_ID,
                name = "CF Worker (${nextWorker.roles.transportMode.displayShort()})",
                enabled = true,
                priority = 50,
                kind = relayKind.first,
            )
        }

        // 7. TURN relay managed node (only when TURN credentials were fetched and a valid peer address exists)
        val turnHost = nextWorker.lastTurnHost?.trim().orEmpty()
        val turnPort = nextWorker.lastTurnPort
        val turnUser = nextWorker.lastTurnUsername?.trim().orEmpty()
        val turnPeer = nextWorker.lastTurnPeerAddr?.trim().orEmpty()
        if (nextWorker.roles.enableTurn && turnHost.isNotEmpty() && turnPort != null && turnUser.isNotEmpty() && turnPeer.isNotEmpty()) {
            nextNodes = nextNodes + NodeConfig(
                id = MANAGED_TURN_NODE_ID,
                name = "CF Realtime TURN",
                enabled = true,
                priority = 80,
                kind = NodeKind.TurnRelay(
                    host = turnHost,
                    port = turnPort,
                    transport = if (turnPort == 5349) NodeKind.TurnTransport.TLS else NodeKind.TurnTransport.UDP,
                    sni = if (turnPort == 5349) turnHost else "",
                    username = turnUser,
                    passwordRef = PersonalWorkerConfig.TURN_PASSWORD_SECRET_REF,
                    peerAddr = turnPeer,
                    allowIpv6 = nextWorker.allowIpv6,
                ),
            )
        }

        // 2. Telegram WS bridge (/apiws/<derived-sub-token>)
        val tgUrl = if (hasToken) {
            val sub = PersonalWorkerTokenDerivation.deriveTelegramSubToken(cleanToken)
            "$baseUrl/apiws/$sub"
        } else {
            "$baseUrl/apiws"
        }
        nextNodes = nextNodes.map { node ->
            val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
            if (nextWorker.roles.enableTelegramWs) {
                val curUrl = compat.telegramWsRelayUrl
                if (nextWorker.previousTelegramRelayUrl == null &&
                    !curUrl.isNullOrBlank() &&
                    !isManagedWorkerUrl(curUrl, host, "/apiws")
                ) {
                    nextWorker = nextWorker.copy(previousTelegramRelayUrl = curUrl)
                }
                node.copy(
                    kind = compat.copy(
                        telegramWsBridge = true,
                        telegramWsRelayUrl = tgUrl,
                    ),
                )
            } else {
                val curUrl = compat.telegramWsRelayUrl
                if (isManagedWorkerUrl(curUrl, host, "/apiws")) {
                    val restored = nextWorker.previousTelegramRelayUrl
                    nextWorker = nextWorker.copy(previousTelegramRelayUrl = null)
                    node.copy(kind = compat.copy(telegramWsRelayUrl = restored))
                } else {
                    node
                }
            }
        }

        // 3. Private DoH (/dns-query/<derived-sub-token>)
        var nextDns = profile.dns
        val dohUrl = if (hasToken) {
            val sub = PersonalWorkerTokenDerivation.deriveDohSubToken(cleanToken)
            "$baseUrl/dns-query/$sub"
        } else {
            "$baseUrl/dns-query"
        }
        if (nextWorker.roles.enablePrivateDoh) {
            val curDohUrl = (profile.dns as? DnsConfig.DoH)?.url
            if (nextWorker.previousDnsBackup == null && !isManagedWorkerUrl(curDohUrl, host, "/dns-query")) {
                nextWorker = nextWorker.copy(previousDnsBackup = profile.dns)
            }
            nextDns = DnsConfig.DoH(
                url = dohUrl,
                bootstrapIps = CLOUDFLARE_BOOTSTRAP_IPS,
                fallbackMode = DnsFallbackMode.BALANCED,
                backupDoh = defaultBackupDohEndpoints(),
                allowPlainUdpFallback = false,
            )
        } else {
            val curDohUrl = (profile.dns as? DnsConfig.DoH)?.url
            if (isManagedWorkerUrl(curDohUrl, host, "/dns-query")) {
                nextDns = nextWorker.previousDnsBackup ?: DnsConfig.SystemTunnel
                nextWorker = nextWorker.copy(previousDnsBackup = null)
            }
        }

        // 4. Social & AI packs explicit toggle (never forced on unless user enables toggle + external node exists)
        val hasExternal = nextNodes.any { it.enabled && it.kind.isExternalTunnel() }
        val nextDomainProfiles = profile.domainProfiles.map { dp ->
            when (dp.id) {
                DomainProfileDefaults.PACK_SOCIAL_ID, DomainProfileDefaults.PACK_AI_ID -> {
                    if (nextWorker.roles.enableTrafficRelay && hasExternal) {
                        dp.copy(enabled = nextWorker.roles.autoEnableSocialAndAiPacks)
                    } else {
                        dp
                    }
                }
                else -> dp
            }
        }

        // 5. Telemetry endpoint sync (never silently enables allowAnonymousTelemetry!)
        val telemetryUrl = "$baseUrl/v2/telemetry"
        val nextConsents = if (nextWorker.roles.enableTelemetryAndPriors) {
            if (consents.telemetryEndpointUrl != telemetryUrl) {
                consents.copy(
                    telemetryEndpointUrl = telemetryUrl,
                    consentRevision = consents.consentRevision + 1L,
                )
            } else {
                consents
            }
        } else if (isManagedWorkerUrl(consents.telemetryEndpointUrl, host, "/v2/telemetry")) {
            consents.copy(
                telemetryEndpointUrl = "",
                consentRevision = consents.consentRevision + 1L,
            )
        } else {
            consents
        }

        val updatedProfile = DomainProfileDefaults.enforceExternalNodeGate(
            profile.copy(
                nodes = nextNodes,
                dns = nextDns,
                domainProfiles = nextDomainProfiles,
            ),
        )
        return ReconcileResult(
            worker = nextWorker,
            profile = updatedProfile,
            consents = nextConsents,
            derivedVlessUuidToStore = derivedUuid,
        )
    }

    fun removeWorker(
        worker: PersonalWorkerConfig,
        profile: ProfileConfig,
        consents: PrivacyConsentState,
    ): ReconcileResult = disableManagedBindings(
        worker = worker,
        profile = profile,
        consents = consents,
        clearBackups = true,
    )

    private fun disableManagedBindings(
        worker: PersonalWorkerConfig,
        profile: ProfileConfig,
        consents: PrivacyConsentState,
        clearBackups: Boolean,
    ): ReconcileResult {
        val host = PersonalWorkerUrlValidator.extractHost(worker.baseUrl)
        var nextWorker = worker
        val nextNodes = profile.nodes
            .filterNot { it.id == MANAGED_RELAY_NODE_ID || it.id == MANAGED_TURN_NODE_ID }
            .map { node ->
                val compat = node.kind as? NodeKind.LocalCompat ?: return@map node
                if (host != null && isManagedWorkerUrl(compat.telegramWsRelayUrl, host, "/apiws")) {
                    val restored = nextWorker.previousTelegramRelayUrl
                    nextWorker = nextWorker.copy(previousTelegramRelayUrl = null)
                    node.copy(kind = compat.copy(telegramWsRelayUrl = restored))
                } else {
                    node
                }
            }

        val curDohUrl = (profile.dns as? DnsConfig.DoH)?.url
        val nextDns = if (host != null && isManagedWorkerUrl(curDohUrl, host, "/dns-query")) {
            val restored = nextWorker.previousDnsBackup ?: DnsConfig.SystemTunnel
            nextWorker = nextWorker.copy(previousDnsBackup = null)
            restored
        } else {
            profile.dns
        }

        val nextConsents = if (host != null && isManagedWorkerUrl(consents.telemetryEndpointUrl, host, "/v2/telemetry")) {
            consents.copy(
                telemetryEndpointUrl = "",
                consentRevision = consents.consentRevision + 1L,
            )
        } else {
            consents
        }

        if (clearBackups) {
            nextWorker = PersonalWorkerConfig()
        }

        val updatedProfile = DomainProfileDefaults.enforceExternalNodeGate(
            profile.copy(nodes = nextNodes, dns = nextDns),
        )
        return ReconcileResult(
            worker = nextWorker,
            profile = updatedProfile,
            consents = nextConsents,
            derivedVlessUuidToStore = null,
        )
    }

    private fun buildRelayNodeKind(
        worker: PersonalWorkerConfig,
        baseUrl: String,
        host: String,
        backups: List<String>,
        proxyIp: String?,
        hasToken: Boolean,
        cleanToken: String,
    ): Pair<NodeKind, String?> {
        val qs = if (proxyIp != null) "?proxyip=$proxyIp" else ""
        val tokenRef = if (hasToken) worker.tokenSecretRef.ifBlank { PersonalWorkerConfig.DEFAULT_TOKEN_SECRET_REF } else null
        val sni = worker.sniOverride?.trim()?.takeIf { it.isNotEmpty() }
        return when (worker.roles.transportMode) {
            PersonalWorkerTransportMode.WSS_RELAY -> {
                val wsBase = baseUrl.replaceFirst("https://", "wss://")
                NodeKind.WssRelay(
                    url = "$wsBase/tunnel$qs",
                    backupUrls = backups.map { "${it.replaceFirst("https://", "wss://")}/tunnel$qs" },
                    sniOverride = sni,
                    authTokenRef = tokenRef,
                    desyncMode = worker.desyncMode,
                    allowIpv6 = worker.allowIpv6,
                ) to null
            }
            PersonalWorkerTransportMode.XHTTP_RELAY -> {
                NodeKind.XhttpRelay(
                    url = "$baseUrl/xhttp$qs",
                    backupUrls = backups.map { "$it/xhttp$qs" },
                    sniOverride = sni,
                    authTokenRef = tokenRef,
                    desyncMode = worker.desyncMode,
                    allowIpv6 = worker.allowIpv6,
                    http2 = worker.useHttp2,
                    h2HeaderFragmentation = worker.useHttp2,
                ) to null
            }
            PersonalWorkerTransportMode.XDRIVE_RELAY -> {
                NodeKind.XdriveRelay(
                    putUrlTemplate = "$baseUrl/xdrive/up/{sid}/{slot}$qs",
                    getUrlTemplate = "$baseUrl/xdrive/dn/{sid}/{slot}$qs",
                    deleteUrlTemplate = "$baseUrl/xdrive/dn/{sid}/{slot}",
                    sniOverride = sni,
                    authTokenRef = tokenRef,
                    desyncMode = worker.desyncMode,
                    allowIpv6 = worker.allowIpv6,
                ) to null
            }
            PersonalWorkerTransportMode.VLESS_WS -> {
                val port = runCatching { java.net.URI(baseUrl).port }.getOrDefault(-1).let { if (it > 0) it else 443 }
                val derivedUuid = if (hasToken) PersonalWorkerTokenDerivation.deriveVlessUuid(cleanToken) else null
                val path = if (proxyIp != null) "/vless?proxyip=$proxyIp" else "/vless"
                NodeKind.Vless(
                    host = host,
                    port = port,
                    uuidRef = PersonalWorkerConfig.VLESS_UUID_SECRET_REF,
                    transport = NodeKind.VlessTransport.WS,
                    path = path,
                    hostHeader = host,
                    tls = true,
                    sni = sni ?: host,
                    desyncMode = worker.desyncMode,
                    allowIpv6 = worker.allowIpv6,
                    udpEnabled = false,
                ) to derivedUuid
            }
        }
    }

    private fun isManagedWorkerUrl(rawUrl: String?, workerHost: String, pathPrefix: String): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        val uri = runCatching { java.net.URI(rawUrl.trim()) }.getOrNull() ?: return false
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return false
        val path = uri.rawPath.orEmpty()
        return host == workerHost && (path == pathPrefix || path.startsWith("$pathPrefix/"))
    }

    private fun PersonalWorkerTransportMode.displayShort(): String = when (this) {
        PersonalWorkerTransportMode.WSS_RELAY -> "WSS"
        PersonalWorkerTransportMode.XHTTP_RELAY -> "XHTTP"
        PersonalWorkerTransportMode.XDRIVE_RELAY -> "XDRIVE"
        PersonalWorkerTransportMode.VLESS_WS -> "VLESS"
    }
}
