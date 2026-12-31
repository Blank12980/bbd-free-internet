package org.bootfi.android

import androidx.compose.ui.test.junit4.createComposeRule
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.PersonalWorkerClient
import org.bootfi.android.data.PersonalWorkerHttpResponse
import org.bootfi.android.data.PersonalWorkerHttpTransport
import org.bootfi.android.data.PersonalWorkerReconciler
import org.bootfi.android.data.PersonalWorkerStore
import org.bootfi.android.data.PersonalWorkerSyncCrypto
import org.bootfi.android.data.PersonalWorkerTokenDerivation
import org.bootfi.android.data.PersonalWorkerUrlValidator
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.TelemetryCollector
import org.bootfi.android.data.TelemetryTransport
import org.bootfi.android.data.UpdaterUrlPolicy
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.EncryptedProfileEnvelopeDto
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PersonalWorkerBindingsDto
import org.bootfi.android.model.PersonalWorkerCapabilitiesDto
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.PersonalWorkerEdgeDto
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.PersonalWorkerTransportMode
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PersonalWorkerUiState
import org.bootfi.android.ui.components.ConnectionWizardSheet
import org.bootfi.android.ui.components.PersonalWorkerSettingsSheet
import org.bootfi.android.ui.components.WizardView
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.net.URL

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h2400dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PersonalWorkerTests {
    @get:Rule
    val composeRule = createComposeRule()

    private val testToken = "bootfi-test-token-123456"
    private val testBaseUrl = "https://gw.example.workers.dev"

    @Test
    fun tokenDerivationMatchesJsCrossPlatformVectors() {
        assertEquals(
            "dbf12c880ef713be986c7969",
            PersonalWorkerTokenDerivation.deriveDohSubToken(testToken),
        )
        assertEquals(
            "9b06cf6b073004dbc17b7dac",
            PersonalWorkerTokenDerivation.deriveTelegramSubToken(testToken),
        )
        assertEquals(
            "0fc44b9f-4662-4eeb-a80a-45bf96873f3f",
            PersonalWorkerTokenDerivation.deriveVlessUuid(testToken),
        )
    }

    @Test
    fun urlAndProxyIpValidatorsEnforceSafety() {
        assertEquals(testBaseUrl, PersonalWorkerUrlValidator.normalizeBaseUrl("gw.example.workers.dev/"))
        assertEquals(testBaseUrl, PersonalWorkerUrlValidator.normalizeBaseUrl("wss://GW.EXAMPLE.WORKERS.DEV/tunnel"))
        assertNull(PersonalWorkerUrlValidator.normalizeBaseUrl("http://gw.example.workers.dev"))
        assertNull(PersonalWorkerUrlValidator.normalizeBaseUrl("https://user:pass@gw.example.workers.dev"))
        assertNull(PersonalWorkerUrlValidator.normalizeBaseUrl("https://127.0.0.1"))
        assertNull(PersonalWorkerUrlValidator.normalizeBaseUrl("https://localhost"))
        assertNull(PersonalWorkerUrlValidator.normalizeBaseUrl("https://10.0.0.1"))

        assertEquals("proxyip.example.com", PersonalWorkerUrlValidator.validateProxyIpFallback("proxyip.example.com:443"))
        assertEquals("1.2.3.4:8443", PersonalWorkerUrlValidator.validateProxyIpFallback("1.2.3.4:8443"))
        assertNull(PersonalWorkerUrlValidator.validateProxyIpFallback("127.0.0.1:443"))
        assertNull(PersonalWorkerUrlValidator.validateProxyIpFallback("10.1.2.3:443"))
        assertNull(PersonalWorkerUrlValidator.validateProxyIpFallback("192.168.1.1:443"))
        assertNull(PersonalWorkerUrlValidator.validateProxyIpFallback("1.2.3.4:25"))
        assertNull(PersonalWorkerUrlValidator.validateProxyIpFallback("010.0.0.1:443"))
    }

    @Test
    fun syncCryptoRoundTripWrongPassAndTamperDetection() {
        val plain = """{"schema_version":1,"profile_id":"p1"}"""
        val env = PersonalWorkerSyncCrypto.encrypt(plain, "strong-passphrase-42", nowMs = 123456L)
        assertEquals("bootfi.e2ee-profile-sync/v1", env.schema)
        assertEquals(plain, PersonalWorkerSyncCrypto.decrypt(env, "strong-passphrase-42").getOrThrow())
        assertTrue(PersonalWorkerSyncCrypto.decrypt(env, "wrong-passphrase-99").isFailure)

        val tampered = env.copy(ciphertextB64 = env.ciphertextB64.dropLast(4) + "AAAA")
        assertTrue(PersonalWorkerSyncCrypto.decrypt(tampered, "strong-passphrase-42").isFailure)
    }

    @Test
    fun clientDecodesExactWorkerJsonSchemas() {
        var lastPutBody = ""
        val mockTransport = PersonalWorkerHttpTransport { method, url, _, body, _ ->
            when {
                url.endsWith("/capabilities") -> PersonalWorkerHttpResponse(
                    200,
                    """{"ok":true,"service":"bootfi-personal-gateway","version":"1.0.0","capabilities":{"wss_relay":true,"xdrive_bxd1":true},"bindings":{"session_do":true,"r2":true,"kv":false,"turn":true},"edge":{"asn":12389,"country":"RU","colo":"DME"}}""".toByteArray(),
                )
                url.endsWith("/diag/meta") -> PersonalWorkerHttpResponse(
                    200,
                    """{"ok":true,"ts_ms":1234,"cf":{"asn":12389,"country":"RU","colo":"LED"}}""".toByteArray(),
                )
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(16_384) { 0x41 })
                url.contains("/v2/priors") -> PersonalWorkerHttpResponse(
                    200,
                    """{"ok":true,"asn":12389,"country":"RU","colo":"DME","priors":{"media":[{"strategy_ir":"v1:11221100","legacy_name":"raw_split","transport":"wifi","ok_count":4,"fail_count":1,"score":0.625,"avg_rtt_ms":72}]}}""".toByteArray(),
                )
                method == "POST" && url.endsWith("/turn/credentials") -> PersonalWorkerHttpResponse(
                    200,
                    """{"ok":true,"host":"turn.cloudflare.com","udp_port":443,"tcp_port":443,"tls_port":5349,"username":"u1","credential":"c1","ttl":3600}""".toByteArray(),
                )
                method == "PUT" && url.endsWith("/sync/profile") -> {
                    lastPutBody = String(body ?: ByteArray(0), Charsets.UTF_8)
                    PersonalWorkerHttpResponse(200, """{"ok":true}""".toByteArray())
                }
                method == "GET" && url.endsWith("/sync/profile") -> {
                    val env = BootfiJson.decodeFromString<EncryptedProfileEnvelopeDto>(lastPutBody)
                    // Simulate Worker stripping version/kdf/iterations on storage.
                    val stripped = """{"schema":"${env.schema}","salt_b64":"${env.saltB64}","iv_b64":"${env.ivB64}","ciphertext_b64":"${env.ciphertextB64}","updated_at_ms":${env.updatedAtMs}}"""
                    PersonalWorkerHttpResponse(200, stripped.toByteArray())
                }
                else -> PersonalWorkerHttpResponse(404, ByteArray(0))
            }
        }
        val client = PersonalWorkerClient(transport = mockTransport, appVersion = "1.7.1", clockMs = { 1000L })

        val caps = client.probeCapabilities(testBaseUrl, testToken).getOrThrow()
        assertEquals("1.0.0", caps.version)
        assertTrue(caps.bindings.durableObject)
        assertTrue(caps.bindings.r2)
        assertFalse(caps.bindings.kv)
        assertTrue(caps.bindings.turn)
        assertEquals(true, caps.features["xdrive_bxd1"])
        assertEquals("DME", caps.edge.colo)

        val diag = client.runDiagBeacon(testBaseUrl, testToken)
        assertFalse(diag.ok)
        assertTrue(diag.throttle16kDetected)
        assertEquals("LED", diag.edgeColo)
        assertEquals(12389, diag.edgeAsn)

        val priors = client.fetchAsnPriors(testBaseUrl, testToken, asn = 12389, transportType = "wifi").getOrThrow()
        assertEquals("v1:11221100", priors.priors["media"]?.first()?.strategyIr)
        assertEquals("raw_split", priors.priors["media"]?.first()?.legacyName)

        val turn = client.fetchTurnCredentials(testBaseUrl, testToken).getOrThrow()
        assertTrue(turn.ok)
        assertEquals("turn.cloudflare.com", turn.host)
        assertEquals(443, turn.udpPort)
        assertEquals("u1", turn.username)

        val env = PersonalWorkerSyncCrypto.encrypt("hello-world-profile", "secret-pass")
        assertTrue(client.pushEncryptedProfile(testBaseUrl, testToken, env).isSuccess)
        assertTrue(lastPutBody.contains("\"schema\":\"bootfi.e2ee-profile-sync/v1\""))
        val pulled = client.pullEncryptedProfile(testBaseUrl, testToken).getOrThrow()
        assertEquals("hello-world-profile", PersonalWorkerSyncCrypto.decrypt(pulled, "secret-pass").getOrThrow())
    }

    @Test
    fun reconcilerHandlesAllTransportsBackupsGatingAndNeverLeaksMasterToken() {
        val baseProfile = BootfiDefaultPresets.defaultServicesProfile().copy(
            dns = DnsConfig.PlainUdp(listOf("9.9.9.9")),
        )
        val initialConsents = PrivacyConsentState(allowAnonymousTelemetry = false)
        val worker = PersonalWorkerConfig(
            enabled = true,
            baseUrl = testBaseUrl,
            proxyIpFallback = "1.2.3.4:8443",
            roles = PersonalWorkerRoles(
                enableTrafficRelay = true,
                transportMode = PersonalWorkerTransportMode.WSS_RELAY,
                autoEnableSocialAndAiPacks = false,
                enableTelegramWs = true,
                enablePrivateDoh = true,
                enableTelemetryAndPriors = true,
                enableUpdateMirror = true,
                enableDiagBeacon = true,
                enableTurn = true,
                enableProfileSync = true,
            ),
            lastTurnHost = "turn.cloudflare.com",
            lastTurnPort = 443,
            lastTurnUsername = "turn-user",
            lastTurnPeerAddr = "peer.example.com:3478",
        )

        val resWss = PersonalWorkerReconciler.reconcile(worker, testToken, baseProfile, initialConsents)
        val relayWss = resWss.profile.nodes.first { it.id == PersonalWorkerReconciler.MANAGED_RELAY_NODE_ID }.kind as NodeKind.WssRelay
        assertEquals("wss://gw.example.workers.dev/tunnel?proxyip=1.2.3.4:8443", relayWss.url)
        assertEquals(PersonalWorkerConfig.DEFAULT_TOKEN_SECRET_REF, relayWss.authTokenRef)
        assertTrue(resWss.profile.nodes.any { it.id == PersonalWorkerReconciler.MANAGED_TURN_NODE_ID })
        assertFalse(resWss.consents.allowAnonymousTelemetry)
        assertEquals("$testBaseUrl/v2/telemetry", resWss.consents.telemetryEndpointUrl)
        assertFalse(resWss.profile.domainProfiles.first { it.id == DomainProfileDefaults.PACK_SOCIAL_ID }.enabled)

        // Derived sub-tokens in Telegram WS and DoH; master token NEVER present in serialized ProfileConfig JSON.
        val compat = resWss.profile.nodes.first { it.kind is NodeKind.LocalCompat }.kind as NodeKind.LocalCompat
        assertEquals("$testBaseUrl/apiws/9b06cf6b073004dbc17b7dac", compat.telegramWsRelayUrl)
        val doh = resWss.profile.dns as DnsConfig.DoH
        assertEquals("$testBaseUrl/dns-query/dbf12c880ef713be986c7969", doh.url)
        assertEquals(DnsConfig.PlainUdp(listOf("9.9.9.9")), resWss.worker.previousDnsBackup)
        val json = BootfiJson.encodeToString(org.bootfi.android.model.ProfileConfig.serializer(), resWss.profile)
        assertFalse(json.contains(testToken))

        // Enable XDRIVE + Social/AI packs explicitly
        val resXdrive = PersonalWorkerReconciler.reconcile(
            resWss.worker.copy(
                roles = resWss.worker.roles.copy(
                    transportMode = PersonalWorkerTransportMode.XDRIVE_RELAY,
                    autoEnableSocialAndAiPacks = true,
                ),
            ),
            testToken,
            resWss.profile,
            resWss.consents,
        )
        val xd = resXdrive.profile.nodes.first { it.id == PersonalWorkerReconciler.MANAGED_RELAY_NODE_ID }.kind as NodeKind.XdriveRelay
        assertTrue(xd.putUrlTemplate.contains("/xdrive/up/{sid}/{slot}"))
        assertTrue(xd.getUrlTemplate.contains("/xdrive/dn/{sid}/{slot}"))
        assertTrue(resXdrive.profile.domainProfiles.first { it.id == DomainProfileDefaults.PACK_SOCIAL_ID }.enabled)
        assertTrue(resXdrive.profile.domainProfiles.first { it.id == DomainProfileDefaults.PACK_AI_ID }.enabled)

        // Switch to XHTTP
        val resXhttp = PersonalWorkerReconciler.reconcile(
            resXdrive.worker.copy(roles = resXdrive.worker.roles.copy(transportMode = PersonalWorkerTransportMode.XHTTP_RELAY)),
            testToken,
            resXdrive.profile,
            resXdrive.consents,
        )
        val xh = resXhttp.profile.nodes.first { it.id == PersonalWorkerReconciler.MANAGED_RELAY_NODE_ID }.kind as NodeKind.XhttpRelay
        assertEquals("$testBaseUrl/xhttp?proxyip=1.2.3.4:8443", xh.url)
        assertTrue(xh.http2)

        // Switch to VLESS WS -> emits derived UUID (not master token!)
        val resVless = PersonalWorkerReconciler.reconcile(
            resXhttp.worker.copy(roles = resXhttp.worker.roles.copy(transportMode = PersonalWorkerTransportMode.VLESS_WS)),
            testToken,
            resXhttp.profile,
            resXhttp.consents,
        )
        val vless = resVless.profile.nodes.first { it.id == PersonalWorkerReconciler.MANAGED_RELAY_NODE_ID }.kind as NodeKind.Vless
        assertEquals(NodeKind.VlessTransport.WS, vless.transport)
        assertEquals("0fc44b9f-4662-4eeb-a80a-45bf96873f3f", resVless.derivedVlessUuidToStore)

        // Remove worker restores previous DNS and clears managed nodes & telemetry endpoint
        val removed = PersonalWorkerReconciler.removeWorker(resVless.worker, resVless.profile, resVless.consents)
        assertFalse(removed.profile.nodes.any { it.id == PersonalWorkerReconciler.MANAGED_RELAY_NODE_ID })
        assertFalse(removed.profile.nodes.any { it.id == PersonalWorkerReconciler.MANAGED_TURN_NODE_ID })
        assertEquals(DnsConfig.PlainUdp(listOf("9.9.9.9")), removed.profile.dns)
        assertEquals("", removed.consents.telemetryEndpointUrl)
    }

    @Test
    fun collectAllLiveSecretRefsPreservesPersonalWorkerToken() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage = storage, ownPackageName = "org.bootfi.android")
        repo.initialize()
        val pwStore = PersonalWorkerStore(storage)
        pwStore.save(PersonalWorkerConfig(enabled = true, baseUrl = testBaseUrl, lastTurnUsername = "u1"))
        val (refs, ok) = repo.collectAllLiveSecretRefs()
        assertTrue(ok)
        assertTrue(PersonalWorkerConfig.DEFAULT_TOKEN_SECRET_REF in refs)
        assertTrue(PersonalWorkerConfig.VLESS_UUID_SECRET_REF in refs)
        assertTrue(PersonalWorkerConfig.TURN_PASSWORD_SECRET_REF in refs)
    }

    @Test
    fun updaterUrlPolicyExtraAllowedHostIsStrict() {
        assertTrue(UpdaterUrlPolicy.validateUrl("$testBaseUrl/updates/latest", extraAllowedHost = "gw.example.workers.dev").isSuccess)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://evil.example/a.apk", extraAllowedHost = "gw.example.workers.dev").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://127.0.0.1/latest", extraAllowedHost = "127.0.0.1").isFailure)
        assertTrue(
            UpdaterUrlPolicy.resolveRedirectUrl(
                URL("$testBaseUrl/updates/latest"),
                "/updates/asset/v1.7.1/SHA256SUMS.txt",
                extraAllowedHost = "gw.example.workers.dev",
            ).isSuccess,
        )
    }

    @Test
    fun telemetryCollectorSendsBearerOnlyToMatchingPersonalWorkerUrl() {
        val storage = InMemoryProfileStorage()
        var capturedToken: String? = "unset"
        val collector = TelemetryCollector(
            storage = storage,
            appVersion = "1.7.1",
            transport = object : TelemetryTransport {
                override fun postGzip(endpointUrl: String, gzippedBody: ByteArray, appVersion: String): Boolean = true
                override fun postGzipWithAuth(endpointUrl: String, gzippedBody: ByteArray, appVersion: String, bearerToken: String?): Boolean {
                    capturedToken = bearerToken
                    return true
                }
            },
            personalWorkerAuthProvider = { "$testBaseUrl/v2/telemetry" to testToken },
        )
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 100,
            targets = listOf(
                ServiceTargetReportDto(
                    id = "t1",
                    category = "media",
                    label = "Media",
                    host = "example.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                    rootCause = BlockRootCause.NONE,
                ),
            ),
        )
        collector.observeDiagnosticsReport(report, PrivacyConsentState(allowAnonymousTelemetry = true, telemetryEndpointUrl = "$testBaseUrl/v2/telemetry"), "wifi", false)
        assertEquals(testToken, capturedToken)

        capturedToken = "unset"
        collector.observeDiagnosticsReport(report, PrivacyConsentState(allowAnonymousTelemetry = true, telemetryEndpointUrl = "https://other.workers.dev/v2/telemetry"), "wifi", false, nowMs = System.currentTimeMillis() + 20 * 60_000L)
        assertNull(capturedToken)
    }

    private fun sampleUiState(): MainUiState = MainUiState(
        onboardingDone = true,
        profile = BootfiDefaultPresets.defaultServicesProfile(),
        personalWorker = PersonalWorkerUiState(
            config = PersonalWorkerConfig(
                enabled = true,
                baseUrl = testBaseUrl,
                lastCapabilities = PersonalWorkerCapabilitiesDto(
                    ok = true,
                    version = "1.0.0",
                    bindings = PersonalWorkerBindingsDto(durableObject = true, r2 = true, kv = false, turn = true),
                    edge = PersonalWorkerEdgeDto(colo = "DME", asn = 12389, country = "RU"),
                    rttMs = 38,
                ),
            ),
            hasStoredToken = true,
        ),
    )

    @Test
    fun personalWorkerSettingsSheetRendersLight() {
        val uiState = sampleUiState()
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                PersonalWorkerSettingsSheet(
                    state = uiState,
                    onGetStoredToken = { testToken },
                    onToggleEnabled = {},
                    onSaveConnection = { _, _, _, _, _, _, _, _, _ -> true },
                    onUpdateRoles = {},
                    onProbeCapabilities = {},
                    onRunDiagBeacon = {},
                    onFetchAsnPriors = {},
                    onApplyPriorStrategy = {},
                    onRefreshTurn = {},
                    onPushSync = {},
                    onPullSync = {},
                    onDeleteWorker = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun personalWorkerSettingsSheetRendersDark() {
        val uiState = sampleUiState()
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                PersonalWorkerSettingsSheet(
                    state = uiState,
                    onGetStoredToken = { testToken },
                    onToggleEnabled = {},
                    onSaveConnection = { _, _, _, _, _, _, _, _, _ -> true },
                    onUpdateRoles = {},
                    onProbeCapabilities = {},
                    onRunDiagBeacon = {},
                    onFetchAsnPriors = {},
                    onApplyPriorStrategy = {},
                    onRefreshTurn = {},
                    onPushSync = {},
                    onPullSync = {},
                    onDeleteWorker = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun connectionWizardUniversalRendersDark() {
        val uiState = sampleUiState()
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                ConnectionWizardSheet(
                    state = uiState,
                    initialView = WizardView.CF_WORKER,
                    initialCfKind = "universal",
                    onSaveWssRelay = { _, _, _, _, _, _, _, _, _ -> },
                    onSaveTelegramRelayUrl = {},
                    onSaveTelemetryEndpointUrl = {},
                    onSaveNode = { _, _ -> },
                    onImportNodeText = { true },
                    onOpenFileImport = {},
                    onOpenFullEditor = {},
                    onRegisterWarp = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }
}
