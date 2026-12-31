package org.bootfi.android

import android.content.Context
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.test.core.app.ApplicationProvider
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.CloudflareApiProvisioner
import org.bootfi.android.data.CloudflareProvisionRequest
import org.bootfi.android.data.PersonalWorkerHttpResponse
import org.bootfi.android.data.PersonalWorkerHttpTransport
import org.bootfi.android.model.CloudflareAccountOption
import org.bootfi.android.model.CloudflareAutoDeployUiState
import org.bootfi.android.model.CloudflareProvisionOutcome
import org.bootfi.android.model.CloudflareProvisionStage
import org.bootfi.android.model.PersonalWorkerConfig
import org.bootfi.android.model.ProvisionStageState
import org.bootfi.android.model.ProvisionStepStatus
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.PersonalWorkerUiState
import org.bootfi.android.ui.components.CloudflareAutoDeploySheet
import org.bootfi.android.ui.theme.BootfiTheme
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.net.URLDecoder

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h2400dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class CloudflareAutoDeployTests {
    @get:Rule
    val composeRule = createComposeRule()

    private val testApiToken = "cf-test-api-token-abc123"
    private val testRelayToken = "bootfi-relay-secret-999999"
    private val testAccountId = "acc0123456789abcdef0123456789abc"
    private val testAccountId2 = "accfedcba9876543210fedcba9876543"

    private fun fakeModules(): Map<String, ByteArray> =
        CloudflareApiProvisioner.BUNDLED_MODULE_FILES.associateWith { name ->
            "export const moduleName = \"$name\";\n".toByteArray(Charsets.UTF_8)
        }

    private fun jsonResp(status: Int, body: String): PersonalWorkerHttpResponse =
        PersonalWorkerHttpResponse(status, body.toByteArray(Charsets.UTF_8))

    @Test
    fun prefilledTokenUrlContainsOnlyMinimalScopes() {
        val url = CloudflareApiProvisioner.buildPrefilledTokenUrl("BootFI Test")
        assertTrue(url.startsWith("https://dash.cloudflare.com/profile/api-tokens?"))
        val decoded = URLDecoder.decode(url, "UTF-8")
        assertTrue(decoded.contains(""""key":"account_settings","type":"read""""))
        assertTrue(decoded.contains(""""key":"workers_scripts","type":"edit""""))
        assertTrue(decoded.contains(""""key":"workers_kv_storage","type":"edit""""))
        assertTrue(decoded.contains("name=BootFI+Test") || decoded.contains("name=BootFI Test"))
        assertFalse(decoded.contains("dns_records"))
        assertFalse(decoded.contains("zone"))
        assertFalse(decoded.contains("billing"))
    }

    @Test
    fun validatorsEnforceCloudflareApiAndNamingBoundaries() {
        assertTrue(CloudflareApiProvisioner.validateCloudflareApiUrl("https://api.cloudflare.com/client/v4/user/tokens/verify"))
        assertFalse(CloudflareApiProvisioner.validateCloudflareApiUrl("http://api.cloudflare.com/client/v4/user/tokens/verify"))
        assertFalse(CloudflareApiProvisioner.validateCloudflareApiUrl("https://user:pass@api.cloudflare.com/client/v4/accounts"))
        assertFalse(CloudflareApiProvisioner.validateCloudflareApiUrl("https://evil.example/client/v4/accounts"))
        assertFalse(CloudflareApiProvisioner.validateCloudflareApiUrl("https://api.cloudflare.com/other"))

        assertTrue(CloudflareApiProvisioner.isValidScriptName("bootfi-personal-gateway"))
        assertTrue(CloudflareApiProvisioner.isValidScriptName("a"))
        assertFalse(CloudflareApiProvisioner.isValidScriptName(""))
        assertFalse(CloudflareApiProvisioner.isValidScriptName("-bad"))
        assertFalse(CloudflareApiProvisioner.isValidScriptName("bad_name"))
        assertFalse(CloudflareApiProvisioner.isValidScriptName("a".repeat(64)))

        assertTrue(CloudflareApiProvisioner.isValidSubdomain("my-bootfi-edge"))
        assertFalse(CloudflareApiProvisioner.isValidSubdomain("ab"))
        assertFalse(CloudflareApiProvisioner.isValidSubdomain("-bad-edge"))
        assertFalse(CloudflareApiProvisioner.isValidSubdomain("bad-edge-"))
        assertFalse(CloudflareApiProvisioner.isValidSubdomain("bad_edge"))
    }

    @Test
    fun multipartBuilderIncludesMetadataBindingsMigrationAndAllTenModules() {
        val modules = fakeModules()
        assertEquals(10, modules.size)

        val (ctWithMig, bytesWithMig) = CloudflareApiProvisioner.buildWorkerUploadMultipart(
            modules = modules,
            kvNamespaceId = "kv-12345",
            proxyIpFallback = "1.2.3.4:8443",
            includeInitialSqliteMigration = true,
            boundary = "TESTBOUNDARY",
        )
        assertEquals("multipart/form-data; boundary=TESTBOUNDARY", ctWithMig)
        val bodyWithMig = String(bytesWithMig, Charsets.UTF_8)
        assertTrue(bodyWithMig.contains("""name="metadata"; filename="metadata.json""""))
        assertTrue(bodyWithMig.contains(""""main_module":"index.js""""))
        assertTrue(bodyWithMig.contains(""""compatibility_date":"2026-12-31""""))
        assertTrue(bodyWithMig.contains(""""observability":{"enabled":true}"""))
        assertTrue(bodyWithMig.contains(""""name":"SESSION_DO","class_name":"GatewaySessionDO""""))
        assertTrue(bodyWithMig.contains(""""type":"kv_namespace","name":"GATEWAY_KV","namespace_id":"kv-12345""""))
        assertTrue(bodyWithMig.contains(""""name":"DEFAULT_PROXYIP","text":"1.2.3.4:8443""""))
        assertTrue(bodyWithMig.contains(""""migrations":{"new_tag":"v1","new_sqlite_classes":["GatewaySessionDO"]}"""))
        for (file in CloudflareApiProvisioner.BUNDLED_MODULE_FILES) {
            assertTrue("Missing part for $file", bodyWithMig.contains("""name="$file"; filename="$file""""))
            assertTrue("Missing module content-type for $file", bodyWithMig.contains("Content-Type: application/javascript+module"))
        }

        val (_, bytesNoMig) = CloudflareApiProvisioner.buildWorkerUploadMultipart(
            modules = modules,
            kvNamespaceId = null,
            proxyIpFallback = null,
            includeInitialSqliteMigration = false,
            boundary = "TESTBOUNDARY",
        )
        val bodyNoMig = String(bytesNoMig, Charsets.UTF_8)
        assertFalse(bodyNoMig.contains(""""migrations":"""))
        assertFalse(bodyNoMig.contains(""""GATEWAY_KV""""))
    }

    @Test
    fun bundledAssetsLoadAllTenModulesFromApkAssets() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val loaded = CloudflareApiProvisioner.loadBundledModules(ctx)
        assertEquals(CloudflareApiProvisioner.BUNDLED_MODULE_FILES, loaded.keys.toList())
        assertTrue((loaded["index.js"]?.size ?: 0) > 100)
        assertTrue((loaded["session_do.js"]?.size ?: 0) > 100)
    }

    @Test
    fun provisionHappyPathCompletesAllSevenStages() {
        val calls = mutableListOf<String>()
        var uploadedBody = ""
        var secretBody = ""
        var routeBody = ""
        val stageSnapshots = mutableListOf<ProvisionStageState>()

        val transport = PersonalWorkerHttpTransport { method, url, headers, body, _ ->
            calls.add("$method $url")
            val isEdge = url.contains(".workers.dev/")
            if (!isEdge) {
                assertEquals("Bearer $testApiToken", headers["Authorization"])
            }
            when {
                method == "GET" && url.endsWith("/user/tokens/verify") ->
                    jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                method == "GET" && url.contains("/accounts?per_page=20") ->
                    jsonResp(200, """{"success":true,"result":[{"id":"$testAccountId","name":"Main CF"}]}""")
                method == "GET" && url.endsWith("/accounts/$testAccountId/workers/subdomain") ->
                    jsonResp(200, """{"success":true,"result":{"subdomain":"myedge"}}""")
                method == "GET" && url.contains("/storage/kv/namespaces") ->
                    jsonResp(200, """{"success":true,"result":[]}""")
                method == "POST" && url.endsWith("/storage/kv/namespaces") ->
                    jsonResp(200, """{"success":true,"result":{"id":"kv-new-id"}}""")
                method == "GET" && url.endsWith("/workers/scripts/bootfi-personal-gateway/settings") ->
                    jsonResp(404, """{"success":false,"errors":[{"code":10007,"message":"Script not found"}]}""")
                method == "PUT" && url.endsWith("/workers/scripts/bootfi-personal-gateway") -> {
                    uploadedBody = String(body ?: ByteArray(0), Charsets.UTF_8)
                    jsonResp(200, """{"success":true,"result":{"id":"bootfi-personal-gateway"}}""")
                }
                method == "PUT" && url.endsWith("/workers/scripts/bootfi-personal-gateway/secrets") -> {
                    secretBody = String(body ?: ByteArray(0), Charsets.UTF_8)
                    jsonResp(200, """{"success":true,"result":{"name":"RELAY_TOKEN"}}""")
                }
                method == "POST" && url.endsWith("/workers/scripts/bootfi-personal-gateway/subdomain") -> {
                    routeBody = String(body ?: ByteArray(0), Charsets.UTF_8)
                    jsonResp(200, """{"success":true,"result":{"enabled":true}}""")
                }
                url == "https://bootfi-personal-gateway.myedge.workers.dev/capabilities" ->
                    jsonResp(
                        200,
                        """{"ok":true,"service":"bootfi-personal-gateway","version":"1.0.0","bindings":{"session_do":true,"r2":false,"kv":true,"turn":false},"edge":{"asn":12389,"country":"RU","colo":"DME"}}""",
                    )
                url == "https://bootfi-personal-gateway.myedge.workers.dev/diag/meta" ->
                    jsonResp(200, """{"ok":true,"ts_ms":1000,"cf":{"asn":12389,"country":"RU","colo":"DME"}}""")
                url == "https://bootfi-personal-gateway.myedge.workers.dev/diag/20kb" ->
                    PersonalWorkerHttpResponse(200, ByteArray(20_480) { 0x42 })
                else -> error("Unexpected call: $method $url")
            }
        }

        val provisioner = CloudflareApiProvisioner(transport = transport, delayMs = {}, clockMs = { 1000L })
        val outcome = provisioner.provision(
            req = CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                proxyIpFallback = "1.2.3.4:443",
                createKvForSync = true,
                modules = fakeModules(),
            ),
            onStageUpdate = { stageSnapshots.add(it) },
        )

        assertTrue(outcome is CloudflareProvisionOutcome.Success)
        val ok = outcome as CloudflareProvisionOutcome.Success
        assertEquals("https://bootfi-personal-gateway.myedge.workers.dev", ok.workerBaseUrl)
        assertEquals("kv-new-id", ok.kvNamespaceId)
        assertEquals(testAccountId, ok.accountId)
        assertEquals("Main CF", ok.accountName)
        assertEquals("DME", ok.capabilities?.edge?.colo)
        assertEquals(true, ok.diagResult?.ok)

        assertTrue(uploadedBody.contains(""""migrations":{"new_tag":"v1","new_sqlite_classes":["GatewaySessionDO"]}"""))
        assertTrue(uploadedBody.contains(""""namespace_id":"kv-new-id""""))
        assertTrue(secretBody.contains(""""name":"RELAY_TOKEN""""))
        assertTrue(secretBody.contains(""""text":"$testRelayToken""""))
        assertTrue(secretBody.contains(""""type":"secret_text""""))
        assertEquals("""{"enabled":true}""", routeBody)

        val finalStatusByStage = stageSnapshots.associate { it.stage to it.status }
        for (stage in CloudflareProvisionStage.entries) {
            assertEquals("Stage $stage should be DONE", ProvisionStepStatus.DONE, finalStatusByStage[stage])
        }
    }

    @Test
    fun updatePathOmitsMigrationAndSmartRetriesOn10074And10061() {
        // Case 1: existing script (200 /settings) -> omits migration, hits 10061 -> retries WITH migration
        val uploadBodies10061 = mutableListOf<String>()
        val transport10061 = PersonalWorkerHttpTransport { method, url, _, body, _ ->
            when {
                url.endsWith("/user/tokens/verify") -> jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                url.contains("/accounts?per_page=20") -> jsonResp(200, """{"success":true,"result":[{"id":"$testAccountId","name":"A"}]}""")
                url.endsWith("/workers/subdomain") -> jsonResp(200, """{"success":true,"result":{"subdomain":"edge1"}}""")
                url.contains("/storage/kv/namespaces") && method == "GET" -> jsonResp(200, """{"success":true,"result":[{"id":"kv-existing","title":"bootfi-personal-gateway-kv"}]}""")
                url.endsWith("/settings") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "PUT" && url.endsWith("/workers/scripts/bootfi-personal-gateway") -> {
                    uploadBodies10061.add(String(body ?: ByteArray(0), Charsets.UTF_8))
                    if (uploadBodies10061.size == 1) {
                        jsonResp(400, """{"success":false,"errors":[{"code":10061,"message":"not configured to implement durable objects"}]}""")
                    } else {
                        jsonResp(200, """{"success":true,"result":{}}""")
                    }
                }
                method == "PUT" && url.endsWith("/secrets") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "POST" && url.endsWith("/subdomain") -> jsonResp(200, """{"success":true,"result":{}}""")
                url.endsWith("/capabilities") -> jsonResp(200, """{"ok":true,"bindings":{"session_do":true},"edge":{"colo":"AMS"}}""")
                url.endsWith("/diag/meta") -> jsonResp(200, """{"ok":true,"cf":{"colo":"AMS"}}""")
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(20_480))
                else -> error("Unexpected: $method $url")
            }
        }
        val out10061 = CloudflareApiProvisioner(transport = transport10061, delayMs = {}).provision(
            CloudflareProvisionRequest(apiToken = testApiToken, relayToken = testRelayToken, modules = fakeModules()),
        )
        assertTrue(out10061 is CloudflareProvisionOutcome.Success)
        assertEquals(2, uploadBodies10061.size)
        assertFalse(uploadBodies10061[0].contains(""""migrations":"""))
        assertTrue(uploadBodies10061[1].contains(""""migrations":"""))

        // Case 2: new script (404 /settings) -> includes migration, hits 10074 -> retries WITHOUT migration
        val uploadBodies10074 = mutableListOf<String>()
        val transport10074 = PersonalWorkerHttpTransport { method, url, _, body, _ ->
            when {
                url.endsWith("/user/tokens/verify") -> jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                url.contains("/accounts?per_page=20") -> jsonResp(200, """{"success":true,"result":[{"id":"$testAccountId","name":"A"}]}""")
                url.endsWith("/workers/subdomain") -> jsonResp(200, """{"success":true,"result":{"subdomain":"edge2"}}""")
                url.endsWith("/settings") -> jsonResp(404, """{"success":false,"errors":[{"code":10007,"message":"not found"}]}""")
                method == "PUT" && url.endsWith("/workers/scripts/bootfi-personal-gateway") -> {
                    uploadBodies10074.add(String(body ?: ByteArray(0), Charsets.UTF_8))
                    if (uploadBodies10074.size == 1) {
                        jsonResp(400, """{"success":false,"errors":[{"code":10074,"message":"Migration tag already applied"}]}""")
                    } else {
                        jsonResp(200, """{"success":true,"result":{}}""")
                    }
                }
                method == "PUT" && url.endsWith("/secrets") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "POST" && url.endsWith("/subdomain") -> jsonResp(200, """{"success":true,"result":{}}""")
                url.endsWith("/capabilities") -> jsonResp(200, """{"ok":true,"bindings":{"session_do":true},"edge":{"colo":"FRA"}}""")
                url.endsWith("/diag/meta") -> jsonResp(200, """{"ok":true,"cf":{"colo":"FRA"}}""")
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(20_480))
                else -> error("Unexpected: $method $url")
            }
        }
        val out10074 = CloudflareApiProvisioner(transport = transport10074, delayMs = {}).provision(
            CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = false,
                modules = fakeModules(),
            ),
        )
        assertTrue(out10074 is CloudflareProvisionOutcome.Success)
        assertEquals(2, uploadBodies10074.size)
        assertTrue(uploadBodies10074[0].contains(""""migrations":"""))
        assertFalse(uploadBodies10074[1].contains(""""migrations":"""))
    }

    @Test
    fun multiAccountPausesAndResumesWithSelectedAccount() {
        val transport = PersonalWorkerHttpTransport { method, url, _, _, _ ->
            when {
                url.endsWith("/user/tokens/verify") -> jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                url.contains("/accounts?per_page=20") ->
                    jsonResp(
                        200,
                        """{"success":true,"result":[{"id":"$testAccountId","name":"Personal"},{"id":"$testAccountId2","name":"Work"}]}""",
                    )
                url.endsWith("/accounts/$testAccountId2/workers/subdomain") && method == "GET" ->
                    jsonResp(200, """{"success":true,"result":{"subdomain":"work-cf"}}""")
                url.endsWith("/settings") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "PUT" && url.contains("/workers/scripts/") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "POST" && url.endsWith("/subdomain") -> jsonResp(200, """{"success":true,"result":{}}""")
                url.endsWith("/capabilities") -> jsonResp(200, """{"ok":true,"bindings":{"session_do":true},"edge":{"colo":"LED"}}""")
                url.endsWith("/diag/meta") -> jsonResp(200, """{"ok":true,"cf":{"colo":"LED"}}""")
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(20_480))
                else -> error("Unexpected: $method $url")
            }
        }
        val provisioner = CloudflareApiProvisioner(transport = transport, delayMs = {})
        val first = provisioner.provision(
            CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = false,
                modules = fakeModules(),
            ),
        )
        assertTrue(first is CloudflareProvisionOutcome.NeedsAccountSelection)
        val accounts = (first as CloudflareProvisionOutcome.NeedsAccountSelection).accounts
        assertEquals(2, accounts.size)
        assertEquals("Work", accounts[1].name)

        val resumed = provisioner.provision(
            CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = false,
                accountId = testAccountId2,
                modules = fakeModules(),
            ),
        )
        assertTrue(resumed is CloudflareProvisionOutcome.Success)
        assertEquals("https://bootfi-personal-gateway.work-cf.workers.dev", (resumed as CloudflareProvisionOutcome.Success).workerBaseUrl)
    }

    @Test
    fun missingSubdomainPausesAndResumesWithPutSubdomain() {
        var putSubdomainBody = ""
        val transport = PersonalWorkerHttpTransport { method, url, _, body, _ ->
            when {
                url.endsWith("/user/tokens/verify") -> jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                url.contains("/accounts?per_page=20") ->
                    jsonResp(200, """{"success":true,"result":[{"id":"$testAccountId","name":"Main"}]}""")
                method == "GET" && url.endsWith("/accounts/$testAccountId/workers/subdomain") ->
                    jsonResp(404, """{"success":false,"errors":[{"code":10007,"message":"No subdomain"}]}""")
                method == "PUT" && url.endsWith("/accounts/$testAccountId/workers/subdomain") -> {
                    putSubdomainBody = String(body ?: ByteArray(0), Charsets.UTF_8)
                    jsonResp(200, """{"success":true,"result":{"subdomain":"fresh-edge"}}""")
                }
                url.endsWith("/settings") -> jsonResp(404, """{"success":false,"errors":[{"code":10007}]}""")
                method == "PUT" && url.contains("/workers/scripts/") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "POST" && url.endsWith("/subdomain") -> jsonResp(200, """{"success":true,"result":{}}""")
                url.endsWith("/capabilities") -> jsonResp(200, """{"ok":true,"bindings":{"session_do":true},"edge":{"colo":"DME"}}""")
                url.endsWith("/diag/meta") -> jsonResp(200, """{"ok":true,"cf":{"colo":"DME"}}""")
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(20_480))
                else -> error("Unexpected: $method $url")
            }
        }
        val provisioner = CloudflareApiProvisioner(transport = transport, delayMs = {})
        val first = provisioner.provision(
            CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = false,
                modules = fakeModules(),
            ),
        )
        assertTrue(first is CloudflareProvisionOutcome.NeedsSubdomain)
        assertEquals(testAccountId, (first as CloudflareProvisionOutcome.NeedsSubdomain).accountId)

        val resumed = provisioner.provision(
            CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = false,
                desiredSubdomain = "fresh-edge",
                modules = fakeModules(),
            ),
        )
        assertTrue(resumed is CloudflareProvisionOutcome.Success)
        assertEquals("""{"subdomain":"fresh-edge"}""", putSubdomainBody)
        assertEquals("https://bootfi-personal-gateway.fresh-edge.workers.dev", (resumed as CloudflareProvisionOutcome.Success).workerBaseUrl)
    }

    @Test
    fun kvPermissionErrorSkipsGracefullyAndDeployStillSucceeds() {
        val statuses = mutableMapOf<CloudflareProvisionStage, ProvisionStepStatus>()
        val transport = PersonalWorkerHttpTransport { method, url, _, _, _ ->
            when {
                url.endsWith("/user/tokens/verify") -> jsonResp(200, """{"success":true,"result":{"status":"active"}}""")
                url.contains("/accounts?per_page=20") ->
                    jsonResp(200, """{"success":true,"result":[{"id":"$testAccountId","name":"Main"}]}""")
                method == "GET" && url.endsWith("/accounts/$testAccountId/workers/subdomain") ->
                    jsonResp(200, """{"success":true,"result":{"subdomain":"nokv-edge"}}""")
                url.contains("/storage/kv/namespaces") ->
                    jsonResp(403, """{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}""")
                url.endsWith("/settings") -> jsonResp(404, """{"success":false,"errors":[{"code":10007}]}""")
                method == "PUT" && url.contains("/workers/scripts/") -> jsonResp(200, """{"success":true,"result":{}}""")
                method == "POST" && url.endsWith("/subdomain") -> jsonResp(200, """{"success":true,"result":{}}""")
                url.endsWith("/capabilities") -> jsonResp(200, """{"ok":true,"bindings":{"session_do":true,"kv":false},"edge":{"colo":"DME"}}""")
                url.endsWith("/diag/meta") -> jsonResp(200, """{"ok":true,"cf":{"colo":"DME"}}""")
                url.endsWith("/diag/20kb") -> PersonalWorkerHttpResponse(200, ByteArray(20_480))
                else -> error("Unexpected: $method $url")
            }
        }
        val out = CloudflareApiProvisioner(transport = transport, delayMs = {}).provision(
            req = CloudflareProvisionRequest(
                apiToken = testApiToken,
                relayToken = testRelayToken,
                createKvForSync = true,
                modules = fakeModules(),
            ),
            onStageUpdate = { statuses[it.stage] = it.status },
        )
        assertTrue(out is CloudflareProvisionOutcome.Success)
        assertNull((out as CloudflareProvisionOutcome.Success).kvNamespaceId)
        assertEquals(ProvisionStepStatus.SKIPPED, statuses[CloudflareProvisionStage.ENSURE_KV])
        assertEquals(ProvisionStepStatus.DONE, statuses[CloudflareProvisionStage.UPLOAD_WORKER])
        assertEquals(ProvisionStepStatus.DONE, statuses[CloudflareProvisionStage.VERIFY_EDGE])
    }

    @Test
    fun errorTranslatorHandlesAuthEmailAndNetworkErrors() {
        val (netRu, netEn) = CloudflareApiProvisioner.translateCloudflareError(
            CloudflareProvisionStage.VERIFY_TOKEN, null, null, "network_error",
        )
        assertTrue(netRu.contains("api.cloudflare.com"))
        assertTrue(netEn.contains("api.cloudflare.com"))

        val (emailRu, emailEn) = CloudflareApiProvisioner.translateCloudflareError(
            CloudflareProvisionStage.ENABLE_ROUTE, 403, 10034, "Please verify your email address",
        )
        assertTrue(emailRu.contains("email"))
        assertTrue(emailEn.lowercase().contains("email"))

        val (authRu, authEn) = CloudflareApiProvisioner.translateCloudflareError(
            CloudflareProvisionStage.VERIFY_TOKEN, 401, 10000, "Invalid token",
        )
        assertTrue(authRu.contains("токен"))
        assertTrue(authEn.lowercase().contains("token"))
    }

    private fun uiStateWithDeploy(deploy: CloudflareAutoDeployUiState): MainUiState = MainUiState(
        onboardingDone = true,
        profile = BootfiDefaultPresets.defaultServicesProfile(),
        personalWorker = PersonalWorkerUiState(
            config = PersonalWorkerConfig(enabled = false),
            autoDeploy = deploy,
        ),
    )

    @Test
    fun autoDeploySheetRendersIdleLight() {
        val state = uiStateWithDeploy(CloudflareAutoDeployUiState())
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                CloudflareAutoDeploySheet(
                    state = state,
                    onStartDeploy = { _, _, _, _, _, _, _, _ -> },
                    onCancelDeploy = {},
                    onOpenWorkerSettings = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun autoDeploySheetRendersRunningDark() {
        val stages = CloudflareProvisionStage.entries.map { stage ->
            when {
                stage.stepNumber < 4 -> ProvisionStageState(stage, ProvisionStepStatus.DONE, "ok", 240L)
                stage.stepNumber == 4 -> ProvisionStageState(stage, ProvisionStepStatus.RUNNING, "10 modules · DO")
                else -> ProvisionStageState(stage, ProvisionStepStatus.PENDING)
            }
        }
        val state = uiStateWithDeploy(CloudflareAutoDeployUiState(inProgress = true, stages = stages))
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                CloudflareAutoDeploySheet(
                    state = state,
                    onStartDeploy = { _, _, _, _, _, _, _, _ -> },
                    onCancelDeploy = {},
                    onOpenWorkerSettings = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun autoDeploySheetRendersNeedsSubdomainDark() {
        val stages = CloudflareProvisionStage.entries.map { stage ->
            when (stage) {
                CloudflareProvisionStage.VERIFY_TOKEN -> ProvisionStageState(stage, ProvisionStepStatus.DONE, "Main CF", 180L)
                CloudflareProvisionStage.CHECK_SUBDOMAIN -> ProvisionStageState(stage, ProvisionStepStatus.WAITING_INPUT, "workers.dev")
                else -> ProvisionStageState(stage, ProvisionStepStatus.PENDING)
            }
        }
        val state = uiStateWithDeploy(
            CloudflareAutoDeployUiState(
                stages = stages,
                availableAccounts = listOf(CloudflareAccountOption(testAccountId, "Main CF")),
                selectedAccountId = testAccountId,
                needsSubdomain = true,
            ),
        )
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                CloudflareAutoDeploySheet(
                    state = state,
                    onStartDeploy = { _, _, _, _, _, _, _, _ -> },
                    onCancelDeploy = {},
                    onOpenWorkerSettings = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun autoDeploySheetRendersSuccessLight() {
        val stages = CloudflareProvisionStage.entries.map { stage ->
            ProvisionStageState(stage, ProvisionStepStatus.DONE, "ok", 310L)
        }
        val state = uiStateWithDeploy(
            CloudflareAutoDeployUiState(
                stages = stages,
                deployedUrl = "https://bootfi-personal-gateway.myedge.workers.dev",
                deployedEdgeSummary = "DME · AS12389 · 42 ms",
                deployedDiagOk = true,
                kvCreated = true,
                tokenClearedFromMemory = true,
            ),
        )
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.LIGHT) {
                CloudflareAutoDeploySheet(
                    state = state,
                    onStartDeploy = { _, _, _, _, _, _, _, _ -> },
                    onCancelDeploy = {},
                    onOpenWorkerSettings = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }

    @Test
    fun autoDeploySheetRendersErrorDark() {
        val stages = CloudflareProvisionStage.entries.map { stage ->
            when (stage) {
                CloudflareProvisionStage.VERIFY_TOKEN -> ProvisionStageState(stage, ProvisionStepStatus.FAILED, "Invalid token", 110L)
                else -> ProvisionStageState(stage, ProvisionStepStatus.PENDING)
            }
        }
        val state = uiStateWithDeploy(
            CloudflareAutoDeployUiState(
                stages = stages,
                failedStage = CloudflareProvisionStage.VERIFY_TOKEN,
                errorMessage = "Invalid API token or missing permissions.",
            ),
        )
        composeRule.setContent {
            BootfiTheme(themeMode = BootfiThemeMode.DARK) {
                CloudflareAutoDeploySheet(
                    state = state,
                    onStartDeploy = { _, _, _, _, _, _, _, _ -> },
                    onCancelDeploy = {},
                    onOpenWorkerSettings = {},
                    onDismiss = {},
                )
            }
        }
        composeRule.waitForIdle()
    }
}
