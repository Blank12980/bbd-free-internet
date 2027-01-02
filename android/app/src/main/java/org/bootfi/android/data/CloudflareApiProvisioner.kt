package org.bootfi.android.data

import android.content.Context
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.bootfi.android.model.CloudflareAccountOption
import org.bootfi.android.model.CloudflareProvisionOutcome
import org.bootfi.android.model.CloudflareProvisionStage
import org.bootfi.android.model.ProvisionStageState
import org.bootfi.android.model.ProvisionStepStatus
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URLEncoder
import java.security.SecureRandom

data class CloudflareProvisionRequest(
    val apiToken: String,
    val scriptName: String = CloudflareApiProvisioner.generateNeutralScriptName(),
    val relayToken: String,
    val proxyIpFallback: String? = null,
    val createKvForSync: Boolean = true,
    val accountId: String? = null,
    val desiredSubdomain: String? = null,
    val enableTrafficRelay: Boolean = false,
    val modules: Map<String, ByteArray>,
)

class CloudflareApiProvisioner(
    private val transport: PersonalWorkerHttpTransport = UrlConnectionPersonalWorkerTransport,
    private val workerClient: PersonalWorkerClient = PersonalWorkerClient(transport),
    private val delayMs: (Long) -> Unit = { Thread.sleep(it) },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    fun provision(
        req: CloudflareProvisionRequest,
        isCancelled: () -> Boolean = { false },
        onStageUpdate: (ProvisionStageState) -> Unit = {},
    ): CloudflareProvisionOutcome {
        val token = req.apiToken.trim()
        if (token.isEmpty()) {
            val err = translateCloudflareError(CloudflareProvisionStage.VERIFY_TOKEN, 401, null, "empty_token")
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, err.second))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, 401, err.first, err.second)
        }
        val scriptName = req.scriptName.trim().lowercase()
        if (!isValidScriptName(scriptName)) {
            val ru = "Некорректное имя воркера: используйте a-z, 0-9 и дефис (1–63 символа)."
            val en = "Invalid worker name: use lowercase letters, digits, and hyphens (1–63 chars)."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, en))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, null, ru, en)
        }
        val cleanRelayToken = req.relayToken.trim()
        if (cleanRelayToken.length < 8) {
            val ru = "RELAY_TOKEN должен содержать не менее 8 символов."
            val en = "RELAY_TOKEN must be at least 8 characters long."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.SET_SECRET, ProvisionStepStatus.FAILED, en))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.SET_SECRET, null, ru, en)
        }
        val validProxyIp = req.proxyIpFallback?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            val ok = PersonalWorkerUrlValidator.validateProxyIpFallback(raw)
            if (ok == null) {
                val ru = "Некорректный ProxyIP (приватные IP и порт 25 запрещены)."
                val en = "Invalid ProxyIP fallback (private IPs and port 25 are blocked)."
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, en))
                return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, null, ru, en)
            }
            ok
        }
        val requiredMain = if (req.enableTrafficRelay) "index.js" else "index_service.js"
        val effectiveModules = if (req.enableTrafficRelay) {
            req.modules
        } else {
            req.modules.filterKeys { it in SAFE_SERVICE_MODULE_FILES }
        }
        if (effectiveModules.isEmpty() || !effectiveModules.containsKey(requiredMain)) {
            val ru = "Встроенные модули personal-gateway не найдены в приложении."
            val en = "Bundled personal-gateway modules are missing from the app."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, en))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, null, ru, en)
        }

        // Stage 1: Verify API token and resolve Cloudflare account
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.VERIFY_TOKEN)
        val t1 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.RUNNING))
        val verifyRes = safeCfRequest("GET", "$API_BASE/user/tokens/verify", token, null, null, 12_000)
        val verifyResp = verifyRes.response
        if (verifyResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.VERIFY_TOKEN, null, null, "network_error", verifyRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, err.second, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, null, err.first, err.second)
        }
        val verifyParsed = parseCfEnvelope(verifyResp)
        if (!verifyParsed.success) {
            val err = translateCloudflareError(
                CloudflareProvisionStage.VERIFY_TOKEN,
                verifyResp.statusCode,
                verifyParsed.errorCode,
                verifyParsed.errorMessage,
            )
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, err.second, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, verifyParsed.errorCode, err.first, err.second)
        }
        val tokenStatus = (verifyParsed.result as? JsonObject)?.get("status")?.jsonPrimitive?.contentOrNull
        if (tokenStatus != null && !tokenStatus.equals("active", ignoreCase = true)) {
            val ru = "Токен Cloudflare не активен (status=$tokenStatus). Создайте новый токен."
            val en = "Cloudflare API token is not active (status=$tokenStatus)."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, en, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, null, ru, en)
        }

        val accRes = safeCfRequest("GET", "$API_BASE/accounts?per_page=20", token, null, null, 12_000)
        val accResp = accRes.response
        if (accResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.VERIFY_TOKEN, null, null, "network_error", accRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, err.second, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, null, err.first, err.second)
        }
        val accParsed = parseCfEnvelope(accResp)
        if (!accParsed.success) {
            val err = translateCloudflareError(
                CloudflareProvisionStage.VERIFY_TOKEN,
                accResp.statusCode,
                accParsed.errorCode,
                accParsed.errorMessage,
            )
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, err.second, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, accParsed.errorCode, err.first, err.second)
        }
        val accounts = (accParsed.result as? JsonArray)?.mapNotNull { el ->
            val obj = el as? JsonObject ?: return@mapNotNull null
            val id = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val name = obj["name"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty().ifEmpty { id.take(8) }
            if (id.isNotEmpty()) CloudflareAccountOption(id = id, name = name) else null
        }.orEmpty()
        if (accounts.isEmpty()) {
            val ru = "Токен не видит ни одного аккаунта Cloudflare. Проверьте право Account Settings: Read."
            val en = "Token has access to zero Cloudflare accounts. Check Account Settings: Read."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, en, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, 403, ru, en)
        }
        val chosenAccount = when {
            !req.accountId.isNullOrBlank() -> accounts.firstOrNull { it.id == req.accountId.trim() }
            accounts.size == 1 -> accounts.first()
            else -> {
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.WAITING_INPUT, "${accounts.size} accounts", clockMs() - t1))
                return CloudflareProvisionOutcome.NeedsAccountSelection(accounts)
            }
        }
        if (chosenAccount == null) {
            val ru = "Выбранный аккаунт Cloudflare не найден среди доступных для токена."
            val en = "Selected Cloudflare account was not found for this token."
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.FAILED, en, clockMs() - t1))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.VERIFY_TOKEN, 404, ru, en)
        }
        val accountId = chosenAccount.id
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_TOKEN, ProvisionStepStatus.DONE, chosenAccount.name, clockMs() - t1))

        // Stage 2: Check or register workers.dev subdomain
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.CHECK_SUBDOMAIN)
        val t2 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.RUNNING))
        val subUrl = "$API_BASE/accounts/$accountId/workers/subdomain"
        val subRes = safeCfRequest("GET", subUrl, token, null, null, 12_000)
        val subResp = subRes.response
        if (subResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.CHECK_SUBDOMAIN, null, null, "network_error", subRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.FAILED, err.second, clockMs() - t2))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.CHECK_SUBDOMAIN, null, err.first, err.second)
        }
        var subdomain: String? = null
        if (subResp.statusCode in 200..299) {
            val parsed = parseCfEnvelope(subResp)
            subdomain = (parsed.result as? JsonObject)?.get("subdomain")?.jsonPrimitive?.contentOrNull?.trim()?.lowercase()
        }
        if (subdomain.isNullOrBlank()) {
            val desired = req.desiredSubdomain?.trim()?.lowercase().orEmpty()
            if (desired.isEmpty()) {
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.WAITING_INPUT, "workers.dev", clockMs() - t2))
                return CloudflareProvisionOutcome.NeedsSubdomain(accountId, chosenAccount.name)
            }
            if (!isValidSubdomain(desired)) {
                val ru = "Некорректный поддомен: 3–63 символа (a-z, 0-9, дефис внутри)."
                val en = "Invalid subdomain: 3–63 chars (lowercase letters, digits, inner hyphens)."
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.FAILED, en, clockMs() - t2))
                return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.CHECK_SUBDOMAIN, null, ru, en)
            }
            val putBody = """{"subdomain":"$desired"}""".toByteArray(Charsets.UTF_8)
            val putRes = safeCfRequest("PUT", subUrl, token, "application/json", putBody, 12_000)
            val putResp = putRes.response
            if (putResp == null) {
                val err = translateCloudflareError(CloudflareProvisionStage.CHECK_SUBDOMAIN, null, null, "network_error", putRes.networkError)
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.FAILED, err.second, clockMs() - t2))
                return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.CHECK_SUBDOMAIN, null, err.first, err.second)
            }
            val putParsed = parseCfEnvelope(putResp)
            if (!putParsed.success) {
                val err = translateCloudflareError(
                    CloudflareProvisionStage.CHECK_SUBDOMAIN,
                    putResp.statusCode,
                    putParsed.errorCode,
                    putParsed.errorMessage,
                )
                onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.FAILED, err.second, clockMs() - t2))
                return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.CHECK_SUBDOMAIN, putParsed.errorCode, err.first, err.second)
            }
            subdomain = (putParsed.result as? JsonObject)?.get("subdomain")?.jsonPrimitive?.contentOrNull?.trim()?.lowercase()
                ?.takeIf { it.isNotEmpty() } ?: desired
        }
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.CHECK_SUBDOMAIN, ProvisionStepStatus.DONE, "$subdomain.workers.dev", clockMs() - t2))

        // Stage 3: Ensure free KV namespace for E2EE sync & proxy pool (gracefully skippable)
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.ENSURE_KV)
        val t3 = clockMs()
        var kvNamespaceId: String? = null
        if (!req.createKvForSync) {
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.SKIPPED, "disabled", 0L))
        } else {
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.RUNNING))
            val kvListResp = safeCfRequest("GET", "$API_BASE/accounts/$accountId/storage/kv/namespaces?per_page=100", token, null, null, 12_000).response
            if (kvListResp != null && kvListResp.statusCode in 200..299) {
                val parsed = parseCfEnvelope(kvListResp)
                if (parsed.success) {
                    val existing = (parsed.result as? JsonArray)?.firstNotNullOfOrNull { el ->
                        val obj = el as? JsonObject ?: return@firstNotNullOfOrNull null
                        val title = obj["title"]?.jsonPrimitive?.contentOrNull
                        val id = obj["id"]?.jsonPrimitive?.contentOrNull
                        if (title == DEFAULT_KV_TITLE && !id.isNullOrBlank()) id else null
                    }
                    if (existing != null) {
                        kvNamespaceId = existing
                        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.DONE, "reused", clockMs() - t3))
                    }
                }
            }
            if (kvNamespaceId == null) {
                if (kvListResp != null && (kvListResp.statusCode == 401 || kvListResp.statusCode == 403)) {
                    onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.SKIPPED, "no KV scope", clockMs() - t3))
                } else {
                    val kvCreateBody = """{"title":"$DEFAULT_KV_TITLE"}""".toByteArray(Charsets.UTF_8)
                    val kvCreateResp = safeCfRequest("POST", "$API_BASE/accounts/$accountId/storage/kv/namespaces", token, "application/json", kvCreateBody, 12_000).response
                    if (kvCreateResp != null) {
                        val createParsed = parseCfEnvelope(kvCreateResp)
                        val createdId = (createParsed.result as? JsonObject)?.get("id")?.jsonPrimitive?.contentOrNull
                        if (createParsed.success && !createdId.isNullOrBlank()) {
                            kvNamespaceId = createdId
                            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.DONE, "created", clockMs() - t3))
                        } else if (kvCreateResp.statusCode == 403 || kvCreateResp.statusCode == 401) {
                            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.SKIPPED, "no KV scope", clockMs() - t3))
                        } else {
                            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.SKIPPED, createParsed.errorMessage ?: "skipped", clockMs() - t3))
                        }
                    } else {
                        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENSURE_KV, ProvisionStepStatus.SKIPPED, "network", clockMs() - t3))
                    }
                }
            }
        }

        // Stage 4: Upload ES module bundle + SQLite Durable Object (with KV-staged 16 KB bypass fallback)
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.UPLOAD_WORKER)
        val t4 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.RUNNING))
        val scriptUrl = "$API_BASE/accounts/$accountId/workers/scripts/$scriptName"
        val settingsResp = safeCfRequest("GET", "$scriptUrl/settings", token, null, null, 10_000).response
        val scriptExists = settingsResp != null && settingsResp.statusCode in 200..299
        var tryWithMigration = !scriptExists
        var usedKvStagedBypass = false

        var uploadRes = uploadScriptMultipart(
            scriptUrl = scriptUrl,
            apiToken = token,
            modules = effectiveModules,
            kvNamespaceId = kvNamespaceId,
            proxyIp = validProxyIp,
            includeMigration = tryWithMigration,
            enableTrafficRelay = req.enableTrafficRelay,
        )
        if (uploadRes.response == null && !kvNamespaceId.isNullOrBlank() && !subdomain.isNullOrBlank() && !isCancelled()) {
            val staged = CloudflareKvStagedInstaller.uploadViaKvStagedInstaller(
                accountId = accountId,
                scriptName = scriptName,
                subdomain = subdomain,
                kvNamespaceId = kvNamespaceId,
                apiToken = token,
                modules = effectiveModules,
                proxyIpFallback = validProxyIp,
                tryWithMigration = tryWithMigration,
                enableTrafficRelay = req.enableTrafficRelay,
                transport = transport,
                delayMs = delayMs,
                isCancelled = isCancelled,
                onStageUpdate = onStageUpdate,
                safeCfRequest = ::safeCfRequest,
            )
            if (staged.cancelled) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.UPLOAD_WORKER)
            uploadRes = CfRequestResult(staged.response, staged.networkError ?: uploadRes.networkError)
            usedKvStagedBypass = staged.response != null
        }
        var uploadResp = uploadRes.response
        if (uploadResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.UPLOAD_WORKER, null, null, "network_error", uploadRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, err.second, clockMs() - t4))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, null, err.first, err.second)
        }
        var uploadParsed = parseCfEnvelope(uploadResp)
        if (!uploadParsed.success && !usedKvStagedBypass) {
            val code = uploadParsed.errorCode
            val msgLow = uploadParsed.errorMessage.orEmpty().lowercase()
            val shouldRetryWithoutMig = tryWithMigration && (
                uploadResp.statusCode == 412 ||
                    code == 10074 ||
                    code == 10063 ||
                    msgLow.contains("already")
                )
            val shouldRetryWithMig = !tryWithMigration && (
                code == 10061 ||
                    msgLow.contains("not configured to implement durable objects")
                )
            if (shouldRetryWithoutMig || shouldRetryWithMig) {
                tryWithMigration = shouldRetryWithMig
                val retryRes = uploadScriptMultipart(
                    scriptUrl = scriptUrl,
                    apiToken = token,
                    modules = effectiveModules,
                    kvNamespaceId = kvNamespaceId,
                    proxyIp = validProxyIp,
                    includeMigration = tryWithMigration,
                    enableTrafficRelay = req.enableTrafficRelay,
                )
                uploadResp = retryRes.response
                if (uploadResp == null) {
                    val err = translateCloudflareError(CloudflareProvisionStage.UPLOAD_WORKER, null, null, "network_error", retryRes.networkError)
                    onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, err.second, clockMs() - t4))
                    return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, null, err.first, err.second)
                }
                uploadParsed = parseCfEnvelope(uploadResp)
            }
        }
        if (!uploadParsed.success) {
            val err = translateCloudflareError(
                CloudflareProvisionStage.UPLOAD_WORKER,
                uploadResp.statusCode,
                uploadParsed.errorCode,
                uploadParsed.errorMessage,
            )
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.FAILED, err.second, clockMs() - t4))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.UPLOAD_WORKER, uploadParsed.errorCode, err.first, err.second)
        }
        val uploadDetail = if (usedKvStagedBypass) {
            "${req.modules.size} modules · DO (KV 16 KB bypass)"
        } else {
            "${req.modules.size} modules · DO"
        }
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.UPLOAD_WORKER, ProvisionStepStatus.DONE, uploadDetail, clockMs() - t4))

        // Stage 5: Upload RELAY_TOKEN secret
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.SET_SECRET)
        val t5 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.SET_SECRET, ProvisionStepStatus.RUNNING))
        val secretJson = buildJsonObject {
            put("name", "RELAY_TOKEN")
            put("text", cleanRelayToken)
            put("type", "secret_text")
        }.toString().toByteArray(Charsets.UTF_8)
        val secretRes = safeCfRequest("PUT", "$scriptUrl/secrets", token, "application/json", secretJson, 12_000)
        val secretResp = secretRes.response
        if (secretResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.SET_SECRET, null, null, "network_error", secretRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.SET_SECRET, ProvisionStepStatus.FAILED, err.second, clockMs() - t5))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.SET_SECRET, null, err.first, err.second)
        }
        val secretParsed = parseCfEnvelope(secretResp)
        if (!secretParsed.success) {
            val err = translateCloudflareError(
                CloudflareProvisionStage.SET_SECRET,
                secretResp.statusCode,
                secretParsed.errorCode,
                secretParsed.errorMessage,
            )
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.SET_SECRET, ProvisionStepStatus.FAILED, err.second, clockMs() - t5))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.SET_SECRET, secretParsed.errorCode, err.first, err.second)
        }
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.SET_SECRET, ProvisionStepStatus.DONE, "RELAY_TOKEN", clockMs() - t5))

        // Stage 6: Enable workers.dev route
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.ENABLE_ROUTE)
        val t6 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENABLE_ROUTE, ProvisionStepStatus.RUNNING))
        val enableBody = """{"enabled":true}""".toByteArray(Charsets.UTF_8)
        val routeRes = safeCfRequest("POST", "$scriptUrl/subdomain", token, "application/json", enableBody, 12_000)
        val routeResp = routeRes.response
        if (routeResp == null) {
            val err = translateCloudflareError(CloudflareProvisionStage.ENABLE_ROUTE, null, null, "network_error", routeRes.networkError)
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENABLE_ROUTE, ProvisionStepStatus.FAILED, err.second, clockMs() - t6))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.ENABLE_ROUTE, null, err.first, err.second)
        }
        val routeParsed = parseCfEnvelope(routeResp)
        if (!routeParsed.success) {
            val err = translateCloudflareError(
                CloudflareProvisionStage.ENABLE_ROUTE,
                routeResp.statusCode,
                routeParsed.errorCode,
                routeParsed.errorMessage,
            )
            onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENABLE_ROUTE, ProvisionStepStatus.FAILED, err.second, clockMs() - t6))
            return CloudflareProvisionOutcome.Failure(CloudflareProvisionStage.ENABLE_ROUTE, routeParsed.errorCode, err.first, err.second)
        }
        val workerBaseUrl = "https://$scriptName.$subdomain.workers.dev"
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.ENABLE_ROUTE, ProvisionStepStatus.DONE, "$scriptName.$subdomain.workers.dev", clockMs() - t6))

        // Stage 7: Verify live edge (/capabilities + 20 KB beacon) with propagation retry
        if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.VERIFY_EDGE)
        val t7 = clockMs()
        onStageUpdate(ProvisionStageState(CloudflareProvisionStage.VERIFY_EDGE, ProvisionStepStatus.RUNNING))
        var caps: org.bootfi.android.model.PersonalWorkerCapabilitiesDto? = null
        for (attempt in 0 until 3) {
            if (isCancelled()) return CloudflareProvisionOutcome.Cancelled(CloudflareProvisionStage.VERIFY_EDGE)
            delayMs(if (attempt == 0) 1200L else 1500L)
            val probe = workerClient.probeCapabilities(workerBaseUrl, cleanRelayToken, timeoutMs = 8_000)
            if (probe.isSuccess) {
                caps = probe.getOrNull()
                break
            }
        }
        val diag = if (caps != null) {
            workerClient.runDiagBeacon(workerBaseUrl, cleanRelayToken, timeoutMs = 10_000)
        } else {
            null
        }
        val edgeSummary = when {
            caps != null -> listOfNotNull(
                caps.edge.colo,
                caps.edge.asn?.let { "AS$it" },
                caps.rttMs?.let { "${it} ms" },
            ).joinToString(" · ").ifEmpty { "ok" }
            else -> "propagating"
        }
        onStageUpdate(
            ProvisionStageState(
                CloudflareProvisionStage.VERIFY_EDGE,
                if (caps != null) ProvisionStepStatus.DONE else ProvisionStepStatus.SKIPPED,
                edgeSummary,
                clockMs() - t7,
            ),
        )

        return CloudflareProvisionOutcome.Success(
            workerBaseUrl = workerBaseUrl,
            scriptName = scriptName,
            accountId = accountId,
            accountName = chosenAccount.name,
            relayToken = cleanRelayToken,
            kvNamespaceId = kvNamespaceId,
            capabilities = caps,
            diagResult = diag,
        )
    }

    internal data class CfRequestResult(
        val response: PersonalWorkerHttpResponse?,
        val networkError: String?,
    )

    private fun uploadScriptMultipart(
        scriptUrl: String,
        apiToken: String,
        modules: Map<String, ByteArray>,
        kvNamespaceId: String?,
        proxyIp: String?,
        includeMigration: Boolean,
        enableTrafficRelay: Boolean,
    ): CfRequestResult {
        val (contentType, body) = buildWorkerUploadMultipart(
            modules = modules,
            kvNamespaceId = kvNamespaceId,
            proxyIpFallback = proxyIp,
            includeInitialSqliteMigration = includeMigration,
            enableTrafficRelay = enableTrafficRelay,
        )
        return safeCfRequest("PUT", scriptUrl, apiToken, contentType, body, 30_000)
    }

    private fun safeCfRequest(
        method: String,
        url: String,
        apiToken: String,
        contentType: String?,
        body: ByteArray?,
        timeoutMs: Int,
    ): CfRequestResult {
        if (!validateCloudflareApiUrl(url)) {
            return CfRequestResult(null, "invalid_cloudflare_api_url")
        }
        val headers = linkedMapOf(
            "Authorization" to "Bearer $apiToken",
            "Accept" to "application/json",
            "User-Agent" to "BootFI-AutoDeploy/1.0",
        )
        if (!contentType.isNullOrBlank()) {
            headers["Content-Type"] = contentType
        }
        return try {
            CfRequestResult(transport.execute(method, url, headers, body, timeoutMs), null)
        } catch (err: Exception) {
            CfRequestResult(null, sanitizeNetworkError(err, apiToken))
        }
    }

    private data class CfEnvelope(
        val success: Boolean,
        val result: kotlinx.serialization.json.JsonElement?,
        val errorCode: Int?,
        val errorMessage: String?,
    )

    private fun parseCfEnvelope(resp: PersonalWorkerHttpResponse): CfEnvelope {
        val raw = resp.bodyUtf8()
        val obj = runCatching { BootfiJson.decodeFromString<JsonObject>(raw) }.getOrNull()
            ?: return CfEnvelope(
                success = resp.statusCode in 200..299,
                result = null,
                errorCode = resp.statusCode,
                errorMessage = "HTTP ${resp.statusCode}",
            )
        val success = (obj["success"] as? JsonPrimitive)?.contentOrNull?.equals("true", ignoreCase = true)
            ?: (resp.statusCode in 200..299)
        val firstErr = (obj["errors"] as? JsonArray)?.firstOrNull() as? JsonObject
        val code = firstErr?.get("code")?.jsonPrimitive?.intOrNull
        val message = firstErr?.get("message")?.jsonPrimitive?.contentOrNull
        return CfEnvelope(
            success = success && resp.statusCode in 200..299,
            result = obj["result"],
            errorCode = code ?: if (!success) resp.statusCode else null,
            errorMessage = message,
        )
    }

    companion object {
        const val API_BASE = "https://api.cloudflare.com/client/v4"
        const val WORKER_COMPATIBILITY_DATE = "2026-12-01"
        const val DEFAULT_SCRIPT_NAME = "bootfi-personal-gateway"
        const val DEFAULT_KV_TITLE = "bootfi-personal-gateway-kv"
        const val DEPLOY_TO_CLOUDFLARE_URL =
            "https://deploy.workers.cloudflare.com/?url=https://github.com/Blank12980/bbd-free-internet/tree/main/workers/personal-gateway"

        val SAFE_SERVICE_MODULE_FILES: List<String> = listOf(
            "auth.js",
            "diag_updates_turn.js",
            "doh.js",
            "http_utils.js",
            "index_service.js",
            "relay_tg_ws.js",
            "telemetry_do.js",
            "telemetry_priors.js",
        )

        val BUNDLED_MODULE_FILES: List<String> = listOf(
            "auth.js",
            "diag_updates_turn.js",
            "doh.js",
            "http_utils.js",
            "index.js",
            "index_service.js",
            "net_guard.js",
            "relay_tg_ws.js",
            "relay_vless.js",
            "relay_wss.js",
            "relay_xhttp.js",
            "session_do.js",
            "telemetry_do.js",
            "telemetry_priors.js",
        )

        fun generateNeutralScriptName(rng: SecureRandom = SecureRandom()): String {
            val bytes = ByteArray(3)
            rng.nextBytes(bytes)
            val hex = bytes.joinToString("") { "%02x".format(it) }
            return "edge-sync-$hex"
        }

        private val SCRIPT_NAME_REGEX = Regex("^[a-z0-9][a-z0-9-]{0,62}$")
        private val SUBDOMAIN_REGEX = Regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")

        fun buildPrefilledTokenUrl(tokenName: String = "BootFI Auto-Deploy"): String {
            val perms = buildJsonArray {
                add(buildJsonObject { put("key", "account_settings"); put("type", "read") })
                add(buildJsonObject { put("key", "workers_scripts"); put("type", "edit") })
                add(buildJsonObject { put("key", "workers_kv_storage"); put("type", "edit") })
            }.toString()
            val encPerms = URLEncoder.encode(perms, "UTF-8")
            val encName = URLEncoder.encode(tokenName.trim().ifEmpty { "BootFI Auto-Deploy" }, "UTF-8")
            return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=$encPerms&accountId=*&name=$encName"
        }

        fun isValidScriptName(name: String): Boolean = SCRIPT_NAME_REGEX.matches(name.trim().lowercase())

        fun isValidSubdomain(name: String): Boolean = SUBDOMAIN_REGEX.matches(name.trim().lowercase())

        fun validateCloudflareApiUrl(rawUrl: String): Boolean {
            val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (uri.userInfo != null) return false
            if (!uri.host.equals("api.cloudflare.com", ignoreCase = true)) return false
            val path = uri.rawPath.orEmpty()
            return path.startsWith("/client/v4/")
        }

        fun loadBundledModules(context: Context): Map<String, ByteArray> {
            val out = linkedMapOf<String, ByteArray>()
            for (file in BUNDLED_MODULE_FILES) {
                context.assets.open("personal_gateway/$file").use { input ->
                    out[file] = input.readBytes()
                }
            }
            return out
        }

        internal fun buildWorkerMetadataJson(
            kvNamespaceId: String? = null,
            proxyIpFallback: String? = null,
            includeInitialSqliteMigration: Boolean = true,
            enableTrafficRelay: Boolean = false,
        ): String = buildJsonObject {
            put("main_module", if (enableTrafficRelay) "index.js" else "index_service.js")
            put("compatibility_date", WORKER_COMPATIBILITY_DATE)
            putJsonObject("observability") {
                put("enabled", true)
            }
            put(
                "bindings",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("type", "durable_object_namespace")
                            put("name", "SESSION_DO")
                            put("class_name", "GatewaySessionDO")
                        },
                    )
                    if (!kvNamespaceId.isNullOrBlank()) {
                        add(
                            buildJsonObject {
                                put("type", "kv_namespace")
                                put("name", "GATEWAY_KV")
                                put("namespace_id", kvNamespaceId.trim())
                            },
                        )
                    }
                    add(plainTextBinding("GITHUB_REPO", "Blank12980/bbd-free-internet"))
                    add(plainTextBinding("DOH_UPSTREAM", "https://1.1.1.1/dns-query"))
                    add(plainTextBinding("DOH_FALLBACK", "https://dns.quad9.net/dns-query"))
                    add(plainTextBinding("STRICT_AUTH", "true"))
                    add(plainTextBinding("TG_REQUIRE_SECRET", "true"))
                    if (enableTrafficRelay) {
                        add(plainTextBinding("ALLOWED_PORTS", "80,443,5222,8443"))
                        add(plainTextBinding("DEFAULT_PROXYIP", proxyIpFallback?.trim().orEmpty()))
                    } else {
                        add(plainTextBinding("SERVICE_PROFILE", "clean"))
                    }
                },
            )
            if (includeInitialSqliteMigration) {
                putJsonObject("migrations") {
                    put("new_tag", "v1")
                    put("new_sqlite_classes", JsonArray(listOf(JsonPrimitive("GatewaySessionDO"))))
                }
            }
        }.toString()

        fun buildWorkerUploadMultipart(
            modules: Map<String, ByteArray>,
            kvNamespaceId: String? = null,
            proxyIpFallback: String? = null,
            includeInitialSqliteMigration: Boolean = true,
            enableTrafficRelay: Boolean = false,
            boundary: String = "----BootfiCfBoundary${randomHex(8)}",
        ): Pair<String, ByteArray> {
            val metadata = buildWorkerMetadataJson(
                kvNamespaceId = kvNamespaceId,
                proxyIpFallback = proxyIpFallback,
                includeInitialSqliteMigration = includeInitialSqliteMigration,
                enableTrafficRelay = enableTrafficRelay,
            )

            val out = ByteArrayOutputStream()
            val crlf = "\r\n".toByteArray(Charsets.UTF_8)
            fun writeAscii(s: String) = out.write(s.toByteArray(Charsets.UTF_8))

            writeAscii("--$boundary\r\n")
            writeAscii("Content-Disposition: form-data; name=\"metadata\"; filename=\"metadata.json\"\r\n")
            writeAscii("Content-Type: application/json\r\n\r\n")
            out.write(metadata.toByteArray(Charsets.UTF_8))
            out.write(crlf)

            for ((name, bytes) in modules.toSortedMap()) {
                writeAscii("--$boundary\r\n")
                writeAscii("Content-Disposition: form-data; name=\"$name\"; filename=\"$name\"\r\n")
                writeAscii("Content-Type: application/javascript+module\r\n\r\n")
                out.write(bytes)
                out.write(crlf)
            }
            writeAscii("--$boundary--\r\n")
            return "multipart/form-data; boundary=$boundary" to out.toByteArray()
        }

        private fun plainTextBinding(name: String, text: String): JsonObject = buildJsonObject {
            put("type", "plain_text")
            put("name", name)
            put("text", text)
        }

        private fun randomHex(byteCount: Int): String {
            val bytes = ByteArray(byteCount)
            SecureRandom().nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }

        internal fun sanitizeNetworkError(err: Throwable, secretToRedact: String = ""): String {
            val cls = err.javaClass.simpleName.ifBlank { "IOException" }
            val raw = err.message.orEmpty()
                .replace('\r', ' ')
                .replace('\n', ' ')
                .trim()
            val redacted = if (secretToRedact.length >= 6) {
                raw.replace(secretToRedact, "[redacted]")
            } else {
                raw
            }.replace(Regex("(?i)bearer\\s+\\S+"), "Bearer [redacted]")
            val combined = if (redacted.isEmpty()) cls else "$cls: $redacted"
            return combined.take(140)
        }

        fun translateCloudflareError(
            stage: CloudflareProvisionStage,
            statusCode: Int?,
            cfErrorCode: Int?,
            rawMessage: String?,
            networkError: String? = null,
        ): Pair<String, String> {
            val msg = rawMessage.orEmpty()
            val low = msg.lowercase()
            return when {
                msg == "network_error" || statusCode == null -> {
                    val detailSuffix = networkError?.trim()?.takeIf { it.isNotEmpty() }?.let { " ($it)" }.orEmpty()
                    "Не удалось связаться с api.cloudflare.com$detailSuffix. BootFI уже попробовал DPI-обход и активные узлы; если сеть режет Cloudflare, оставьте KV включённым (автообход 16 КБ), включите внешний узел или используйте «Deploy to Cloudflare (GitHub)»." to
                        "Could not reach api.cloudflare.com$detailSuffix. BootFI already tried DPI desync and active nodes; if your ISP restricts Cloudflare, keep KV enabled (automatic 16 KB bypass), enable an external node, or use Deploy to Cloudflare (GitHub)."
                }
                cfErrorCode == 10034 || low.contains("verify your email") || low.contains("email address") ->
                    "Подтвердите email в вашем аккаунте Cloudflare и повторите автодеплой." to
                        "Verify your Cloudflare account email address and retry auto-deploy."
                statusCode == 401 || cfErrorCode == 10000 || cfErrorCode == 9109 || cfErrorCode == 6003 ->
                    "Недействительный токен или недостаточно прав. Используйте предзаполненную ссылку (Account: Read, Workers Scripts: Edit, KV: Edit)." to
                        "Invalid API token or missing permissions. Use the prefilled link (Account: Read, Workers Scripts: Edit, KV: Edit)."
                statusCode == 403 ->
                    "Cloudflare отклонил запрос (403). Проверьте права токена для стадии ${stage.stepNumber}." to
                        "Cloudflare denied the request (403). Check token scopes for stage ${stage.stepNumber}."
                else -> {
                    val detail = msg.ifBlank { "HTTP $statusCode" }
                    "Ошибка Cloudflare API (код ${cfErrorCode ?: statusCode}): $detail" to
                        "Cloudflare API error (code ${cfErrorCode ?: statusCode}): $detail"
                }
            }
        }
    }
}
