package org.bootfi.android.data

import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.bootfi.android.model.CloudflareProvisionStage
import org.bootfi.android.model.ProvisionStageState
import org.bootfi.android.model.ProvisionStepStatus
import java.io.ByteArrayOutputStream
import java.net.URI
import java.security.SecureRandom

internal data class StagedUploadResult(
    val response: PersonalWorkerHttpResponse?,
    val networkError: String?,
    val cancelled: Boolean = false,
)

/**
 * Layer B 16 KB-proof fallback for Stage 4 (`UPLOAD_WORKER`).
 * Splits the `personal-gateway` ES modules into `6 KiB` KV chunks (`<< 16 KB` TSPU threshold),
 * uploads a tiny `~2.3 KiB` temporary installer Worker bound only to `STAGE_KV`, invokes it on
 * Cloudflare's own edge to assemble and `PUT` the real Worker script, and always deletes the
 * temporary Worker in `finally`.
 */
internal object CloudflareKvStagedInstaller {
    const val STAGED_CHUNK_BYTES = 6_144
    private const val CHUNK_TTL_SECONDS = 600
    private val PROPAGATION_RETRY_CODES = setOf(404, 502, 503, 520, 522, 530)

    internal val INSTALLER_JS = """
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method !== "POST" || url.pathname !== "/__install") {
      return new Response("not found", { status: 404 });
    }
    const want = String(env.INSTALL_NONCE || "");
    const got = String(req.headers.get("X-Install-Nonce") || "");
    if (!want || got.length !== want.length) {
      return new Response("forbidden", { status: 403 });
    }
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ got.charCodeAt(i);
    if (diff !== 0) return new Response("forbidden", { status: 403 });

    const cfToken = String(req.headers.get("X-CF-Token") || "").trim();
    if (!cfToken) return new Response("missing token", { status: 400 });

    let spec;
    try { spec = await req.json(); } catch { return new Response("bad json", { status: 400 }); }
    const { accountId, scriptName, runId, chunkCount, tryWithMigration, metadataJson, files } = spec || {};
    if (!/^[a-f0-9]{16,64}$/i.test(String(accountId || "")) ||
        !/^[a-z0-9][a-z0-9-]{0,62}$/.test(String(scriptName || "")) ||
        !/^[a-f0-9]{8,24}$/i.test(String(runId || "")) ||
        !Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > 64 ||
        !Array.isArray(files) || files.length === 0) {
      return new Response("invalid spec", { status: 400 });
    }

    const keys = [];
    for (let i = 0; i < chunkCount; i++) keys.push("__bootfi_stage_" + runId + "_" + i);
    try {
      const parts = [];
      let total = 0;
      for (const key of keys) {
        let buf = null;
        for (let attempt = 0; attempt < 5; attempt++) {
          buf = await env.STAGE_KV.get(key, "arrayBuffer");
          if (buf !== null) break;
          await new Promise((r) => setTimeout(r, 500));
        }
        if (buf === null) {
          return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "missing kv chunk " + key }] }), {
            status: 500, headers: { "Content-Type": "application/json" }
          });
        }
        const u8 = new Uint8Array(buf);
        parts.push(u8);
        total += u8.byteLength;
      }
      const joined = new Uint8Array(total);
      let off = 0;
      for (const p of parts) { joined.set(p, off); off += p.byteLength; }

      let expected = 0;
      for (const f of files) expected += Number(f.len || 0);
      if (expected !== total) {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "chunk size mismatch" }] }), {
          status: 500, headers: { "Content-Type": "application/json" }
        });
      }

      const metaObj = JSON.parse(String(metadataJson || "{}"));
      const putUrl = "https://api.cloudflare.com/client/v4/accounts/" + accountId + "/workers/scripts/" + scriptName;
      const sendUpload = async (meta) => {
        const fd = new FormData();
        fd.append("metadata", new Blob([JSON.stringify(meta)], { type: "application/json" }), "metadata.json");
        let pos = 0;
        for (const f of files) {
          const len = Number(f.len);
          const slice = joined.slice(pos, pos + len);
          pos += len;
          fd.append(f.name, new Blob([slice], { type: "application/javascript+module" }), f.name);
        }
        return await fetch(putUrl, {
          method: "PUT",
          headers: { "Authorization": "Bearer " + cfToken },
          body: fd
        });
      };

      let curMeta = { ...metaObj };
      let useMig = Boolean(tryWithMigration);
      if (useMig) {
        curMeta.migrations = { new_tag: "v1", new_sqlite_classes: ["GatewaySessionDO"] };
      } else {
        delete curMeta.migrations;
      }
      let resp = await sendUpload(curMeta);
      let text = await resp.text();
      if (!resp.ok) {
        let code = 0;
        let msgLow = "";
        try {
          const j = JSON.parse(text);
          code = Number(j?.errors?.[0]?.code || 0);
          msgLow = String(j?.errors?.[0]?.message || "").toLowerCase();
        } catch {}
        const retryNoMig = useMig && (resp.status === 412 || code === 10074 || code === 10063 || msgLow.includes("already"));
        const retryWithMig = !useMig && (code === 10061 || msgLow.includes("not configured to implement durable objects"));
        if (retryNoMig || retryWithMig) {
          curMeta = { ...metaObj };
          if (retryWithMig) curMeta.migrations = { new_tag: "v1", new_sqlite_classes: ["GatewaySessionDO"] };
          else delete curMeta.migrations;
          resp = await sendUpload(curMeta);
          text = await resp.text();
        }
      }
      return new Response(text, { status: resp.status, headers: { "Content-Type": "application/json" } });
    } finally {
      await Promise.allSettled(keys.map((k) => env.STAGE_KV.delete(k)));
    }
  }
};
""".trimStart()

    fun buildTempInstallerScriptName(scriptName: String): String {
        val base = scriptName.trim().lowercase().take(48).trimEnd('-').ifEmpty { "bootfi-gw" }
        return "$base-inst"
    }

    fun validateInstallerEdgeUrl(rawUrl: String, expectedHost: String): Boolean {
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (uri.userInfo != null) return false
        if (!uri.host.equals(expectedHost, ignoreCase = true)) return false
        return uri.rawPath == "/__install"
    }

    fun buildStagedInstallerMultipart(
        kvNamespaceId: String,
        installNonce: String,
        boundary: String = "----BootfiInstBoundary${randomHex(8)}",
    ): Pair<String, ByteArray> {
        val metadata = buildJsonObject {
            put("main_module", "installer.js")
            put("compatibility_date", CloudflareApiProvisioner.WORKER_COMPATIBILITY_DATE)
            put(
                "bindings",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("type", "kv_namespace")
                            put("name", "STAGE_KV")
                            put("namespace_id", kvNamespaceId.trim())
                        },
                    )
                    add(
                        buildJsonObject {
                            put("type", "plain_text")
                            put("name", "INSTALL_NONCE")
                            put("text", installNonce)
                        },
                    )
                },
            )
        }.toString()

        val out = ByteArrayOutputStream()
        val crlf = "\r\n".toByteArray(Charsets.UTF_8)
        fun writeAscii(s: String) = out.write(s.toByteArray(Charsets.UTF_8))

        writeAscii("--$boundary\r\n")
        writeAscii("Content-Disposition: form-data; name=\"metadata\"; filename=\"metadata.json\"\r\n")
        writeAscii("Content-Type: application/json\r\n\r\n")
        out.write(metadata.toByteArray(Charsets.UTF_8))
        out.write(crlf)

        writeAscii("--$boundary\r\n")
        writeAscii("Content-Disposition: form-data; name=\"installer.js\"; filename=\"installer.js\"\r\n")
        writeAscii("Content-Type: application/javascript+module\r\n\r\n")
        out.write(INSTALLER_JS.toByteArray(Charsets.UTF_8))
        out.write(crlf)
        writeAscii("--$boundary--\r\n")
        return "multipart/form-data; boundary=$boundary" to out.toByteArray()
    }

    fun uploadViaKvStagedInstaller(
        accountId: String,
        scriptName: String,
        subdomain: String,
        kvNamespaceId: String,
        apiToken: String,
        modules: Map<String, ByteArray>,
        proxyIpFallback: String?,
        tryWithMigration: Boolean,
        enableTrafficRelay: Boolean = false,
        transport: PersonalWorkerHttpTransport,
        delayMs: (Long) -> Unit,
        isCancelled: () -> Boolean,
        onStageUpdate: (ProvisionStageState) -> Unit,
        safeCfRequest: (String, String, String, String?, ByteArray?, Int) -> CloudflareApiProvisioner.CfRequestResult,
    ): StagedUploadResult {
        val sorted = modules.toSortedMap()
        val joinedOut = ByteArrayOutputStream()
        val filesJson = buildJsonArray {
            for ((name, bytes) in sorted) {
                joinedOut.write(bytes)
                add(
                    buildJsonObject {
                        put("name", name)
                        put("len", bytes.size)
                    },
                )
            }
        }
        val joinedBytes = joinedOut.toByteArray()
        val chunkCount = ((joinedBytes.size + STAGED_CHUNK_BYTES - 1) / STAGED_CHUNK_BYTES).coerceAtLeast(1)
        val runId = randomHex(6)
        val installNonce = randomHex(16)

        // 1. Upload 6 KiB chunks to KV (every HTTP payload << 16 KB).
        for (i in 0 until chunkCount) {
            if (isCancelled()) return StagedUploadResult(null, null, cancelled = true)
            val start = i * STAGED_CHUNK_BYTES
            val end = (start + STAGED_CHUNK_BYTES).coerceAtMost(joinedBytes.size)
            val slice = joinedBytes.copyOfRange(start, end)
            onStageUpdate(
                ProvisionStageState(
                    CloudflareProvisionStage.UPLOAD_WORKER,
                    ProvisionStepStatus.RUNNING,
                    "16 KB bypass · KV ${i + 1}/$chunkCount",
                ),
            )
            val kvUrl = "${CloudflareApiProvisioner.API_BASE}/accounts/$accountId/storage/kv/namespaces/$kvNamespaceId/values/__bootfi_stage_${runId}_$i?expiration_ttl=$CHUNK_TTL_SECONDS"
            var putRes = safeCfRequest("PUT", kvUrl, apiToken, "application/octet-stream", slice, 12_000)
            if (putRes.response == null && !isCancelled()) {
                delayMs(400L)
                putRes = safeCfRequest("PUT", kvUrl, apiToken, "application/octet-stream", slice, 12_000)
            }
            val resp = putRes.response ?: return StagedUploadResult(null, putRes.networkError ?: "KV chunk $i failed")
            if (resp.statusCode !in 200..299) {
                return StagedUploadResult(resp, null)
            }
        }

        // 2. Upload tiny (~2.3 KB) temporary installer Worker.
        if (isCancelled()) return StagedUploadResult(null, null, cancelled = true)
        val tmpScriptName = buildTempInstallerScriptName(scriptName)
        val tmpScriptUrl = "${CloudflareApiProvisioner.API_BASE}/accounts/$accountId/workers/scripts/$tmpScriptName"
        val (instCt, instBody) = buildStagedInstallerMultipart(kvNamespaceId, installNonce)
        val instUpload = safeCfRequest("PUT", tmpScriptUrl, apiToken, instCt, instBody, 15_000)
        val instResp = instUpload.response ?: return StagedUploadResult(null, instUpload.networkError ?: "installer upload failed")
        if (instResp.statusCode !in 200..299) {
            return StagedUploadResult(instResp, null)
        }

        try {
            if (isCancelled()) return StagedUploadResult(null, null, cancelled = true)
            val enableBody = """{"enabled":true}""".toByteArray(Charsets.UTF_8)
            val subEnable = safeCfRequest("POST", "$tmpScriptUrl/subdomain", apiToken, "application/json", enableBody, 12_000)
            val subResp = subEnable.response ?: return StagedUploadResult(null, subEnable.networkError ?: "installer subdomain enable failed")
            if (subResp.statusCode !in 200..299) {
                return StagedUploadResult(subResp, null)
            }

            onStageUpdate(
                ProvisionStageState(
                    CloudflareProvisionStage.UPLOAD_WORKER,
                    ProvisionStepStatus.RUNNING,
                    "16 KB bypass · edge install",
                ),
            )
            val installerHost = "$tmpScriptName.$subdomain.workers.dev"
            val installerUrl = "https://$installerHost/__install"
            if (!validateInstallerEdgeUrl(installerUrl, installerHost)) {
                return StagedUploadResult(null, "invalid_installer_url")
            }
            val metadataJson = CloudflareApiProvisioner.buildWorkerMetadataJson(
                kvNamespaceId = kvNamespaceId,
                proxyIpFallback = proxyIpFallback,
                includeInitialSqliteMigration = tryWithMigration,
                enableTrafficRelay = enableTrafficRelay,
            )
            val invokeBody = buildJsonObject {
                put("accountId", accountId)
                put("scriptName", scriptName)
                put("runId", runId)
                put("chunkCount", chunkCount)
                put("tryWithMigration", tryWithMigration)
                put("metadataJson", metadataJson)
                put("files", filesJson)
            }.toString().toByteArray(Charsets.UTF_8)

            val headers = linkedMapOf(
                "X-Install-Nonce" to installNonce,
                "X-CF-Token" to apiToken,
                "Content-Type" to "application/json",
                "Accept" to "application/json",
                "User-Agent" to "BootFI-AutoDeploy/1.0",
            )

            var lastResp: PersonalWorkerHttpResponse? = null
            var lastErr: String? = null
            for (attempt in 0 until 4) {
                if (isCancelled()) return StagedUploadResult(null, null, cancelled = true)
                if (attempt > 0) delayMs(1_500L)
                val execRes = runCatching {
                    transport.execute("POST", installerUrl, headers, invokeBody, 25_000)
                }
                val r = execRes.getOrNull()
                if (r != null) {
                    if (r.statusCode !in PROPAGATION_RETRY_CODES) {
                        return StagedUploadResult(r, null)
                    }
                    lastResp = r
                    lastErr = "HTTP ${r.statusCode}"
                } else {
                    lastErr = execRes.exceptionOrNull()?.let { CloudflareApiProvisioner.sanitizeNetworkError(it, apiToken) }
                }
            }
            return StagedUploadResult(lastResp, lastErr ?: "installer_invoke_failed")
        } finally {
            runCatching {
                safeCfRequest("DELETE", tmpScriptUrl, apiToken, null, null, 10_000)
            }
        }
    }

    private fun randomHex(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
