package org.bootfi.android.ui.components

import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import java.security.SecureRandom

enum class WizardView {
    HUB,
    CF_WORKER,
    SMART_IMPORT,
    PROXY,
    VPN,
    WARP,
    SUBSCRIPTIONS,
}

internal fun generateRelayToken(): String {
    val bytes = ByteArray(18)
    SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
}

internal fun normalizeWorkerEndpoint(raw: String, kind: String): String {
    val clean = raw.trim().trimEnd('/')
    if (clean.isEmpty()) return ""
    if (kind == "cf_telemetry") {
        return when {
            clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
            clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
            else -> "https://$clean"
        }
    }
    if (kind == "cf_xhttp" || kind == "cf_xdrive") {
        val httpsUrl = when {
            clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
            clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
            clean.startsWith("wss://", ignoreCase = true) -> "https://" + clean.substring(6)
            else -> "https://$clean"
        }
        val targetPath = if (kind == "cf_xhttp") "/xhttp" else "/xdrive"
        return if (httpsUrl.substringAfter("https://").contains('/')) httpsUrl else "$httpsUrl$targetPath"
    }
    val withScheme = when {
        clean.startsWith("https://", ignoreCase = true) -> "https://" + clean.substring(8)
        clean.startsWith("http://", ignoreCase = true) -> "https://" + clean.substring(7)
        clean.startsWith("wss://", ignoreCase = true) -> "wss://" + clean.substring(6)
        else -> "https://$clean"
    }
    val ws = withScheme.replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "wss://")
    val targetPath = when (kind) {
        "tg_ws" -> "/apiws"
        else -> "/tunnel"
    }
    return if (ws.substringAfter("wss://").contains('/')) ws else "$ws$targetPath"
}

internal fun isPrivateOrLoopbackHost(host: String): Boolean {
    val h = host.trim().lowercase()
    return h == "localhost" ||
        h == "127.0.0.1" ||
        h == "::1" ||
        h.startsWith("10.") ||
        h.startsWith("192.168.") ||
        Regex("^172\\.(1[6-9]|2\\d|3[01])\\.").containsMatchIn(h)
}

internal fun parseProxyQuickPaste(raw: String): List<String>? {
    val t = raw.trim()
    if (t.isEmpty()) return null
    val atIdx = t.lastIndexOf('@')
    if (atIdx > 0 && atIdx < t.lastIndex) {
        val creds = t.substring(0, atIdx)
        val addr = t.substring(atIdx + 1)
        val cParts = creds.split(':', limit = 2)
        val aParts = addr.split(':', limit = 2)
        if (aParts.size == 2) {
            return listOf(aParts[0], aParts[1], cParts.getOrElse(0) { "" }, cParts.getOrElse(1) { "" })
        }
    }
    val parts = t.split(':')
    return if (parts.size >= 2) {
        listOf(parts[0], parts[1], parts.getOrElse(2) { "" }, if (parts.size >= 4) parts.drop(3).joinToString(":") else "")
    } else null
}

internal fun cfWorkerJsTemplate(kind: String): String = when (kind) {
    "tg_ws" -> """
const ALLOWED_DST = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;
export default {
  async fetch(req) {
    const url = new URL(req.url);
    const upgrade = (req.headers.get("Upgrade") || "").toLowerCase();
    if (url.pathname === "/apiws" && upgrade === "websocket") {
      const dst = (url.searchParams.get("dst") || req.headers.get("X-Target-Host") || "kws2.web.telegram.org").trim();
      if (!ALLOWED_DST.test(dst)) return new Response("Forbidden", { status: 403 });
      const headers = new Headers(req.headers);
      headers.set("Host", dst);
      headers.set("Origin", "https://web.telegram.org");
      headers.delete("X-Target-Host");
      return fetch("https://" + dst + "/apiws", new Request(req, { headers }));
    }
    return new Response("BootFI TG WS OK", { status: 200 });
  }
};
""".trimIndent()
    "cf_telemetry" -> """
// Production multi-ASN ingest worker: workers/telemetry-ingest/src/index.js
const MAX_BODY_BYTES = 98304;
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    if (url.pathname !== "/v2/telemetry") return new Response("Not Found", { status: 404 });
    const declared = Number(req.headers.get("Content-Length") || "0");
    if (declared > MAX_BODY_BYTES) return new Response("Payload Too Large", { status: 413 });
    const body = await req.arrayBuffer();
    if (body.byteLength === 0 || body.byteLength > MAX_BODY_BYTES) {
      return new Response("Invalid Payload Size", { status: body.byteLength === 0 ? 400 : 413 });
    }
    const enc = req.headers.get("Content-Encoding");
    const key = "dpi/v2/" + Date.now() + (enc === "gzip" ? ".json.gz" : ".json");
    const httpMetadata = { contentType: "application/json" };
    if (enc === "gzip") httpMetadata.contentEncoding = "gzip";
    await env.TELEMETRY_BUCKET.put(key, body, { httpMetadata });
    return Response.json({ ok: true, key });
  }
};
""".trimIndent()
    else -> """
// Configure secret via: npx wrangler secret put RELAY_TOKEN
// See docs/ and workers/ for full WSS / XHTTP / XDrive relay deployment templates.
export default {
  async fetch(req, env) {
    if (!env.RELAY_TOKEN) {
      return new Response("RELAY_TOKEN secret is not configured", { status: 500 });
    }
    const auth = req.headers.get("Authorization") || "";
    if (auth !== "Bearer " + env.RELAY_TOKEN) {
      return new Response("Unauthorized", { status: 401 });
    }
    return new Response("Replace with full BootFI relay implementation from repo docs", { status: 501 });
  }
};
""".trimIndent()
}

internal data class HubCardSpec(
    val view: WizardView,
    val titleRu: String,
    val titleEn: String,
    val subRu: String,
    val subEn: String,
    val icon: ImageVector,
    val tint: Color,
)
