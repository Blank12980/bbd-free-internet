package org.bootfi.android.ui.components

import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import org.bootfi.android.data.PersonalWorkerUrlValidator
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

internal fun normalizePersonalWorkerBaseUrl(raw: String): String? =
    PersonalWorkerUrlValidator.normalizeBaseUrl(raw)

internal fun normalizeWorkerEndpoint(raw: String, kind: String): String {
    val clean = raw.trim().trimEnd('/')
    if (clean.isEmpty()) return ""
    if (kind == "universal") {
        return normalizePersonalWorkerBaseUrl(clean) ?: clean
    }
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
    "universal" -> """
// BootFI Universal Personal Worker (Quick-Deploy Edition)
// For Durable Object features (XHTTP packet-up, XDRIVE BXD1, ASN Priors),
// R2/KV E2EE Profile Sync, and TURN credentials, deploy workers/personal-gateway/ via Wrangler.
// Secret: npx wrangler secret put RELAY_TOKEN (optional var: DEFAULT_PROXYIP)
import { connect } from "cloudflare:sockets";

const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);
const ALLOWED_TG_RE = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;
const GITHUB_REPO_DEFAULT = "Blank12980/bbd-free-internet";
const SAFE_TAG_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SAFE_FILE_RE = /^(?:SHA256SUMS\.txt|[A-Za-z0-9_.-]+\.apk)$/;
const DIAG_20KB = new Uint8Array(20480).map((_, i) => 0x41 + (i % 26));

function isPrivateHost(host) {
  const h = (host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return !h || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") ||
    h.startsWith("127.") || h.startsWith("10.") || h.startsWith("0.") ||
    h.startsWith("192.168.") || h.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h) ||
    h === "::1" || h === "::" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:");
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function safeEq(a, b) {
  const [ha, hb] = await Promise.all([sha256Hex(a), sha256Hex(b)]);
  let diff = ha.length ^ hb.length;
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

async function checkBearer(req, env) {
  const expected = (env.RELAY_TOKEN || "").trim();
  if (!expected) return true;
  const auth = req.headers.get("Authorization") || "";
  return await safeEq(auth, "Bearer " + expected);
}

async function checkSubToken(candidate, domain, env) {
  const master = (env.RELAY_TOKEN || "").trim();
  if (!master) return true;
  const expected = (await sha256Hex(domain + ":" + master)).slice(0, 24);
  return await safeEq(candidate || "", expected);
}

async function openUpstream(host, port, proxyIp) {
  try {
    const s = connect({ hostname: host, port });
    await s.opened;
    return s;
  } catch (err) {
    if (!proxyIp) throw err;
    const parts = proxyIp.trim().split(":");
    const pHost = parts[0];
    const pPort = Number(parts[1] || "443");
    if (isPrivateHost(pHost) || !(pPort >= 1 && pPort <= 65535 && pPort !== 25)) throw err;
    const s = connect({ hostname: pHost, port: pPort });
    await s.opened;
    return s;
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === "/health") {
      return Response.json({ ok: true, service: "bootfi-personal-gateway", version: "1.0.0" });
    }
    if (p === "/capabilities") {
      if (!(await checkBearer(req, env))) return new Response("Unauthorized", { status: 401 });
      return Response.json({
        ok: true,
        service: "bootfi-personal-gateway",
        version: "1.0.0",
        capabilities: {
          wss_relay: true, telegram_ws: true, xhttp_h2: true,
          xhttp_packet_up: false, xdrive_bxd1: false, private_doh: true,
          diag_beacon: true, telemetry_priors: false, update_mirror: true,
          turn_credentials: false, profile_sync: false
        },
        bindings: { session_do: false, r2: false, kv: false, turn: false },
        edge: { asn: req.cf?.asn ?? null, country: req.cf?.country ?? null, colo: req.cf?.colo ?? null }
      });
    }
    if (p === "/diag/meta") {
      return Response.json({ ok: true, ts_ms: Date.now(), cf: { asn: req.cf?.asn ?? null, country: req.cf?.country ?? null, colo: req.cf?.colo ?? null } });
    }
    if (p === "/diag/20kb") {
      return new Response(DIAG_20KB, { status: 200, headers: { "content-type": "application/octet-stream", "cache-control": "no-store" } });
    }
    if (p === "/apiws" || p.startsWith("/apiws/")) {
      const secret = p.startsWith("/apiws/") ? p.slice(7) : "";
      if (secret && !(await checkSubToken(secret, "bootfi-tg-v1", env))) return new Response("Forbidden", { status: 403 });
      if ((req.headers.get("Upgrade") || "").toLowerCase() !== "websocket") return new Response("Expected WebSocket", { status: 426 });
      const dst = (url.searchParams.get("dst") || req.headers.get("X-Target-Host") || "kws2.web.telegram.org").trim();
      if (!ALLOWED_TG_RE.test(dst)) return new Response("Forbidden", { status: 403 });
      const headers = new Headers(req.headers);
      headers.set("Host", dst);
      headers.set("Origin", "https://web.telegram.org");
      headers.delete("X-Target-Host");
      return fetch("https://" + dst + "/apiws", new Request(req, { headers }));
    }
    if (p === "/dns-query" || p.startsWith("/dns-query/")) {
      const secret = p.startsWith("/dns-query/") ? p.slice(11) : "";
      const ok = secret ? await checkSubToken(secret, "bootfi-doh-v1", env) : await checkBearer(req, env);
      if (!ok) return new Response("Unauthorized", { status: 401 });
      const up = "https://cloudflare-dns.com/dns-query" + url.search;
      return fetch(up, { method: req.method, headers: { accept: "application/dns-message", "content-type": "application/dns-message" }, body: req.method === "POST" ? req.body : undefined });
    }
    if (p === "/tunnel") {
      if (!(await checkBearer(req, env))) return new Response("Unauthorized", { status: 401 });
      if ((req.headers.get("Upgrade") || "").toLowerCase() !== "websocket") return new Response("Expected WebSocket", { status: 426 });
      const host = (url.searchParams.get("dst") || url.searchParams.get("host") || req.headers.get("X-Target-Host") || "").trim();
      const port = Number(url.searchParams.get("port") || req.headers.get("X-Target-Port") || "443");
      if (isPrivateHost(host) || !ALLOWED_PORTS.has(port)) return new Response("Forbidden", { status: 403 });
      const sock = await openUpstream(host, port, url.searchParams.get("proxyip") || env.DEFAULT_PROXYIP);
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      const writer = sock.writable.getWriter();
      server.addEventListener("message", (ev) => {
        const d = typeof ev.data === "string" ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data);
        writer.write(d).catch(() => server.close(1011));
      });
      server.addEventListener("close", () => writer.close().catch(() => {}));
      (async () => {
        const r = sock.readable.getReader();
        try {
          while (true) {
            const { value, done } = await r.read();
            if (done) break;
            if (value) server.send(value);
          }
          server.close(1000);
        } catch { server.close(1011); }
      })();
      return new Response(null, { status: 101, webSocket: client });
    }
    if (p === "/xhttp" && req.method === "POST") {
      if (!(await checkBearer(req, env))) return new Response("Unauthorized", { status: 401 });
      const host = (url.searchParams.get("dst") || url.searchParams.get("host") || "").trim();
      const port = Number(url.searchParams.get("port") || "443");
      if (isPrivateHost(host) || !ALLOWED_PORTS.has(port)) return new Response("Forbidden", { status: 403 });
      const sock = await openUpstream(host, port, url.searchParams.get("proxyip") || env.DEFAULT_PROXYIP);
      if (req.body) req.body.pipeTo(sock.writable).catch(() => {});
      return new Response(sock.readable, { status: 200, headers: { "content-type": "application/octet-stream", "cache-control": "no-store" } });
    }
    if (p.startsWith("/updates/")) {
      if (!(await checkBearer(req, env))) return new Response("Unauthorized", { status: 401 });
      const repo = (env.GITHUB_REPO || GITHUB_REPO_DEFAULT).trim();
      if (p === "/updates/latest" || p === "/updates/releases") {
        const gh = p.endsWith("/latest") ? "/releases/latest" : "/releases?per_page=10";
        const resp = await fetch("https://api.github.com/repos/" + repo + gh, { headers: { accept: "application/vnd.github+json", "user-agent": "BootFI-Worker/1.0" } });
        if (!resp.ok) return new Response("Upstream error", { status: 502 });
        const rewrite = (rel) => !rel?.assets ? rel : ({ ...rel, assets: rel.assets.map((a) => SAFE_FILE_RE.test(a.name) && SAFE_TAG_RE.test(rel.tag_name) ? ({ ...a, browser_download_url: url.origin + "/updates/asset/" + encodeURIComponent(rel.tag_name) + "/" + encodeURIComponent(a.name) }) : a) });
        const data = await resp.json();
        return Response.json(Array.isArray(data) ? data.map(rewrite) : rewrite(data));
      }
      if (p.startsWith("/updates/asset/")) {
        const parts = p.slice(15).split("/");
        const tag = decodeURIComponent(parts[0] || "");
        const file = decodeURIComponent(parts[1] || "");
        if (!SAFE_TAG_RE.test(tag) || !SAFE_FILE_RE.test(file) || tag.includes("..") || file.includes("..")) return new Response("Forbidden", { status: 403 });
        const resp = await fetch("https://github.com/" + repo + "/releases/download/" + encodeURIComponent(tag) + "/" + encodeURIComponent(file), { headers: { "user-agent": "BootFI-Worker/1.0" }, redirect: "follow" });
        return new Response(resp.body, { status: resp.status, headers: { "content-type": file === "SHA256SUMS.txt" ? "text/plain; charset=utf-8" : "application/vnd.android.package-archive" } });
      }
    }
    return new Response("Not Found", { status: 404 });
  }
};
""".trimIndent()
    "tg_ws" -> """
// Tip: for secret-path /apiws/<sub-token>, deploy the Universal Worker (workers/personal-gateway/).
const ALLOWED_DST = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;
export default {
  async fetch(req) {
    const url = new URL(req.url);
    const upgrade = (req.headers.get("Upgrade") || "").toLowerCase();
    if ((url.pathname === "/apiws" || url.pathname.startsWith("/apiws/")) && upgrade === "websocket") {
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
    "cf_xhttp" -> """
// BootFI XHTTP stream-one (H2) Relay Worker
// Configure secret: npx wrangler secret put RELAY_TOKEN
import { connect } from "cloudflare:sockets";

const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);

function isPrivateHost(host) {
  const h = (host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return !h || h === "localhost" || h.endsWith(".local") ||
    h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h === "::1" || h.startsWith("fc") || h.startsWith("fd");
}

async function safeEq(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export default {
  async fetch(req, env) {
    if (env.RELAY_TOKEN) {
      const ok = await safeEq(req.headers.get("Authorization") || "", "Bearer " + env.RELAY_TOKEN);
      if (!ok) return new Response("Unauthorized", { status: 401 });
    }
    const url = new URL(req.url);
    if (url.pathname !== "/xhttp" || req.method !== "POST") {
      return new Response("Not Found", { status: 404 });
    }
    const host = (url.searchParams.get("dst") || url.searchParams.get("host") || "").trim();
    const port = Number(url.searchParams.get("port") || "443");
    if (isPrivateHost(host) || !ALLOWED_PORTS.has(port)) {
      return new Response("Forbidden", { status: 403 });
    }
    let sock;
    try {
      sock = connect({ hostname: host, port });
      await sock.opened;
    } catch (err) {
      const p = (url.searchParams.get("proxyip") || env.DEFAULT_PROXYIP || "").trim();
      if (!p) return new Response("Upstream failed", { status: 502 });
      const [pHost, pPort] = p.split(":");
      sock = connect({ hostname: pHost, port: Number(pPort || "443") });
      await sock.opened;
    }
    if (req.body) req.body.pipeTo(sock.writable).catch(() => {});
    return new Response(sock.readable, {
      status: 200,
      headers: { "content-type": "application/octet-stream", "cache-control": "no-store" },
    });
  },
};
""".trimIndent()
    "cf_xdrive" -> """
// XDRIVE (BXD1 ring-buffer) requires a SQLite-backed Durable Object (SESSION_DO).
// Paste-only Workers cannot bind Durable Objects; deploy via Wrangler CLI:
//
//   cd workers/personal-gateway
//   npx wrangler secret put RELAY_TOKEN
//   npx wrangler deploy
//
// Endpoint templates auto-configured by BootFI:
//   PUT    https://<worker>/xdrive/up/{sid}/{slot}
//   GET    https://<worker>/xdrive/dn/{sid}/{slot}
//   DELETE https://<worker>/xdrive/dn/{sid}/{slot}
""".trimIndent()
    else -> """
// BootFI WSS Relay Worker (cloudflare:sockets)
// Configure secret: npx wrangler secret put RELAY_TOKEN
import { connect } from "cloudflare:sockets";

const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);

function isPrivateHost(host) {
  const h = (host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return !h || h === "localhost" || h.endsWith(".local") ||
    h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:");
}

async function safeEq(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export default {
  async fetch(req, env) {
    if ((req.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }
    if (env.RELAY_TOKEN) {
      const ok = await safeEq(req.headers.get("Authorization") || "", "Bearer " + env.RELAY_TOKEN);
      if (!ok) return new Response("Unauthorized", { status: 401 });
    }
    const url = new URL(req.url);
    const host = (url.searchParams.get("dst") || url.searchParams.get("host") || req.headers.get("X-Target-Host") || "").trim();
    const port = Number(url.searchParams.get("port") || req.headers.get("X-Target-Port") || "443");
    if (isPrivateHost(host) || !ALLOWED_PORTS.has(port)) {
      return new Response("Forbidden target", { status: 403 });
    }
    let sock;
    try {
      sock = connect({ hostname: host, port });
      await sock.opened;
    } catch (err) {
      const p = (url.searchParams.get("proxyip") || env.DEFAULT_PROXYIP || "").trim();
      if (!p) return new Response("Upstream failed", { status: 502 });
      const [pHost, pPort] = p.split(":");
      sock = connect({ hostname: pHost, port: Number(pPort || "443") });
      await sock.opened;
    }
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    const writer = sock.writable.getWriter();
    server.addEventListener("message", (ev) => {
      const d = typeof ev.data === "string" ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data);
      writer.write(d).catch(() => server.close(1011));
    });
    server.addEventListener("close", () => writer.close().catch(() => {}));
    (async () => {
      const reader = sock.readable.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value) server.send(value);
        }
        server.close(1000);
      } catch { server.close(1011); }
    })();
    return new Response(null, { status: 101, webSocket: client });
  },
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
