import { verifyBearerToken } from "./auth.js";
import {
  createWebSocketPairCompat,
  createWsUpgradeResponse,
  isPrivateOrDisallowedHost,
  parseHostPort,
  readBoundedBytes,
  safeJsonResponse,
} from "./http_utils.js";

const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SAFE_TAG_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SAFE_FILENAME_RE = /^(?:SHA256SUMS\.txt|[A-Za-z0-9_.-]+\.apk)$/;
const MAX_SYNC_PAYLOAD_BYTES = 262_144;
const SYNC_KEY = "sync/profile_e2ee_v1.json";
const BOOTSTRAP_KEY = "meta/bootstrap_v2.json";
const PROXY_POOL_KEY = "meta/proxy_pool.txt";

const DIAG_PAYLOAD_20KB = new Uint8Array(20_480);
for (let i = 0; i < DIAG_PAYLOAD_20KB.length; i += 1) {
  DIAG_PAYLOAD_20KB[i] = 0x41 + (i % 26);
}

export function handleDiag(request, url, env) {
  if (url.pathname === "/diag/meta") {
    return safeJsonResponse({
      ok: true,
      ts_ms: Date.now(),
      cf: {
        asn: typeof request.cf?.asn === "number" ? request.cf.asn : null,
        country: typeof request.cf?.country === "string" ? request.cf.country : null,
        colo: typeof request.cf?.colo === "string" ? request.cf.colo : null,
        tls_version: typeof request.cf?.tlsVersion === "string" ? request.cf.tlsVersion : null,
        http_protocol: typeof request.cf?.httpProtocol === "string" ? request.cf.httpProtocol : null,
        client_tcp_rtt:
          typeof request.cf?.clientTcpRtt === "number" ? request.cf.clientTcpRtt : null,
      },
    });
  }
  if (url.pathname === "/diag/20kb") {
    return new Response(DIAG_PAYLOAD_20KB, {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(DIAG_PAYLOAD_20KB.byteLength),
        "cache-control": "no-store",
        "x-bootfi-diag-bytes": String(DIAG_PAYLOAD_20KB.byteLength),
      },
    });
  }
  if (url.pathname === "/diag/ws") {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }
    const [client, server] = createWebSocketPairCompat(env);
    server.accept();
    server.addEventListener("message", (ev) => {
      try {
        server.send(ev.data);
      } catch {
        server.close(1011);
      }
    });
    return createWsUpgradeResponse(client, env);
  }
  return new Response("Not Found", { status: 404 });
}

function getPinnedGithubRepo(env) {
  const repo = (env?.GITHUB_REPO || "Blank12980/bbd-free-internet").trim();
  if (!GITHUB_REPO_RE.test(repo) || repo.includes("..")) return null;
  return repo;
}

function rewriteReleaseAssets(release, origin) {
  if (!release || typeof release !== "object") return release;
  const tag = typeof release.tag_name === "string" ? release.tag_name : "";
  if (!SAFE_TAG_RE.test(tag) || !Array.isArray(release.assets)) return release;
  return {
    ...release,
    assets: release.assets.map((asset) => {
      const name = typeof asset?.name === "string" ? asset.name : "";
      if (!SAFE_FILENAME_RE.test(name)) return asset;
      return {
        ...asset,
        browser_download_url: `${origin}/updates/asset/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`,
      };
    }),
  };
}

export async function handleUpdates(request, url, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const repo = getPinnedGithubRepo(env);
  if (!repo) {
    return safeJsonResponse({ ok: false, error: "invalid_github_repo_config" }, 500);
  }
  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  const ghHeaders = {
    accept: "application/vnd.github+json",
    "user-agent": "BootFI-Personal-Gateway/1.0",
  };

  if (url.pathname === "/updates/latest") {
    try {
      const upstream = await fetcher(`https://api.github.com/repos/${repo}/releases/latest`, {
        headers: ghHeaders,
        signal: AbortSignal.timeout(8000),
      });
      if (!upstream.ok) {
        return safeJsonResponse({ ok: false, error: `github_status_${upstream.status}` }, 502);
      }
      const data = await upstream.json();
      return safeJsonResponse(rewriteReleaseAssets(data, url.origin));
    } catch {
      return safeJsonResponse({ ok: false, error: "github_fetch_failed" }, 502);
    }
  }

  if (url.pathname === "/updates/releases") {
    try {
      const upstream = await fetcher(`https://api.github.com/repos/${repo}/releases?per_page=10`, {
        headers: ghHeaders,
        signal: AbortSignal.timeout(8000),
      });
      if (!upstream.ok) {
        return safeJsonResponse({ ok: false, error: `github_status_${upstream.status}` }, 502);
      }
      const list = await upstream.json();
      const rewritten = Array.isArray(list)
        ? list.map((r) => rewriteReleaseAssets(r, url.origin))
        : [];
      return safeJsonResponse(rewritten);
    } catch {
      return safeJsonResponse({ ok: false, error: "github_fetch_failed" }, 502);
    }
  }

  if (url.pathname.startsWith("/updates/asset/")) {
    const rest = url.pathname.slice("/updates/asset/".length).split("/");
    if (rest.length !== 2) {
      return safeJsonResponse({ ok: false, error: "invalid_asset_path" }, 400);
    }
    let tag;
    let filename;
    try {
      tag = decodeURIComponent(rest[0]);
      filename = decodeURIComponent(rest[1]);
    } catch {
      return safeJsonResponse({ ok: false, error: "invalid_asset_encoding" }, 400);
    }
    if (
      !SAFE_TAG_RE.test(tag) ||
      tag.includes("..") ||
      !SAFE_FILENAME_RE.test(filename) ||
      filename.includes("..") ||
      filename.includes("/") ||
      filename.includes("\\")
    ) {
      return safeJsonResponse({ ok: false, error: "forbidden_asset" }, 403);
    }

    const r2Key = `updates/${tag}/${filename}`;
    if (env?.GATEWAY_BUCKET && filename === "SHA256SUMS.txt") {
      try {
        const cached = await env.GATEWAY_BUCKET.get(r2Key);
        if (cached) {
          return new Response(cached.body ?? (await cached.text()), {
            status: 200,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "public, max-age=300",
            },
          });
        }
      } catch {
        // fall through to GitHub
      }
    }

    try {
      const ghUrl = `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(filename)}`;
      const upstream = await fetcher(ghUrl, {
        headers: { "user-agent": "BootFI-Personal-Gateway/1.0" },
        redirect: "follow",
        signal: AbortSignal.timeout(30_000),
      });
      if (!upstream.ok) {
        return safeJsonResponse({ ok: false, error: `asset_status_${upstream.status}` }, upstream.status === 404 ? 404 : 502);
      }
      // Stream response directly without buffering unbounded APK payloads in Worker memory.
      const headers = new Headers();
      headers.set(
        "content-type",
        filename === "SHA256SUMS.txt"
          ? "text/plain; charset=utf-8"
          : "application/vnd.android.package-archive",
      );
      const cl = upstream.headers.get("content-length");
      if (cl) headers.set("content-length", cl);
      headers.set("cache-control", "public, max-age=300");
      return new Response(upstream.body, { status: 200, headers });
    } catch {
      return safeJsonResponse({ ok: false, error: "asset_fetch_failed" }, 502);
    }
  }

  return new Response("Not Found", { status: 404 });
}

export async function handleTurnCredentials(request, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }
  const tokenId = typeof env?.CF_TURN_TOKEN_ID === "string" ? env.CF_TURN_TOKEN_ID.trim() : "";
  const apiToken = typeof env?.CF_TURN_API_TOKEN === "string" ? env.CF_TURN_API_TOKEN.trim() : "";
  if (!tokenId || !apiToken) {
    return safeJsonResponse({ ok: false, error: "turn_not_configured" }, 503);
  }
  let ttl = 3600;
  try {
    const body = await request.json();
    if (Number.isInteger(body?.ttl)) {
      ttl = Math.max(60, Math.min(86_400, body.ttl));
    }
  } catch {
    // default ttl
  }

  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  try {
    const resp = await fetcher(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(tokenId)}/credentials/generate-ice-servers`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ ttl }),
        signal: AbortSignal.timeout(8000),
      },
    );
    if (!resp.ok) {
      return safeJsonResponse({ ok: false, error: `turn_api_status_${resp.status}` }, 502);
    }
    const data = await resp.json();
    const servers = Array.isArray(data?.iceServers)
      ? data.iceServers
      : data?.iceServers
        ? [data.iceServers]
        : [];
    const cred = servers.find((s) => s?.username && s?.credential);
    if (!cred) {
      return safeJsonResponse({ ok: false, error: "turn_response_missing_credentials" }, 502);
    }
    return safeJsonResponse({
      ok: true,
      host: "turn.cloudflare.com",
      udp_port: 443,
      tcp_port: 443,
      tls_port: 5349,
      username: String(cred.username),
      credential: String(cred.credential),
      ttl,
    });
  } catch {
    return safeJsonResponse({ ok: false, error: "turn_fetch_failed" }, 502);
  }
}

export async function handleProfileSync(request, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const hasR2 = Boolean(env?.GATEWAY_BUCKET);
  const hasKv = Boolean(env?.GATEWAY_KV);
  if (!hasR2 && !hasKv) {
    return safeJsonResponse({ ok: false, error: "sync_storage_not_bound" }, 501);
  }

  if (request.method === "PUT") {
    const res = await readBoundedBytes(request, MAX_SYNC_PAYLOAD_BYTES);
    if (!res.ok) return safeJsonResponse({ ok: false, error: res.error }, res.status);
    let envelope;
    try {
      envelope = JSON.parse(new TextDecoder().decode(res.bytes));
    } catch {
      return safeJsonResponse({ ok: false, error: "invalid_json" }, 400);
    }
    if (
      !envelope ||
      typeof envelope !== "object" ||
      envelope.schema !== "bootfi.e2ee-profile-sync/v1" ||
      typeof envelope.salt_b64 !== "string" ||
      typeof envelope.iv_b64 !== "string" ||
      typeof envelope.ciphertext_b64 !== "string"
    ) {
      return safeJsonResponse({ ok: false, error: "invalid_sync_envelope" }, 400);
    }
    const serialized = JSON.stringify({
      schema: "bootfi.e2ee-profile-sync/v1",
      salt_b64: envelope.salt_b64,
      iv_b64: envelope.iv_b64,
      ciphertext_b64: envelope.ciphertext_b64,
      updated_at_ms: Number(envelope.updated_at_ms) || Date.now(),
    });
    if (hasR2) {
      await env.GATEWAY_BUCKET.put(SYNC_KEY, serialized, {
        httpMetadata: { contentType: "application/json; charset=utf-8" },
      });
    } else {
      await env.GATEWAY_KV.put(SYNC_KEY, serialized);
    }
    return safeJsonResponse({ ok: true });
  }

  if (request.method === "GET") {
    let raw = null;
    if (hasR2) {
      const obj = await env.GATEWAY_BUCKET.get(SYNC_KEY);
      if (obj) raw = await (typeof obj.text === "function" ? obj.text() : new Response(obj.body).text());
    } else {
      raw = await env.GATEWAY_KV.get(SYNC_KEY);
    }
    if (!raw) {
      return safeJsonResponse({ ok: false, error: "sync_not_found" }, 404);
    }
    return new Response(raw, {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    });
  }

  if (request.method === "DELETE") {
    if (hasR2 && typeof env.GATEWAY_BUCKET.delete === "function") {
      await env.GATEWAY_BUCKET.delete(SYNC_KEY);
    }
    if (hasKv && typeof env.GATEWAY_KV.delete === "function") {
      await env.GATEWAY_KV.delete(SYNC_KEY);
    }
    return new Response(null, { status: 204 });
  }

  return new Response("Method Not Allowed", { status: 405 });
}

export async function handleBootstrap(env) {
  let raw = null;
  if (env?.GATEWAY_KV) {
    raw = await env.GATEWAY_KV.get(BOOTSTRAP_KEY);
  }
  if (!raw && env?.GATEWAY_BUCKET) {
    const obj = await env.GATEWAY_BUCKET.get(BOOTSTRAP_KEY);
    if (obj) {
      raw = await (typeof obj.text === "function" ? obj.text() : new Response(obj.body).text());
    }
  }
  if (!raw) {
    return safeJsonResponse({ ok: false, error: "bootstrap_not_found" }, 404);
  }
  return new Response(raw, {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "public, max-age=300",
    },
  });
}

export function filterPublicProxyLines(rawText, maxEntries = 128) {
  const out = [];
  for (const line of String(rawText || "").split(/[\r\n,]+/)) {
    if (out.length >= maxEntries) break;
    const clean = line.split("#")[0].trim();
    if (!clean) continue;
    const hp = parseHostPort(clean, 443);
    if (!hp || isPrivateOrDisallowedHost(hp.host)) continue;
    const normalized = hp.host.includes(":") ? `[${hp.host}]:${hp.port}` : `${hp.host}:${hp.port}`;
    if (!out.includes(normalized)) out.push(normalized);
  }
  return out;
}

export async function handleProxyPool(env) {
  let raw = "";
  if (env?.GATEWAY_KV) {
    raw = (await env.GATEWAY_KV.get(PROXY_POOL_KEY)) || "";
  }
  if (!raw && typeof env?.PROXYIP_POOL === "string" && env.PROXYIP_POOL.trim()) {
    raw = env.PROXYIP_POOL;
  }
  if (!raw && typeof env?.DEFAULT_PROXYIP === "string" && env.DEFAULT_PROXYIP.trim()) {
    raw = env.DEFAULT_PROXYIP;
  }
  const entries = filterPublicProxyLines(raw, 256);
  return new Response(entries.join("\n") + (entries.length ? "\n" : ""), {
    status: 200,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "public, max-age=300",
    },
  });
}

export async function refreshProxyPoolScheduled(env) {
  const srcUrl = typeof env?.PROXYIP_SOURCE_URL === "string" ? env.PROXYIP_SOURCE_URL.trim() : "";
  if (!srcUrl || !env?.GATEWAY_KV) return;
  if (!srcUrl.startsWith("https://")) return;
  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  try {
    const resp = await fetcher(srcUrl, { signal: AbortSignal.timeout(8000) });
    if (!resp.ok) return;
    const text = await resp.text();
    if (text.length > 262_144) return;
    const lines = filterPublicProxyLines(text, 256);
    if (lines.length > 0) {
      await env.GATEWAY_KV.put(PROXY_POOL_KEY, lines.join("\n"));
    }
  } catch {
    // ignore transient cron fetch error
  }
}
