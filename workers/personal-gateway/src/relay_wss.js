import { deriveSubToken, verifyBearerToken, verifySecretAgainstCandidates } from "./auth.js";
import {
  createWebSocketPairCompat,
  createWsUpgradeResponse,
  openTcpWithProxyFallback,
  safeJsonResponse,
  validateTarget,
} from "./net_guard.js";

const ALLOWED_TG_DST_RE =
  /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;

export async function handleTelegramWs(request, url, env) {
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
  }

  const secretSegment = url.pathname.startsWith("/apiws/")
    ? url.pathname.slice("/apiws/".length).trim()
    : "";
  const requireSecret = String(env?.TG_REQUIRE_SECRET || "").toLowerCase() === "true";

  if (secretSegment || requireSecret) {
    const relayToken = typeof env?.RELAY_TOKEN === "string" ? env.RELAY_TOKEN.trim() : "";
    if (!relayToken) {
      return safeJsonResponse({ ok: false, error: "relay_token_not_configured" }, 500);
    }
    const tgSub = await deriveSubToken(relayToken, "bootfi-tg-v1", 24);
    const valid = await verifySecretAgainstCandidates(secretSegment, [tgSub, relayToken]);
    if (!valid) {
      return safeJsonResponse({ ok: false, error: "unauthorized" }, 401);
    }
  }

  const rawDst = (
    url.searchParams.get("dst") ||
    request.headers.get("X-Target-Host") ||
    "kws2.web.telegram.org"
  ).trim();
  if (!ALLOWED_TG_DST_RE.test(rawDst)) {
    return safeJsonResponse({ ok: false, error: "forbidden_telegram_target" }, 403);
  }

  const targetUrl = `https://${rawDst}/apiws`;
  const headers = new Headers(request.headers);
  headers.set("Host", rawDst);
  headers.set("Origin", "https://web.telegram.org");
  headers.delete("X-Target-Host");
  headers.delete("Authorization");
  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  return fetcher(targetUrl, {
    method: request.method,
    headers,
  });
}

export async function handleWssTunnel(request, url, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
  }

  const rawHost = (
    url.searchParams.get("dst") ||
    url.searchParams.get("host") ||
    request.headers.get("X-Target-Host") ||
    ""
  ).trim();
  const rawPort = Number(
    url.searchParams.get("port") || request.headers.get("X-Target-Port") || "443",
  );
  const check = validateTarget(rawHost, rawPort, env);
  if (!check.ok) {
    return safeJsonResponse({ ok: false, error: check.error }, 403);
  }

  const proxyIpHint = url.searchParams.get("proxyip");
  let socket;
  try {
    ({ socket } = await openTcpWithProxyFallback(check.host, check.port, proxyIpHint, env));
  } catch {
    return safeJsonResponse({ ok: false, error: "upstream_connect_failed" }, 502);
  }

  const [client, server] = createWebSocketPairCompat(env);
  server.accept();

  const writer = socket.writable.getWriter();
  const encoder = new TextEncoder();
  let closed = false;

  const closeBoth = (code = 1000, reason = "") => {
    if (closed) return;
    closed = true;
    try {
      server.close(code, reason);
    } catch {
      // ignore
    }
    writer.close().catch(() => {});
  };

  server.addEventListener("message", (event) => {
    if (event.data instanceof ArrayBuffer) {
      writer.write(new Uint8Array(event.data)).catch(() => closeBoth(1011, "write_error"));
    } else if (event.data instanceof Uint8Array) {
      writer.write(event.data).catch(() => closeBoth(1011, "write_error"));
    } else if (typeof event.data === "string") {
      writer.write(encoder.encode(event.data)).catch(() => closeBoth(1011, "write_error"));
    }
  });

  server.addEventListener("close", () => closeBoth(1000, "client_close"));

  (async () => {
    const reader = socket.readable.getReader();
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          server.send(value);
        }
      }
      closeBoth(1000, "upstream_eof");
    } catch {
      closeBoth(1011, "upstream_read_error");
    }
  })();

  return createWsUpgradeResponse(client, env);
}
