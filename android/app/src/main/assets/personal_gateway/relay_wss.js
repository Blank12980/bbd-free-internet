import { verifyBearerToken } from "./auth.js";
import {
  createWebSocketPairCompat,
  createWsUpgradeResponse,
  safeJsonResponse,
} from "./http_utils.js";
import {
  openTcpWithProxyFallback,
  validateTarget,
} from "./net_guard.js";
export { handleTelegramWs } from "./relay_tg_ws.js";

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
