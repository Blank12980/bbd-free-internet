import { verifyBearerToken } from "./auth.js";
import { openTcpWithProxyFallback, safeJsonResponse, validateTarget } from "./net_guard.js";

function getSessionStub(env, key) {
  if (!env?.SESSION_DO || typeof env.SESSION_DO.idFromName !== "function") {
    return null;
  }
  return env.SESSION_DO.get(env.SESSION_DO.idFromName(key));
}

export async function handleXhttp(request, url, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const migrateUrl = typeof env?.MIGRATE_URL === "string" ? env.MIGRATE_URL.trim() : "";
  const extraHeaders = migrateUrl ? { "X-Bootfi-Migrate-Url": migrateUrl } : {};
  const seq = url.searchParams.get("seq");
  const sid = (url.searchParams.get("sid") || request.headers.get("X-Session-Id") || "").trim();

  // Stateless H2 stream-one: POST without `seq` streams request.body <-> upstream TCP directly.
  if (request.method === "POST" && !seq) {
    const rawHost = (url.searchParams.get("dst") || url.searchParams.get("host") || "").trim();
    const rawPort = Number(url.searchParams.get("port") || "443");
    const check = validateTarget(rawHost, rawPort, env);
    if (!check.ok) {
      return safeJsonResponse({ ok: false, error: check.error }, 403, extraHeaders);
    }
    let socket;
    try {
      ({ socket } = await openTcpWithProxyFallback(
        check.host,
        check.port,
        url.searchParams.get("proxyip"),
        env,
      ));
    } catch {
      return safeJsonResponse({ ok: false, error: "upstream_connect_failed" }, 502, extraHeaders);
    }

    if (request.body) {
      request.body.pipeTo(socket.writable).catch(() => {});
    } else {
      socket.writable.close().catch(() => {});
    }

    return new Response(socket.readable, {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "cache-control": "no-store",
        ...extraHeaders,
      },
    });
  }

  // Stateful HTTP/1.1 packet-up via GatewaySessionDO
  if (!sid || !/^[a-zA-Z0-9_-]{1,64}$/.test(sid)) {
    return safeJsonResponse({ ok: false, error: "invalid_session_id" }, 400, extraHeaders);
  }
  const stub = getSessionStub(env, `xhttp:${sid}`);
  if (!stub) {
    return safeJsonResponse(
      { ok: false, error: "durable_object_required_for_packet_up" },
      501,
      extraHeaders,
    );
  }
  return stub.fetch(request);
}

export async function handleXdrive(request, url, env) {
  const auth = await verifyBearerToken(request, env);
  if (!auth.ok) {
    return safeJsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  // Support /xdrive/{dir}/{sid}/{slot} and X-Session-Id header
  const parts = url.pathname.split("/").filter(Boolean);
  const pathSid = parts.length >= 3 ? parts[2] : "";
  const sid = (request.headers.get("X-Session-Id") || pathSid || "").trim();
  if (!sid || !/^[a-zA-Z0-9_-]{1,64}$/.test(sid)) {
    return safeJsonResponse({ ok: false, error: "invalid_session_id" }, 400);
  }
  const stub = getSessionStub(env, `xdrive:${sid}`);
  if (!stub) {
    return safeJsonResponse(
      { ok: false, error: "durable_object_required_for_xdrive" },
      501,
    );
  }
  return stub.fetch(request);
}
