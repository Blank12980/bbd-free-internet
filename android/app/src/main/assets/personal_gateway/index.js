import { verifyBearerToken } from "./auth.js";
import {
  handleBootstrap,
  handleDiag,
  handleProfileSync,
  handleProxyPool,
  handleTurnCredentials,
  handleUpdates,
  refreshProxyPoolScheduled,
} from "./diag_updates_turn.js";
import { handleDoh } from "./doh.js";
import { neutralNotFoundResponse, safeJsonResponse } from "./http_utils.js";
import { handleVlessWs } from "./relay_vless.js";
import { handleTelegramWs, handleWssTunnel } from "./relay_wss.js";
import { handleXdrive, handleXhttp } from "./relay_xhttp.js";
import { GatewaySessionDO } from "./session_do.js";
import {
  handleTelemetryCoverage,
  handleTelemetryIngest,
  handleTelemetryPriors,
} from "./telemetry_priors.js";

export { GatewaySessionDO };

function buildCapabilitiesPayload(request, env) {
  const hasDo = Boolean(env?.SESSION_DO);
  const hasR2 = Boolean(env?.GATEWAY_BUCKET);
  const hasKv = Boolean(env?.GATEWAY_KV);
  const hasTurn = Boolean(env?.CF_TURN_TOKEN_ID && env?.CF_TURN_API_TOKEN);
  return {
    ok: true,
    service: "bootfi-personal-gateway",
    version: "1.0.0",
    capabilities: {
      wss_relay: true,
      telegram_ws: true,
      vless_ws: true,
      xhttp_h2: true,
      xhttp_packet_up: hasDo,
      xdrive_bxd1: hasDo,
      private_doh: true,
      diag_beacon: true,
      telemetry_priors: hasDo || hasR2,
      update_mirror: true,
      turn_credentials: hasTurn,
      profile_sync: hasR2 || hasKv,
      bootstrap_mirror: hasR2 || hasKv,
      proxy_pool: true,
    },
    bindings: {
      session_do: hasDo,
      r2: hasR2,
      kv: hasKv,
      turn: hasTurn,
      rate_limiter: Boolean(env?.GATEWAY_RATE_LIMITER),
    },
    edge: {
      asn: typeof request.cf?.asn === "number" ? request.cf.asn : null,
      country: typeof request.cf?.country === "string" ? request.cf.country : null,
      colo: typeof request.cf?.colo === "string" ? request.cf.colo : null,
    },
  };
}

export default {
  async fetch(request, env, _ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const strictAuth = String(env?.STRICT_AUTH || "").toLowerCase() === "true";

    if (request.method === "GET" && path === "/health") {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return safeJsonResponse({
        ok: true,
        service: strictAuth ? "edge-relay-service" : "bootfi-personal-gateway",
        version: "1.0.0",
        do_bound: Boolean(env?.SESSION_DO),
        r2_bound: Boolean(env?.GATEWAY_BUCKET),
        kv_bound: Boolean(env?.GATEWAY_KV),
        turn_configured: Boolean(env?.CF_TURN_TOKEN_ID && env?.CF_TURN_API_TOKEN),
      });
    }

    if (request.method === "GET" && path === "/capabilities") {
      const auth = await verifyBearerToken(request, env);
      if (!auth.ok) {
        return strictAuth
          ? neutralNotFoundResponse()
          : safeJsonResponse({ ok: false, error: auth.error }, auth.status);
      }
      return safeJsonResponse(buildCapabilitiesPayload(request, env));
    }

    if (env?.GATEWAY_RATE_LIMITER && typeof env.GATEWAY_RATE_LIMITER.limit === "function") {
      const ip = request.headers.get("cf-connecting-ip") || "unknown";
      const rl = await env.GATEWAY_RATE_LIMITER.limit({ key: `${path.split("/")[1] || "root"}:${ip}` });
      if (!rl || rl.success !== true) {
        return safeJsonResponse({ ok: false, error: "rate_limited" }, 429);
      }
    }

    if (path === "/apiws" || path.startsWith("/apiws/")) {
      return handleTelegramWs(request, url, env);
    }
    if (path === "/tunnel") {
      return handleWssTunnel(request, url, env);
    }
    if (path === "/vless") {
      return handleVlessWs(request, url, env);
    }
    if (path === "/xhttp") {
      return handleXhttp(request, url, env);
    }
    if (path === "/xdrive" || path.startsWith("/xdrive/")) {
      return handleXdrive(request, url, env);
    }
    if (path === "/dns-query" || path.startsWith("/dns-query/")) {
      return handleDoh(request, url, env);
    }
    if (path.startsWith("/diag/")) {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return handleDiag(request, url, env);
    }
    if (path.startsWith("/updates/")) {
      return handleUpdates(request, url, env);
    }
    if (path === "/turn/credentials") {
      return handleTurnCredentials(request, env);
    }
    if (path === "/sync/profile") {
      return handleProfileSync(request, env);
    }
    if (path === "/bootstrap/latest") {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return handleBootstrap(env);
    }
    if (path === "/proxy-pool") {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return handleProxyPool(env);
    }
    if (path === "/v1/telemetry" || path === "/v2/telemetry") {
      return handleTelemetryIngest(request, env);
    }
    if (request.method === "GET" && path === "/v2/coverage") {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return handleTelemetryCoverage(env);
    }
    if (request.method === "GET" && path === "/v2/priors") {
      if (strictAuth) {
        const auth = await verifyBearerToken(request, env);
        if (!auth.ok) return neutralNotFoundResponse();
      }
      return handleTelemetryPriors(request, url, env);
    }

    return strictAuth ? neutralNotFoundResponse() : safeJsonResponse({ ok: false, error: "not_found" }, 404);
  },

  async scheduled(_controller, env, ctx) {
    const task = refreshProxyPoolScheduled(env);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(task);
    } else {
      await task;
    }
  },
};
