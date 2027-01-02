import { verifyBearerToken } from "./auth.js";
import {
  handleBootstrap,
  handleDiag,
  handleProfileSync,
  handleTurnCredentials,
  handleUpdates,
} from "./diag_updates_turn.js";
import { handleDoh } from "./doh.js";
import { neutralNotFoundResponse, safeJsonResponse } from "./http_utils.js";
import { handleTelegramWs } from "./relay_tg_ws.js";
import { TelemetrySessionDO } from "./telemetry_do.js";
import {
  handleTelemetryCoverage,
  handleTelemetryIngest,
  handleTelemetryPriors,
} from "./telemetry_priors.js";

export { TelemetrySessionDO as GatewaySessionDO };

function buildCleanCapabilitiesPayload(request, env) {
  const hasDo = Boolean(env?.SESSION_DO);
  const hasR2 = Boolean(env?.GATEWAY_BUCKET);
  const hasKv = Boolean(env?.GATEWAY_KV);
  const hasTurn = Boolean(env?.CF_TURN_TOKEN_ID && env?.CF_TURN_API_TOKEN);
  return {
    ok: true,
    service: "edge-sync-service",
    profile: "cf_service_clean",
    version: "1.0.0",
    capabilities: {
      wss_relay: false,
      telegram_ws: true,
      vless_ws: false,
      xhttp_h2: false,
      xhttp_packet_up: false,
      xdrive_bxd1: false,
      private_doh: true,
      diag_beacon: true,
      telemetry_priors: hasDo || hasR2,
      update_mirror: true,
      turn_credentials: hasTurn,
      profile_sync: hasR2 || hasKv,
      bootstrap_mirror: hasR2 || hasKv,
      proxy_pool: false,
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

function strictEnv(env) {
  return {
    ...env,
    STRICT_AUTH: "true",
    TG_REQUIRE_SECRET: "true",
  };
}

export default {
  async fetch(request, env, _ctx) {
    const sEnv = strictEnv(env);
    const url = new URL(request.url);
    const path = url.pathname;

    if (sEnv?.GATEWAY_RATE_LIMITER && typeof sEnv.GATEWAY_RATE_LIMITER.limit === "function") {
      const ip = request.headers.get("cf-connecting-ip") || "unknown";
      const rl = await sEnv.GATEWAY_RATE_LIMITER.limit({ key: `${path.split("/")[1] || "root"}:${ip}` });
      if (!rl || rl.success !== true) {
        return neutralNotFoundResponse();
      }
    }

    // Sub-token-authenticated endpoints (neutral 404 on missing/invalid secret).
    if (path === "/apiws" || path.startsWith("/apiws/")) {
      return handleTelegramWs(request, url, sEnv);
    }
    if (path === "/dns-query" || path.startsWith("/dns-query/")) {
      const res = await handleDoh(request, url, sEnv);
      return res.status === 401 || res.status === 500 ? neutralNotFoundResponse() : res;
    }

    // All remaining endpoints strictly require Bearer RELAY_TOKEN; unauthenticated probes get neutral 404.
    const auth = await verifyBearerToken(request, sEnv);
    if (!auth.ok) {
      return neutralNotFoundResponse();
    }

    if (request.method === "GET" && path === "/health") {
      return safeJsonResponse({
        ok: true,
        profile: "cf_service_clean",
        version: "1.0.0",
        do_bound: Boolean(sEnv?.SESSION_DO),
        r2_bound: Boolean(sEnv?.GATEWAY_BUCKET),
        kv_bound: Boolean(sEnv?.GATEWAY_KV),
        turn_configured: Boolean(sEnv?.CF_TURN_TOKEN_ID && sEnv?.CF_TURN_API_TOKEN),
      });
    }
    if (request.method === "GET" && path === "/capabilities") {
      return safeJsonResponse(buildCleanCapabilitiesPayload(request, sEnv));
    }
    if (path.startsWith("/diag/")) {
      return handleDiag(request, url, sEnv);
    }
    if (path.startsWith("/updates/")) {
      return handleUpdates(request, url, sEnv);
    }
    if (path === "/turn/credentials") {
      return handleTurnCredentials(request, sEnv);
    }
    if (path === "/sync/profile") {
      return handleProfileSync(request, sEnv);
    }
    if (path === "/bootstrap/latest") {
      return handleBootstrap(sEnv);
    }
    if (path === "/v1/telemetry" || path === "/v2/telemetry") {
      return handleTelemetryIngest(request, sEnv);
    }
    if (request.method === "GET" && path === "/v2/coverage") {
      return handleTelemetryCoverage(sEnv);
    }
    if (request.method === "GET" && path === "/v2/priors") {
      return handleTelemetryPriors(request, url, sEnv);
    }

    return neutralNotFoundResponse();
  },
};
