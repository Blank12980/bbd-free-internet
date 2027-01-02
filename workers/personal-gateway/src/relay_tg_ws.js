import { deriveSubToken, verifySecretAgainstCandidates } from "./auth.js";
import { neutralNotFoundResponse, safeJsonResponse } from "./http_utils.js";

const ALLOWED_TG_DST_RE =
  /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;

/**
 * Pure fetch() WebSocket relay exclusively for Telegram web gateways — zero raw TCP sockets.
 */
export async function handleTelegramWs(request, url, env) {
  const strictAuth = String(env?.STRICT_AUTH || "").toLowerCase() === "true";
  const requireSecret =
    strictAuth || String(env?.TG_REQUIRE_SECRET || "").toLowerCase() === "true";

  const secretSegment = url.pathname.startsWith("/apiws/")
    ? url.pathname.slice("/apiws/".length).trim()
    : "";

  if (secretSegment || requireSecret) {
    const relayToken = typeof env?.RELAY_TOKEN === "string" ? env.RELAY_TOKEN.trim() : "";
    if (!relayToken) {
      return strictAuth
        ? neutralNotFoundResponse()
        : safeJsonResponse({ ok: false, error: "relay_token_not_configured" }, 500);
    }
    const tgSub = await deriveSubToken(relayToken, "bootfi-tg-v1", 24);
    const valid = await verifySecretAgainstCandidates(secretSegment, [tgSub, relayToken]);
    if (!valid) {
      return strictAuth
        ? neutralNotFoundResponse()
        : safeJsonResponse({ ok: false, error: "unauthorized" }, 401);
    }
  }

  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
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
