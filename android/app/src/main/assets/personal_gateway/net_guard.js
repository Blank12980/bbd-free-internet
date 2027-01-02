import {
  isPrivateOrDisallowedHost,
  parseHostPort,
} from "./http_utils.js";

export {
  createWebSocketPairCompat,
  createWsUpgradeResponse,
  isPrivateOrDisallowedHost,
  neutralNotFoundResponse,
  parseHostPort,
  readBoundedBytes,
  safeJsonResponse,
} from "./http_utils.js";

const DEFAULT_ALLOWED_PORTS = [80, 443, 5222, 8443];

export function parseAllowedPorts(env) {
  const raw = typeof env?.ALLOWED_PORTS === "string" ? env.ALLOWED_PORTS.trim() : "";
  if (!raw) return new Set(DEFAULT_ALLOWED_PORTS);
  const set = new Set();
  for (const part of raw.split(",")) {
    const n = Number.parseInt(part.trim(), 10);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && n !== 25) {
      set.add(n);
    }
  }
  return set.size > 0 ? set : new Set(DEFAULT_ALLOWED_PORTS);
}

export function validateTarget(host, port, env) {
  const allowedPorts = parseAllowedPorts(env);
  if (!Number.isInteger(port) || port === 25 || !allowedPorts.has(port)) {
    return { ok: false, error: "forbidden_port" };
  }
  if (isPrivateOrDisallowedHost(host)) {
    return { ok: false, error: "forbidden_host" };
  }
  return { ok: true, host: host.trim().replace(/^\[|\]$/g, ""), port };
}

async function getSocketConnect(env) {
  if (typeof env?.__connect === "function") {
    return env.__connect;
  }
  const mod = await import("cloudflare:sockets");
  return mod.connect;
}

/**
 * Opens an outbound TCP socket via `cloudflare:sockets` with optional ProxyIP fallback
 * when direct connect fails (e.g., destination sits on Cloudflare Anycast IPs).
 */
export async function openTcpWithProxyFallback(host, port, proxyIpHint, env) {
  const connect = await getSocketConnect(env);
  let primaryErr = null;
  try {
    const sock = connect({ hostname: host, port }, { allowHalfOpen: true });
    if (sock && typeof sock.opened?.then === "function") {
      await sock.opened;
    }
    return { socket: sock, usedProxyIp: null };
  } catch (err) {
    primaryErr = err;
  }

  const rawFallback =
    (typeof proxyIpHint === "string" && proxyIpHint.trim()) ||
    (typeof env?.DEFAULT_PROXYIP === "string" && env.DEFAULT_PROXYIP.trim()) ||
    "";
  if (!rawFallback) {
    throw primaryErr;
  }

  const parsedFallback = parseHostPort(rawFallback, port);
  if (!parsedFallback || isPrivateOrDisallowedHost(parsedFallback.host) || parsedFallback.port === 25) {
    throw primaryErr;
  }

  const fbSock = connect(
    { hostname: parsedFallback.host, port: parsedFallback.port },
    { allowHalfOpen: true },
  );
  if (fbSock && typeof fbSock.opened?.then === "function") {
    await fbSock.opened;
  }
  return { socket: fbSock, usedProxyIp: `${parsedFallback.host}:${parsedFallback.port}` };
}
