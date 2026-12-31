const DEFAULT_ALLOWED_PORTS = [80, 443, 5222, 8443];

const IPV4_CANONICAL_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const NON_CANONICAL_IPV4_RE = /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i;

function isPrivateIpv4Octets(a, b) {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

function parseIpv6ToBytes(raw) {
  const lower = raw.toLowerCase();
  let zoneStripped = lower;
  const pctIdx = zoneStripped.indexOf("%");
  if (pctIdx >= 0) zoneStripped = zoneStripped.slice(0, pctIdx);

  // Handle embedded dotted IPv4 tail (e.g. ::ffff:127.0.0.1)
  let tailBytes = null;
  if (zoneStripped.includes(".")) {
    const lastColon = zoneStripped.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4Part = zoneStripped.slice(lastColon + 1);
    const m = IPV4_CANONICAL_RE.exec(v4Part);
    if (!m) return null;
    const octets = m.slice(1).map((x) => Number.parseInt(x, 10));
    if (octets.some((o) => o < 0 || o > 255)) return null;
    tailBytes = octets;
    zoneStripped = zoneStripped.slice(0, lastColon + 1) + "0:0";
  }

  const halves = zoneStripped.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 && missing < 0) return null;

  const groups = [...left, ...new Array(Math.max(0, missing)).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    const val = Number.parseInt(groups[i], 16);
    bytes[i * 2] = (val >> 8) & 0xff;
    bytes[i * 2 + 1] = val & 0xff;
  }
  if (tailBytes) {
    bytes[12] = tailBytes[0];
    bytes[13] = tailBytes[1];
    bytes[14] = tailBytes[2];
    bytes[15] = tailBytes[3];
  }
  return bytes;
}

function isPrivateIpv6Bytes(bytes) {
  const allZeroPrefix10 = bytes.slice(0, 10).every((b) => b === 0);
  const isLoopback = bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1;
  const isUnspecified = bytes.every((b) => b === 0);
  if (isLoopback || isUnspecified) return true;
  // ULA fc00::/7
  if ((bytes[0] & 0xfe) === 0xfc) return true;
  // Link-local fe80::/10
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true;
  // Multicast ff00::/8
  if (bytes[0] === 0xff) return true;
  // IPv4-mapped ::ffff:0:0/96
  if (allZeroPrefix10 && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isPrivateIpv4Octets(bytes[12], bytes[13]);
  }
  // NAT64 64:ff9b::/96
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    bytes.slice(4, 12).every((b) => b === 0)
  ) {
    return isPrivateIpv4Octets(bytes[12], bytes[13]);
  }
  // Documentation 2001:db8::/32
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) {
    return true;
  }
  return false;
}

export function isPrivateOrDisallowedHost(rawHost) {
  if (typeof rawHost !== "string") return true;
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.length > 253) return true;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return true;
  }
  const lower = trimmed.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    !lower ||
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".lan") ||
    lower.endsWith(".home.arpa") ||
    lower.includes("/") ||
    lower.includes("@")
  ) {
    return true;
  }
  if (lower.includes(":")) {
    const v6 = parseIpv6ToBytes(lower);
    if (!v6) return true;
    return isPrivateIpv6Bytes(v6);
  }
  const m = IPV4_CANONICAL_RE.exec(lower);
  if (m) {
    const octets = m.slice(1).map((x) => Number.parseInt(x, 10));
    // Reject leading-zero octal forms like 0177.0.0.1
    if (m.slice(1).some((part) => part.length > 1 && part.startsWith("0"))) return true;
    if (octets.some((o) => o < 0 || o > 255)) return true;
    return isPrivateIpv4Octets(octets[0], octets[1]);
  }
  if (NON_CANONICAL_IPV4_RE.test(lower)) {
    return true;
  }
  return false;
}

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

export function parseHostPort(raw, defaultPort = 443) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]");
    if (close < 0) return null;
    const host = trimmed.slice(1, close);
    const tail = trimmed.slice(close + 1);
    let port = defaultPort;
    if (tail.startsWith(":")) {
      port = Number.parseInt(tail.slice(1), 10);
    } else if (tail.length > 0) {
      return null;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 25) return null;
    return { host, port };
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && trimmed.indexOf(":") === lastColon) {
    const host = trimmed.slice(0, lastColon);
    const portStr = trimmed.slice(lastColon + 1);
    const port = Number.parseInt(portStr, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 25) return null;
    return { host, port };
  }
  if (trimmed.includes(":")) return null;
  if (!Number.isInteger(defaultPort) || defaultPort < 1 || defaultPort > 65535 || defaultPort === 25) {
    return null;
  }
  return { host: trimmed, port: defaultPort };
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

export function createWebSocketPairCompat(env) {
  if (typeof env?.__createWebSocketPair === "function") {
    return env.__createWebSocketPair();
  }
  const pair = new WebSocketPair();
  return [pair[0], pair[1]];
}

export function createWsUpgradeResponse(client, env) {
  if (typeof env?.__wsResponse === "function") {
    return env.__wsResponse(client);
  }
  return new Response(null, { status: 101, webSocket: client });
}

export function safeJsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

export async function readBoundedBytes(request, maxBytes) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader) {
    const declared = Number.parseInt(clHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: "body_too_large" };
    }
  }
  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413, error: "body_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "body_read_failed" };
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, bytes: merged };
}
