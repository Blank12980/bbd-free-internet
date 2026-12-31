const encoder = new TextEncoder();

export async function sha256Bytes(input) {
  const bytes =
    typeof input === "string"
      ? encoder.encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

export async function timingSafeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const da = await sha256Bytes(a);
  const db = await sha256Bytes(b);
  let diff = 0;
  for (let i = 0; i < da.length; i += 1) {
    diff |= da[i] ^ db[i];
  }
  return diff === 0;
}

export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Derives a non-reversible sub-token shared by JS Worker and Kotlin client:
 *   sha256Hex(`${domainPrefix}:${relayToken}`).slice(0, hexLen)
 */
export async function deriveSubToken(relayToken, domainPrefix, hexLen = 24) {
  const hex = await sha256Hex(`${domainPrefix}:${relayToken}`);
  return hex.slice(0, hexLen);
}

/**
 * Derives a deterministic RFC 4122 v4 UUID byte array (16 bytes) from RELAY_TOKEN:
 *   bytes = sha256("bootfi-vless-uuid-v1:" + relayToken)[0..15]
 *   bytes[6] = (bytes[6] & 0x0f) | 0x40
 *   bytes[8] = (bytes[8] & 0x3f) | 0x80
 */
export async function deriveVlessUuidBytes(relayToken) {
  const hash = await sha256Bytes(`bootfi-vless-uuid-v1:${relayToken}`);
  const uuid = hash.slice(0, 16);
  uuid[6] = (uuid[6] & 0x0f) | 0x40;
  uuid[8] = (uuid[8] & 0x3f) | 0x80;
  return uuid;
}

export function uuidBytesToString(bytes) {
  const h = bytesToHex(bytes);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function parseUuidBytes(raw) {
  if (typeof raw !== "string") return null;
  const compact = raw.trim().toLowerCase().replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/.test(compact)) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(compact.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function resolveConfiguredVlessUuidBytes(env) {
  if (typeof env?.VLESS_UUID === "string" && env.VLESS_UUID.trim()) {
    return parseUuidBytes(env.VLESS_UUID);
  }
  if (typeof env?.RELAY_TOKEN === "string" && env.RELAY_TOKEN.trim()) {
    return deriveVlessUuidBytes(env.RELAY_TOKEN.trim());
  }
  return null;
}

export function extractBearerToken(request) {
  const header = request.headers.get("Authorization") ?? "";
  if (!header.toLowerCase().startsWith("bearer ")) return null;
  const token = header.slice(7).trim();
  return token.length > 0 ? token : null;
}

export async function verifyBearerToken(request, env) {
  const expected = typeof env?.RELAY_TOKEN === "string" ? env.RELAY_TOKEN.trim() : "";
  if (!expected) {
    return { ok: false, status: 500, error: "relay_token_not_configured" };
  }
  const provided = extractBearerToken(request);
  if (!provided) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const matched = await timingSafeEqualStrings(provided, expected);
  if (!matched) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  return { ok: true, status: 200, error: null };
}

export async function verifySecretAgainstCandidates(provided, candidates) {
  if (typeof provided !== "string" || provided.length === 0) return false;
  let ok = false;
  for (const cand of candidates) {
    if (typeof cand === "string" && cand.length > 0) {
      if (await timingSafeEqualStrings(provided, cand)) {
        ok = true;
      }
    }
  }
  return ok;
}
