import { deriveSubToken, verifyBearerToken, verifySecretAgainstCandidates } from "./auth.js";
import { readBoundedBytes, safeJsonResponse } from "./http_utils.js";

const MAX_DNS_QUERY_BYTES = 4096;

function base64UrlDecode(raw) {
  const padded = raw.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(raw.length / 4) * 4, "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function extractDnsQname(packet) {
  if (!(packet instanceof Uint8Array) || packet.byteLength < 13) return null;
  let off = 12;
  const labels = [];
  let jumps = 0;
  while (off < packet.byteLength && jumps < 64) {
    jumps += 1;
    const len = packet[off];
    if (len === 0) break;
    if ((len & 0xc0) !== 0 || off + 1 + len > packet.byteLength) return null;
    let label = "";
    for (let i = 0; i < len; i += 1) {
      label += String.fromCharCode(packet[off + 1 + i]);
    }
    labels.push(label.toLowerCase());
    off += 1 + len;
  }
  return labels.length > 0 ? labels.join(".") : null;
}

export function buildNxDomainResponse(query) {
  const resp = new Uint8Array(query.byteLength);
  resp.set(query);
  if (resp.byteLength >= 4) {
    resp[2] = (query[2] & 0x79) | 0x80; // QR=1, keep RD
    resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
  }
  return resp;
}

function isBlockedDomain(qname, env) {
  const raw = typeof env?.DOH_BLOCKLIST === "string" ? env.DOH_BLOCKLIST.trim() : "";
  if (!raw || !qname) return false;
  for (const item of raw.split(",")) {
    const dom = item.trim().toLowerCase().replace(/^\*\./, "").replace(/\.+$/, "");
    if (!dom) continue;
    if (qname === dom || qname.endsWith(`.${dom}`)) return true;
  }
  return false;
}

export async function handleDoh(request, url, env) {
  const pathSecret = url.pathname.startsWith("/dns-query/")
    ? url.pathname.slice("/dns-query/".length).trim()
    : "";

  let authorized = false;
  if (pathSecret) {
    const candidates = [];
    if (typeof env?.DOH_SECRET === "string" && env.DOH_SECRET.trim()) {
      candidates.push(env.DOH_SECRET.trim());
    }
    if (typeof env?.RELAY_TOKEN === "string" && env.RELAY_TOKEN.trim()) {
      const rt = env.RELAY_TOKEN.trim();
      candidates.push(await deriveSubToken(rt, "bootfi-doh-v1", 24));
      candidates.push(rt);
    }
    if (candidates.length === 0) {
      return safeJsonResponse({ ok: false, error: "relay_token_not_configured" }, 500);
    }
    authorized = await verifySecretAgainstCandidates(pathSecret, candidates);
  } else {
    const bearer = await verifyBearerToken(request, env);
    if (!bearer.ok) {
      return safeJsonResponse({ ok: false, error: bearer.error }, bearer.status);
    }
    authorized = true;
  }
  if (!authorized) {
    return safeJsonResponse({ ok: false, error: "unauthorized" }, 401);
  }

  let queryBytes;
  if (request.method === "POST") {
    const res = await readBoundedBytes(request, MAX_DNS_QUERY_BYTES);
    if (!res.ok) return safeJsonResponse({ ok: false, error: res.error }, res.status);
    queryBytes = res.bytes;
  } else if (request.method === "GET") {
    const dnsParam = url.searchParams.get("dns") || "";
    if (!dnsParam) return safeJsonResponse({ ok: false, error: "missing_dns_param" }, 400);
    try {
      queryBytes = base64UrlDecode(dnsParam);
    } catch {
      return safeJsonResponse({ ok: false, error: "invalid_dns_base64" }, 400);
    }
    if (queryBytes.byteLength > MAX_DNS_QUERY_BYTES) {
      return safeJsonResponse({ ok: false, error: "body_too_large" }, 413);
    }
  } else {
    return new Response("Method Not Allowed", { status: 405 });
  }

  if (queryBytes.byteLength < 12) {
    return safeJsonResponse({ ok: false, error: "invalid_dns_packet" }, 400);
  }

  const qname = extractDnsQname(queryBytes);
  if (isBlockedDomain(qname, env)) {
    return new Response(buildNxDomainResponse(queryBytes), {
      status: 200,
      headers: {
        "content-type": "application/dns-message",
        "cache-control": "private, max-age=60",
      },
    });
  }

  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  const upstreams = [
    (env?.DOH_UPSTREAM || "https://1.1.1.1/dns-query").trim(),
    (env?.DOH_FALLBACK || "https://dns.quad9.net/dns-query").trim(),
  ].filter(Boolean);

  for (const upstream of upstreams) {
    try {
      const resp = await fetcher(upstream, {
        method: "POST",
        headers: {
          "content-type": "application/dns-message",
          accept: "application/dns-message",
        },
        body: queryBytes,
        signal: AbortSignal.timeout(4000),
      });
      if (resp.ok) {
        return new Response(resp.body, {
          status: 200,
          headers: {
            "content-type": "application/dns-message",
            "cache-control": resp.headers.get("cache-control") || "private, max-age=60",
          },
        });
      }
    } catch {
      // try fallback
    }
  }
  return safeJsonResponse({ ok: false, error: "doh_upstream_failed" }, 502);
}
