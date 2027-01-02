import { verifyBearerToken } from "./auth.js";
import { readBoundedBytes, safeJsonResponse } from "./http_utils.js";

const MAX_BODY_BYTES = 98_304;
const MAX_EVENTS = 100;
const STRATEGY_IR_RE = /^v1:(?:[0-9a-f]{2}){2,28}$/;
const SERVICE_CLASS_RE = /^[a-z0-9_]{1,24}$/;
const SAFE_TOKEN_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const ALLOWED_TRANSPORTS = new Set(["wifi", "cellular", "ethernet", "other"]);
const ALLOWED_STATUSES = new Set([
  "ok_direct", "ok_with_desync", "ok_via_smart_dns", "ok_via_wss_relay", "ok_via_proxy",
  "blocked", "dpi_tls_block", "dpi_throttle_16k", "ip_tcp_blocked", "dns_hijacked",
  "geo_blocked", "waf_blocked", "cert_mitm", "rate_limited", "service_unavailable",
  "network_offline", "inconclusive", "unknown",
]);
const ALLOWED_ROOT_CAUSES = new Set([
  "none", "tspu_sni_rst", "tspu_sni_drop", "tspu_midstream_16k", "tspu_quic_drop",
  "tspu_http_block", "ip_blackhole", "whitelist_foreign_drop", "dns_poisoned",
  "origin_geo_block", "origin_rate_limit", "local_offline", "path_dpi_tls",
  "path_dpi_16k_throttle", "path_ip_blocked", "service_geo_blocked", "service_rate_limited",
  "network_offline", "dns_hijacked", "inconclusive", "unknown",
]);

function countLeadingZeroBits(bytes) {
  let bits = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (b === 0) {
      bits += 8;
      continue;
    }
    for (let s = 7; s >= 0; s -= 1) {
      if ((b & (1 << s)) === 0) bits += 1;
      else return bits;
    }
  }
  return bits;
}

async function verifyPowIfProvided(headerValue, rawBytes, nowMs) {
  if (!headerValue) return false;
  const m = /^v1:(\d{1,2}):(\d{1,12}):([A-Za-z0-9_-]{1,64})$/.exec(headerValue.trim());
  if (!m) return false;
  const bits = Number.parseInt(m[1], 10);
  const tsS = Number.parseInt(m[2], 10);
  const nonce = m[3];
  if (bits < 14 || bits > 28) return false;
  if (Math.abs(Math.floor(nowMs / 1000) - tsS) > 900) return false;
  const bodyDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", rawBytes));
  let bodyHex = "";
  for (let i = 0; i < bodyDigest.length; i += 1) {
    bodyHex += bodyDigest[i].toString(16).padStart(2, "0");
  }
  const challenge = new TextEncoder().encode(`bootfi-pow-v1:${tsS}:${nonce}:${bodyHex}`);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", challenge));
  return countLeadingZeroBits(hash) >= 14;
}

function sanitizeEvent(ev, edgeMeta) {
  if (!ev || typeof ev !== "object" || Array.isArray(ev)) return null;
  const clean = { ...edgeMeta };
  if (typeof ev.is_exploration === "boolean") clean.is_exploration = ev.is_exploration;
  if (typeof ev.ts_bucket_s === "number" && Number.isFinite(ev.ts_bucket_s)) {
    clean.ts_bucket_s = Math.floor(ev.ts_bucket_s / 900) * 900;
  }
  const netTransport = String(ev.net?.transport || ev.network_type || "other").toLowerCase();
  clean.net = {
    transport: ALLOWED_TRANSPORTS.has(netTransport) ? netTransport : "other",
  };
  const svcRaw = String(ev.target?.service_class || ev.service_class || "").trim().toLowerCase();
  if (SERVICE_CLASS_RE.test(svcRaw)) {
    clean.target = { service_class: svcRaw };
  }
  const actionObj = {};
  const ir = typeof ev.action?.strategy_ir === "string" ? ev.action.strategy_ir.trim() : "";
  if (STRATEGY_IR_RE.test(ir)) actionObj.strategy_ir = ir;
  const legacy = typeof ev.action?.legacy_name === "string" ? ev.action.legacy_name.trim() : "";
  if (SAFE_TOKEN_RE.test(legacy)) actionObj.legacy_name = legacy;
  if (Object.keys(actionObj).length > 0) clean.action = actionObj;

  const outcomeObj = {};
  if (typeof ev.outcome?.ok === "boolean") outcomeObj.ok = ev.outcome.ok;
  else if (typeof ev.ok === "boolean") outcomeObj.ok = ev.ok;
  const st = String(ev.outcome?.status || ev.status || "").trim().toLowerCase();
  if (ALLOWED_STATUSES.has(st)) outcomeObj.status = st;
  if (Object.keys(outcomeObj).length > 0) clean.outcome = outcomeObj;

  const rtt = ev.metrics?.fail_or_ttfb_ms ?? ev.tls_rtt_ms;
  if (typeof rtt === "number" && Number.isFinite(rtt) && rtt >= 0 && rtt <= 600_000) {
    clean.metrics = { fail_or_ttfb_ms: Math.trunc(rtt) };
  }
  const rc = String(ev.diag?.root_cause || ev.root_cause || "").trim().toLowerCase();
  if (ALLOWED_ROOT_CAUSES.has(rc)) {
    clean.diag = { root_cause: rc };
  }
  if (!clean.outcome && !clean.action) return null;
  return clean;
}

function getPriorsStub(env) {
  if (!env?.SESSION_DO || typeof env.SESSION_DO.idFromName !== "function") return null;
  return env.SESSION_DO.get(env.SESSION_DO.idFromName("priors:global"));
}

export async function handleTelemetryIngest(request, env) {
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }
  const nowMs = Date.now();
  const bearer = await verifyBearerToken(request, env);
  const bodyRes = await readBoundedBytes(request, MAX_BODY_BYTES);
  if (!bodyRes.ok) {
    return safeJsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
  }
  if (!bearer.ok) {
    const powOk = await verifyPowIfProvided(request.headers.get("X-BootFI-PoW"), bodyRes.bytes, nowMs);
    if (!powOk) {
      return safeJsonResponse({ ok: false, error: bearer.error }, bearer.status);
    }
  }

  let text;
  if ((request.headers.get("Content-Encoding") || "").toLowerCase().includes("gzip")) {
    try {
      const ds = new DecompressionStream("gzip");
      text = await new Response(new Blob([bodyRes.bytes]).stream().pipeThrough(ds)).text();
    } catch {
      return safeJsonResponse({ ok: false, error: "invalid_gzip" }, 400);
    }
  } else {
    text = new TextDecoder().decode(bodyRes.bytes);
  }

  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    return safeJsonResponse({ ok: false, error: "invalid_json" }, 400);
  }
  if (
    !payload ||
    typeof payload !== "object" ||
    (payload.schema_version !== 1 && payload.schema_version !== 2) ||
    !Array.isArray(payload.events) ||
    payload.events.length === 0 ||
    payload.events.length > MAX_EVENTS
  ) {
    return safeJsonResponse({ ok: false, error: "invalid_schema" }, 400);
  }

  const nowIso = new Date(nowMs).toISOString();
  const edgeMeta = {
    schema_version: 2,
    received_bucket_s: Math.floor(nowMs / 1000 / 900) * 900,
    cf_asn: typeof request.cf?.asn === "number" ? request.cf.asn : null,
    cf_country: typeof request.cf?.country === "string" ? request.cf.country : null,
    cf_colo: typeof request.cf?.colo === "string" ? request.cf.colo : null,
  };
  const cleanEvents = payload.events.map((e) => sanitizeEvent(e, edgeMeta)).filter(Boolean);
  if (cleanEvents.length === 0) {
    return safeJsonResponse({ ok: false, error: "empty_events" }, 400);
  }

  if (env?.GATEWAY_BUCKET) {
    const dt = nowIso.slice(0, 10);
    const hr = nowIso.slice(11, 13);
    const ndjson = cleanEvents.map((e) => JSON.stringify(e)).join("\n") + "\n";
    const gz = await new Response(new Blob([ndjson]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
    await env.GATEWAY_BUCKET.put(`raw/v2/dt=${dt}/hr=${hr}/${crypto.randomUUID()}.jsonl.gz`, gz, {
      httpMetadata: { contentType: "application/x-ndjson", contentEncoding: "gzip" },
    });
  }

  const stub = getPriorsStub(env);
  if (stub) {
    await stub.fetch(
      new Request("https://do/record-v2", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ cleanEvents, edgeMeta, nowIso, nowMs }),
      }),
    );
  }

  return safeJsonResponse({ ok: true, schema_version: 2, accepted: cleanEvents.length }, 202);
}

export async function handleTelemetryCoverage(env) {
  const stub = getPriorsStub(env);
  if (!stub) {
    return safeJsonResponse({
      ok: true,
      schema_version: 2,
      events_v2: 0,
      exploration_events: 0,
      inconclusive_events: 0,
      inconclusive_ratio: 0,
      unique_asns: 0,
      unique_asn_colo_pairs: 0,
    });
  }
  return stub.fetch(new Request("https://do/coverage"));
}

export async function handleTelemetryPriors(request, url, env) {
  const stub = getPriorsStub(env);
  const asnParam = url.searchParams.get("asn");
  const asn =
    asnParam && /^\d+$/.test(asnParam)
      ? Number.parseInt(asnParam, 10)
      : typeof request.cf?.asn === "number"
        ? request.cf.asn
        : null;
  const transport = (url.searchParams.get("transport") || "").trim().toLowerCase();
  const country = typeof request.cf?.country === "string" ? request.cf.country : null;
  const colo = typeof request.cf?.colo === "string" ? request.cf.colo : null;

  if (!stub) {
    return safeJsonResponse(
      { ok: true, asn, country, colo, priors: {} },
      200,
      { "cache-control": "public, max-age=300" },
    );
  }
  const qs = new URLSearchParams();
  if (asn !== null) qs.set("asn", String(asn));
  if (transport) qs.set("transport", transport);
  const doRes = await stub.fetch(new Request(`https://do/priors?${qs.toString()}`));
  const data = await doRes.json();
  return safeJsonResponse(
    {
      ok: true,
      asn: data.asn ?? asn,
      country,
      colo,
      priors: data.priors ?? {},
    },
    200,
    { "cache-control": "public, max-age=300" },
  );
}
