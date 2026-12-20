const MAX_BODY_BYTES = 65536;
const MAX_EVENTS_PER_BATCH = 100;
const ALLOWED_FIELDS = [
  "ts_ms",
  "diag_mode",
  "service_class",
  "port",
  "network_type",
  "ip_family",
  "metered",
  "strategy",
  "best_desync",
  "winning_method",
  "status",
  "root_cause",
  "dns_ms",
  "dns_hijacked",
  "tcp_ok",
  "tcp_rtt_ms",
  "tls_ok",
  "tls_rtt_ms",
  "http_status",
  "http_dpi_redirect",
  "body_probe_kb",
  "body_ok",
  "quic_ok",
  "quic_rtt_ms",
  "ok",
  "error_code",
];

function sanitizeScalar(key, val) {
  if (val === null || val === undefined) return undefined;
  if (typeof val === "boolean") return val;
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return undefined;
    if (key.endsWith("_ms") && (val < 0 || val > 600000)) return undefined;
    if (key === "port" && (val < 1 || val > 65535)) return undefined;
    if (key === "http_status" && (val < 100 || val > 599)) return undefined;
    return val;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    return trimmed.slice(0, 64);
  }
  return undefined;
}

async function readBodyText(request) {
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > MAX_BODY_BYTES) {
    return null;
  }
  const enc = (request.headers.get("content-encoding") || "").toLowerCase();
  if (enc === "gzip") {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([buf]).stream().pipeThrough(ds);
    const text = await new Response(stream).text();
    if (text.length > MAX_BODY_BYTES * 8) return null;
    return text;
  }
  return new TextDecoder().decode(buf);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "bootfi-telemetry-ingest",
        schema_version: 1,
        storage_bound: Boolean(env.TELEMETRY_BUCKET),
      });
    }

    if (request.method !== "POST" || url.pathname !== "/v1/telemetry") {
      return new Response("Not Found", { status: 404 });
    }

    if (!env.TELEMETRY_BUCKET) {
      return Response.json({ ok: false, error: "storage_not_bound" }, { status: 500 });
    }

    const text = await readBodyText(request).catch(() => null);
    if (!text) {
      return Response.json({ ok: false, error: "invalid_or_large_body" }, { status: 413 });
    }

    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      return Response.json({ ok: false, error: "invalid_json" }, { status: 400 });
    }

    if (
      !payload ||
      payload.schema_version !== 1 ||
      !Array.isArray(payload.events) ||
      payload.events.length === 0 ||
      payload.events.length > MAX_EVENTS_PER_BATCH
    ) {
      return Response.json({ ok: false, error: "invalid_schema" }, { status: 400 });
    }

    const now = new Date();
    const dt = now.toISOString().slice(0, 10);
    const hr = now.toISOString().slice(11, 13);

    // Coarse edge metadata only; client IP is intentionally never recorded.
    const edgeMeta = {
      schema_version: 1,
      app_version:
        typeof payload.app_version === "string"
          ? payload.app_version.trim().slice(0, 32)
          : null,
      session_salt:
        typeof payload.session_salt === "string"
          ? payload.session_salt.trim().slice(0, 64)
          : null,
      received_at_ms: now.getTime(),
      cf_asn: typeof request.cf?.asn === "number" ? request.cf.asn : null,
      cf_country: typeof request.cf?.country === "string" ? request.cf.country : null,
      cf_colo: typeof request.cf?.colo === "string" ? request.cf.colo : null,
    };

    const lines = [];
    for (const ev of payload.events) {
      if (!ev || typeof ev !== "object" || Array.isArray(ev)) continue;
      const clean = { ...edgeMeta };
      for (const k of ALLOWED_FIELDS) {
        const sanitized = sanitizeScalar(k, ev[k]);
        if (sanitized !== undefined) {
          clean[k] = sanitized;
        }
      }
      lines.push(JSON.stringify(clean));
    }

    if (lines.length === 0) {
      return Response.json({ ok: false, error: "empty_events" }, { status: 400 });
    }

    const ndjson = lines.join("\n") + "\n";
    const gzStream = new Blob([ndjson])
      .stream()
      .pipeThrough(new CompressionStream("gzip"));
    const gzBuf = await new Response(gzStream).arrayBuffer();

    const key = `raw/v1/dt=${dt}/hr=${hr}/${crypto.randomUUID()}.jsonl.gz`;
    await env.TELEMETRY_BUCKET.put(key, gzBuf, {
      httpMetadata: {
        contentType: "application/x-ndjson",
        contentEncoding: "gzip",
      },
    });

    return Response.json({ ok: true, accepted: lines.length }, { status: 202 });
  },
};
