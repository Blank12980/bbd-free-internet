const MAX_BODY_BYTES_V1 = 65536;
const MAX_BODY_BYTES_V2 = 98304; // 96 KiB compressed cap for Telemetry v2
const MAX_EVENTS_PER_BATCH = 100;
const STRATEGY_IR_REGEX = /^v1:[0-9a-f]{4,56}$/;

const ALLOWED_FIELDS_V1 = [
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

const ALLOWED_V2_TOP = [
  "ts_bucket_s",
  "probe_seq",
  "episode_id",
  "run_mode",
  "is_exploration",
];

const ALLOWED_V2_GROUPS = {
  net: [
    "transport",
    "ip_family",
    "mtu",
    "has_ipv6",
    "captive_portal",
    "private_dns_active",
    "net_gen",
    "metered",
  ],
  target: [
    "service_class",
    "protocol",
    "port_class",
    "port",
    "ch_bytes",
    "has_pq_keyshare",
    "has_ech",
    "is_cdn_edge",
  ],
  action: [
    "method",
    "strategy_ir",
    "legacy_name",
    "attempt_idx",
    "is_direct_baseline",
  ],
  outcome: [
    "ok",
    "status",
    "fail_kind",
    "fail_stage",
    "tls_alert_code",
    "http_status_class",
    "dns_hijacked",
  ],
  metrics: [
    "dns_ms",
    "syn_rtt_ms",
    "fail_or_ttfb_ms",
    "rst_latency_ratio",
    "bytes_sent",
    "bytes_recv",
    "tcp_retrans",
    "snd_mss",
    "goodput_kbps",
    "peer_ttl",
    "ttl_source",
    "dpi_hop_est",
  ],
  diag: [
    "diff_outcome",
    "root_cause",
    "label_source",
    "label_confidence",
    "active_layers",
  ],
};

const ALLOWED_BUILD_CHANNELS = new Set(["release", "beta", "research"]);

function sanitizeScalar(key, val) {
  if (val === null || val === undefined) return undefined;
  if (typeof val === "boolean") return val;
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return undefined;
    if (key.endsWith("_ms") && (val < 0 || val > 600000)) return undefined;
    if (key === "port" && (val < 1 || val > 65535)) return undefined;
    if (key === "http_status" && (val < 100 || val > 599)) return undefined;
    if (key === "mtu" && (val < 576 || val > 9000)) return undefined;
    if (key === "peer_ttl" && (val < 1 || val > 255)) return undefined;
    if (key === "dpi_hop_est" && (val < 0 || val > 64)) return undefined;
    if (key === "rst_latency_ratio" && (val < 0 || val > 1000)) return undefined;
    if (key === "label_confidence" && (val < 0 || val > 1)) return undefined;
    if (key === "ts_bucket_s") {
      // Enforce 15-minute (900s) quantization on edge as defense-in-depth
      if (val < 1577836800 || val > 4102444800) return undefined;
      return Math.floor(val / 900) * 900;
    }
    if (
      (key === "bytes_sent" || key === "bytes_recv" || key === "goodput_kbps") &&
      (val < 0 || val > 10_000_000_000)
    ) {
      return undefined;
    }
    return val;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    if (key === "strategy_ir") {
      return STRATEGY_IR_REGEX.test(trimmed) ? trimmed : undefined;
    }
    return trimmed.slice(0, 64);
  }
  if (key === "active_layers" && Array.isArray(val)) {
    const cleaned = val
      .filter((x) => typeof x === "string")
      .map((x) => x.trim().slice(0, 32))
      .filter((x) => x.length > 0)
      .slice(0, 8);
    return cleaned.length > 0 ? cleaned : undefined;
  }
  return undefined;
}

function sanitizeEventV2(ev, edgeMeta) {
  if (!ev || typeof ev !== "object" || Array.isArray(ev)) return null;
  const clean = { ...edgeMeta };

  for (const k of ALLOWED_V2_TOP) {
    const s = sanitizeScalar(k, ev[k]);
    if (s !== undefined) clean[k] = s;
  }

  for (const [group, keys] of Object.entries(ALLOWED_V2_GROUPS)) {
    const src =
      ev[group] && typeof ev[group] === "object" && !Array.isArray(ev[group])
        ? ev[group]
        : ev;
    const grpObj = {};
    for (const k of keys) {
      const s = sanitizeScalar(k, src[k]);
      if (s !== undefined) grpObj[k] = s;
    }
    if (Object.keys(grpObj).length > 0) {
      clean[group] = grpObj;
    }
  }

  if (!clean.outcome && !clean.action) return null;
  return clean;
}

async function readBodyText(request, maxBytes) {
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > maxBytes) {
    return null;
  }
  const enc = (request.headers.get("content-encoding") || "").toLowerCase();
  if (enc === "gzip") {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([buf]).stream().pipeThrough(ds);
    const text = await new Response(stream).text();
    if (text.length > maxBytes * 10) return null;
    return text;
  }
  return new TextDecoder().decode(buf);
}

async function updateCoverageV2(bucket, cleanEvents, edgeMeta, nowIso) {
  const metaKey = "meta/coverage_v2.json";
  let current = {
    schema_version: 2,
    events_v2: 0,
    episodes_v2: 0,
    exploration_events: 0,
    inconclusive_events: 0,
    inconclusive_ratio: 0,
    unique_asns: 0,
    unique_asn_colo_pairs: 0,
    asns: [],
    asn_colo_pairs: [],
    updated_at: nowIso,
  };

  try {
    const existingObj = await bucket.get(metaKey);
    if (existingObj) {
      const parsed = await existingObj.json();
      if (parsed && typeof parsed === "object") {
        current = { ...current, ...parsed };
      }
    }
  } catch {
    // Start fresh if metadata object does not exist or is unreadable
  }

  const asnSet = new Set(Array.isArray(current.asns) ? current.asns : []);
  const pairSet = new Set(
    Array.isArray(current.asn_colo_pairs) ? current.asn_colo_pairs : [],
  );
  const batchEpisodes = new Set();

  if (typeof edgeMeta.cf_asn === "number") {
    asnSet.add(edgeMeta.cf_asn);
    if (typeof edgeMeta.cf_colo === "string" && edgeMeta.cf_colo) {
      pairSet.add(`${edgeMeta.cf_asn}:${edgeMeta.cf_colo}`);
    }
  }

  let incDelta = 0;
  let expDelta = 0;
  for (const ev of cleanEvents) {
    if (typeof ev.episode_id === "string" && ev.episode_id) {
      batchEpisodes.add(ev.episode_id);
    }
    if (ev.is_exploration === true) {
      expDelta += 1;
    }
    const rc = ev.diag?.root_cause;
    if (rc === "inconclusive" || rc === "unknown") {
      incDelta += 1;
    }
  }

  const eventsTotal = (Number(current.events_v2) || 0) + cleanEvents.length;
  const incTotal = (Number(current.inconclusive_events) || 0) + incDelta;
  const expTotal = (Number(current.exploration_events) || 0) + expDelta;
  const epTotal =
    (Number(current.episodes_v2) || 0) + Math.max(batchEpisodes.size, 1);

  const nextCoverage = {
    schema_version: 2,
    events_v2: eventsTotal,
    episodes_v2: epTotal,
    exploration_events: expTotal,
    inconclusive_events: incTotal,
    inconclusive_ratio:
      eventsTotal > 0 ? Number((incTotal / eventsTotal).toFixed(4)) : 0,
    unique_asns: asnSet.size,
    unique_asn_colo_pairs: pairSet.size,
    asns: Array.from(asnSet).slice(0, 4096),
    asn_colo_pairs: Array.from(pairSet).slice(0, 8192),
    updated_at: nowIso,
  };

  await bucket.put(metaKey, JSON.stringify(nextCoverage), {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
  });
}

export { sanitizeScalar, sanitizeEventV2, STRATEGY_IR_REGEX };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "bootfi-telemetry-ingest",
        schema_version: 2,
        supported_schemas: [1, 2],
        ir_version: 1,
        storage_bound: Boolean(env.TELEMETRY_BUCKET),
      });
    }

    if (request.method === "GET" && url.pathname === "/v2/coverage") {
      if (!env.TELEMETRY_BUCKET) {
        return Response.json(
          { ok: false, error: "storage_not_bound" },
          { status: 500 },
        );
      }
      const obj = await env.TELEMETRY_BUCKET.get("meta/coverage_v2.json");
      if (!obj) {
        return Response.json({
          ok: true,
          schema_version: 2,
          events_v2: 0,
          episodes_v2: 0,
          unique_asns: 0,
          unique_asn_colo_pairs: 0,
          inconclusive_ratio: 0,
        });
      }
      const data = await obj.json();
      return Response.json({
        ok: true,
        schema_version: data.schema_version ?? 2,
        events_v2: data.events_v2 ?? 0,
        episodes_v2: data.episodes_v2 ?? 0,
        exploration_events: data.exploration_events ?? 0,
        inconclusive_ratio: data.inconclusive_ratio ?? 0,
        unique_asns: data.unique_asns ?? 0,
        unique_asn_colo_pairs: data.unique_asn_colo_pairs ?? 0,
        updated_at: data.updated_at ?? null,
      });
    }

    const isIngestPath =
      url.pathname === "/v1/telemetry" || url.pathname === "/v2/telemetry";
    if (request.method !== "POST" || !isIngestPath) {
      return new Response("Not Found", { status: 404 });
    }

    if (!env.TELEMETRY_BUCKET) {
      return Response.json(
        { ok: false, error: "storage_not_bound" },
        { status: 500 },
      );
    }

    const text = await readBodyText(request, MAX_BODY_BYTES_V2).catch(
      () => null,
    );
    if (!text) {
      return Response.json(
        { ok: false, error: "invalid_or_large_body" },
        { status: 413 },
      );
    }

    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      return Response.json(
        { ok: false, error: "invalid_json" },
        { status: 400 },
      );
    }

    const schemaVersion = payload?.schema_version;
    if (
      !payload ||
      (schemaVersion !== 1 && schemaVersion !== 2) ||
      !Array.isArray(payload.events) ||
      payload.events.length === 0 ||
      payload.events.length > MAX_EVENTS_PER_BATCH
    ) {
      return Response.json(
        { ok: false, error: "invalid_schema" },
        { status: 400 },
      );
    }

    if (schemaVersion === 1 && text.length > MAX_BODY_BYTES_V1 * 8) {
      return Response.json(
        { ok: false, error: "invalid_or_large_body" },
        { status: 413 },
      );
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const dt = nowIso.slice(0, 10);
    const hr = nowIso.slice(11, 13);

    const rawChannel =
      typeof payload.build_channel === "string"
        ? payload.build_channel.trim().toLowerCase()
        : "release";
    const buildChannel = ALLOWED_BUILD_CHANNELS.has(rawChannel)
      ? rawChannel
      : "release";

    // Coarse edge metadata only; client IP is intentionally never recorded.
    const edgeMeta =
      schemaVersion === 2
        ? {
            schema_version: 2,
            ir_version:
              typeof payload.ir_version === "number" ? payload.ir_version : 1,
            build_channel: buildChannel,
            app_version:
              typeof payload.app_version === "string"
                ? payload.app_version.trim().slice(0, 32)
                : null,
            session_salt:
              typeof payload.session_salt === "string"
                ? payload.session_salt.trim().slice(0, 64)
                : null,
            received_bucket_s: Math.floor(now.getTime() / 1000 / 900) * 900,
            cf_asn:
              typeof request.cf?.asn === "number" ? request.cf.asn : null,
            cf_country:
              typeof request.cf?.country === "string"
                ? request.cf.country
                : null,
            cf_colo:
              typeof request.cf?.colo === "string" ? request.cf.colo : null,
          }
        : {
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
            cf_asn:
              typeof request.cf?.asn === "number" ? request.cf.asn : null,
            cf_country:
              typeof request.cf?.country === "string"
                ? request.cf.country
                : null,
            cf_colo:
              typeof request.cf?.colo === "string" ? request.cf.colo : null,
          };

    const cleanEvents = [];
    const lines = [];
    for (const ev of payload.events) {
      if (schemaVersion === 2) {
        const clean = sanitizeEventV2(ev, edgeMeta);
        if (clean) {
          cleanEvents.push(clean);
          lines.push(JSON.stringify(clean));
        }
      } else {
        if (!ev || typeof ev !== "object" || Array.isArray(ev)) continue;
        const clean = { ...edgeMeta };
        for (const k of ALLOWED_FIELDS_V1) {
          const sanitized = sanitizeScalar(k, ev[k]);
          if (sanitized !== undefined) {
            clean[k] = sanitized;
          }
        }
        cleanEvents.push(clean);
        lines.push(JSON.stringify(clean));
      }
    }

    if (lines.length === 0) {
      return Response.json(
        { ok: false, error: "empty_events" },
        { status: 400 },
      );
    }

    const ndjson = lines.join("\n") + "\n";
    const gzStream = new Blob([ndjson])
      .stream()
      .pipeThrough(new CompressionStream("gzip"));
    const gzBuf = await new Response(gzStream).arrayBuffer();

    const prefix = schemaVersion === 2 ? "raw/v2" : "raw/v1";
    const key = `${prefix}/dt=${dt}/hr=${hr}/${crypto.randomUUID()}.jsonl.gz`;
    await env.TELEMETRY_BUCKET.put(key, gzBuf, {
      httpMetadata: {
        contentType: "application/x-ndjson",
        contentEncoding: "gzip",
      },
    });

    if (schemaVersion === 2) {
      await updateCoverageV2(
        env.TELEMETRY_BUCKET,
        cleanEvents,
        edgeMeta,
        nowIso,
      );
    }

    return Response.json(
      { ok: true, schema_version: schemaVersion, accepted: lines.length },
      { status: 202 },
    );
  },
};
