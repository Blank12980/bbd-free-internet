const MAX_BODY_BYTES_V1 = 65536;
const MAX_BODY_BYTES_V2 = 98304; // 96 KiB compressed cap for Telemetry v2
const MAX_EVENTS_PER_BATCH = 100;
const STRATEGY_IR_REGEX = /^v1:(?:[0-9a-f]{2}){2,28}$/;

const BOOLEAN_FIELDS = new Set([
  "metered",
  "dns_hijacked",
  "tcp_ok",
  "tls_ok",
  "http_dpi_redirect",
  "body_ok",
  "quic_ok",
  "ok",
  "is_exploration",
  "has_ipv6",
  "captive_portal",
  "private_dns_active",
  "has_pq_keyshare",
  "has_ech",
  "is_cdn_edge",
  "is_direct_baseline",
]);

const INT_RANGES = {
  ts_ms: [1577836800000, 4102444800000],
  ts_bucket_s: [1577836800, 4102444800],
  probe_seq: [0, 100000],
  attempt_idx: [0, 1000],
  port: [1, 65535],
  http_status: [100, 599],
  mtu: [576, 9000],
  net_gen: [0, 1_000_000_000],
  ch_bytes: [0, 65535],
  tls_alert_code: [0, 255],
  body_probe_kb: [0, 1_000_000],
  tcp_retrans: [0, 100000],
  snd_mss: [0, 65535],
  peer_ttl: [1, 255],
  dpi_hop_est: [0, 64],
  bytes_sent: [0, 10_000_000_000],
  bytes_recv: [0, 10_000_000_000],
  goodput_kbps: [0, 10_000_000_000],
};

const FLOAT_RANGES = {
  rst_latency_ratio: [0, 1000],
  label_confidence: [0, 1],
};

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
  if (key === "active_layers") {
    if (!Array.isArray(val)) return undefined;
    const cleaned = val
      .filter((x) => typeof x === "string")
      .map((x) => x.trim().slice(0, 32))
      .filter((x) => x.length > 0)
      .slice(0, 8);
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (BOOLEAN_FIELDS.has(key)) {
    return typeof val === "boolean" ? val : undefined;
  }
  if (key === "ts_ms") {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = INT_RANGES.ts_ms;
    return val >= min && val <= max ? Math.floor(val) : undefined;
  }
  if (Object.prototype.hasOwnProperty.call(INT_RANGES, key)) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = INT_RANGES[key];
    if (val < min || val > max) return undefined;
    if (key === "ts_bucket_s") {
      // Enforce 15-minute (900s) quantization on edge as defense-in-depth
      return Math.floor(val / 900) * 900;
    }
    return Math.trunc(val);
  }
  if (Object.prototype.hasOwnProperty.call(FLOAT_RANGES, key)) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    const [min, max] = FLOAT_RANGES[key];
    return val >= min && val <= max ? val : undefined;
  }
  if (key.endsWith("_ms")) {
    if (typeof val !== "number" || !Number.isFinite(val)) return undefined;
    return val >= 0 && val <= 600000 ? Math.trunc(val) : undefined;
  }
  if (key === "strategy_ir") {
    if (typeof val !== "string") return undefined;
    const trimmed = val.trim();
    return STRATEGY_IR_REGEX.test(trimmed) ? trimmed : undefined;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    return trimmed.slice(0, 64);
  }
  return undefined;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function sanitizeEventV2(ev, edgeMeta) {
  if (!isPlainObject(ev)) return null;
  const clean = { ...edgeMeta };

  for (const k of ALLOWED_V2_TOP) {
    const s = sanitizeScalar(k, ev[k]);
    if (s !== undefined) clean[k] = s;
  }

  const groupNames = Object.keys(ALLOWED_V2_GROUPS);
  const hasAnyNestedGroup = groupNames.some((g) =>
    Object.prototype.hasOwnProperty.call(ev, g),
  );

  for (const [group, keys] of Object.entries(ALLOWED_V2_GROUPS)) {
    let src = null;
    if (isPlainObject(ev[group])) {
      src = ev[group];
    } else if (!hasAnyNestedGroup) {
      src = ev;
    }
    if (!src) continue;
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

async function readStreamBounded(stream, maxBytes) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk =
        value instanceof Uint8Array ? value : new Uint8Array(value);
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, overflow: true };
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

async function readBodyText(request, maxBytes) {
  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      return { ok: false, status: 413, error: "body_too_large" };
    }
  }
  if (!request.body) {
    return { ok: false, status: 400, error: "empty_body" };
  }
  let compressed;
  try {
    compressed = await readStreamBounded(request.body, maxBytes);
  } catch {
    return { ok: false, status: 400, error: "body_read_failed" };
  }
  if (!compressed.ok) {
    return { ok: false, status: 413, error: "body_too_large" };
  }
  if (compressed.bytes.byteLength === 0) {
    return { ok: false, status: 400, error: "empty_body" };
  }
  const rawBytes = compressed.bytes.byteLength;
  const enc = (request.headers.get("content-encoding") || "").toLowerCase();
  if (enc === "gzip") {
    const maxDecompressed = maxBytes * 10;
    try {
      const ds = new DecompressionStream("gzip");
      const decompressedStream = new Blob([compressed.bytes])
        .stream()
        .pipeThrough(ds);
      const decompressed = await readStreamBounded(
        decompressedStream,
        maxDecompressed,
      );
      if (!decompressed.ok) {
        return { ok: false, status: 413, error: "decompressed_too_large" };
      }
      return {
        ok: true,
        text: new TextDecoder().decode(decompressed.bytes),
        rawBytes,
      };
    } catch {
      return { ok: false, status: 400, error: "invalid_gzip" };
    }
  }
  return {
    ok: true,
    text: new TextDecoder().decode(compressed.bytes),
    rawBytes,
  };
}

async function updateCoverageV2(bucket, cleanEvents, edgeMeta, nowIso) {
  const metaKey = "meta/coverage_v2.json";
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let existingObj;
    try {
      existingObj = await bucket.get(metaKey);
    } catch {
      // Never wipe historical counters on a transient R2 read failure.
      return false;
    }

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

    let etag = null;
    if (existingObj) {
      etag =
        typeof existingObj.etag === "string" && existingObj.etag.length > 0
          ? existingObj.etag
          : null;
      let parsed;
      try {
        parsed = await existingObj.json();
      } catch {
        // Avoid overwriting potentially recoverable metadata on parse error.
        return false;
      }
      if (isPlainObject(parsed)) {
        current = { ...current, ...parsed };
      } else {
        // Avoid wiping stored coverage when unexpected non-object JSON is present.
        return false;
      }
    }

    const asnSet = new Set(Array.isArray(current.asns) ? current.asns : []);
    const pairSet = new Set(
      Array.isArray(current.asn_colo_pairs) ? current.asn_colo_pairs : [],
    );
    let newAsnDelta = 0;
    let newPairDelta = 0;
    const batchEpisodes = new Set();

    if (typeof edgeMeta.cf_asn === "number") {
      if (!asnSet.has(edgeMeta.cf_asn)) {
        asnSet.add(edgeMeta.cf_asn);
        newAsnDelta += 1;
      }
      if (typeof edgeMeta.cf_colo === "string" && edgeMeta.cf_colo) {
        const pairKey = `${edgeMeta.cf_asn}:${edgeMeta.cf_colo}`;
        if (!pairSet.has(pairKey)) {
          pairSet.add(pairKey);
          newPairDelta += 1;
        }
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
    const epTotal = (Number(current.episodes_v2) || 0) + batchEpisodes.size;

    const nextCoverage = {
      schema_version: 2,
      events_v2: eventsTotal,
      episodes_v2: epTotal,
      exploration_events: expTotal,
      inconclusive_events: incTotal,
      inconclusive_ratio:
        eventsTotal > 0 ? Number((incTotal / eventsTotal).toFixed(4)) : 0,
      unique_asns: Math.max(
        (Number(current.unique_asns) || 0) + newAsnDelta,
        asnSet.size,
      ),
      unique_asn_colo_pairs: Math.max(
        (Number(current.unique_asn_colo_pairs) || 0) + newPairDelta,
        pairSet.size,
      ),
      asns: Array.from(asnSet).slice(0, 4096),
      asn_colo_pairs: Array.from(pairSet).slice(0, 8192),
      updated_at: nowIso,
    };

    const putOpts = {
      httpMetadata: { contentType: "application/json; charset=utf-8" },
    };
    if (etag) {
      putOpts.onlyIf = { etagMatches: etag };
    } else if (existingObj === null) {
      putOpts.onlyIf = { etagDoesNotMatch: "*" };
    }
    const hasPrecondition = Boolean(putOpts.onlyIf);

    try {
      const putRes = await bucket.put(
        metaKey,
        JSON.stringify(nextCoverage),
        putOpts,
      );
      if (hasPrecondition && putRes === null) {
        continue;
      }
      return true;
    } catch {
      if (attempt < 2 && hasPrecondition) {
        continue;
      }
      return false;
    }
  }
  return false;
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
      try {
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
      } catch {
        return Response.json(
          { ok: false, error: "coverage_unavailable" },
          { status: 503 },
        );
      }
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

    const bodyRes = await readBodyText(request, MAX_BODY_BYTES_V2);
    if (!bodyRes.ok) {
      return Response.json(
        { ok: false, error: bodyRes.error },
        { status: bodyRes.status },
      );
    }
    const { text, rawBytes } = bodyRes;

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
    const irVersionValid =
      payload?.ir_version === undefined ||
      (Number.isInteger(payload.ir_version) &&
        payload.ir_version >= 1 &&
        payload.ir_version <= 16);
    if (
      !isPlainObject(payload) ||
      (schemaVersion !== 1 && schemaVersion !== 2) ||
      !irVersionValid ||
      !Array.isArray(payload.events) ||
      payload.events.length === 0 ||
      payload.events.length > MAX_EVENTS_PER_BATCH
    ) {
      return Response.json(
        { ok: false, error: "invalid_schema" },
        { status: 400 },
      );
    }

    if (schemaVersion === 1 && rawBytes > MAX_BODY_BYTES_V1) {
      return Response.json(
        { ok: false, error: "body_too_large" },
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
              payload.ir_version !== undefined ? payload.ir_version : 1,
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

    const edgeMetaKeyCount = Object.keys(edgeMeta).length;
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
        if (!isPlainObject(ev)) continue;
        const clean = { ...edgeMeta };
        for (const k of ALLOWED_FIELDS_V1) {
          const sanitized = sanitizeScalar(k, ev[k]);
          if (sanitized !== undefined) {
            clean[k] = sanitized;
          }
        }
        if (Object.keys(clean).length <= edgeMetaKeyCount) continue;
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
    try {
      await env.TELEMETRY_BUCKET.put(key, gzBuf, {
        httpMetadata: {
          contentType: "application/x-ndjson",
          contentEncoding: "gzip",
        },
      });
    } catch {
      return Response.json(
        { ok: false, error: "storage_write_failed" },
        { status: 503 },
      );
    }

    if (schemaVersion === 2) {
      try {
        await updateCoverageV2(
          env.TELEMETRY_BUCKET,
          cleanEvents,
          edgeMeta,
          nowIso,
        );
      } catch {
        // Raw batch is already durably stored; avoid returning 500 and triggering duplicates.
      }
    }

    return Response.json(
      { ok: true, schema_version: schemaVersion, accepted: lines.length },
      { status: 202 },
    );
  },
};
