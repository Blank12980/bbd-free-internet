import {
  MAX_BODY_BYTES_V1,
  MAX_BODY_BYTES_V2,
  MAX_EVENTS_PER_BATCH,
  STRATEGY_IR_REGEX,
  ALLOWED_FIELDS_V1,
  ALLOWED_BUILD_CHANNELS,
  isPlainObject,
  sanitizeScalar,
  sanitizeEventV2,
} from "./schema.js";
import { readBodyText, updateCoverageV2 } from "./coverage.js";
import {
  computeSha256Hex,
  verifyPowHeader,
  checkEdgeRateLimit,
  detectSpamOrDrift,
} from "./guard.js";
import { TelemetryAggregatorDO } from "./coverage_do.js";

export {
  sanitizeScalar,
  sanitizeEventV2,
  STRATEGY_IR_REGEX,
  TelemetryAggregatorDO,
};

function getCoverageDoStub(env) {
  if (!env?.COVERAGE_DO || typeof env.COVERAGE_DO.idFromName !== "function") {
    return null;
  }
  return env.COVERAGE_DO.get(env.COVERAGE_DO.idFromName("global-v2"));
}

async function readCoverageFromR2(bucket) {
  const obj = await bucket.get("meta/coverage_v2.json");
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

async function readPriorsFromR2(bucket, asn, transport, country, colo) {
  const obj = await bucket.get("meta/priors_v2.json");
  if (!obj || asn === null) {
    return Response.json(
      { ok: true, asn, country, colo, priors: {} },
      { headers: { "cache-control": "public, max-age=300" } },
    );
  }
  const data = await obj.json();
  const svcMap = data?.priors_by_asn?.[String(asn)] ?? {};
  const priors = {};
  for (const [svc, items] of Object.entries(svcMap)) {
    if (!Array.isArray(items)) continue;
    const filtered = transport
      ? items.filter((item) => item?.transport === transport)
      : items;
    if (filtered.length > 0) {
      priors[svc] = filtered.slice(0, 5);
    }
  }
  return Response.json(
    { ok: true, asn, country, colo, priors, updated_at: data?.updated_at ?? null },
    { headers: { "cache-control": "public, max-age=300" } },
  );
}

export default {
  async fetch(request, env, _ctx) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "bootfi-telemetry-ingest",
        schema_version: 2,
        supported_schemas: [1, 2],
        ir_version: 1,
        priors_supported: true,
        storage_bound: Boolean(env.TELEMETRY_BUCKET),
        do_bound: Boolean(env.COVERAGE_DO),
        rate_limit_bound: Boolean(env.INGEST_RATE_LIMITER),
        pow_required: String(env.POW_REQUIRED || "").toLowerCase() === "true",
      });
    }

    if (request.method === "GET" && url.pathname === "/v2/coverage") {
      if (!env.TELEMETRY_BUCKET && !env.COVERAGE_DO) {
        return Response.json(
          { ok: false, error: "storage_not_bound" },
          { status: 500 },
        );
      }
      const doStub = getCoverageDoStub(env);
      if (doStub) {
        try {
          const doRes = await doStub.fetch("https://do/coverage");
          if (doRes.ok) {
            return new Response(doRes.body, {
              status: doRes.status,
              headers: { "content-type": "application/json; charset=utf-8" },
            });
          }
        } catch {
          // Fall back to the last R2 snapshot if DO is transiently unavailable.
        }
      }
      if (!env.TELEMETRY_BUCKET) {
        return Response.json(
          { ok: false, error: "storage_not_bound" },
          { status: 500 },
        );
      }
      try {
        return await readCoverageFromR2(env.TELEMETRY_BUCKET);
      } catch {
        return Response.json(
          { ok: false, error: "coverage_unavailable" },
          { status: 503 },
        );
      }
    }

    if (request.method === "GET" && url.pathname === "/v2/priors") {
      if (!env.TELEMETRY_BUCKET && !env.COVERAGE_DO) {
        return Response.json(
          { ok: false, error: "storage_not_bound" },
          { status: 500 },
        );
      }
      const rawAsn = url.searchParams.get("asn");
      const asn =
        rawAsn !== null && /^\d+$/.test(rawAsn)
          ? Number.parseInt(rawAsn, 10)
          : typeof request.cf?.asn === "number"
            ? request.cf.asn
            : null;
      const transport =
        (url.searchParams.get("transport") || "").trim().toLowerCase() || "";
      const country =
        typeof request.cf?.country === "string" ? request.cf.country : null;
      const colo =
        typeof request.cf?.colo === "string" ? request.cf.colo : null;

      const doStub = getCoverageDoStub(env);
      if (doStub) {
        try {
          const qs = new URLSearchParams();
          if (asn !== null) qs.set("asn", String(asn));
          if (transport) qs.set("transport", transport);
          const doRes = await doStub.fetch(`https://do/priors?${qs.toString()}`);
          if (doRes.ok) {
            const data = await doRes.json();
            return Response.json(
              {
                ok: true,
                asn: data.asn ?? asn,
                country,
                colo,
                priors: data.priors ?? {},
              },
              { headers: { "cache-control": "public, max-age=300" } },
            );
          }
        } catch {
          // Fall back to the last flushed R2 priors snapshot.
        }
      }
      if (!env.TELEMETRY_BUCKET) {
        return Response.json(
          { ok: false, error: "storage_not_bound" },
          { status: 500 },
        );
      }
      try {
        return await readPriorsFromR2(
          env.TELEMETRY_BUCKET,
          asn,
          transport,
          country,
          colo,
        );
      } catch {
        return Response.json(
          { ok: false, error: "priors_unavailable" },
          { status: 503 },
        );
      }
    }

    if (request.method === "GET" && url.pathname === "/v2/bootstrap") {
      if (!env.TELEMETRY_BUCKET) {
        return Response.json(
          { ok: false, error: "bootstrap_not_found" },
          { status: 404 },
        );
      }
      try {
        const obj = await env.TELEMETRY_BUCKET.get("meta/bootstrap_v2.json");
        if (!obj) {
          return Response.json(
            { ok: false, error: "bootstrap_not_found" },
            { status: 404 },
          );
        }
        const data = await obj.json();
        return Response.json(data, {
          headers: { "cache-control": "public, max-age=300" },
        });
      } catch {
        return Response.json(
          { ok: false, error: "bootstrap_unavailable" },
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

    const now = new Date();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const dt = nowIso.slice(0, 10);
    const hr = nowIso.slice(11, 13);

    const rl = await checkEdgeRateLimit(request, env, dt);
    if (!rl.ok) {
      return Response.json({ ok: false, error: rl.error }, { status: rl.status });
    }

    const bodyRes = await readBodyText(request, MAX_BODY_BYTES_V2);
    if (!bodyRes.ok) {
      return Response.json(
        { ok: false, error: bodyRes.error },
        { status: bodyRes.status },
      );
    }
    const { text, rawBytes, rawBodyBytes } = bodyRes;
    const bodySha256Hex = await computeSha256Hex(rawBodyBytes);

    const powRequired = String(env.POW_REQUIRED || "").toLowerCase() === "true";
    const powMinBits = Number.parseInt(env.POW_MIN_BITS || "14", 10) || 14;
    const powHeader = request.headers.get("x-bootfi-pow");
    if (powRequired || powHeader !== null) {
      const powRes = await verifyPowHeader(powHeader, bodySha256Hex, powMinBits, nowMs);
      if (!powRes.ok) {
        return Response.json({ ok: false, error: powRes.reason }, { status: 403 });
      }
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
            received_bucket_s: Math.floor(nowMs / 1000 / 900) * 900,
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
            received_at_ms: nowMs,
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

    if (schemaVersion === 2) {
      const spamRes = detectSpamOrDrift(cleanEvents, nowMs);
      if (!spamRes.ok) {
        return Response.json(
          { ok: false, error: spamRes.error },
          { status: 400 },
        );
      }
    }

    const doStub = getCoverageDoStub(env);
    if (doStub) {
      const guardRes = await doStub.fetch("https://do/guard", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          batchHash: bodySha256Hex,
          sessionSalt: edgeMeta.session_salt || "anon",
          dt,
          eventCount: lines.length,
          nowMs,
        }),
      });
      if (!guardRes.ok) {
        return new Response(guardRes.body, {
          status: guardRes.status,
          headers: { "content-type": "application/json; charset=utf-8" },
        });
      }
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
      if (doStub) {
        try {
          await doStub.fetch("https://do/record-v2", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ cleanEvents, edgeMeta, nowIso, nowMs }),
          });
        } catch {
          // Raw batch is already durably stored; avoid returning 500 and triggering duplicates.
        }
      } else {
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
    }

    return Response.json(
      { ok: true, schema_version: schemaVersion, accepted: lines.length },
      { status: 202 },
    );
  },
};
