import test from "node:test";
import assert from "node:assert/strict";
import worker, {
  STRATEGY_IR_REGEX,
  sanitizeScalar,
  sanitizeEventV2,
} from "../src/index.js";

import { createMockBucket, gunzipText, registerEdgeAndCoverageTests } from "./helpers.mjs";
import { registerHardeningTests } from "./hardening.test.mjs";

test("health reports schema v2 and supported schemas [1, 2]", async () => {
  const bucket = createMockBucket();
  const res = await worker.fetch(new Request("https://worker.example/health"), {
    TELEMETRY_BUCKET: bucket,
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.schema_version, 2);
  assert.deepEqual(body.supported_schemas, [1, 2]);
  assert.equal(body.ir_version, 1);
});

test("schema v1 remains backward compatible and writes to raw/v1/", async () => {
  const bucket = createMockBucket();
  const payload = {
    schema_version: 1,
    app_version: "1.5.0",
    session_salt: "a".repeat(32),
    events: [
      {
        ts_ms: 1766400000000,
        diag_mode: "quick",
        service_class: "media",
        port: 443,
        network_type: "wifi",
        strategy: "early_two",
        status: "ok_with_desync",
        root_cause: "path_dpi_tls",
        ok: true,
        host: "MUST_BE_STRIPPED.example.com",
      },
    ],
  };
  const req = new Request("https://worker.example/v1/telemetry", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  req.cf = { asn: 12389, country: "RU", colo: "DME" };
  const res = await worker.fetch(req, { TELEMETRY_BUCKET: bucket });
  assert.equal(res.status, 202);
  const keys = Array.from(bucket.store.keys());
  assert.equal(keys.length, 1);
  assert.ok(keys[0].startsWith("raw/v1/"));
  const text = await gunzipText(bucket.store.get(keys[0]));
  assert.ok(!text.includes("MUST_BE_STRIPPED"));
  const v1Row = JSON.parse(text.trim());
  assert.equal(v1Row.ts_ms, 1766400000000);
});

test("schema v2 validates strategy_ir, quantizes ts_bucket_s, strips PII, and updates coverage_v2.json", async () => {
  const bucket = createMockBucket();
  const sampleTsS = Math.floor(Date.now() / 1000 / 900) * 900 + 456;
  const payload = {
    schema_version: 2,
    app_version: "1.6.0-research",
    ir_version: 1,
    build_channel: "research",
    session_salt: "b".repeat(32),
    events: [
      {
        ts_bucket_s: sampleTsS,
        probe_seq: 1,
        episode_id: "ep_001",
        run_mode: "autotune_full",
        is_exploration: true,
        sni: "secret-domain.example",
        client_ip: "1.2.3.4",
        net: {
          transport: "cellular",
          ip_family: "v4",
          mtu: 1420,
          has_ipv6: false,
        },
        target: {
          service_class: "media",
          protocol: "tls",
          port_class: "https_443",
          ch_bytes: 517,
        },
        action: {
          method: "desync_ir",
          strategy_ir: "v1:1122100001140100",
          legacy_name: "split1_oob_sni",
          attempt_idx: 2,
          is_direct_baseline: false,
        },
        outcome: {
          ok: true,
          status: "ok_with_desync",
          fail_kind: "none",
          fail_stage: "none",
        },
        metrics: {
          syn_rtt_ms: 42,
          fail_or_ttfb_ms: 88,
          rst_latency_ratio: 0.24,
          peer_ttl: 56,
          ttl_source: "udp_cmsg",
        },
        diag: {
          diff_outcome: "neutral_ok_target_rst",
          root_cause: "tspu_sni_rst",
          label_source: "desync_counterfactual",
          label_confidence: 0.95,
          active_layers: ["split", "oob"],
        },
      },
      {
        ts_bucket_s: Math.floor(Date.now() / 1000 / 900) * 900 + 456,
        probe_seq: 2,
        episode_id: "ep_001",
        action: {
          method: "desync_ir",
          strategy_ir: "INVALID_IR_LEAK_DOMAIN.COM",
        },
        outcome: { ok: false, status: "blocked" },
        diag: { root_cause: "inconclusive", label_source: "heuristic" },
      },
    ],
  };

  const gzStream = new Blob([JSON.stringify(payload)])
    .stream()
    .pipeThrough(new CompressionStream("gzip"));
  const gzBody = await new Response(gzStream).arrayBuffer();

  const req = new Request("https://worker.example/v2/telemetry", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "content-encoding": "gzip",
    },
    body: gzBody,
  });
  req.cf = { asn: 25513, country: "RU", colo: "LED" };

  const res = await worker.fetch(req, { TELEMETRY_BUCKET: bucket });
  assert.equal(res.status, 202);
  const resJson = await res.json();
  assert.equal(resJson.accepted, 2);
  assert.equal(resJson.schema_version, 2);

  const rawKey = Array.from(bucket.store.keys()).find((k) =>
    k.startsWith("raw/v2/"),
  );
  assert.ok(rawKey);
  const ndjson = await gunzipText(bucket.store.get(rawKey));
  assert.ok(!ndjson.includes("secret-domain.example"));
  assert.ok(!ndjson.includes("1.2.3.4"));
  assert.ok(!ndjson.includes("INVALID_IR_LEAK_DOMAIN.COM"));

  const rows = ndjson
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
  assert.equal(rows.length, 2);
  assert.equal(rows[0].ts_bucket_s % 900, 0);
  assert.equal(rows[0].action.strategy_ir, "v1:1122100001140100");
  assert.equal(rows[1].action.strategy_ir, undefined);

  const covRes = await worker.fetch(
    new Request("https://worker.example/v2/coverage"),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(covRes.status, 200);
  const cov = await covRes.json();
  assert.equal(cov.events_v2, 2);
  assert.equal(cov.episodes_v2, 1);
  assert.equal(cov.exploration_events, 1);
  assert.equal(cov.unique_asns, 1);
  assert.equal(cov.unique_asn_colo_pairs, 1);
  assert.equal(cov.inconclusive_ratio, 0.5);
});

test("STRATEGY_IR_REGEX accepts valid v1 hex and rejects malformed strings", () => {
  assert.equal(STRATEGY_IR_REGEX.test("v1:1000"), true);
  assert.equal(
    STRATEGY_IR_REGEX.test("v1:1125301606200112110200100100130001"),
    true,
  );
  assert.equal(STRATEGY_IR_REGEX.test("v2:1000"), false);
  assert.equal(STRATEGY_IR_REGEX.test("v1:zz00"), false);
  assert.equal(STRATEGY_IR_REGEX.test("v1:10"), false);
  assert.equal(STRATEGY_IR_REGEX.test("v1:10001"), false);
});

test("rejects type-confused fields, empty/corrupt bodies, oversized gzip, and preserves coverage on R2 read error", async () => {
  const bucket = createMockBucket();
  const badTypesReq = new Request("https://worker.example/v2/telemetry", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      schema_version: 2,
      events: [
        {
          ts_bucket_s: "2026-01-01T12:34:56Z",
          target: { port: "1.2.3.4", service_class: "media" },
          action: { method: "local_ir", strategy_ir: 12345 },
          outcome: { ok: false, status: "blocked" },
        },
      ],
    }),
  });
  const badRes = await worker.fetch(badTypesReq, { TELEMETRY_BUCKET: bucket });
  assert.equal(badRes.status, 202);
  const rawKey = Array.from(bucket.store.keys()).find((k) =>
    k.startsWith("raw/v2/"),
  );
  const row = JSON.parse((await gunzipText(bucket.store.get(rawKey))).trim());
  assert.equal(row.ts_bucket_s, undefined);
  assert.equal(row.target.port, undefined);
  assert.equal(row.action.strategy_ir, undefined);

  const emptyRes = await worker.fetch(
    new Request("https://worker.example/v2/telemetry", { method: "POST" }),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(emptyRes.status, 400);

  const corruptGzRes = await worker.fetch(
    new Request("https://worker.example/v2/telemetry", {
      method: "POST",
      headers: { "content-encoding": "gzip" },
      body: new Uint8Array([0x01, 0x02, 0x03]),
    }),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(corruptGzRes.status, 400);

  const bombSrc = " ".repeat(1_050_000);
  const bombGz = await new Response(
    new Blob([bombSrc]).stream().pipeThrough(new CompressionStream("gzip")),
  ).arrayBuffer();
  const bombRes = await worker.fetch(
    new Request("https://worker.example/v2/telemetry", {
      method: "POST",
      headers: { "content-encoding": "gzip" },
      body: bombGz,
    }),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(bombRes.status, 413);

  let coveragePutAttempted = false;
  const failingBucket = {
    ...bucket,
    async put(key, value, opts) {
      if (key === "meta/coverage_v2.json") {
        coveragePutAttempted = true;
        throw new Error("should not overwrite on transient read error");
      }
      return bucket.put(key, value, opts);
    },
    async get(key) {
      if (key === "meta/coverage_v2.json") {
        throw new Error("transient R2 error");
      }
      return bucket.get(key);
    },
  };
  const resilientRes = await worker.fetch(
    new Request("https://worker.example/v2/telemetry", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        schema_version: 2,
        events: [{ outcome: { ok: true, status: "ok_direct" } }],
      }),
    }),
    { TELEMETRY_BUCKET: failingBucket },
  );
  assert.equal(resilientRes.status, 202);
  assert.equal(coveragePutAttempted, false);

  // Verify updateCoverageV2 retries cleanly when R2 onlyIf ETag conflicts once.
  const casBucket = createMockBucket();
  await casBucket.put(
    "meta/coverage_v2.json",
    JSON.stringify({
      schema_version: 2,
      events_v2: 5,
      episodes_v2: 2,
      exploration_events: 0,
      inconclusive_events: 0,
      inconclusive_ratio: 0,
      unique_asns: 1,
      unique_asn_colo_pairs: 1,
      asns: [12345],
      asn_colo_pairs: ["12345:FRA"],
      updated_at: "2026-01-01T00:00:00.000Z",
    }),
  );
  let conflictInjected = false;
  let covPutAttempts = 0;
  const racyBucket = {
    async get(key) {
      return casBucket.get(key);
    },
    async put(key, value, opts) {
      if (key === "meta/coverage_v2.json") {
        covPutAttempts += 1;
        if (!conflictInjected) {
          conflictInjected = true;
          // Simulate concurrent writer updating ETag before our CAS put.
          await casBucket.put(
            key,
            JSON.stringify({
              schema_version: 2,
              events_v2: 7,
              episodes_v2: 3,
              exploration_events: 0,
              inconclusive_events: 0,
              inconclusive_ratio: 0,
              unique_asns: 2,
              unique_asn_colo_pairs: 2,
              asns: [12345, 64512],
              asn_colo_pairs: ["12345:FRA", "64512:AMS"],
              updated_at: "2026-01-01T00:01:00.000Z",
            }),
          );
        }
      }
      return casBucket.put(key, value, opts);
    },
  };
  const casReq = new Request("https://worker.example/v2/telemetry", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      schema_version: 2,
      events: [{ episode_id: "ep-cas", outcome: { ok: true, status: "ok_direct" } }],
    }),
  });
  casReq.cf = { asn: 25513, country: "RU", colo: "LED" };
  const casRes = await worker.fetch(casReq, { TELEMETRY_BUCKET: racyBucket });
  assert.equal(casRes.status, 202);
  assert.equal(covPutAttempts, 2);
  const updatedCov = await (await casBucket.get("meta/coverage_v2.json")).json();
  assert.equal(updatedCov.events_v2, 8);
  assert.equal(updatedCov.unique_asns, 3);
});

test("deduplicates episode_id across batches and drops unknown categorical strings", async () => {
  const bucket = createMockBucket();
  const makeReq = (ev) => {
    const req = new Request("https://worker.example/v2/telemetry", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ schema_version: 2, events: [ev] }),
    });
    req.cf = { asn: 12389, country: "RU", colo: "DME" };
    return req;
  };
  const r1 = await worker.fetch(
    makeReq({
      episode_id: "ep_dup_1",
      net: { transport: "evil_free_text_domain.ru", ip_family: "v4" },
      outcome: { ok: true, status: "ok_direct", fail_kind: "secret_token" },
      diag: { root_cause: "none" },
    }),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(r1.status, 202);
  const r2 = await worker.fetch(
    makeReq({
      episode_id: "ep_dup_1",
      net: { transport: "wifi", ip_family: "v4" },
      outcome: { ok: true, status: "ok_direct" },
      diag: { root_cause: "none" },
    }),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(r2.status, 202);

  const cov = await (await bucket.get("meta/coverage_v2.json")).json();
  assert.equal(cov.events_v2, 2);
  assert.equal(cov.episodes_v2, 1);

  const rawKeys = Array.from(bucket.store.keys()).filter((k) =>
    k.startsWith("raw/v2/"),
  );
  const texts = await Promise.all(
    rawKeys.map((k) => gunzipText(bucket.store.get(k))),
  );
  const combined = texts.join("\n");
  assert.ok(!combined.includes("evil_free_text_domain.ru"));
  assert.ok(!combined.includes("secret_token"));
});

test("sanitizeScalar covers allowlists, regexes, bounds, trimming, and invalid types", () => {
  assert.equal(sanitizeScalar("service_class", "  Media_HD "), "media_hd");
  assert.equal(sanitizeScalar("service_class", "bad-class!"), undefined);
  assert.equal(sanitizeScalar("http_status_class", " 5XX "), "5xx");
  assert.equal(sanitizeScalar("http_status_class", "6xx"), undefined);
  assert.equal(sanitizeScalar("http_status_class", "200"), undefined);

  for (const key of [
    "episode_id",
    "run_mode",
    "diag_mode",
    "legacy_name",
    "strategy",
    "best_desync",
  ]) {
    assert.equal(sanitizeScalar(key, "  ok_token-1 "), "ok_token-1");
    assert.equal(sanitizeScalar(key, "bad token!"), undefined);
    assert.equal(sanitizeScalar(key, "a".repeat(65)), undefined);
    assert.equal(sanitizeScalar(key, "   "), undefined);
  }

  assert.equal(sanitizeScalar("unknown_key", "value"), undefined);
  assert.equal(sanitizeScalar("ok", "true"), undefined);
  assert.equal(sanitizeScalar("ok", true), true);
  assert.equal(sanitizeScalar("active_layers", "split"), undefined);
  assert.equal(sanitizeScalar("active_layers", ["INVALID!", 42]), undefined);
  assert.deepEqual(
    sanitizeScalar("active_layers", [
      " Split ",
      "oob",
      "bad!",
      1,
      "a",
      "b",
      "c",
      "d",
      "e",
      "f",
      "g",
    ]),
    ["split", "oob", "a", "b", "c", "d", "e", "f"],
  );
  assert.equal(sanitizeScalar("ts_ms", NaN), undefined);
  assert.equal(sanitizeScalar("ts_ms", 100), undefined);
  assert.equal(sanitizeScalar("ts_ms", 1766400000123.9), 1766400000123);
  assert.equal(sanitizeScalar("port", 0), undefined);
  assert.equal(sanitizeScalar("port", 70000), undefined);
  assert.equal(sanitizeScalar("port", 443.9), 443);
  assert.equal(sanitizeScalar("rst_latency_ratio", -1), undefined);
  assert.equal(sanitizeScalar("rst_latency_ratio", 0.5), 0.5);
  assert.equal(sanitizeScalar("dns_ms", "fast"), undefined);
  assert.equal(sanitizeScalar("dns_ms", -5), undefined);
  assert.equal(sanitizeScalar("dns_ms", 700000), undefined);
  assert.equal(sanitizeScalar("dns_ms", 12.8), 12);
  assert.equal(sanitizeScalar("strategy_ir", "  v1:1000  "), "v1:1000");
  assert.equal(sanitizeScalar("strategy_ir", null), undefined);
  assert.equal(sanitizeScalar("net", { a: 1 }), undefined);
  assert.equal(sanitizeScalar("transport", ["wifi"]), undefined);
  assert.equal(sanitizeScalar("transport", "   "), undefined);
});

test("sanitizeEventV2 handles non-objects, flat events, missing outcome/action, and nested edge cases", () => {
  const edge = { schema_version: 2 };
  assert.equal(sanitizeEventV2(null, edge), null);
  assert.equal(sanitizeEventV2([], edge), null);
  assert.equal(sanitizeEventV2("str", edge), null);
  assert.equal(sanitizeEventV2({ net: { transport: "wifi" } }, edge), null);

  const flat = sanitizeEventV2(
    {
      ts_bucket_s: 1766400123,
      transport: "wifi",
      service_class: "chat",
      method: "direct",
      ok: true,
      status: "ok_direct",
      syn_rtt_ms: 25,
      root_cause: "none",
    },
    edge,
  );
  assert.equal(flat.ts_bucket_s % 900, 0);
  assert.equal(flat.net.transport, "wifi");
  assert.equal(flat.target.service_class, "chat");
  assert.equal(flat.action.method, "direct");
  assert.equal(flat.outcome.ok, true);
  assert.equal(flat.metrics.syn_rtt_ms, 25);
  assert.equal(flat.diag.root_cause, "none");

  const partial = sanitizeEventV2(
    {
      outcome: { ok: false, status: "blocked" },
      net: "not_an_object",
    },
    edge,
  );
  assert.equal(partial.net, undefined);
  assert.equal(partial.outcome.status, "blocked");
});


registerEdgeAndCoverageTests();
registerHardeningTests();
