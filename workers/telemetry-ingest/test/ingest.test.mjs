import test from "node:test";
import assert from "node:assert/strict";
import worker, { STRATEGY_IR_REGEX } from "../src/index.js";

function createMockBucket() {
  const store = new Map();
  return {
    store,
    async put(key, value) {
      if (typeof value === "string") {
        store.set(key, value);
      } else if (value instanceof ArrayBuffer) {
        store.set(key, new Uint8Array(value));
      } else {
        store.set(key, value);
      }
    },
    async get(key) {
      if (!store.has(key)) return null;
      const raw = store.get(key);
      return {
        async json() {
          return JSON.parse(
            typeof raw === "string" ? raw : new TextDecoder().decode(raw),
          );
        },
        async arrayBuffer() {
          return raw instanceof Uint8Array
            ? raw.buffer
            : new TextEncoder().encode(raw).buffer;
        },
      };
    },
  };
}

async function gunzipText(uint8) {
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([uint8]).stream().pipeThrough(ds);
  return await new Response(stream).text();
}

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
});

test("schema v2 validates strategy_ir, quantizes ts_bucket_s, strips PII, and updates coverage_v2.json", async () => {
  const bucket = createMockBucket();
  const payload = {
    schema_version: 2,
    app_version: "1.6.0-research",
    ir_version: 1,
    build_channel: "research",
    session_salt: "b".repeat(32),
    events: [
      {
        ts_bucket_s: 1766400456,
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
        ts_bucket_s: 1766400456,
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
});
