import test from "node:test";
import assert from "node:assert/strict";
import worker, { TelemetryAggregatorDO } from "../src/index.js";
import { createMockBucket } from "./helpers.mjs";

function createPriorsSqlShim() {
  const totals = {
    id: 1,
    events_v2: 0,
    exploration_events: 0,
    inconclusive_events: 0,
    updated_at: null,
  };
  const seenAsns = new Set();
  const seenPairs = new Set();
  const seenEpisodes = new Map();
  const saltQuota = new Map();
  const seenBatches = new Map();
  const asnStats = new Map();

  const cursor = (rows) => ({ toArray: () => rows });
  return {
    exec(rawQuery, ...params) {
      const q = rawQuery.replace(/\s+/g, " ").trim();
      if (q.startsWith("CREATE TABLE") || q.startsWith("INSERT OR IGNORE INTO coverage_totals")) {
        return cursor([]);
      }
      if (q.startsWith("SELECT events_v2, exploration_events")) return cursor([{ ...totals }]);
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_asns")) return cursor([{ cnt: seenAsns.size }]);
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_pairs")) return cursor([{ cnt: seenPairs.size }]);
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_episodes")) return cursor([{ cnt: seenEpisodes.size }]);
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM asn_strategy_stats")) return cursor([{ cnt: asnStats.size }]);
      if (q.startsWith("SELECT batch_hash FROM seen_batches")) {
        return cursor(seenBatches.has(params[0]) ? [{ batch_hash: params[0] }] : []);
      }
      if (q.startsWith("SELECT batch_count, event_count FROM salt_quota")) {
        const row = saltQuota.get(params[0]);
        return cursor(row ? [{ ...row }] : []);
      }
      if (q.startsWith("INSERT INTO seen_batches")) {
        seenBatches.set(params[0], params[1]);
        return cursor([]);
      }
      if (q.startsWith("INSERT INTO salt_quota")) {
        saltQuota.set(params[0], { batch_count: params[4], event_count: params[5], updated_at: params[6] });
        return cursor([]);
      }
      if (q.startsWith("UPDATE coverage_totals")) {
        totals.events_v2 += params[0];
        totals.exploration_events += params[1];
        totals.inconclusive_events += params[2];
        totals.updated_at = params[3];
        return cursor([]);
      }
      if (q.startsWith("INSERT OR IGNORE INTO seen_asns")) {
        seenAsns.add(params[0]);
        return cursor([]);
      }
      if (q.startsWith("INSERT OR IGNORE INTO seen_pairs")) {
        seenPairs.add(params[0]);
        return cursor([]);
      }
      if (q.startsWith("INSERT OR IGNORE INTO seen_episodes")) {
        seenEpisodes.set(params[0], params[1]);
        return cursor([]);
      }
      if (q.startsWith("INSERT INTO asn_strategy_stats")) {
        const key = `${params[0]}|${params[1]}|${params[2]}|${params[3]}`;
        const prev = asnStats.get(key);
        if (!prev) {
          asnStats.set(key, {
            asn: params[0],
            service_class: params[1],
            transport: params[2],
            strategy_ir: params[3],
            legacy_name: params[4],
            ok_count: params[5],
            fail_count: params[6],
            rtt_sum_ms: params[7],
            rtt_count: params[8],
            updated_at: params[9],
          });
        } else {
          prev.ok_count += params[10];
          prev.fail_count += params[11];
          prev.rtt_sum_ms += params[12];
          prev.rtt_count += params[13];
          if (params[14] !== null && params[14] !== undefined) prev.legacy_name = params[14];
          prev.updated_at = params[15];
        }
        return cursor([]);
      }
      if (q.includes("FROM asn_strategy_stats WHERE asn = ? AND transport = ?")) {
        return cursor(Array.from(asnStats.values()).filter((r) => r.asn === params[0] && r.transport === params[1]));
      }
      if (q.includes("FROM asn_strategy_stats WHERE asn = ?")) {
        return cursor(Array.from(asnStats.values()).filter((r) => r.asn === params[0]));
      }
      if (q.includes("FROM asn_strategy_stats;")) {
        return cursor(Array.from(asnStats.values()));
      }
      if (q.startsWith("DELETE FROM")) return cursor([]);
      throw new Error(`Unhandled SQL in priors test: ${q}`);
    },
  };
}

function createDoNs(bucket) {
  const map = new Map();
  return {
    map,
    idFromName: (n) => n,
    get(id) {
      if (!map.has(id)) {
        const state = {
          storage: {
            sql: createPriorsSqlShim(),
            getAlarm: async () => null,
            setAlarm: async () => {},
          },
          blockConcurrencyWhile: (fn) => fn(),
        };
        map.set(id, new TelemetryAggregatorDO(state, { TELEMETRY_BUCKET: bucket }));
      }
      const inst = map.get(id);
      return {
        fetch: (url, init) => inst.fetch(url instanceof Request ? url : new Request(url, init)),
      };
    },
  };
}

test("telemetry-ingest /health reports priors_supported and /v2/priors ranks strategies per ASN and falls back to R2", async () => {
  const bucket = createMockBucket();
  const doNs = createDoNs(bucket);
  const env = { TELEMETRY_BUCKET: bucket, COVERAGE_DO: doNs };

  const health = await (await worker.fetch(new Request("https://worker.example/health"), env)).json();
  assert.equal(health.priors_supported, true);

  const nowBucket = Math.floor(Date.now() / 1000 / 900) * 900;
  const makeBatch = (salt, events) => ({
    schema_version: 2,
    ir_version: 1,
    session_salt: salt,
    events,
  });

  // ASN 12389: strategy A (v1:11221100) wins on wifi; strategy B (v1:11222200) fails twice on wifi, wins on cellular
  const r1 = new Request("https://worker.example/v2/telemetry", {
    method: "POST",
    body: JSON.stringify(
      makeBatch("a".repeat(32), [
        {
          ts_bucket_s: nowBucket,
          episode_id: "p1",
          net: { transport: "wifi" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:11221100", legacy_name: "split_fast" },
          outcome: { ok: true, status: "ok_with_desync" },
          metrics: { fail_or_ttfb_ms: 90 },
        },
        {
          ts_bucket_s: nowBucket,
          episode_id: "p2",
          net: { transport: "wifi" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:11221100", legacy_name: "split_fast" },
          outcome: { ok: true, status: "ok_with_desync" },
          metrics: { fail_or_ttfb_ms: 110 },
        },
        {
          ts_bucket_s: nowBucket,
          episode_id: "p3",
          net: { transport: "wifi" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:11222200", legacy_name: "split_slow" },
          outcome: { ok: false, status: "dpi_tls_block" },
          metrics: { fail_or_ttfb_ms: 400 },
        },
        {
          ts_bucket_s: nowBucket,
          episode_id: "p4",
          net: { transport: "cellular" },
          target: { service_class: "media" },
          action: { strategy_ir: "v1:11222200", legacy_name: "cell_win" },
          outcome: { ok: true, status: "ok_with_desync" },
          metrics: { fail_or_ttfb_ms: 150 },
        },
      ]),
    ),
  });
  r1.cf = { asn: 12389, country: "RU", colo: "DME" };
  assert.equal((await worker.fetch(r1, env)).status, 202);

  // Query using request.cf.asn and transport filter
  const priorsReq = new Request("https://worker.example/v2/priors?transport=wifi");
  priorsReq.cf = { asn: 12389, country: "RU", colo: "DME" };
  const priorsRes = await worker.fetch(priorsReq, env);
  assert.equal(priorsRes.status, 200);
  assert.equal(priorsRes.headers.get("cache-control"), "public, max-age=300");
  const priorsJson = await priorsRes.json();
  assert.equal(priorsJson.asn, 12389);
  assert.equal(priorsJson.country, "RU");
  assert.equal(priorsJson.colo, "DME");
  assert.equal(priorsJson.priors.media.length, 2);
  assert.equal(priorsJson.priors.media[0].strategy_ir, "v1:11221100");
  assert.equal(priorsJson.priors.media[0].avg_rtt_ms, 100);
  assert.equal(priorsJson.priors.media[0].score, 0.6); // (2 + 1) / (2 + 0 + 3)

  // Flush to R2 via alarm(), then verify fallback without DO works identically
  await doNs.map.get("global-v2").alarm();
  assert.equal(bucket.store.has("meta/priors_v2.json"), true);

  const r2OnlyRes = await worker.fetch(
    new Request("https://worker.example/v2/priors?asn=12389&transport=cellular"),
    { TELEMETRY_BUCKET: bucket },
  );
  assert.equal(r2OnlyRes.status, 200);
  const r2OnlyJson = await r2OnlyRes.json();
  assert.equal(r2OnlyJson.priors.media.length, 1);
  assert.equal(r2OnlyJson.priors.media[0].strategy_ir, "v1:11222200");
  assert.equal(r2OnlyJson.priors.media[0].legacy_name, "cell_win");
});

test("telemetry-ingest /v2/bootstrap returns 404 when absent and serves R2 snapshot when present", async () => {
  const bucket = createMockBucket();
  const env = { TELEMETRY_BUCKET: bucket };

  const missing = await worker.fetch(new Request("https://worker.example/v2/bootstrap"), env);
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error, "bootstrap_not_found");

  await bucket.put(
    "meta/bootstrap_v2.json",
    JSON.stringify({ ok: true, relays: ["wss://edge.example/tunnel"], version: 1 }),
  );
  const found = await worker.fetch(new Request("https://worker.example/v2/bootstrap"), env);
  assert.equal(found.status, 200);
  assert.equal(found.headers.get("cache-control"), "public, max-age=300");
  assert.deepEqual(await found.json(), {
    ok: true,
    relays: ["wss://edge.example/tunnel"],
    version: 1,
  });
});
