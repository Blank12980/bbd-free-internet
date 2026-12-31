import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import worker, { TelemetryAggregatorDO } from "../src/index.js";
import { computeSha256Hex, countLeadingZeroBits } from "../src/guard.js";
import { createMockBucket } from "./helpers.mjs";

function createMockSqlStorage() {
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
  let nextRowId = 1;

  function cursor(rows) {
    return {
      toArray() {
        return rows;
      },
    };
  }

  return {
    seenBatches,
    saltQuota,
    seenEpisodes,
    exec(rawQuery, ...params) {
      const q = rawQuery.replace(/\s+/g, " ").trim();
      if (q.startsWith("CREATE TABLE") || q.startsWith("INSERT OR IGNORE INTO coverage_totals")) {
        return cursor([]);
      }
      if (q.startsWith("SELECT events_v2, exploration_events")) {
        return cursor([{ ...totals }]);
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_asns")) {
        return cursor([{ cnt: seenAsns.size }]);
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_pairs")) {
        return cursor([{ cnt: seenPairs.size }]);
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM seen_episodes")) {
        return cursor([{ cnt: seenEpisodes.size }]);
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt FROM asn_strategy_stats")) {
        return cursor([{ cnt: asnStats.size }]);
      }
      if (q.startsWith("INSERT INTO asn_strategy_stats")) {
        const key = `${params[0]}|${params[1]}|${params[2]}|${params[3]}`;
        const existing = asnStats.get(key);
        if (!existing) {
          asnStats.set(key, {
            rowid: nextRowId++,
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
          existing.ok_count += params[10];
          existing.fail_count += params[11];
          existing.rtt_sum_ms += params[12];
          existing.rtt_count += params[13];
          if (params[14] !== null && params[14] !== undefined) {
            existing.legacy_name = params[14];
          }
          existing.updated_at = params[15];
        }
        return cursor([]);
      }
      if (q.startsWith("SELECT service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count FROM asn_strategy_stats WHERE asn = ? AND transport = ?")) {
        const rows = Array.from(asnStats.values()).filter(
          (r) => r.asn === params[0] && r.transport === params[1],
        );
        return cursor(rows);
      }
      if (q.startsWith("SELECT service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count FROM asn_strategy_stats WHERE asn = ?")) {
        const rows = Array.from(asnStats.values()).filter((r) => r.asn === params[0]);
        return cursor(rows);
      }
      if (q.startsWith("SELECT asn, service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count FROM asn_strategy_stats")) {
        return cursor(Array.from(asnStats.values()));
      }
      if (q.startsWith("DELETE FROM asn_strategy_stats")) {
        const overflow = params[0];
        const sorted = Array.from(asnStats.entries()).sort(
          (a, b) => a[1].updated_at - b[1].updated_at,
        );
        for (let i = 0; i < overflow && i < sorted.length; i += 1) {
          asnStats.delete(sorted[i][0]);
        }
        return cursor([]);
      }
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
        saltQuota.set(params[0], {
          batch_count: params[4],
          event_count: params[5],
          updated_at: params[6],
        });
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
        if (!seenEpisodes.has(params[0])) {
          seenEpisodes.set(params[0], params[1]);
        }
        return cursor([]);
      }
      if (q.startsWith("DELETE FROM seen_batches")) {
        for (const [k, seenAt] of seenBatches.entries()) {
          if (seenAt < params[0]) seenBatches.delete(k);
        }
        return cursor([]);
      }
      if (q.startsWith("DELETE FROM salt_quota")) {
        for (const [k, v] of saltQuota.entries()) {
          if (v.updated_at < params[0]) saltQuota.delete(k);
        }
        return cursor([]);
      }
      if (q.startsWith("DELETE FROM seen_episodes")) {
        const overflow = params[0];
        const sorted = Array.from(seenEpisodes.entries()).sort((a, b) => a[1] - b[1]);
        for (let i = 0; i < overflow && i < sorted.length; i += 1) {
          seenEpisodes.delete(sorted[i][0]);
        }
        return cursor([]);
      }
      throw new Error(`Unhandled SQL in mock: ${q}`);
    },
  };
}

function createMockDoNamespace(bucket) {
  const instances = new Map();
  return {
    instances,
    idFromName(name) {
      return name;
    },
    get(id) {
      if (!instances.has(id)) {
        let alarmTs = null;
        const sql = createMockSqlStorage();
        const state = {
          storage: {
            sql,
            async getAlarm() {
              return alarmTs;
            },
            async setAlarm(ts) {
              alarmTs = ts;
            },
          },
          blockConcurrencyWhile(fn) {
            return fn();
          },
        };
        const instance = new TelemetryAggregatorDO(state, { TELEMETRY_BUCKET: bucket });
        instances.set(id, { instance, sql, getAlarm: () => alarmTs });
      }
      const entry = instances.get(id);
      return {
        async fetch(url, init) {
          const req = url instanceof Request ? url : new Request(url, init);
          return await entry.instance.fetch(req);
        },
      };
    },
  };
}

async function solvePow(bodyBytes, bits = 8, nowS = Math.floor(Date.now() / 1000)) {
  const bodyHex = await computeSha256Hex(bodyBytes);
  const enc = new TextEncoder();
  for (let nonce = 0; nonce < 500_000; nonce += 1) {
    const digest = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        enc.encode(`bootfi-pow-v1:${nowS}:${nonce}:${bodyHex}`),
      ),
    );
    if (countLeadingZeroBits(digest) >= bits) {
      return `v1:${bits}:${nowS}:${nonce}`;
    }
  }
  throw new Error("failed to solve PoW within budget");
}

function makeV2Payload({ episodePrefix = "ep", count = 2, salt = "s".repeat(32), tsBucketS } = {}) {
  const nowBucket = tsBucketS ?? Math.floor(Date.now() / 1000 / 900) * 900;
  const events = [];
  for (let i = 0; i < count; i += 1) {
    events.push({
      ts_bucket_s: nowBucket,
      episode_id: `${episodePrefix}_${i}`,
      probe_seq: i,
      is_exploration: i % 2 === 0,
      net: { transport: "wifi", metered: false },
      target: { service_class: "media", protocol: "tls13", port_class: "https_443" },
      action: { method: "local_ir", strategy_ir: "v1:1121100200", attempt_idx: i },
      outcome: { ok: true, status: "ok_with_desync" },
      diag: { root_cause: i === 0 ? "inconclusive" : "tspu_sni_rst" },
    });
  }
  return {
    schema_version: 2,
    ir_version: 1,
    build_channel: "research",
    app_version: "1.7.0",
    session_salt: salt,
    events,
  };
}

export function registerHardeningTests() {
  test("PoW verification accepts valid raw/gzip bodies and rejects missing, low-bits, tampered, and expired headers", async () => {
    const bucket = createMockBucket();
    const env = { TELEMETRY_BUCKET: bucket, POW_REQUIRED: "true", POW_MIN_BITS: "8" };
    const bodyText = JSON.stringify(makeV2Payload({ episodePrefix: "pow_ok" }));
    const rawBytes = new TextEncoder().encode(bodyText);

    const missing = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: rawBytes,
      }),
      env,
    );
    assert.equal(missing.status, 403);
    assert.equal((await missing.json()).error, "pow_missing");

    const nowS = Math.floor(Date.now() / 1000);
    const expiredPow = await solvePow(rawBytes, 8, nowS - 3600);
    const expired = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json", "x-bootfi-pow": expiredPow },
        body: rawBytes,
      }),
      env,
    );
    assert.equal(expired.status, 403);
    assert.equal((await expired.json()).error, "pow_expired");

    const lowBitsPow = await solvePow(rawBytes, 4, nowS);
    const lowBits = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json", "x-bootfi-pow": lowBitsPow },
        body: rawBytes,
      }),
      env,
    );
    assert.equal(lowBits.status, 403);
    assert.equal((await lowBits.json()).error, "pow_insufficient_bits");

    const goodRawPow = await solvePow(rawBytes, 8, nowS);
    const tampered = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json", "x-bootfi-pow": goodRawPow },
        body: new TextEncoder().encode(bodyText + " "),
      }),
      env,
    );
    assert.equal(tampered.status, 403);
    assert.equal((await tampered.json()).error, "pow_invalid");

    const okRaw = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json", "x-bootfi-pow": goodRawPow },
        body: rawBytes,
      }),
      env,
    );
    assert.equal(okRaw.status, 202);

    const gzBytes = new Uint8Array(gzipSync(JSON.stringify(makeV2Payload({ episodePrefix: "pow_gz" }))));
    const gzPow = await solvePow(gzBytes, 8, nowS);
    const okGz = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "x-bootfi-pow": gzPow,
        },
        body: gzBytes,
      }),
      env,
    );
    assert.equal(okGz.status, 202);
  });

  test("edge rate limiter returns 429 with hashed IP key and never writes R2", async () => {
    const bucket = createMockBucket();
    const seenKeys = [];
    const env = {
      TELEMETRY_BUCKET: bucket,
      INGEST_RATE_LIMITER: {
        async limit({ key }) {
          seenKeys.push(key);
          return { success: false };
        },
      },
    };
    const res = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.7" },
        body: JSON.stringify(makeV2Payload()),
      }),
      env,
    );
    assert.equal(res.status, 429);
    assert.equal((await res.json()).error, "rate_limited");
    assert.equal(bucket.store.size, 0);
    assert.equal(seenKeys.length, 1);
    assert.ok(!seenKeys[0].includes("203.0.113.7"));
    assert.match(seenKeys[0], /^[0-9a-f]{32}$/);
  });

  test("anti-spam rejects timestamp drift and >90% duplicate batches", async () => {
    const bucket = createMockBucket();
    const env = { TELEMETRY_BUCKET: bucket };
    const nowS = Math.floor(Date.now() / 1000);

    const future = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(makeV2Payload({ tsBucketS: nowS + 48 * 3600 })),
      }),
      env,
    );
    assert.equal(future.status, 400);
    assert.equal((await future.json()).error, "timestamp_drift");

    const past = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(makeV2Payload({ tsBucketS: nowS - 45 * 24 * 3600 })),
      }),
      env,
    );
    assert.equal(past.status, 400);
    assert.equal((await past.json()).error, "timestamp_drift");

    const dupEvent = makeV2Payload({ count: 1 }).events[0];
    const spamRes = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          schema_version: 2,
          events: Array.from({ length: 12 }, () => ({ ...dupEvent })),
        }),
      }),
      env,
    );
    assert.equal(spamRes.status, 400);
    assert.equal((await spamRes.json()).error, "spam_duplicate_batch");
    assert.equal(bucket.store.size, 0);
  });

  test("SQLite DO blocks replay 409, enforces salt quota 429, aggregates concurrently, and flushes via alarm()", async () => {
    const bucket = createMockBucket();
    const doNs = createMockDoNamespace(bucket);
    const env = { TELEMETRY_BUCKET: bucket, COVERAGE_DO: doNs };

    const body1 = JSON.stringify(makeV2Payload({ episodePrefix: "do_a", count: 3, salt: "a".repeat(32) }));
    const req1 = new Request("https://worker.example/v2/telemetry", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: body1,
    });
    req1.cf = { asn: 12389, colo: "DME" };
    assert.equal((await worker.fetch(req1, env)).status, 202);
    assert.equal(bucket.store.size, 1);

    // Exact replay must fail with 409 before touching R2.
    const replay = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: body1,
      }),
      env,
    );
    assert.equal(replay.status, 409);
    assert.equal((await replay.json()).error, "duplicate_batch");
    assert.equal(bucket.store.size, 1);

    // Concurrent distinct batches must never lose counts.
    const batchPromises = [];
    for (let i = 0; i < 6; i += 1) {
      const r = new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(makeV2Payload({ episodePrefix: `conc_${i}`, count: 2, salt: `b${i}`.repeat(16).slice(0, 32) })),
      });
      r.cf = { asn: 20000 + i, colo: "LED" };
      batchPromises.push(worker.fetch(r, env));
    }
    const results = await Promise.all(batchPromises);
    assert.ok(results.every((r) => r.status === 202));

    const covRes = await worker.fetch(new Request("https://worker.example/v2/coverage"), env);
    assert.equal(covRes.status, 200);
    const cov = await covRes.json();
    assert.equal(cov.events_v2, 3 + 12);
    assert.equal(cov.episodes_v2, 3 + 12);
    assert.equal(cov.unique_asns, 7);
    assert.equal(cov.unique_asn_colo_pairs, 7);
    // R2 snapshot isn't written on every request — deferred to alarm().
    assert.equal(bucket.store.has("meta/coverage_v2.json"), false);

    // Exhaust per-salt daily batch quota (40 batches/day) -> 429 before R2 write.
    const quotaSalt = "q".repeat(32);
    for (let i = 0; i < 40; i += 1) {
      const r = new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(makeV2Payload({ episodePrefix: `quota_${i}`, count: 1, salt: quotaSalt })),
      });
      assert.equal((await worker.fetch(r, env)).status, 202);
    }
    const r2BeforeOver = bucket.store.size;
    const overQuota = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(makeV2Payload({ episodePrefix: "quota_over", count: 1, salt: quotaSalt })),
      }),
      env,
    );
    assert.equal(overQuota.status, 429);
    assert.equal((await overQuota.json()).error, "salt_quota_exceeded");
    assert.equal(bucket.store.size, r2BeforeOver);

    // Trigger alarm() -> persists meta/coverage_v2.json to R2 and prunes stale entries.
    const entry = doNs.instances.get("global-v2");
    assert.ok(entry.getAlarm() !== null);
    entry.sql.seenBatches.set("stale_hash", Date.now() - 72 * 3600_000);
    await entry.instance.alarm();
    assert.equal(entry.sql.seenBatches.has("stale_hash"), false);
    assert.equal(bucket.store.has("meta/coverage_v2.json"), true);
    const flushed = JSON.parse(bucket.store.get("meta/coverage_v2.json"));
    assert.equal(flushed.events_v2, 3 + 12 + 40);
  });
}
