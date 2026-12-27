import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync, gunzipSync } from "node:zlib";
import worker from "../src/index.js";

function createMockBucket() {
  const store = new Map();
  const etags = new Map();
  let seq = 0;
  return {
    store,
    etags,
    async put(key, value, opts) {
      const onlyIf = opts?.onlyIf;
      const curEtag = etags.get(key) ?? null;
      if (onlyIf?.etagMatches !== undefined && curEtag !== onlyIf.etagMatches) {
        return null;
      }
      if (onlyIf?.etagDoesNotMatch === "*" && curEtag !== null) {
        return null;
      }
      if (
        onlyIf?.etagDoesNotMatch !== undefined &&
        onlyIf.etagDoesNotMatch !== "*" &&
        curEtag === onlyIf.etagDoesNotMatch
      ) {
        return null;
      }
      if (typeof value === "string") {
        store.set(key, value);
      } else if (value instanceof ArrayBuffer) {
        store.set(key, new Uint8Array(value));
      } else {
        store.set(key, value);
      }
      seq += 1;
      const nextEtag = `etag-${seq}`;
      etags.set(key, nextEtag);
      return { key, etag: nextEtag };
    },
    async get(key) {
      if (!store.has(key)) return null;
      const raw = store.get(key);
      const etag = etags.get(key) ?? null;
      return {
        etag,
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


export function registerEdgeAndCoverageTests() {
  test("ingest routing, missing bucket, body limits, bad streams, JSON/schema errors, and v1 edge cases", async () => {
    const bucket = createMockBucket();

    const notFoundGet = await worker.fetch(
      new Request("https://worker.example/v1/telemetry", { method: "GET" }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(notFoundGet.status, 404);

    const notFoundPost = await worker.fetch(
      new Request("https://worker.example/nope", { method: "POST" }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(notFoundPost.status, 404);

    const unboundCov = await worker.fetch(
      new Request("https://worker.example/v2/coverage"),
      {},
    );
    assert.equal(unboundCov.status, 500);
    assert.equal((await unboundCov.json()).error, "storage_not_bound");

    const unboundPost = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: "{}",
      }),
      {},
    );
    assert.equal(unboundPost.status, 500);
    assert.equal((await unboundPost.json()).error, "storage_not_bound");

    const emptyCov = await worker.fetch(
      new Request("https://worker.example/v2/coverage"),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(emptyCov.status, 200);
    const emptyCovJson = await emptyCov.json();
    assert.equal(emptyCovJson.events_v2, 0);
    assert.equal(emptyCovJson.episodes_v2, 0);
    assert.equal(emptyCovJson.inconclusive_ratio, 0);

    const failingCovRes = await worker.fetch(
      new Request("https://worker.example/v2/coverage"),
      {
        TELEMETRY_BUCKET: {
          async get() {
            throw new Error("r2 down");
          },
        },
      },
    );
    assert.equal(failingCovRes.status, 503);
    assert.equal((await failingCovRes.json()).error, "coverage_unavailable");

    const partialCovBucket = createMockBucket();
    await partialCovBucket.put("meta/coverage_v2.json", JSON.stringify({}));
    const partialCovRes = await worker.fetch(
      new Request("https://worker.example/v2/coverage"),
      { TELEMETRY_BUCKET: partialCovBucket },
    );
    assert.equal(partialCovRes.status, 200);
    const partialCovJson = await partialCovRes.json();
    assert.equal(partialCovJson.schema_version, 2);
    assert.equal(partialCovJson.events_v2, 0);
    assert.equal(partialCovJson.updated_at, null);

    const clTooLarge = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        headers: { "content-length": String(100_000) },
        body: "{}",
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(clTooLarge.status, 413);
    assert.equal((await clTooLarge.json()).error, "body_too_large");

    const badStream = new ReadableStream({
      pull() {
        throw new Error("stream read boom");
      },
    });
    const streamErrRes = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: badStream,
        duplex: "half",
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(streamErrRes.status, 400);
    assert.equal((await streamErrRes.json()).error, "body_read_failed");

    const streamOverflow = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(60_000));
            controller.enqueue(new Uint8Array(60_000));
            controller.close();
          },
        }),
        duplex: "half",
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(streamOverflow.status, 413);
    assert.equal((await streamOverflow.json()).error, "body_too_large");

    const zeroBodyRes = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: new Uint8Array(0),
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(zeroBodyRes.status, 400);
    assert.equal((await zeroBodyRes.json()).error, "empty_body");

    const badJsonRes = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: "{not-json",
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(badJsonRes.status, 400);
    assert.equal((await badJsonRes.json()).error, "invalid_json");

    for (const badPayload of [
      null,
      { schema_version: 3, events: [{}] },
      { schema_version: 2, ir_version: 0, events: [{}] },
      { schema_version: 2, ir_version: 17, events: [{}] },
      { schema_version: 2, ir_version: 1.5, events: [{}] },
      { schema_version: 2, events: [] },
      { schema_version: 2, events: new Array(101).fill({}) },
    ]) {
      const r = await worker.fetch(
        new Request("https://worker.example/v2/telemetry", {
          method: "POST",
          body: JSON.stringify(badPayload),
        }),
        { TELEMETRY_BUCKET: bucket },
      );
      assert.equal(r.status, 400);
      assert.equal((await r.json()).error, "invalid_schema");
    }

    const v1Large = await worker.fetch(
      new Request("https://worker.example/v1/telemetry", {
        method: "POST",
        body: JSON.stringify({
          schema_version: 1,
          events: [{ ok: true, pad: "x".repeat(70_000) }],
        }),
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(v1Large.status, 413);
    assert.equal((await v1Large.json()).error, "body_too_large");

    const emptyAfterSanitize = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: JSON.stringify({
          schema_version: 2,
          build_channel: "unknown_channel",
          events: [{ sni: "stripped.example" }],
        }),
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(emptyAfterSanitize.status, 400);
    assert.equal((await emptyAfterSanitize.json()).error, "empty_events");

    const v1SkipRes = await worker.fetch(
      new Request("https://worker.example/v1/telemetry", {
        method: "POST",
        body: JSON.stringify({
          schema_version: 1,
          events: [null, { unknown_only: "strip_me" }, { ok: false, status: "blocked" }],
        }),
      }),
      { TELEMETRY_BUCKET: bucket },
    );
    assert.equal(v1SkipRes.status, 202);
    assert.equal((await v1SkipRes.json()).accepted, 1);

    const rawPutFailRes = await worker.fetch(
      new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: JSON.stringify({
          schema_version: 2,
          build_channel: "unlisted",
          events: [{ outcome: { ok: true, status: "ok_direct" } }],
        }),
      }),
      {
        TELEMETRY_BUCKET: {
          async put() {
            throw new Error("write failed");
          },
          async get() {
            return null;
          },
        },
      },
    );
    assert.equal(rawPutFailRes.status, 503);
    assert.equal((await rawPutFailRes.json()).error, "storage_write_failed");
  });

  test("updateCoverageV2 handles corrupt metadata, non-object JSON, put throw retries, and CAS exhaustion", async () => {
    const sendV2 = async (b, ev = { outcome: { ok: false, status: "blocked" }, diag: { root_cause: "unknown" }, is_exploration: true }) => {
      const req = new Request("https://worker.example/v2/telemetry", {
        method: "POST",
        body: JSON.stringify({ schema_version: 2, events: [ev] }),
      });
      req.cf = { asn: 64500, country: "RU", colo: "MSK" };
      return worker.fetch(req, { TELEMETRY_BUCKET: b });
    };

    // Corrupt JSON in coverage_v2.json must not be overwritten.
    const corruptBucket = createMockBucket();
    corruptBucket.store.set("meta/coverage_v2.json", "{corrupt");
    corruptBucket.etags.set("meta/coverage_v2.json", "e1");
    let corruptPut = false;
    const corruptWrapped = {
      get: (k) => corruptBucket.get(k),
      async put(k, v, opts) {
        if (k === "meta/coverage_v2.json") corruptPut = true;
        return corruptBucket.put(k, v, opts);
      },
    };
    assert.equal((await sendV2(corruptWrapped)).status, 202);
    assert.equal(corruptPut, false);

    // Non-object JSON array in coverage_v2.json must not be overwritten.
    const arrayBucket = createMockBucket();
    await arrayBucket.put("meta/coverage_v2.json", "[]");
    let arrayPut = false;
    const arrayWrapped = {
      get: (k) => arrayBucket.get(k),
      async put(k, v, opts) {
        if (k === "meta/coverage_v2.json") arrayPut = true;
        return arrayBucket.put(k, v, opts);
      },
    };
    assert.equal((await sendV2(arrayWrapped)).status, 202);
    assert.equal(arrayPut, false);

    // Transient throw on coverage put retries and succeeds on attempt 2.
    const throwOnceBucket = createMockBucket();
    let covAttempts = 0;
    const throwOnceWrapped = {
      get: (k) => throwOnceBucket.get(k),
      async put(k, v, opts) {
        if (k === "meta/coverage_v2.json") {
          covAttempts += 1;
          if (covAttempts === 1) throw new Error("transient conflict");
        }
        return throwOnceBucket.put(k, v, opts);
      },
    };
    assert.equal((await sendV2(throwOnceWrapped)).status, 202);
    assert.equal(covAttempts, 2);
    const recovered = await (await throwOnceBucket.get("meta/coverage_v2.json")).json();
    assert.equal(recovered.events_v2, 1);
    assert.equal(recovered.exploration_events, 1);
    assert.equal(recovered.inconclusive_events, 1);
    assert.equal(recovered.inconclusive_ratio, 1);

    // Permanent throw on coverage put exhausts retries gracefully (still HTTP 202).
    const alwaysThrowBucket = createMockBucket();
    let exhaustAttempts = 0;
    const alwaysThrowWrapped = {
      get: (k) => alwaysThrowBucket.get(k),
      async put(k, v, opts) {
        if (k === "meta/coverage_v2.json") {
          exhaustAttempts += 1;
          throw new Error("persistent error");
        }
        return alwaysThrowBucket.put(k, v, opts);
      },
    };
    assert.equal((await sendV2(alwaysThrowWrapped)).status, 202);
    assert.equal(exhaustAttempts, 8);
  });
}

export { createMockBucket, gunzipText };
