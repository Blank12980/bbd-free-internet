import { isPlainObject } from "./schema.js";

const MAX_ASNS_CAP = 4096;
const MAX_ASN_COLO_PAIRS_CAP = 8192;
const MAX_RECENT_EPISODES_CAP = 2048;
const MAX_CAS_RETRIES = 8;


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
        rawBodyBytes: compressed.bytes,
      };
    } catch {
      return { ok: false, status: 400, error: "invalid_gzip" };
    }
  }
  return {
    ok: true,
    text: new TextDecoder().decode(compressed.bytes),
    rawBytes,
    rawBodyBytes: compressed.bytes,
  };
}

async function updateCoverageV2(bucket, cleanEvents, edgeMeta, nowIso) {
  const metaKey = "meta/coverage_v2.json";
  for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
    if (attempt > 0) {
      const delayMs = Math.min(10 * 2 ** (attempt - 1), 160);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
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
      recent_episodes: [],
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
    const recentEpisodes = Array.isArray(current.recent_episodes)
      ? current.recent_episodes.filter((x) => typeof x === "string" && x)
      : [];
    const recentEpisodeSet = new Set(recentEpisodes);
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

    let newEpisodesDelta = 0;
    for (const ep of batchEpisodes) {
      if (!recentEpisodeSet.has(ep)) {
        recentEpisodeSet.add(ep);
        recentEpisodes.push(ep);
        newEpisodesDelta += 1;
      }
    }

    const cappedAsns = Array.from(asnSet).slice(0, MAX_ASNS_CAP);
    const cappedPairs = Array.from(pairSet).slice(0, MAX_ASN_COLO_PAIRS_CAP);
    const cappedEpisodes = recentEpisodes.slice(-MAX_RECENT_EPISODES_CAP);

    const eventsTotal = (Number(current.events_v2) || 0) + cleanEvents.length;
    const incTotal = (Number(current.inconclusive_events) || 0) + incDelta;
    const expTotal = (Number(current.exploration_events) || 0) + expDelta;
    const epTotal = (Number(current.episodes_v2) || 0) + newEpisodesDelta;

    const nextCoverage = {
      schema_version: 2,
      events_v2: eventsTotal,
      episodes_v2: epTotal,
      exploration_events: expTotal,
      inconclusive_events: incTotal,
      inconclusive_ratio:
        eventsTotal > 0 ? Number((incTotal / eventsTotal).toFixed(4)) : 0,
      unique_asns: cappedAsns.length,
      unique_asn_colo_pairs: cappedPairs.length,
      asns: cappedAsns,
      asn_colo_pairs: cappedPairs,
      recent_episodes: cappedEpisodes,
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
      if (attempt < MAX_CAS_RETRIES - 1 && hasPrecondition) {
        continue;
      }
      return false;
    }
  }
  return false;
}


export { readStreamBounded, readBodyText, updateCoverageV2 };
