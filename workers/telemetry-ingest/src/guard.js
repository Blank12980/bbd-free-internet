const POW_HEADER_REGEX = /^v1:(\d{1,2}):(\d{1,12}):([A-Za-z0-9_-]{1,64})$/;
const POW_MAX_CLOCK_SKEW_S = 15 * 60;
const MAX_FUTURE_DRIFT_S = 24 * 3600;
const MAX_PAST_AGE_S = 30 * 24 * 3600;
const SPAM_MIN_BATCH_SIZE = 10;
const SPAM_DUP_RATIO_THRESHOLD = 0.9;

async function computeSha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < view.length; i += 1) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}

function countLeadingZeroBits(bytes) {
  let bits = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (b === 0) {
      bits += 8;
      continue;
    }
    for (let shift = 7; shift >= 0; shift -= 1) {
      if ((b & (1 << shift)) === 0) {
        bits += 1;
      } else {
        return bits;
      }
    }
  }
  return bits;
}

async function verifyPowHeader(headerValue, bodySha256Hex, minBits, nowMs) {
  if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
    return { ok: false, reason: "pow_missing" };
  }
  const match = POW_HEADER_REGEX.exec(headerValue.trim());
  if (!match) {
    return { ok: false, reason: "pow_malformed" };
  }
  const declaredBits = Number.parseInt(match[1], 10);
  const tsSeconds = Number.parseInt(match[2], 10);
  const nonce = match[3];
  const requiredBits = Math.max(1, Math.min(28, Number(minBits) || 14));
  if (!Number.isInteger(declaredBits) || declaredBits < requiredBits || declaredBits > 28) {
    return { ok: false, reason: "pow_insufficient_bits" };
  }
  const nowS = Math.floor(nowMs / 1000);
  if (!Number.isInteger(tsSeconds) || Math.abs(nowS - tsSeconds) > POW_MAX_CLOCK_SKEW_S) {
    return { ok: false, reason: "pow_expired" };
  }
  const challenge = new TextEncoder().encode(
    `bootfi-pow-v1:${tsSeconds}:${nonce}:${bodySha256Hex}`,
  );
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", challenge));
  if (countLeadingZeroBits(digest) < requiredBits) {
    return { ok: false, reason: "pow_invalid" };
  }
  return { ok: true };
}

async function checkEdgeRateLimit(request, env, dt) {
  const limiter = env?.INGEST_RATE_LIMITER;
  if (!limiter || typeof limiter.limit !== "function") {
    return { ok: true };
  }
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const keyHash = await computeSha256Hex(
    new TextEncoder().encode(`rl:${dt}:${clientIp}`),
  );
  const key = keyHash.slice(0, 32);
  const res = await limiter.limit({ key });
  if (!res || res.success !== true) {
    return { ok: false, status: 429, error: "rate_limited" };
  }
  return { ok: true };
}

function detectSpamOrDrift(cleanEvents, nowMs) {
  const nowS = Math.floor(nowMs / 1000);
  const seenCounts = new Map();
  let maxRepeat = 0;

  for (const ev of cleanEvents) {
    if (typeof ev.ts_bucket_s === "number") {
      if (ev.ts_bucket_s > nowS + MAX_FUTURE_DRIFT_S || ev.ts_bucket_s < nowS - MAX_PAST_AGE_S) {
        return { ok: false, error: "timestamp_drift" };
      }
    }
    const fp = [
      ev.episode_id ?? "",
      ev.probe_seq ?? "",
      ev.action?.strategy_ir ?? "",
      ev.outcome?.status ?? "",
      ev.target?.service_class ?? "",
    ].join("|");
    const next = (seenCounts.get(fp) ?? 0) + 1;
    seenCounts.set(fp, next);
    if (next > maxRepeat) maxRepeat = next;
  }

  if (
    cleanEvents.length >= SPAM_MIN_BATCH_SIZE &&
    maxRepeat / cleanEvents.length > SPAM_DUP_RATIO_THRESHOLD
  ) {
    return { ok: false, error: "spam_duplicate_batch" };
  }
  return { ok: true };
}

export {
  computeSha256Hex,
  countLeadingZeroBits,
  verifyPowHeader,
  checkEdgeRateLimit,
  detectSpamOrDrift,
};
