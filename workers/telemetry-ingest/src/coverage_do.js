const MAX_BATCHES_PER_SALT_DAY = 40;
const MAX_EVENTS_PER_SALT_DAY = 2000;
const MAX_ASNS_CAP = 4096;
const MAX_ASN_COLO_PAIRS_CAP = 8192;
const MAX_RECENT_EPISODES_CAP = 2048;
const MAX_ASN_STATS_CAP = 16_384;
const ALARM_FLUSH_DELAY_MS = 5 * 60_000;
const BATCH_RETENTION_MS = 48 * 3600_000;
const SALT_QUOTA_RETENTION_MS = 3 * 24 * 3600_000;

/**
 * SQLite-backed Durable Object that eliminates R2 CAS contention on `meta/coverage_v2.json`
 * and enforces per-salt daily quotas plus batch replay deduplication prior to R2 writes.
 *
 * Intentionally avoids importing `"cloudflare:workers"` so Node's built-in test runner
 * can exercise the class directly with an in-memory SQL storage shim.
 */
export class TelemetryAggregatorDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.state.blockConcurrencyWhile(async () => {
      this.initSchema();
    });
  }

  initSchema() {
    const sql = this.state.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS coverage_totals (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        events_v2 INTEGER NOT NULL,
        exploration_events INTEGER NOT NULL,
        inconclusive_events INTEGER NOT NULL,
        updated_at TEXT
      );
    `);
    sql.exec(
      `INSERT OR IGNORE INTO coverage_totals (id, events_v2, exploration_events, inconclusive_events, updated_at) VALUES (1, 0, 0, 0, NULL);`,
    );
    sql.exec(`CREATE TABLE IF NOT EXISTS seen_asns (asn INTEGER PRIMARY KEY);`);
    sql.exec(`CREATE TABLE IF NOT EXISTS seen_pairs (pair TEXT PRIMARY KEY);`);
    sql.exec(
      `CREATE TABLE IF NOT EXISTS seen_episodes (episode_id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);`,
    );
    sql.exec(
      `CREATE TABLE IF NOT EXISTS salt_quota (salt_day TEXT PRIMARY KEY, batch_count INTEGER NOT NULL, event_count INTEGER NOT NULL, updated_at INTEGER NOT NULL);`,
    );
    sql.exec(
      `CREATE TABLE IF NOT EXISTS seen_batches (batch_hash TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);`,
    );
    sql.exec(`
      CREATE TABLE IF NOT EXISTS asn_strategy_stats (
        asn INTEGER NOT NULL,
        service_class TEXT NOT NULL,
        transport TEXT NOT NULL,
        strategy_ir TEXT NOT NULL,
        legacy_name TEXT,
        ok_count INTEGER NOT NULL,
        fail_count INTEGER NOT NULL,
        rtt_sum_ms REAL NOT NULL,
        rtt_count INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (asn, service_class, transport, strategy_ir)
      );
    `);
  }

  async ensureAlarmScheduled(nowMs) {
    const current = await this.state.storage.getAlarm();
    if (current === null || current === undefined) {
      await this.state.storage.setAlarm(nowMs + ALARM_FLUSH_DELAY_MS);
    }
  }

  readCoverageSnapshot() {
    const sql = this.state.storage.sql;
    const totalsRows = sql
      .exec(
        `SELECT events_v2, exploration_events, inconclusive_events, updated_at FROM coverage_totals WHERE id = 1;`,
      )
      .toArray();
    const totals = totalsRows[0] ?? {
      events_v2: 0,
      exploration_events: 0,
      inconclusive_events: 0,
      updated_at: null,
    };
    const eventsV2 = Number(totals.events_v2) || 0;
    const expEvents = Number(totals.exploration_events) || 0;
    const incEvents = Number(totals.inconclusive_events) || 0;
    const uniqueAsns = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM seen_asns;`).toArray()[0]?.cnt ?? 0,
    );
    const uniquePairs = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM seen_pairs;`).toArray()[0]?.cnt ?? 0,
    );
    const episodesV2 = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM seen_episodes;`).toArray()[0]?.cnt ?? 0,
    );
    return {
      ok: true,
      schema_version: 2,
      events_v2: eventsV2,
      episodes_v2: episodesV2,
      exploration_events: expEvents,
      inconclusive_events: incEvents,
      inconclusive_ratio:
        eventsV2 > 0 ? Number((incEvents / eventsV2).toFixed(4)) : 0,
      unique_asns: uniqueAsns,
      unique_asn_colo_pairs: uniquePairs,
      updated_at: totals.updated_at ?? null,
    };
  }

  async handleGuard(body) {
    const sql = this.state.storage.sql;
    const batchHash = typeof body.batchHash === "string" ? body.batchHash.trim() : "";
    const sessionSalt =
      typeof body.sessionSalt === "string" && body.sessionSalt.trim()
        ? body.sessionSalt.trim().slice(0, 64)
        : "anon";
    const dt = typeof body.dt === "string" && body.dt.trim() ? body.dt.trim() : "unknown";
    const eventCount = Math.max(1, Number(body.eventCount) || 1);
    const nowMs = Number(body.nowMs) || Date.now();

    if (batchHash) {
      const existing = sql
        .exec(`SELECT batch_hash FROM seen_batches WHERE batch_hash = ?;`, batchHash)
        .toArray();
      if (existing.length > 0) {
        return Response.json({ ok: false, error: "duplicate_batch" }, { status: 409 });
      }
    }

    const saltDay = `${sessionSalt}:${dt}`;
    const quotaRows = sql
      .exec(
        `SELECT batch_count, event_count FROM salt_quota WHERE salt_day = ?;`,
        saltDay,
      )
      .toArray();
    const prevBatches = Number(quotaRows[0]?.batch_count ?? 0);
    const prevEvents = Number(quotaRows[0]?.event_count ?? 0);
    if (
      prevBatches + 1 > MAX_BATCHES_PER_SALT_DAY ||
      prevEvents + eventCount > MAX_EVENTS_PER_SALT_DAY
    ) {
      return Response.json(
        { ok: false, error: "salt_quota_exceeded" },
        { status: 429 },
      );
    }

    if (batchHash) {
      sql.exec(
        `INSERT INTO seen_batches (batch_hash, seen_at) VALUES (?, ?);`,
        batchHash,
        nowMs,
      );
    }
    sql.exec(
      `INSERT INTO salt_quota (salt_day, batch_count, event_count, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(salt_day) DO UPDATE SET batch_count = ?, event_count = ?, updated_at = ?;`,
      saltDay,
      prevBatches + 1,
      prevEvents + eventCount,
      nowMs,
      prevBatches + 1,
      prevEvents + eventCount,
      nowMs,
    );
    await this.ensureAlarmScheduled(nowMs);
    return Response.json({ ok: true });
  }

  async handleRecordV2(body) {
    const sql = this.state.storage.sql;
    const cleanEvents = Array.isArray(body.cleanEvents) ? body.cleanEvents : [];
    const edgeMeta = body.edgeMeta && typeof body.edgeMeta === "object" ? body.edgeMeta : {};
    const nowIso = typeof body.nowIso === "string" ? body.nowIso : new Date().toISOString();
    const nowMs = Number(body.nowMs) || Date.now();

    let expDelta = 0;
    let incDelta = 0;
    const episodes = new Set();
    const asn = typeof edgeMeta.cf_asn === "number" ? edgeMeta.cf_asn : null;
    for (const ev of cleanEvents) {
      if (typeof ev.episode_id === "string" && ev.episode_id) {
        episodes.add(ev.episode_id);
      }
      if (ev.is_exploration === true) {
        expDelta += 1;
      }
      const rc = ev.diag?.root_cause;
      if (rc === "inconclusive" || rc === "unknown") {
        incDelta += 1;
      }
      const strategyIr = ev.action?.strategy_ir;
      const serviceClass = ev.target?.service_class;
      const transport = ev.net?.transport || "other";
      const ok = ev.outcome?.ok;
      if (
        asn !== null &&
        typeof strategyIr === "string" &&
        typeof serviceClass === "string" &&
        typeof ok === "boolean"
      ) {
        const legacyName =
          typeof ev.action?.legacy_name === "string" ? ev.action.legacy_name : null;
        const rtt =
          ok && typeof ev.metrics?.fail_or_ttfb_ms === "number"
            ? ev.metrics.fail_or_ttfb_ms
            : null;
        const okAdd = ok ? 1 : 0;
        const failAdd = ok ? 0 : 1;
        const rttSumAdd = rtt !== null ? rtt : 0;
        const rttCntAdd = rtt !== null ? 1 : 0;
        sql.exec(
          `INSERT INTO asn_strategy_stats
             (asn, service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(asn, service_class, transport, strategy_ir) DO UPDATE SET
             ok_count = ok_count + ?,
             fail_count = fail_count + ?,
             rtt_sum_ms = rtt_sum_ms + ?,
             rtt_count = rtt_count + ?,
             legacy_name = COALESCE(?, legacy_name),
             updated_at = ?;`,
          asn,
          serviceClass,
          transport,
          strategyIr,
          legacyName,
          okAdd,
          failAdd,
          rttSumAdd,
          rttCntAdd,
          nowMs,
          okAdd,
          failAdd,
          rttSumAdd,
          rttCntAdd,
          legacyName,
          nowMs,
        );
      }
    }

    sql.exec(
      `UPDATE coverage_totals
       SET events_v2 = events_v2 + ?,
           exploration_events = exploration_events + ?,
           inconclusive_events = inconclusive_events + ?,
           updated_at = ?
       WHERE id = 1;`,
      cleanEvents.length,
      expDelta,
      incDelta,
      nowIso,
    );

    if (typeof edgeMeta.cf_asn === "number") {
      const asnCount = Number(
        sql.exec(`SELECT COUNT(*) AS cnt FROM seen_asns;`).toArray()[0]?.cnt ?? 0,
      );
      if (asnCount < MAX_ASNS_CAP) {
        sql.exec(`INSERT OR IGNORE INTO seen_asns (asn) VALUES (?);`, edgeMeta.cf_asn);
      }
      if (typeof edgeMeta.cf_colo === "string" && edgeMeta.cf_colo) {
        const pairCount = Number(
          sql.exec(`SELECT COUNT(*) AS cnt FROM seen_pairs;`).toArray()[0]?.cnt ?? 0,
        );
        if (pairCount < MAX_ASN_COLO_PAIRS_CAP) {
          sql.exec(
            `INSERT OR IGNORE INTO seen_pairs (pair) VALUES (?);`,
            `${edgeMeta.cf_asn}:${edgeMeta.cf_colo}`,
          );
        }
      }
    }

    for (const ep of episodes) {
      sql.exec(
        `INSERT OR IGNORE INTO seen_episodes (episode_id, seen_at) VALUES (?, ?);`,
        ep,
        nowMs,
      );
    }

    await this.ensureAlarmScheduled(nowMs);
    return Response.json({ ok: true });
  }

  readPriorsForAsn(asn, transportFilter = null) {
    const sql = this.state.storage.sql;
    let rows;
    if (asn !== null && Number.isInteger(asn) && transportFilter) {
      rows = sql
        .exec(
          `SELECT service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count
           FROM asn_strategy_stats WHERE asn = ? AND transport = ?;`,
          asn,
          transportFilter,
        )
        .toArray();
    } else if (asn !== null && Number.isInteger(asn)) {
      rows = sql
        .exec(
          `SELECT service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count
           FROM asn_strategy_stats WHERE asn = ?;`,
          asn,
        )
        .toArray();
    } else {
      rows = [];
    }

    const grouped = new Map();
    for (const r of rows) {
      const ok = Number(r.ok_count) || 0;
      const fail = Number(r.fail_count) || 0;
      const score = Number(((ok + 1) / (ok + fail + 3)).toFixed(4));
      const rttCnt = Number(r.rtt_count) || 0;
      const avgRttMs =
        rttCnt > 0 ? Math.round((Number(r.rtt_sum_ms) || 0) / rttCnt) : null;
      const item = {
        strategy_ir: r.strategy_ir,
        legacy_name: r.legacy_name ?? null,
        transport: r.transport ?? "other",
        ok_count: ok,
        fail_count: fail,
        score,
        avg_rtt_ms: avgRttMs,
      };
      if (!grouped.has(r.service_class)) grouped.set(r.service_class, []);
      grouped.get(r.service_class).push(item);
    }

    const priors = {};
    for (const [svc, list] of grouped.entries()) {
      list.sort((a, b) => {
        if (b.score !== a.score) return b.score - a.score;
        return (a.avg_rtt_ms ?? 999_999) - (b.avg_rtt_ms ?? 999_999);
      });
      priors[svc] = list.slice(0, 5);
    }
    return { ok: true, asn, priors };
  }

  buildAllPriorsSnapshot(updatedAt = null) {
    const sql = this.state.storage.sql;
    const rows = sql
      .exec(
        `SELECT asn, service_class, transport, strategy_ir, legacy_name, ok_count, fail_count, rtt_sum_ms, rtt_count
         FROM asn_strategy_stats;`,
      )
      .toArray();
    const byAsn = {};
    for (const r of rows) {
      const asnKey = String(r.asn);
      if (!byAsn[asnKey]) byAsn[asnKey] = {};
      if (!byAsn[asnKey][r.service_class]) byAsn[asnKey][r.service_class] = [];
      const ok = Number(r.ok_count) || 0;
      const fail = Number(r.fail_count) || 0;
      const rttCnt = Number(r.rtt_count) || 0;
      byAsn[asnKey][r.service_class].push({
        strategy_ir: r.strategy_ir,
        legacy_name: r.legacy_name ?? null,
        transport: r.transport ?? "other",
        ok_count: ok,
        fail_count: fail,
        score: Number(((ok + 1) / (ok + fail + 3)).toFixed(4)),
        avg_rtt_ms:
          rttCnt > 0 ? Math.round((Number(r.rtt_sum_ms) || 0) / rttCnt) : null,
      });
    }
    for (const svcMap of Object.values(byAsn)) {
      for (const [svc, list] of Object.entries(svcMap)) {
        list.sort((a, b) => {
          if (b.score !== a.score) return b.score - a.score;
          return (a.avg_rtt_ms ?? 999_999) - (b.avg_rtt_ms ?? 999_999);
        });
        svcMap[svc] = list.slice(0, 15);
      }
    }
    return {
      ok: true,
      schema_version: 2,
      updated_at: updatedAt,
      priors_by_asn: byAsn,
    };
  }

  async flushSnapshotToR2(nowMs = Date.now()) {
    const sql = this.state.storage.sql;
    sql.exec(
      `DELETE FROM seen_batches WHERE seen_at < ?;`,
      nowMs - BATCH_RETENTION_MS,
    );
    sql.exec(
      `DELETE FROM salt_quota WHERE updated_at < ?;`,
      nowMs - SALT_QUOTA_RETENTION_MS,
    );
    const epCount = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM seen_episodes;`).toArray()[0]?.cnt ?? 0,
    );
    if (epCount > MAX_RECENT_EPISODES_CAP) {
      const overflow = epCount - MAX_RECENT_EPISODES_CAP;
      sql.exec(
        `DELETE FROM seen_episodes WHERE episode_id IN (SELECT episode_id FROM seen_episodes ORDER BY seen_at ASC LIMIT ?);`,
        overflow,
      );
    }
    const statsCount = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM asn_strategy_stats;`).toArray()[0]?.cnt ?? 0,
    );
    if (statsCount > MAX_ASN_STATS_CAP) {
      const overflow = statsCount - MAX_ASN_STATS_CAP;
      sql.exec(
        `DELETE FROM asn_strategy_stats WHERE rowid IN (SELECT rowid FROM asn_strategy_stats ORDER BY updated_at ASC LIMIT ?);`,
        overflow,
      );
    }

    const snapshot = this.readCoverageSnapshot();
    if (this.env?.TELEMETRY_BUCKET) {
      await this.env.TELEMETRY_BUCKET.put(
        "meta/coverage_v2.json",
        JSON.stringify(snapshot),
        { httpMetadata: { contentType: "application/json; charset=utf-8" } },
      );
      const priorsSnapshot = this.buildAllPriorsSnapshot(snapshot.updated_at);
      await this.env.TELEMETRY_BUCKET.put(
        "meta/priors_v2.json",
        JSON.stringify(priorsSnapshot),
        { httpMetadata: { contentType: "application/json; charset=utf-8" } },
      );
    }
    return snapshot;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/coverage") {
      return Response.json(this.readCoverageSnapshot());
    }
    if (request.method === "GET" && url.pathname === "/priors") {
      const rawAsn = url.searchParams.get("asn");
      const asn =
        rawAsn !== null && /^\d+$/.test(rawAsn)
          ? Number.parseInt(rawAsn, 10)
          : null;
      const transport =
        (url.searchParams.get("transport") || "").trim().toLowerCase() || null;
      return Response.json(this.readPriorsForAsn(asn, transport));
    }
    if (request.method === "POST" && url.pathname === "/guard") {
      const body = await request.json();
      return await this.handleGuard(body);
    }
    if (request.method === "POST" && url.pathname === "/record-v2") {
      const body = await request.json();
      return await this.handleRecordV2(body);
    }
    if (request.method === "POST" && url.pathname === "/flush") {
      const snapshot = await this.flushSnapshotToR2();
      return Response.json({ ok: true, snapshot });
    }
    return new Response("Not Found", { status: 404 });
  }

  async alarm() {
    await this.flushSnapshotToR2(Date.now());
  }
}

export {
  MAX_BATCHES_PER_SALT_DAY,
  MAX_EVENTS_PER_SALT_DAY,
  ALARM_FLUSH_DELAY_MS,
};
