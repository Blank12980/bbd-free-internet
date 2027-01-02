import { safeJsonResponse } from "./http_utils.js";

const MAX_ASN_STATS_CAP = 16_384;
const MAX_ASNS_CAP = 4096;
const MAX_PAIRS_CAP = 8192;

/**
 * Pure SQLite-backed Durable Object for Personal Telemetry v2 & per-ASN Strategy IR priors
 * (`priors:global`). Intentionally imports zero raw TCP socket modules so the clean Service
 * Worker (`index_service.js`) stays completely free of proxy/socket code.
 */
export class TelemetrySessionDO {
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

  recordTelemetryV2(body) {
    const sql = this.state.storage.sql;
    const events = Array.isArray(body?.cleanEvents) ? body.cleanEvents : [];
    const edgeMeta = body?.edgeMeta || {};
    const nowIso = typeof body?.nowIso === "string" ? body.nowIso : new Date().toISOString();
    const nowMs = Number(body?.nowMs) || Date.now();
    const asn = typeof edgeMeta.cf_asn === "number" ? edgeMeta.cf_asn : null;
    const colo = typeof edgeMeta.cf_colo === "string" ? edgeMeta.cf_colo : null;

    let expDelta = 0;
    let incDelta = 0;
    for (const ev of events) {
      if (ev.is_exploration === true) expDelta += 1;
      const rc = ev.diag?.root_cause;
      if (rc === "inconclusive" || rc === "unknown") incDelta += 1;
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
        const legacyName = typeof ev.action?.legacy_name === "string" ? ev.action.legacy_name : null;
        const rtt =
          typeof ev.metrics?.fail_or_ttfb_ms === "number" && ok ? ev.metrics.fail_or_ttfb_ms : null;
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
      events.length,
      expDelta,
      incDelta,
      nowIso,
    );

    if (asn !== null) {
      const asnCount = Number(sql.exec(`SELECT COUNT(*) AS cnt FROM seen_asns;`).toArray()[0]?.cnt ?? 0);
      if (asnCount < MAX_ASNS_CAP) {
        sql.exec(`INSERT OR IGNORE INTO seen_asns (asn) VALUES (?);`, asn);
      }
      if (colo) {
        const pairCount = Number(
          sql.exec(`SELECT COUNT(*) AS cnt FROM seen_pairs;`).toArray()[0]?.cnt ?? 0,
        );
        if (pairCount < MAX_PAIRS_CAP) {
          sql.exec(`INSERT OR IGNORE INTO seen_pairs (pair) VALUES (?);`, `${asn}:${colo}`);
        }
      }
    }

    const statsCnt = Number(
      sql.exec(`SELECT COUNT(*) AS cnt FROM asn_strategy_stats;`).toArray()[0]?.cnt ?? 0,
    );
    if (statsCnt > MAX_ASN_STATS_CAP) {
      sql.exec(
        `DELETE FROM asn_strategy_stats WHERE rowid IN (SELECT rowid FROM asn_strategy_stats ORDER BY updated_at ASC LIMIT ?);`,
        statsCnt - MAX_ASN_STATS_CAP,
      );
    }
  }

  readCoverage() {
    const sql = this.state.storage.sql;
    const t =
      sql
        .exec(
          `SELECT events_v2, exploration_events, inconclusive_events, updated_at FROM coverage_totals WHERE id = 1;`,
        )
        .toArray()[0] ?? {
        events_v2: 0,
        exploration_events: 0,
        inconclusive_events: 0,
        updated_at: null,
      };
    const eventsV2 = Number(t.events_v2) || 0;
    const inc = Number(t.inconclusive_events) || 0;
    return {
      ok: true,
      schema_version: 2,
      events_v2: eventsV2,
      exploration_events: Number(t.exploration_events) || 0,
      inconclusive_events: inc,
      inconclusive_ratio: eventsV2 > 0 ? Number((inc / eventsV2).toFixed(4)) : 0,
      unique_asns: Number(sql.exec(`SELECT COUNT(*) AS cnt FROM seen_asns;`).toArray()[0]?.cnt ?? 0),
      unique_asn_colo_pairs: Number(
        sql.exec(`SELECT COUNT(*) AS cnt FROM seen_pairs;`).toArray()[0]?.cnt ?? 0,
      ),
      updated_at: t.updated_at ?? null,
    };
  }

  readPriors(asn, transportFilter) {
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
      const avgRttMs = rttCnt > 0 ? Math.round((Number(r.rtt_sum_ms) || 0) / rttCnt) : null;
      const item = {
        strategy_ir: r.strategy_ir,
        legacy_name: r.legacy_name ?? null,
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
    return {
      ok: true,
      asn,
      priors,
    };
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/record-v2") {
      const body = await request.json();
      this.recordTelemetryV2(body);
      return safeJsonResponse({ ok: true });
    }
    if (request.method === "GET" && url.pathname === "/coverage") {
      return safeJsonResponse(this.readCoverage());
    }
    if (request.method === "GET" && url.pathname === "/priors") {
      const rawAsn = url.searchParams.get("asn");
      const asn = rawAsn !== null && /^\d+$/.test(rawAsn) ? Number.parseInt(rawAsn, 10) : null;
      const transport = (url.searchParams.get("transport") || "").trim().toLowerCase() || null;
      return safeJsonResponse(this.readPriors(asn, transport));
    }
    return new Response("Not Found", { status: 404 });
  }
}
